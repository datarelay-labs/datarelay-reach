//! Worker processes. A real worker is a child in its own process group, started with
//! a clean environment; killing it sends SIGKILL to the whole group. Chromium starts
//! its own sessions, so the browser tree is reaped separately (`reap.rs`).

use crate::core::ProcessControl;
use std::{
    collections::BTreeMap,
    ffi::OsString,
    io,
    os::unix::process::CommandExt,
    path::PathBuf,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Condvar, Mutex,
    },
};

#[derive(Clone, Debug)]
pub struct Launch {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    /// The complete environment. Nothing is inherited.
    pub env: BTreeMap<String, String>,
    pub cwd: Option<PathBuf>,
}

pub struct ChildProcess {
    pid: u32,
    child: Mutex<Option<Child>>,
    reaped: AtomicBool,
}

impl ChildProcess {
    pub fn spawn(launch: &Launch) -> io::Result<(Arc<Self>, ChildStdout, ChildStdin)> {
        let mut command = Command::new(&launch.program);
        command
            .args(&launch.args)
            .env_clear()
            .envs(&launch.env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0);
        if let Some(cwd) = &launch.cwd {
            command.current_dir(cwd);
        }
        let mut child = command.spawn()?;
        let stdout = child.stdout.take().expect("piped stdout");
        let stdin = child.stdin.take().expect("piped stdin");
        let pid = child.id();
        Ok((
            Arc::new(Self {
                pid,
                child: Mutex::new(Some(child)),
                reaped: AtomicBool::new(false),
            }),
            stdout,
            stdin,
        ))
    }
}

impl ProcessControl for ChildProcess {
    fn id(&self) -> Option<u32> {
        Some(self.pid)
    }

    fn kill(&self) {
        if self.reaped.load(Ordering::SeqCst) {
            return;
        }
        // The group id equals the pid because the child leads its own group. A pid that
        // was already reaped cannot be reused before wait() returns, because only
        // wait() reaps it.
        // SAFETY: plain signal delivery.
        unsafe {
            libc::kill(-(self.pid as libc::pid_t), libc::SIGKILL);
            libc::kill(self.pid as libc::pid_t, libc::SIGKILL);
        }
    }

    fn wait(&self) {
        let child = self.child.lock().expect("child lock").take();
        if let Some(mut child) = child {
            // Wait for the exit without reaping, so the pid (and with it the group id)
            // cannot be reused while the group is signalled.
            // SAFETY: `info` is a valid, writable siginfo_t for the call.
            unsafe {
                let mut info: libc::siginfo_t = std::mem::zeroed();
                libc::waitid(
                    libc::P_PID,
                    self.pid as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOWAIT,
                );
                // Anything the worker left in its group dies with it.
                libc::kill(-(self.pid as libc::pid_t), libc::SIGKILL);
            }
            let _ = child.wait();
            self.reaped.store(true, Ordering::SeqCst);
        }
    }
}

/// An in-memory stand-in for a worker process: it "exits" when killed or when the test
/// harness ends it. Used by tests and by workers that are not child processes.
#[derive(Default)]
pub struct VirtualProcess {
    id: Option<u32>,
    done: Mutex<bool>,
    cv: Condvar,
}

impl VirtualProcess {
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// A stand-in that reports `pid` as its process id (profile ownership checks use it).
    pub fn with_id(pid: u32) -> Arc<Self> {
        Arc::new(Self {
            id: Some(pid),
            ..Self::default()
        })
    }

    pub fn exit(&self) {
        *self.done.lock().expect("virtual lock") = true;
        self.cv.notify_all();
    }
}

impl ProcessControl for VirtualProcess {
    fn id(&self) -> Option<u32> {
        self.id
    }

    fn kill(&self) {
        self.exit();
    }

    fn wait(&self) {
        let mut done = self.done.lock().expect("virtual lock");
        while !*done {
            done = self.cv.wait(done).expect("virtual lock");
        }
    }
}
