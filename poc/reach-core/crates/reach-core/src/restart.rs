//! Making room for a restart: what the Core does between "please end" and its end, and what a restart would cost whom.
//!
//! A deploy asks the running Core to take nothing new (SIGUSR1). Calls under way finish, sign-ins are saved, and a new call
//! is told to come back in a moment. SIGUSR2 takes that back. Meanwhile, and at any other time, the Core keeps a report for
//! the operator in its runtime directory: whose sign-in or desktop a restart would end, because nothing can bring it back.
use reach_gateway::mcp::BindingReply;
use serde_json::{json, Value};
use std::{
    fs, io,
    io::Write as _,
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
};

/// Something a restart would end for good.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Loss {
    pub member: String,
    /// `sign_in_under_way`, `sign_in_not_saved` or `desktop`.
    pub what: &'static str,
    /// The name the member gave the site or the desktop target.
    pub name: String,
}

#[derive(Default)]
pub(crate) struct Restart {
    draining: AtomicBool,
    calls: AtomicUsize,
}

/// One call under way. It counts until it is answered or given up.
pub(crate) struct Under(Arc<Restart>);

impl Drop for Under {
    fn drop(&mut self) {
        self.0.calls.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Restart {
    /// Counts a call in, unless the Core is on its way out.
    pub(crate) fn enter(self: &Arc<Self>) -> Option<Under> {
        // Counted before it is asked: a call is either seen by whoever waits for the last one, or refused.
        self.calls.fetch_add(1, Ordering::AcqRel);
        let under = Under(self.clone());
        (!self.draining()).then_some(under)
    }
    pub(crate) fn draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }
    pub(crate) fn drain(&self, on: bool) {
        if self.draining.swap(on, Ordering::AcqRel) != on {
            crate::observe::event(if on { "draining" } else { "draining_ended" }, &[]);
        }
    }
    pub(crate) fn calls(&self) -> usize {
        self.calls.load(Ordering::Acquire)
    }
}

/// What a new call is told meanwhile. Nothing was done.
pub(crate) fn coming_back() -> BindingReply {
    BindingReply::Status(json!({"status": "TRANSPORT_CLOSING",
        "data": {"reason": "service_restarting", "effect": "none", "retry_after_ms": 20_000}}))
}

/// The operator's report, rewritten when it changes.
pub(crate) struct Report {
    path: Option<PathBuf>,
    written: Option<Value>,
}

impl Report {
    /// systemd names the directory (`RuntimeDirectory=`). Without one there is no report.
    pub(crate) fn from_environment() -> Self {
        let path = std::env::var_os("RUNTIME_DIRECTORY").map(PathBuf::from);
        Self::at(path.filter(|path| path.is_absolute()))
    }
    pub(crate) fn at(directory: Option<PathBuf>) -> Self {
        Self {
            path: directory.map(|path| path.join("restart.json")),
            written: None,
        }
    }
    /// `pending` sign-ins are being saved at this moment. A deploy waits until there are none, and no calls.
    pub(crate) fn write(&mut self, restart: &Restart, pending: usize, mut losses: Vec<Loss>) {
        let Some(path) = &self.path else {
            return;
        };
        losses.sort();
        let draining = restart.draining();
        let report = json!({"pid": std::process::id(), "draining": draining,
            // Calls come and go all the time. Only on the way out does it matter how many are left.
            "calls": draining.then(|| restart.calls()), "saving": pending,
            "losses": losses.iter().map(|loss| json!({"member": loss.member, "what": loss.what, "name": loss.name}))
                .collect::<Vec<_>>()});
        if self.written.as_ref() == Some(&report) {
            return;
        }
        match replace(path, report.to_string().as_bytes()) {
            Ok(()) => self.written = Some(report),
            Err(_) => crate::observe::event("restart_report_not_written", &[]),
        }
    }
}

fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let next = path.with_extension("next");
    let _ = fs::remove_file(&next);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&next)?;
    file.write_all(bytes)?;
    fs::rename(&next, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_core_on_its_way_out_takes_no_new_call_and_counts_down_the_ones_it_has() {
        let restart = Arc::new(Restart::default());
        let first = restart.enter().unwrap();
        restart.drain(true);
        assert!(restart.enter().is_none());
        assert_eq!(restart.calls(), 1, "a refused call is not one under way");
        drop(first);
        assert_eq!(restart.calls(), 0);
        restart.drain(false);
        assert!(restart.enter().is_some());
    }

    #[test]
    fn the_report_names_what_would_be_lost_and_is_private() {
        use std::os::unix::fs::MetadataExt as _;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("restart.json");
        let read = || serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap();
        let restart = Arc::new(Restart::default());
        let mut report = Report::at(Some(directory.path().to_owned()));
        let call = restart.enter();
        report.write(&restart, 0, Vec::new());
        assert_eq!(read()["calls"], Value::Null);
        assert_eq!(read()["losses"], json!([]));
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        let written = fs::metadata(&path).unwrap().ino();
        report.write(&restart, 0, Vec::new());
        assert_eq!(fs::metadata(&path).unwrap().ino(), written, "unchanged");
        restart.drain(true);
        let loss = |member: &str, what| Loss {
            member: member.into(),
            what,
            name: "Lab".into(),
        };
        report.write(
            &restart,
            1,
            vec![loss("b", "desktop"), loss("a", "sign_in_not_saved")],
        );
        let now = read();
        assert_eq!(
            (&now["draining"], &now["calls"], &now["saving"]),
            (&json!(true), &json!(1), &json!(1))
        );
        assert_eq!(
            now["losses"],
            json!([{"member":"a","what":"sign_in_not_saved","name":"Lab"},
                {"member":"b","what":"desktop","name":"Lab"}])
        );
        drop(call);
        Report::at(None).write(&restart, 0, Vec::new());
    }
}
