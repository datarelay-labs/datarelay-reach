//! Worker supervisor (MS-2). Spawns per-member workers, performs the capability
//! HELLO, enforces deadlines and cancellation, isolates crashes, closes in two phases
//! and reaps what a dead worker leaves behind. The behavioural reference is
//! `poc/worker-host/supervisor.mjs`; the wire is `poc/worker-protocol-rs` (protocol v1).
//!
//! ```text
//! Supervisor::spawn(kind, member, limits) -> WorkerHandle
//! WorkerHandle::request(op, args, RequestOptions) -> Reply      // exactly one reply
//! WorkerHandle::next_event(timeout) -> Option<Event>            // ordered EVENTs
//! WorkerHandle::close(CloseMode) -> bool                        // cleanup confirmed
//! ```
//!
//! A scheduler grant is released only after the worker is confirmed gone, its browser
//! tree reaped and its tmpfs profile deleted.

mod clock;
mod core;
mod env;
mod parked;
mod process;
mod reap;
mod spool;

pub use crate::core::{
    CancelToken, Dispatched, Event, LinkConfig, LinkError, ProcessControl, Reply, RequestOptions,
    Status, WorkerKind, DEFAULT_APP_LIMIT,
};
pub use crate::{
    clock::{now_ms, CLOCK_NAME},
    env::{process_environment, worker_environment, ALLOWED as ENVIRONMENT_ALLOW_LIST},
    parked::{
        decimal, decision_value, registry_unavailable, DecisionKind, DecisionPolicy,
        ParkedDecisions, DECISION_LIMIT, MAX_EXPIRY_AHEAD_MS, PARK_MS,
    },
    process::{ChildProcess, Launch, VirtualProcess},
    reap::{
        browser_process_table, current_uid, is_worker_profile_name, process_start,
        reap_browser_processes, sweep_worker_profiles, system_kill, system_reap, OwnerIdentity,
        ProcessRow, ReapError, ReapOps, Sweep, OWNER_MARKER, WORKER_MARKER,
    },
    spool::{
        digest_hex, open_export, publish_result, read_result, stage_import, Export, SpoolError,
        EXPORT_MEDIA_TYPE, MAX_EXPORT_BYTES, MAX_RESULT_BYTES,
    },
};

use crate::core::Core;
use reach_scheduler::{Cleanup, Refusal, Scheduler, UsageReader};
use serde_json::Value;
use std::{
    io::{self, Read, Write},
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

static LAST_GENERATION: AtomicU64 = AtomicU64::new(0);

fn next_generation() -> Option<u64> {
    let mut last = LAST_GENERATION.load(Ordering::SeqCst);
    loop {
        if last == u64::MAX {
            return None;
        }
        match LAST_GENERATION.compare_exchange(last, last + 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return Some(last + 1),
            Err(current) => last = current,
        }
    }
}

/// Per-worker limits.
#[derive(Clone, Debug)]
pub struct WorkerLimits {
    pub hello_timeout: Duration,
    pub deadline_grace: Duration,
    /// Concurrent application requests per worker (decision and close are exempt).
    pub app_limit: usize,
    pub heartbeat: Option<Duration>,
}

impl Default for WorkerLimits {
    fn default() -> Self {
        Self {
            hello_timeout: Duration::from_secs(3),
            deadline_grace: Duration::from_secs(1),
            app_limit: DEFAULT_APP_LIMIT,
            heartbeat: None,
        }
    }
}

#[derive(Clone)]
pub struct SupervisorConfig {
    /// How to start a browser worker. A browser worker's environment is
    /// `process_environment()` unless the launch says otherwise.
    pub browser: Option<Launch>,
    pub rdp: Option<Launch>,
    pub profile_root: PathBuf,
    pub policy: Option<Arc<dyn DecisionPolicy>>,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            browser: None,
            rdp: None,
            profile_root: PathBuf::from("/dev/shm"),
            policy: None,
        }
    }
}

#[derive(Debug)]
pub enum SpawnError {
    /// The scheduler refused: reason and Retry-After as in the shipped admission.
    Refused(Refusal),
    NotConfigured(WorkerKind),
    Launch(io::Error),
    GenerationExhausted,
    /// The worker did not complete the capability HELLO.
    Hello,
}

pub struct Supervisor<R: UsageReader> {
    scheduler: Arc<Scheduler<R>>,
    config: SupervisorConfig,
}

impl<R: UsageReader + Send + Sync + 'static> Supervisor<R> {
    pub fn new(scheduler: Arc<Scheduler<R>>, config: SupervisorConfig) -> Self {
        Self { scheduler, config }
    }

    pub fn scheduler(&self) -> &Arc<Scheduler<R>> {
        &self.scheduler
    }

    fn link_config(
        &self,
        kind: WorkerKind,
        member: &str,
        generation: u64,
        limits: &WorkerLimits,
    ) -> LinkConfig {
        let mut cfg = LinkConfig::new(kind, generation);
        cfg.member = member.to_owned();
        cfg.hello_timeout = limits.hello_timeout;
        cfg.deadline_grace = limits.deadline_grace;
        cfg.app_limit = limits.app_limit;
        cfg.heartbeat = limits.heartbeat;
        cfg.policy = self.config.policy.clone();
        cfg.profile_root = self.config.profile_root.clone();
        cfg
    }

    /// Admit through the scheduler, launch the worker process with a clean environment
    /// and complete the HELLO.
    pub fn spawn(
        &self,
        kind: WorkerKind,
        member: &str,
        limits: WorkerLimits,
    ) -> Result<WorkerHandle, SpawnError> {
        let grant = self.admit(kind, member).map_err(SpawnError::Refused)?;
        self.spawn_admitted(kind, member, limits, grant)
    }
    pub fn spawn_admitted(
        &self,
        kind: WorkerKind,
        member: &str,
        limits: WorkerLimits,
        mut grant: reach_scheduler::Grant,
    ) -> Result<WorkerHandle, SpawnError> {
        let launch = match kind {
            WorkerKind::Browser => self.config.browser.as_ref(),
            WorkerKind::Rdp => self.config.rdp.as_ref(),
        }
        .ok_or_else(|| {
            grant.release();
            SpawnError::NotConfigured(kind)
        })?;
        let Some(generation) = next_generation() else {
            grant.observe_cleanup(Cleanup::ConfirmedGone);
            return Err(SpawnError::GenerationExhausted);
        };
        let (process, stdout, stdin) = match ChildProcess::spawn(launch) {
            Ok(started) => started,
            Err(error) => {
                // Nothing started, so nothing needs cleaning up.
                grant.observe_cleanup(Cleanup::ConfirmedGone);
                return Err(SpawnError::Launch(error));
            }
        };
        self.start(
            kind,
            member,
            generation,
            limits,
            Box::new(stdout),
            Box::new(stdin),
            process,
            grant,
        )
    }

    /// Attach a worker that is not a stdio child (for example an RDP worker reached over
    /// a private Unix stream, or an in-memory worker in tests).
    pub fn attach(
        &self,
        kind: WorkerKind,
        member: &str,
        limits: WorkerLimits,
        reader: Box<dyn Read + Send>,
        writer: Box<dyn Write + Send>,
        process: Arc<dyn ProcessControl>,
    ) -> Result<WorkerHandle, SpawnError> {
        let grant = self.admit(kind, member).map_err(SpawnError::Refused)?;
        self.attach_granted(grant, kind, member, limits, reader, writer, process)
    }

    /// The scheduler's grant for a worker of `kind`. A desktop is held beside the member's browser, from the same
    /// budget, not in its place. Taking the grant before the process starts means a refusal starts nothing.
    pub fn admit(&self, kind: WorkerKind, member: &str) -> Result<reach_scheduler::Grant, Refusal> {
        match kind {
            WorkerKind::Browser => self.scheduler.admit(member),
            WorkerKind::Rdp => self.scheduler.admit_additional(member),
        }
    }

    /// Attach a worker that was admitted by [`Supervisor::admit`]; the grant is released as for any other worker.
    #[allow(clippy::too_many_arguments)]
    pub fn attach_granted(
        &self,
        grant: reach_scheduler::Grant,
        kind: WorkerKind,
        member: &str,
        limits: WorkerLimits,
        reader: Box<dyn Read + Send>,
        writer: Box<dyn Write + Send>,
        process: Arc<dyn ProcessControl>,
    ) -> Result<WorkerHandle, SpawnError> {
        let mut grant = grant;
        let Some(generation) = next_generation() else {
            grant.observe_cleanup(Cleanup::ConfirmedGone);
            return Err(SpawnError::GenerationExhausted);
        };
        self.start(
            kind, member, generation, limits, reader, writer, process, grant,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start(
        &self,
        kind: WorkerKind,
        member: &str,
        generation: u64,
        limits: WorkerLimits,
        reader: Box<dyn Read + Send>,
        writer: Box<dyn Write + Send>,
        process: Arc<dyn ProcessControl>,
        grant: reach_scheduler::Grant,
    ) -> Result<WorkerHandle, SpawnError> {
        let cfg = self.link_config(kind, member, generation, &limits);
        let core = Core::start(cfg, reader, writer, process, Some(grant));
        match core.await_ready() {
            Ok(()) => Ok(WorkerHandle { core }),
            Err(LinkError::HelloFailed) => {
                // The link killed the worker; wait for its cleanup so the grant is
                // released (or kept, when cleanup could not be confirmed).
                let _ = core.wait_ended_for(Duration::from_secs(5));
                Err(SpawnError::Hello)
            }
        }
    }
}

/// The worker is not an RDP worker that is ready, or its output queue is full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecretRefused;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseMode {
    /// `snapshot`, `dispose`, GOODBYE, then kill after one second.
    Graceful,
    /// Kill now.
    Immediate,
}

/// One live worker. Dropping it kills the worker (a leaked handle must not leak a
/// browser).
pub struct WorkerHandle {
    core: Arc<Core>,
}

impl WorkerHandle {
    pub fn generation(&self) -> u64 {
        self.core.generation()
    }

    pub fn process_id(&self) -> Option<u32> {
        self.core.process_id()
    }

    /// Blocks until the worker answers, the deadline passes or the request is
    /// cancelled. Every call returns exactly one `Reply`; a lost worker resolves it as
    /// `WORKER_LOST` and a request that left Core is never replayed.
    pub fn request(&self, operation: &str, args: Value, options: RequestOptions) -> Reply {
        self.core.request(operation, args, options)
    }

    pub fn next_event(&self, timeout: Duration) -> Option<Event> {
        self.core.next_event(timeout)
    }

    /// Hands one credential record to an RDP worker (the one-use Native Login record). The bytes are wiped.
    pub fn send_secret(&self, record: Vec<u8>) -> Result<(), SecretRefused> {
        self.core.send_secret(record).map_err(|_| SecretRefused)
    }

    pub fn status(&self) -> Status {
        self.core.status()
    }

    /// The result of an OK reply: inline, or read from the spool handle (verified
    /// profile, matching generation, exact length and digest; the file is deleted).
    pub fn read_result(&self, reply: &Reply) -> Result<Value, SpoolError> {
        if let Some(result) = &reply.result {
            return Ok(result.clone());
        }
        let Some(spool) = &reply.spool else {
            return Ok(Value::Null);
        };
        let directory = self
            .core
            .verified_profile()
            .ok_or(SpoolError::InvalidHandle)?;
        spool::read_result(&directory, spool, self.generation(), false)?
            .ok_or(SpoolError::InvalidHandle)
    }

    /// Take over an artifact the worker exported (`artifact_export`): the handle is checked against this
    /// worker's verified directory and generation; see [`open_export`].
    pub fn open_export(&self, handle: &Value) -> Result<Export, SpoolError> {
        let directory = self
            .core
            .verified_profile()
            .ok_or(SpoolError::InvalidHandle)?;
        spool::open_export(&directory, handle, self.generation())
    }

    /// Ask a registered worker to hand over one of its artifacts (`artifact_export`): the worker's description of it and the
    /// verified exported file. The worker keeps its copy until [`WorkerHandle::drop_artifact`], so a failed take-over loses
    /// nothing. Errors are the worker's own status (`NOT_OBSERVED`, `AUTH_REQUIRED`, `ARTIFACT_UNAVAILABLE`, ...).
    pub fn take_artifact(&self, id: &str, options: RequestOptions) -> Result<Taken, String> {
        let reply = self.request("artifact_export", serde_json::json!({ "id": id }), options);
        if !reply.is_ok() {
            return Err(reply.status);
        }
        let result = self
            .read_result(&reply)
            .map_err(|_| "ARTIFACT_UNAVAILABLE".to_owned())?;
        let body = &result["body"];
        if body["status"] != "OK" {
            return Err(body["status"].as_str().unwrap_or("FAILED").to_owned());
        }
        let metadata = body["data"]["metadata"].clone();
        let export = self
            .open_export(&body["data"]["export"])
            .map_err(|_| "ARTIFACT_UNAVAILABLE".to_owned())?;
        // The handle and the description are the same worker's statement about the same bytes.
        let same = metadata["sha256"].as_str() == Some(export.sha256())
            && metadata["bytes"].as_u64() == Some(export.size());
        if !same {
            return Err("ARTIFACT_UNAVAILABLE".to_owned());
        }
        Ok(Taken { metadata, export })
    }

    /// Lend a registered worker a file the Core holds (`artifact_import`): `source` yields exactly `size` bytes whose digest is
    /// `sha256`; `description` is the worker's own record of it (`name`, `mime_type`). The bytes are copied and verified into
    /// the worker's directory, the worker checks them again while it takes the file over and answers with the artifact it
    /// created. The staged file is removed whatever the outcome. Errors are the worker's own status (`AUTH_REQUIRED`,
    /// `FILE_HASH_MISMATCH`, `INVALID_INPUT`, ...) or `UPLOAD_FAILED` when the file could not be staged.
    pub fn put_artifact(
        &self,
        name: &str,
        mime_type: &str,
        source: &mut dyn std::io::Read,
        size: u64,
        sha256: &str,
        options: RequestOptions,
    ) -> Result<Value, String> {
        let directory = self
            .core
            .verified_profile()
            .ok_or_else(|| "UPLOAD_FAILED".to_owned())?;
        let id = spool::random_id().map_err(|_| "UPLOAD_FAILED".to_owned())?;
        let handle = spool::stage_import(&directory, source, size, sha256, self.generation(), &id)
            .map_err(|_| "UPLOAD_FAILED".to_owned())?;
        let reply = self.request(
            "artifact_import",
            serde_json::json!({
                "description": {"name": name, "mime_type": mime_type, "bytes": size, "sha256": sha256},
                "import": handle,
            }),
            options,
        );
        // The worker consumes the file on every answer it gives; a request that never reached it leaves the file here.
        let _ = std::fs::remove_file(directory.join(&id));
        if !reply.is_ok() {
            return Err(reply.status);
        }
        let result = self
            .read_result(&reply)
            .map_err(|_| "UPLOAD_FAILED".to_owned())?;
        let body = &result["body"];
        if body["status"] != "OK" {
            return Err(body["status"].as_str().unwrap_or("FAILED").to_owned());
        }
        Ok(body["data"]["metadata"].clone())
    }

    /// Tell a registered worker that the Core now holds the artifact, so the worker releases its copy (`artifact_drop`).
    pub fn drop_artifact(&self, id: &str, options: RequestOptions) -> Result<(), String> {
        let reply = self.request("artifact_drop", serde_json::json!({ "id": id }), options);
        if !reply.is_ok() {
            return Err(reply.status);
        }
        let result = self
            .read_result(&reply)
            .map_err(|_| "ARTIFACT_UNAVAILABLE".to_owned())?;
        match result["body"]["status"].as_str() {
            Some("OK") => Ok(()),
            other => Err(other.unwrap_or("FAILED").to_owned()),
        }
    }

    /// Stage a saved browser state for the worker's next `open` (its `restore` argument) and
    /// return the handle. The worker's directory must already exist (`allocate`) and be
    /// verified; the worker reads the file once and deletes it.
    pub fn stage_state(&self, state: &Value) -> Result<Value, SpoolError> {
        let directory = self
            .core
            .verified_profile()
            .ok_or(SpoolError::InvalidHandle)?;
        let id = spool::random_id().map_err(SpoolError::Io)?;
        spool::stage_state(&directory, state, self.generation(), &id).map_err(SpoolError::Io)
    }

    /// Removes a staged file whose request never left the Core; a worker deletes what it was told of itself.
    pub fn forget_staged(&self, handle: &Value) {
        if let (Some(directory), Some(id)) = (self.core.verified_profile(), handle["id"].as_str()) {
            if spool::lower_uuid(id) {
                let _ = std::fs::remove_file(directory.join(id));
            }
        }
    }

    /// The worker's tmpfs profile directory once reported and verified.
    pub fn verified_profile(&self) -> Option<PathBuf> {
        self.core.verified_profile()
    }

    /// Returns true when the worker is gone and its cleanup is confirmed complete.
    pub fn close(&self, mode: CloseMode) -> bool {
        self.core.close(mode == CloseMode::Graceful)
    }

    /// Stronger recovery evidence than the general cleanup result: an actual
    /// reaped child and the supervisor's sweep of its exact verified profile.
    pub fn native_reap_confirmed(&self) -> bool {
        self.core.native_reap_confirmed()
    }

    /// `Some(clean)` once the worker has exited and cleanup finished.
    pub fn ended(&self) -> Option<bool> {
        self.core.ended()
    }

    pub fn wait_ended(&self, timeout: Duration) -> Option<bool> {
        self.core.wait_ended_for(timeout)
    }
}

/// An artifact a worker has handed over: its own description and the exported file.
pub struct Taken {
    pub metadata: Value,
    pub export: Export,
}

impl Drop for WorkerHandle {
    fn drop(&mut self) {
        if self.core.ended().is_none() {
            self.core.lose(true);
        }
    }
}
