//! One worker link: protocol v1 over a byte stream pair, requests with deadlines and
//! cancellation, credit back-pressure, generation checks, exactly-once resolution of
//! every pending request, parked decisions and the two-phase close.
//!
//! Behaviour is the Rust form of `poc/worker-host/supervisor.mjs` and `channel.mjs`.
//! Threads, not an async runtime: one reader, one writer and one process monitor per
//! worker, plus a short-lived thread per parked decision. Locks are taken in the
//! order `state` then `out`; a request slot's own lock is a leaf.

use crate::{
    clock::{now_ms, CLOCK_NAME},
    parked::{
        decimal, decision_value, DecisionKind, DecisionPolicy, DECISION_LIMIT, MAX_EXPIRY_AHEAD_MS,
    },
    reap::{self, OwnerIdentity, Sweep},
};
use reach_scheduler::Grant;
use reach_sync::Mutex;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, VecDeque},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc, Arc, Condvar, MutexGuard, Weak,
    },
    thread,
    time::{Duration, SystemTime},
};
use worker_protocol::{
    encode_frame, CreditWindow, ErrorCode, Frame, FrameDecoder, Header, Kind, HEADER_BYTES,
    MAX_PAYLOAD,
};

pub const DEFAULT_APP_LIMIT: usize = 16;
const OUT_LIMIT_BYTES: usize = 512 * 1024;
const QUEUE_LIMIT: usize = 256;
const EVENT_LIMIT: usize = 256;
const MAX_DEADLINE_MS: u64 = 2_147_482_647;

/// A queued write and whether it is a credential record (wiped after it is written).
/// Bytes on their way to the worker. A credential is overwritten wherever they end: written, refused, or left in the line when
/// the worker is gone.
struct Outgoing {
    bytes: Vec<u8>,
    secret: bool,
}

impl Drop for Outgoing {
    fn drop(&mut self) {
        if self.secret {
            wipe(&mut self.bytes);
            #[cfg(test)]
            wipe_tests::DROPPED.with(|seen| seen.set(Some(self.bytes.clone())));
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerKind {
    Browser,
    Rdp,
}

impl WorkerKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Browser => "browser",
            Self::Rdp => "rdp",
        }
    }

    pub fn default_capability(self) -> &'static str {
        match self {
            Self::Browser => "public-browser",
            Self::Rdp => "rdp-control",
        }
    }
}

/// Evidence of whether the worker may have acted on a request. `Unknown` is the
/// honest answer whenever a frame left Core: a queued request, a successful write or a
/// missing event is not evidence either way, and a request is never replayed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dispatched {
    No,
    Unknown,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Reply {
    pub status: String,
    /// Present for every status other than OK.
    pub dispatched: Option<Dispatched>,
    pub result: Option<Value>,
    /// A spool handle for a result or file too large for one frame. Bytes never travel
    /// inline; `reach-artifact` verifies and adopts the handle.
    pub spool: Option<Value>,
}

impl Reply {
    pub fn is_ok(&self) -> bool {
        self.status == "OK"
    }

    fn failed(status: &str, dispatched: Dispatched) -> Self {
        Self {
            status: status.to_owned(),
            dispatched: Some(dispatched),
            result: None,
            spool: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Event {
    pub name: String,
    pub data: Value,
}

struct Slot {
    cell: Mutex<Option<Reply>>,
    cv: Condvar,
    sent: AtomicBool,
}

impl Slot {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            cell: Mutex::new(None),
            cv: Condvar::new(),
            sent: AtomicBool::new(false),
        })
    }

    fn fill(&self, reply: Reply) {
        let mut cell = self.cell.lock().expect("slot lock");
        if cell.is_none() {
            *cell = Some(reply);
        }
        self.cv.notify_all();
    }

    fn wake(&self) {
        let _guard = self.cell.lock().expect("slot lock");
        self.cv.notify_all();
    }
}

#[derive(Default)]
struct CancelInner {
    takeover: AtomicBool,
    settle: AtomicBool,
    flag: AtomicBool,
    slots: Mutex<Vec<Weak<Slot>>>,
}

/// Cancels the requests it was given to. A cancelled request that already left Core
/// resolves `CANCELLED` with `dispatched: Unknown` and the worker gets a CANCEL frame.
#[derive(Clone, Default)]
pub struct CancelToken(Arc<CancelInner>);

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.flag.load(Ordering::SeqCst)
    }

    pub fn cancel(&self) {
        self.0.flag.store(true, Ordering::SeqCst);
        self.wake();
    }

    /// Ask the browser to finish only its current step. The request still owns its reply.
    pub fn take_over(&self) {
        self.0.takeover.store(true, Ordering::SeqCst);
        self.wake();
    }

    /// Withdraw work but retain the request until the worker confirms that it has stopped.
    pub fn stop_and_wait(&self) {
        self.0.settle.store(true, Ordering::SeqCst);
        self.wake();
    }

    fn wake(&self) {
        let slots = self.0.slots.lock().expect("cancel lock").clone();
        for slot in slots {
            if let Some(slot) = slot.upgrade() {
                slot.wake();
            }
        }
    }

    fn register(&self, slot: &Arc<Slot>) {
        let mut slots = self.0.slots.lock().expect("cancel lock");
        slots.retain(|s| s.strong_count() > 0);
        slots.push(Arc::downgrade(slot));
    }
}

#[derive(Clone)]
pub struct RequestOptions {
    pub deadline_ms: u64,
    pub cancel: Option<CancelToken>,
}

impl Default for RequestOptions {
    fn default() -> Self {
        Self {
            deadline_ms: 30_000,
            cancel: None,
        }
    }
}

/// What the link needs from the worker's process. The real one is a child process in
/// its own process group; tests use an in-memory stand-in.
pub trait ProcessControl: Send + Sync + 'static {
    fn id(&self) -> Option<u32>;
    /// SIGKILL the worker and its process group. Idempotent.
    fn kill(&self);
    /// Block until the worker has exited and been reaped.
    fn wait(&self);
    /// Positive OS child-wait evidence, not a virtual process or PID lookup.
    fn reaped_child(&self) -> bool {
        false
    }
}

#[derive(Clone)]
pub struct LinkConfig {
    pub kind: WorkerKind,
    pub capability: String,
    pub generation: u64,
    /// The member this worker serves; passed to member-bound decisions.
    pub member: String,
    pub hello_timeout: Duration,
    /// How long after its deadline a request already sent may wait for the worker's
    /// own answer before the worker is declared lost.
    pub deadline_grace: Duration,
    pub app_limit: usize,
    pub policy: Option<Arc<dyn DecisionPolicy>>,
    pub profile_root: PathBuf,
    /// Idle ping interval; a ping without a pong by the next tick kills the worker.
    pub heartbeat: Option<Duration>,
    pub credit_frames: u64,
    pub credit_bytes: u64,
}

impl LinkConfig {
    pub fn new(kind: WorkerKind, generation: u64) -> Self {
        Self {
            kind,
            capability: kind.default_capability().to_owned(),
            generation,
            member: String::new(),
            hello_timeout: Duration::from_secs(3),
            deadline_grace: Duration::from_secs(1),
            app_limit: DEFAULT_APP_LIMIT,
            policy: None,
            profile_root: PathBuf::from("/dev/shm"),
            heartbeat: None,
            credit_frames: 64,
            credit_bytes: 64 * (MAX_PAYLOAD as u64 + HEADER_BYTES as u64),
        }
    }
}

#[derive(Debug)]
pub enum LinkError {
    /// The worker did not complete the capability HELLO in time or was lost first.
    HelloFailed,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub live: bool,
    pub pending: usize,
    pub decisions: usize,
    pub stale_frames: u64,
    pub late_responses: u64,
    pub dropped_events: u64,
}

struct Pending {
    input_text: bool,
    slot: Arc<Slot>,
    bytes: Vec<u8>,
    sent: bool,
}

struct State {
    accepted: bool,
    lost: bool,
    draining: bool,
    closing: bool,
    wire_ended: bool,
    ended: Option<bool>,
    last_id: u64,
    pending: HashMap<u64, Pending>,
    queue: VecDeque<u64>,
    outgoing: CreditWindow,
    incoming: CreditWindow,
    max_payload: usize,
    stale: u64,
    late: u64,
    profile: Option<PathBuf>,
    profile_ok: bool,
    decisions: usize,
    last_correlation: u64,
    ping: Option<u64>,
    ping_sequence: u64,
    activity: bool,
    grant: Option<Grant>,
}

struct Events {
    queue: VecDeque<Event>,
    dropped: u64,
    closed: bool,
}

pub struct Core {
    cfg: LinkConfig,
    st: Mutex<State>,
    cv: Condvar,
    out: Mutex<Option<mpsc::Sender<Outgoing>>>,
    queued_bytes: Arc<AtomicUsize>,
    process: Arc<dyn ProcessControl>,
    owner_start: Option<String>,
    native_reap: std::sync::atomic::AtomicBool,
    events: Mutex<Events>,
    events_cv: Condvar,
}

/// Overwrites credential bytes in a way the optimizer may not drop.
fn wipe(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: a valid, exclusive reference to the byte.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("link lock poisoned")
}

/// The fields of a browser diagnostic that may be forwarded: words of 1..=32 lowercase letters and underscores, and counters
/// up to a billion. Any other field, or a value of another shape, is dropped.
fn diagnostic_vocabulary(data: &Value) -> Value {
    const WORDS: [&str; 11] = [
        "kind",
        "cause",
        "stage",
        "main",
        "source",
        "method",
        "dest",
        "category",
        "asked_as",
        "reply",
        "operation",
    ];
    const COUNTERS: [&str; 25] = [
        "status",
        "route",
        "rounds",
        "attempts",
        "frames",
        "ms",
        "child_list",
        "attributes",
        "character_data",
        "class",
        "style",
        "aria",
        "data",
        "other",
        "left_s",
        "launched",
        "committed",
        "identity",
        "loaded",
        "watched",
        "proven",
        "handback",
        "waited",
        "read",
        "response",
    ];
    let mut out = serde_json::Map::new();
    for key in WORDS {
        if let Some(word) = data.get(key).and_then(Value::as_str).filter(|word| {
            (1..=32).contains(&word.len())
                && word.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
        }) {
            out.insert(key.to_owned(), json!(word));
        }
    }
    for key in COUNTERS {
        if let Some(count) = data
            .get(key)
            .and_then(Value::as_u64)
            .filter(|count| *count <= 1_000_000_000)
        {
            out.insert(key.to_owned(), json!(count));
        }
    }
    Value::Object(out)
}

fn object(value: &Value) -> bool {
    value.is_object()
}

fn identified(kind: u8) -> bool {
    matches!(kind, 3 | 4 | 6)
}

fn data_kind(kind: u8) -> bool {
    (Kind::Request as u8..=Kind::Event as u8).contains(&kind)
        || kind > Kind::Goodbye as u8
        || kind == 0
}

fn known_error_code(code: u64) -> bool {
    (1..=12).contains(&code)
}

/// When the clean-up after an ended worker is tried again; the last wait repeats.
const CLEAN_UP_AGAIN: [Duration; 5] = [
    Duration::from_millis(250),
    Duration::from_secs(1),
    Duration::from_secs(5),
    Duration::from_secs(20),
    Duration::from_secs(60),
];

impl Core {
    /// Start the link: spawns the reader, writer and process-monitor threads and sends
    /// the HELLO. Call `await_ready` to wait for the worker's HELLO_ACK.
    pub fn start(
        cfg: LinkConfig,
        reader: Box<dyn Read + Send>,
        writer: Box<dyn Write + Send>,
        process: Arc<dyn ProcessControl>,
        grant: Option<Grant>,
    ) -> Arc<Self> {
        let owner_start = process
            .id()
            .and_then(|pid| reap::process_start(pid).ok().flatten());
        let (tx, rx) = mpsc::channel::<Outgoing>();
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let mut incoming = CreditWindow::default();
        incoming.grant(cfg.credit_frames, cfg.credit_bytes);
        let core = Arc::new(Self {
            cfg,
            st: Mutex::new(State {
                accepted: false,
                lost: false,
                draining: false,
                closing: false,
                wire_ended: false,
                ended: None,
                last_id: 0,
                pending: HashMap::new(),
                queue: VecDeque::new(),
                outgoing: CreditWindow::default(),
                incoming,
                max_payload: MAX_PAYLOAD,
                stale: 0,
                late: 0,
                profile: None,
                profile_ok: false,
                decisions: 0,
                last_correlation: 0,
                ping: None,
                ping_sequence: 0,
                activity: true,
                grant,
            }),
            cv: Condvar::new(),
            out: Mutex::new(Some(tx)),
            queued_bytes: Arc::clone(&queued_bytes),
            process,
            owner_start,
            native_reap: std::sync::atomic::AtomicBool::new(false),
            events: Mutex::new(Events {
                queue: VecDeque::new(),
                dropped: 0,
                closed: false,
            }),
            events_cv: Condvar::new(),
        });

        {
            let core = Arc::clone(&core);
            thread::spawn(move || core.write_loop(writer, rx, queued_bytes));
        }
        {
            let core = Arc::clone(&core);
            thread::spawn(move || core.read_loop(reader));
        }
        {
            let core = Arc::clone(&core);
            thread::spawn(move || {
                core.process.wait();
                core.exited();
            });
        }
        let hello = json!({
            "versions": [1],
            "workerKind": core.cfg.kind.name(),
            "capabilities": [core.cfg.capability],
            "credit": {
                "frames": core.cfg.credit_frames.to_string(),
                "bytes": core.cfg.credit_bytes.to_string(),
            },
            "maxPayload": MAX_PAYLOAD,
            "clock": CLOCK_NAME,
        });
        if core.send_control(Kind::Hello, &hello, 0).is_err() {
            core.lose(true);
        }
        if let Some(interval) = core.cfg.heartbeat {
            let core = Arc::clone(&core);
            thread::spawn(move || core.heartbeat_loop(interval));
        }
        core
    }

    pub fn generation(&self) -> u64 {
        self.cfg.generation
    }

    pub fn process_id(&self) -> Option<u32> {
        self.process.id()
    }

    pub fn await_ready(&self) -> Result<(), LinkError> {
        let deadline = std::time::Instant::now() + self.cfg.hello_timeout;
        let mut st = lock(&self.st);
        loop {
            if st.accepted {
                return Ok(());
            }
            if st.lost {
                return Err(LinkError::HelloFailed);
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                drop(st);
                self.lose(true);
                return Err(LinkError::HelloFailed);
            }
            st = self
                .cv
                .wait_timeout(st, deadline - now)
                .expect("link lock")
                .0;
        }
    }

    pub fn status(&self) -> Status {
        let st = lock(&self.st);
        let events = lock(&self.events);
        Status {
            live: st.accepted && !st.lost,
            pending: st.pending.len(),
            decisions: st.decisions,
            stale_frames: st.stale,
            late_responses: st.late,
            dropped_events: events.dropped,
        }
    }

    /// The verified tmpfs profile directory, once the worker reported it and its owner
    /// marker matched this worker's pid and start time.
    pub fn verified_profile(&self) -> Option<PathBuf> {
        let st = lock(&self.st);
        if st.profile_ok {
            st.profile.clone()
        } else {
            None
        }
    }

    pub fn native_reap_confirmed(&self) -> bool {
        self.native_reap.load(std::sync::atomic::Ordering::Acquire)
    }

    // ---- ordered events -------------------------------------------------------------

    pub fn next_event(&self, timeout: Duration) -> Option<Event> {
        let deadline = std::time::Instant::now() + timeout;
        let mut events = lock(&self.events);
        loop {
            if let Some(event) = events.queue.pop_front() {
                return Some(event);
            }
            let now = std::time::Instant::now();
            if events.closed || now >= deadline {
                return None;
            }
            events = self
                .events_cv
                .wait_timeout(events, deadline - now)
                .expect("events lock")
                .0;
        }
    }

    fn push_event(&self, event: Event) {
        let mut events = lock(&self.events);
        if events.queue.len() >= EVENT_LIMIT {
            // Advisory events: the newest state wins.
            events.queue.pop_front();
            events.dropped += 1;
        }
        events.queue.push_back(event);
        self.events_cv.notify_all();
    }

    // ---- writing --------------------------------------------------------------------

    fn raw_write(&self, bytes: Vec<u8>) -> Result<(), ErrorCode> {
        self.raw_write_marked(bytes, false)
    }

    fn raw_write_marked(&self, bytes: Vec<u8>, secret: bool) -> Result<(), ErrorCode> {
        let outgoing = Outgoing { bytes, secret };
        let len = outgoing.bytes.len();
        let out = lock(&self.out);
        let Some(tx) = out.as_ref() else {
            return Ok(());
        };
        if self.queued_bytes.load(Ordering::SeqCst) + len > OUT_LIMIT_BYTES {
            return Err(ErrorCode::CREDIT_VIOLATION);
        }
        self.queued_bytes.fetch_add(len, Ordering::SeqCst);
        if tx.send(outgoing).is_err() {
            // The writer is gone; the loss path handles the rest.
            return Ok(());
        }
        Ok(())
    }

    fn send_control(&self, kind: Kind, payload: &Value, id: u64) -> Result<(), ErrorCode> {
        let body = serde_json::to_vec(payload).map_err(|_| ErrorCode::BAD_CONTROL)?;
        let bytes = encode_frame(
            Header {
                version: 1,
                kind: kind as u8,
                flags: 0,
                id,
                generation: self.cfg.generation,
                deadline: 0,
            },
            &body,
        )?;
        self.raw_write(bytes)
    }

    fn end_writer(&self) {
        lock(&self.out).take();
    }

    fn write_loop(
        self: Arc<Self>,
        mut writer: Box<dyn Write + Send>,
        rx: mpsc::Receiver<Outgoing>,
        queued: Arc<AtomicUsize>,
    ) {
        while let Ok(outgoing) = rx.recv() {
            let len = outgoing.bytes.len();
            let written = writer
                .write_all(&outgoing.bytes)
                .and_then(|()| writer.flush());
            drop(outgoing);
            if written.is_err() {
                self.stop_wire(None);
                break;
            }
            queued.fetch_sub(len, Ordering::SeqCst);
        }
        // Dropping the writer closes the worker's input.
    }

    /// Move queued requests onto the wire while credit lasts.
    fn flush(&self, st: &mut State) -> Result<(), ErrorCode> {
        while let Some(&id) = st.queue.front() {
            let len = match st.pending.get(&id) {
                Some(item) => item.bytes.len() as u64,
                None => {
                    st.queue.pop_front();
                    continue;
                }
            };
            if !st.outgoing.take(len) {
                break;
            }
            st.queue.pop_front();
            if let Some(item) = st.pending.get_mut(&id) {
                item.sent = true;
                item.slot.sent.store(true, Ordering::SeqCst);
                let bytes = std::mem::take(&mut item.bytes);
                self.raw_write(bytes)?;
                item.slot.wake();
            }
        }
        Ok(())
    }

    // ---- loss, failure and end ------------------------------------------------------

    /// Settle every pending request as `WORKER_LOST`. `kill` also SIGKILLs the worker.
    pub fn lose(&self, kill: bool) {
        {
            let mut st = lock(&self.st);
            if !st.lost {
                st.lost = true;
                st.queue.clear();
                for (_, item) in st.pending.drain() {
                    let evidence = if item.sent {
                        Dispatched::Unknown
                    } else {
                        Dispatched::No
                    };
                    item.slot.fill(Reply::failed("WORKER_LOST", evidence));
                }
                self.cv.notify_all();
            }
        }
        self.end_writer();
        if kill {
            self.process.kill();
        }
    }

    /// The wire ended (EOF, write error or protocol failure). Anything but an orderly
    /// goodbye kills the worker.
    fn stop_wire(&self, error: Option<ErrorCode>) {
        let kill = {
            let mut st = lock(&self.st);
            if st.wire_ended {
                return;
            }
            st.wire_ended = true;
            !st.draining
        };
        if let Some(code) = error.filter(|code| *code != ErrorCode::DECODER_CLOSED) {
            let _ = self.send_control(Kind::Error, &json!({ "code": code as u16 }), 0);
            let _ = self.send_control(Kind::Goodbye, &json!({}), 0);
        }
        self.lose(kill);
    }

    fn fail(&self, code: ErrorCode) {
        self.stop_wire(Some(code));
    }

    /// Removes what the ended worker left (its browser and profile). Says whether nothing is left, and whether the profile the
    /// worker had named was among what was removed.
    fn clean_up(&self) -> (bool, bool) {
        let (profile, profile_ok) = {
            let st = lock(&self.st);
            (st.profile.clone(), st.profile_ok)
        };
        let Some(start) = &self.owner_start else {
            return (profile.is_none(), false);
        };
        let identity = OwnerIdentity {
            pid: self.process.id().unwrap_or(0),
            start: start.clone(),
        };
        let reap = |dir: &Path| reap::system_reap(dir);
        let sweep = Sweep {
            root: &self.cfg.profile_root,
            owner: Some(&identity),
            uid: reap::current_uid(),
            now: SystemTime::now(),
            reap: &reap,
            strict: true,
        };
        let (mut clean, mut verified) = (true, false);
        match reap::sweep_worker_profiles(&sweep) {
            Ok(removed) => {
                verified = profile_ok
                    && profile
                        .as_ref()
                        .and_then(|p| p.file_name())
                        .and_then(|n| n.to_str())
                        .is_some_and(|name| removed.iter().any(|r| r == name));
            }
            Err(_) => clean = false,
        }
        if let Some(profile) = &profile {
            if !std::fs::symlink_metadata(profile)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            {
                clean = false;
            }
        }
        (clean, verified)
    }

    fn exited(self: &Arc<Self>) {
        self.lose(false);
        let (clean, verified_sweep) = self.clean_up();
        // Native recovery is stricter than ordinary scheduler cleanup:
        // only a real reaped child and an explicitly swept verified profile.
        self.native_reap.store(
            clean && verified_sweep && self.process.reaped_child(),
            std::sync::atomic::Ordering::Release,
        );
        // The scheduler slot is released only once the worker is confirmed gone.
        let release = || {
            if let Some(mut grant) = lock(&self.st).grant.take() {
                grant.release();
            }
        };
        if clean {
            release();
        }
        lock(&self.st).ended = Some(clean);
        self.cv.notify_all();
        {
            let mut events = lock(&self.events);
            events.closed = true;
            self.events_cv.notify_all();
        }
        // What could not be removed at once (a browser process that would not end yet) is tried again for as long as it
        // is there: the slot it holds is somebody's next session.
        let mut waits = CLEAN_UP_AGAIN.iter().copied();
        let mut wait = Duration::ZERO;
        let mut clean = clean || self.owner_start.is_none();
        while !clean {
            wait = waits.next().unwrap_or(wait);
            thread::sleep(wait);
            clean = self.clean_up().0;
            if clean {
                release();
                lock(&self.st).ended = Some(true);
            }
        }
    }

    fn wait_ended(&self, timeout: Duration) -> Option<bool> {
        let deadline = std::time::Instant::now() + timeout;
        let mut st = lock(&self.st);
        loop {
            if let Some(clean) = st.ended {
                return Some(clean);
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                return None;
            }
            st = self
                .cv
                .wait_timeout(st, deadline - now)
                .expect("link lock")
                .0;
        }
    }

    // ---- requests -------------------------------------------------------------------

    pub fn request(&self, operation: &str, args: Value, options: RequestOptions) -> Reply {
        if operation == "decision" {
            return Reply::failed("RESERVED_OPERATION", Dispatched::No);
        }
        if options.deadline_ms < 1 || options.deadline_ms > MAX_DEADLINE_MS {
            return Reply::failed("INVALID_DEADLINE", Dispatched::No);
        }
        self.submit(
            operation,
            args,
            now_ms() + options.deadline_ms,
            options.cancel.as_ref(),
        )
    }

    fn submit(
        &self,
        operation: &str,
        args: Value,
        deadline: u64,
        cancel: Option<&CancelToken>,
    ) -> Reply {
        let slot = Slot::new();
        let id;
        let mut lose_after = false;
        {
            let mut st = lock(&self.st);
            if st.lost || !st.accepted {
                return Reply::failed("WORKER_LOST", Dispatched::No);
            }
            if deadline <= now_ms() {
                return Reply::failed("DEADLINE_EXCEEDED", Dispatched::No);
            }
            if st.draining || (st.closing && operation != "close") {
                return Reply::failed("DRAINING", Dispatched::No);
            }
            if cancel.is_some_and(CancelToken::is_cancelled) {
                return Reply::failed("CANCELLED", Dispatched::No);
            }
            if st.pending.len() >= self.cfg.app_limit
                && operation != "decision"
                && operation != "close"
            {
                return Reply::failed("BUSY", Dispatched::No);
            }
            if st.last_id == u64::MAX {
                drop(st);
                self.lose(true);
                return Reply::failed("WORKER_LOST", Dispatched::No);
            }
            id = st.last_id + 1;
            let body = match serde_json::to_vec(&json!({ "operation": operation, "args": args })) {
                Ok(body) if body.len() <= st.max_payload => body,
                _ => return Reply::failed("FAILED", Dispatched::No),
            };
            let bytes = match encode_frame(
                Header {
                    version: 1,
                    kind: Kind::Request as u8,
                    flags: 0,
                    id,
                    generation: self.cfg.generation,
                    deadline,
                },
                &body,
            ) {
                Ok(bytes) => bytes,
                Err(code) => {
                    // Only an oversize payload is the caller's problem; anything else
                    // means the protocol state is not trustworthy.
                    let recoverable = code == ErrorCode::PAYLOAD_TOO_LARGE;
                    drop(st);
                    if !recoverable {
                        self.lose(true);
                    }
                    return Reply::failed("FAILED", Dispatched::No);
                }
            };
            st.last_id = id;
            let length = bytes.len() as u64;
            st.pending.insert(
                id,
                Pending {
                    input_text: operation == "input_text",
                    slot: Arc::clone(&slot),
                    bytes,
                    sent: false,
                },
            );
            let immediate = st.queue.is_empty() && st.outgoing.take(length);
            let outcome = if immediate {
                let item = st.pending.get_mut(&id).expect("just inserted");
                item.sent = true;
                slot.sent.store(true, Ordering::SeqCst);
                let bytes = std::mem::take(&mut item.bytes);
                self.raw_write(bytes)
            } else if st.queue.len() < QUEUE_LIMIT {
                st.queue.push_back(id);
                Ok(())
            } else {
                Err(ErrorCode::CREDIT_VIOLATION)
            };
            if outcome.is_err() {
                let sent = st.pending.remove(&id).is_some_and(|p| p.sent);
                let _ = sent;
                lose_after = true;
            }
        }
        if lose_after {
            self.lose(true);
            return Reply::failed("FAILED", Dispatched::Unknown);
        }
        if let Some(token) = cancel {
            token.register(&slot);
        }

        let mut takeover_sent = false;
        let mut stop_sent = false;
        let mut cell = slot.cell.lock().expect("slot lock");
        loop {
            if let Some(reply) = cell.take() {
                return reply;
            }
            let cancelled = cancel.is_some_and(CancelToken::is_cancelled);
            let sent = slot.sent.load(Ordering::SeqCst);
            if let Some(token) = cancel {
                let stop = token.0.settle.load(Ordering::SeqCst);
                let take = token.0.takeover.load(Ordering::SeqCst);
                if !sent && (take || stop) {
                    drop(cell);
                    return self.stop_waiting(id, &slot, true);
                }
                if stop && !stop_sent || take && !takeover_sent && !stop_sent {
                    let payload = if stop {
                        json!({})
                    } else {
                        json!({"reason":"HUMAN_CONTROL"})
                    };
                    drop(cell);
                    if self.send_control(Kind::Cancel, &payload, id).is_err() {
                        self.lose(true);
                    }
                    stop_sent = stop;
                    takeover_sent = take;
                    cell = slot.cell.lock().expect("slot lock");
                    continue;
                }
            }
            let limit = if sent {
                deadline + self.cfg.deadline_grace.as_millis() as u64
            } else {
                deadline
            };
            let now = now_ms();
            if cancelled || now >= limit {
                drop(cell);
                return self.stop_waiting(id, &slot, cancelled);
            }
            cell = slot
                .cv
                .wait_timeout(cell, Duration::from_millis(limit - now))
                .expect("slot lock")
                .0;
        }
    }

    /// The caller cancelled, or the request ran past its deadline. A request that never
    /// left Core is simply withdrawn; one that did is cancelled on the wire and, at the
    /// deadline plus grace, the worker is declared lost.
    fn stop_waiting(&self, id: u64, slot: &Slot, cancelled: bool) -> Reply {
        let mut lose_after = false;
        let reply = {
            let mut st = lock(&self.st);
            if let Some(reply) = slot.cell.lock().expect("slot lock").take() {
                return reply;
            }
            let Some(item) = st.pending.remove(&id) else {
                return Reply::failed("WORKER_LOST", Dispatched::Unknown);
            };
            if !item.sent {
                st.queue.retain(|queued| *queued != id);
                let status = if cancelled {
                    "CANCELLED"
                } else {
                    "DEADLINE_EXCEEDED"
                };
                if self.flush(&mut st).is_err() {
                    lose_after = true;
                }
                Reply::failed(status, Dispatched::No)
            } else {
                let status = if cancelled {
                    "CANCELLED"
                } else {
                    "WORKER_LOST"
                };
                if self.send_control(Kind::Cancel, &json!({}), id).is_err() || !cancelled {
                    lose_after = true;
                }
                Reply::failed(status, Dispatched::Unknown)
            }
        };
        if lose_after {
            self.lose(true);
        }
        reply
    }

    // ---- reading --------------------------------------------------------------------

    fn read_loop(self: Arc<Self>, mut reader: Box<dyn Read + Send>) {
        let mut decoder = FrameDecoder::default();
        let mut buffer = vec![0u8; 16 * 1024];
        loop {
            let count = match reader.read(&mut buffer) {
                Ok(0) | Err(_) => {
                    let finished = decoder.finish();
                    self.stop_wire(finished.err().filter(|c| *c != ErrorCode::DECODER_CLOSED));
                    return;
                }
                Ok(count) => count,
            };
            let mut failure: Option<ErrorCode> = None;
            let fed = {
                let core = &self;
                let failure = &mut failure;
                let mut frames: Vec<(Frame, usize)> = Vec::new();
                let mut ignored: Vec<(Header, usize)> = Vec::new();
                let fed = decoder.feed_with_skip(
                    &buffer[..count],
                    |frame, size| frames.push((frame, size)),
                    |header, size| ignored.push((header, size)),
                );
                // Decoder callbacks cannot fail; process what was decoded in order.
                // Ignored (unknown, skippable) frames only matter for credit.
                for (header, size) in ignored {
                    if failure.is_none() {
                        if let Err(code) = core.handle(header, None, size) {
                            *failure = Some(code);
                        }
                    }
                }
                for (frame, size) in frames {
                    if failure.is_none() {
                        if let Err(code) = core.handle(frame.header, Some(frame.payload), size) {
                            *failure = Some(code);
                        }
                    }
                }
                fed
            };
            if let Some(code) = failure.or(fed.err()) {
                self.fail(code);
                return;
            }
        }
    }

    fn require(condition: bool, code: ErrorCode) -> Result<(), ErrorCode> {
        if condition {
            Ok(())
        } else {
            Err(code)
        }
    }

    fn release(&self, size: usize) {
        let mut st = lock(&self.st);
        if st.wire_ended {
            return;
        }
        st.incoming.grant(1, size as u64);
        drop(st);
        let _ = self.send_control(
            Kind::Credit,
            &json!({ "frames": "1", "bytes": size.to_string() }),
            0,
        );
    }

    fn handle(
        self: &Arc<Self>,
        header: Header,
        payload: Option<Value>,
        size: usize,
    ) -> Result<(), ErrorCode> {
        let ignored = payload.is_none();
        let kind = header.kind;
        {
            let mut st = lock(&self.st);
            if st.wire_ended {
                return Ok(());
            }
            st.activity = true;
            if header.generation < self.cfg.generation {
                st.stale = st.stale.saturating_add(1);
                return Ok(());
            }
            Self::require(
                header.generation == self.cfg.generation,
                ErrorCode::FUTURE_GENERATION,
            )?;
            if !ignored {
                Self::require(
                    if identified(kind) {
                        header.id > 0
                    } else {
                        kind == Kind::Error as u8 || header.id == 0
                    },
                    ErrorCode::BAD_CONTROL,
                )?;
            }
            Self::require(
                kind == Kind::Request as u8 || header.deadline == 0,
                ErrorCode::BAD_CONTROL,
            )?;
            if data_kind(kind) {
                Self::require(st.accepted, ErrorCode::BAD_HANDSHAKE)?;
                Self::require(st.incoming.take(size as u64), ErrorCode::CREDIT_VIOLATION)?;
            }
        }
        let Some(payload) = payload else {
            self.release(size);
            return Ok(());
        };

        let accepted = lock(&self.st).accepted;
        if !accepted && kind != Kind::HelloAck as u8 {
            return Err(ErrorCode::BAD_HANDSHAKE);
        }
        match kind {
            k if k == Kind::HelloAck as u8 => {
                Self::require(!accepted, ErrorCode::BAD_CONTROL)?;
                self.handshake(&payload)
            }
            k if k == Kind::Credit as u8 => {
                let frames = decimal(&payload["frames"]);
                let bytes = decimal(&payload["bytes"]);
                let (Some(frames), Some(bytes)) = (frames, bytes) else {
                    return Err(ErrorCode::BAD_CONTROL);
                };
                let mut st = lock(&self.st);
                st.outgoing.grant(frames, bytes);
                self.flush(&mut st)
            }
            k if k == Kind::Ping as u8 => {
                let nonce = payload.get("nonce").cloned().unwrap_or(Value::Null);
                Self::require(decimal(&nonce).is_some(), ErrorCode::BAD_CONTROL)?;
                self.send_control(Kind::Pong, &json!({ "nonce": nonce }), 0)
            }
            k if k == Kind::Pong as u8 => {
                let nonce = decimal(&payload["nonce"]);
                let mut st = lock(&self.st);
                Self::require(nonce.is_some() && st.ping == nonce, ErrorCode::BAD_CONTROL)?;
                st.ping = None;
                Ok(())
            }
            k if k == Kind::Goodbye as u8 => {
                Self::require(
                    payload.as_object().is_some_and(|o| o.is_empty()),
                    ErrorCode::BAD_CONTROL,
                )?;
                let reply = {
                    let mut st = lock(&self.st);
                    let reply = !st.draining;
                    st.draining = true;
                    reply
                };
                if reply {
                    self.send_control(Kind::Goodbye, &json!({}), 0)?;
                }
                self.end_writer();
                Ok(())
            }
            k if k == Kind::Error as u8 => {
                let code = payload.get("code").and_then(Value::as_u64);
                Self::require(code.is_some_and(known_error_code), ErrorCode::BAD_CONTROL)?;
                if header.id == 0 {
                    self.lose(true);
                } else {
                    let mut st = lock(&self.st);
                    if let Some(item) = st.pending.remove(&header.id) {
                        st.queue.retain(|queued| *queued != header.id);
                        item.slot.fill(Reply::failed("FAILED", Dispatched::Unknown));
                    }
                }
                Ok(())
            }
            k if k == Kind::Event as u8 => {
                let result = self.on_event(&payload);
                self.release(size);
                result
            }
            k if k == Kind::Response as u8 => {
                let result = self.on_response(header.id, &payload);
                self.release(size);
                result
            }
            _ => Err(ErrorCode::BAD_CONTROL),
        }
    }

    fn handshake(&self, payload: &Value) -> Result<(), ErrorCode> {
        let capabilities = payload.get("capabilities").and_then(Value::as_array);
        let listed: Vec<&str> = capabilities
            .map(|list| list.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        Self::require(
            payload.get("accepted") == Some(&Value::Bool(true))
                && payload.get("version").and_then(Value::as_u64) == Some(1)
                && payload.get("workerKind").and_then(Value::as_str) == Some(self.cfg.kind.name())
                && payload.get("clock").and_then(Value::as_str) == Some(CLOCK_NAME)
                && listed.contains(&self.cfg.capability.as_str()),
            ErrorCode::BAD_HANDSHAKE,
        )?;
        let credit = payload.get("credit").filter(|c| object(c));
        let frames = credit.and_then(|c| decimal(&c["frames"]));
        let bytes = credit.and_then(|c| decimal(&c["bytes"]));
        let max_payload = payload.get("maxPayload").and_then(Value::as_u64);
        let unique = capabilities.is_some_and(|list| {
            list.iter().all(Value::is_string) && {
                let mut seen: Vec<&str> = list.iter().filter_map(Value::as_str).collect();
                seen.sort_unstable();
                seen.windows(2).all(|pair| pair[0] != pair[1])
            }
        });
        let (Some(frames), Some(bytes), Some(max_payload)) = (frames, bytes, max_payload) else {
            return Err(ErrorCode::BAD_HANDSHAKE);
        };
        Self::require(
            unique && (128..=MAX_PAYLOAD as u64).contains(&max_payload),
            ErrorCode::BAD_HANDSHAKE,
        )?;
        let mut st = lock(&self.st);
        st.max_payload = max_payload as usize;
        st.accepted = true;
        st.outgoing.grant(frames, bytes);
        self.cv.notify_all();
        self.flush(&mut st)
    }

    fn on_response(&self, id: u64, payload: &Value) -> Result<(), ErrorCode> {
        let status = payload.get("status").and_then(Value::as_str);
        let result = payload.get("result");
        let spool = payload.get("spool");
        // An RDP worker's capture answers with both: the frame's description and the handle of the PNG it wrote.
        let rdp = self.cfg.kind == WorkerKind::Rdp;
        let valid = status.is_some()
            && result.is_none_or(object)
            && spool.is_none_or(object)
            && (rdp || !(result.is_some() && spool.is_some()));
        Self::require(valid, ErrorCode::BAD_CONTROL)?;
        let status = status.expect("validated");
        let mut st = lock(&self.st);
        if !st.pending.contains_key(&id) {
            st.late = st.late.saturating_add(1);
            // Nobody waits for this result: delete its spool file unread.
            if let (Some(spool), true, Some(directory)) = (spool, st.profile_ok, st.profile.clone())
            {
                drop(st);
                let _ = crate::spool::read_result(&directory, spool, self.cfg.generation, true);
            }
            return Ok(());
        }
        if let (Some(spool), true) = (spool, rdp) {
            // The frame files sit in the session's private directory, which the Core owns, not in a verified worker
            // profile: the handle must be the one for this very request and generation, nothing else.
            let sound = status == "OK"
                && result.is_some()
                && spool.as_object().is_some_and(|fields| {
                    fields.len() == 5
                        && fields.get("id").and_then(Value::as_str)
                            == Some(format!("{id:016x}").as_str())
                        && fields.get("ownerGeneration").and_then(Value::as_str)
                            == Some(self.cfg.generation.to_string().as_str())
                });
            if !sound {
                drop(st);
                self.lose(true);
                return Ok(());
            }
        } else if spool.is_some() && !(status == "OK" && st.profile_ok) {
            // A spool handle is trusted only from a worker whose profile directory is
            // verified, and only with an OK answer: anything else is a broken worker.
            drop(st);
            self.lose(true);
            return Ok(());
        }
        let item = st.pending.remove(&id).expect("checked");
        let reply = if status == "OK" {
            Reply {
                status: "OK".to_owned(),
                dispatched: None,
                result: result.cloned(),
                spool: spool.cloned(),
            }
        } else {
            let positive = matches!(status, "BUSY" | "DRAINING")
                || (status == "DEADLINE_EXCEEDED"
                    && result.and_then(|r| r.get("dispatched")) == Some(&Value::Bool(false)));
            // RDP input failures can carry a refusal reason or a confirmed character count.
            // The desktop checks the count against the text it sent.
            let mut failed = Reply::failed(
                status,
                if positive {
                    Dispatched::No
                } else {
                    Dispatched::Unknown
                },
            );
            let prefix = item.input_text
                && status == "UNKNOWN"
                && result.and_then(Value::as_object).is_some_and(|fields| {
                    fields.len() == 1 && fields.get("typed").is_some_and(Value::is_u64)
                });
            if rdp && (status == "REJECTED" || prefix) {
                failed.result = result.cloned();
            }
            failed
        };
        item.slot.fill(reply);
        Ok(())
    }

    fn on_event(self: &Arc<Self>, payload: &Value) -> Result<(), ErrorCode> {
        let name = payload.get("event").and_then(Value::as_str);
        let data = payload.get("data");
        Self::require(
            name.is_some() && data.is_some_and(object),
            ErrorCode::BAD_CONTROL,
        )?;
        let (name, data) = (name.expect("validated"), data.expect("validated"));
        match name {
            "profile" => {
                let profile = data.get("name").and_then(Value::as_str);
                let valid = profile.is_some_and(reap::is_worker_profile_name);
                let mut st = lock(&self.st);
                Self::require(valid && st.profile.is_none(), ErrorCode::BAD_CONTROL)?;
                let directory = self.cfg.profile_root.join(profile.expect("validated"));
                st.profile_ok = self.verify_profile(&directory);
                st.profile = Some(directory);
            }
            "decision_required" => self.on_decision(data),
            // The person asked to return control: the Core verifies the session, then answers.
            "hand_back_requested" => self.push_event(Event {
                name: name.to_owned(),
                data: json!({}),
            }),
            "binding_ended" | "pages" => self.push_event(Event {
                name: name.to_owned(),
                data: data.clone(),
            }),
            // Which product build a site runs, by the digest of its hash, and how it stands. Nothing else is taken along.
            "native_build" => {
                let build = data["build_sha256"].as_str().filter(|value| {
                    value.len() == 64
                        && value
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                });
                let standing = ["unapproved", "candidate", "approved"]
                    .into_iter()
                    .find(|word| data["standing"] == *word);
                if let (Some(build), Some(standing)) = (build, standing) {
                    self.push_event(Event {
                        name: name.to_owned(),
                        data: json!({"build_sha256": build, "standing": standing}),
                    });
                }
            }
            // A download of the browser: that it began, that its file is there, or why there is none. It can end long after the
            // call that asked for it, so nothing but this tells the Core. The file's name is not part of it.
            "download" => {
                let sequence = data["sequence"].as_u64();
                let phase = ["started", "ready", "failed"]
                    .into_iter()
                    .find(|word| data["phase"] == *word);
                let id = data["id"].as_str().filter(|id| {
                    (1..=64).contains(&id.len())
                        && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
                });
                let status = data["status"].as_str().filter(|word| {
                    (1..=64).contains(&word.len())
                        && word.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
                });
                if let (Some(sequence), Some(phase)) = (sequence, phase) {
                    if phase != "ready" || id.is_some() {
                        self.push_event(Event {
                            name: name.to_owned(),
                            data: json!({"sequence": sequence, "phase": phase, "id": id, "status": status}),
                        });
                    }
                }
            }
            // Advisory only. Only a fixed vocabulary leaves the worker: a few short lowercase words (what was refused, why,
            // at which stage) and counters. Nothing else it sends is forwarded.
            "diagnostic" => self.push_event(Event {
                name: name.to_owned(),
                data: diagnostic_vocabulary(data),
            }),
            // An RDP worker reports its session state and fixed error codes; only those two short
            // vocabulary fields are forwarded, never any other content.
            "status" | "error" if self.cfg.kind == WorkerKind::Rdp => {
                let (field, valid): (&str, fn(&str) -> bool) = if name == "status" {
                    ("state", |v| {
                        (1..=32).contains(&v.len())
                            && v.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                    })
                } else {
                    ("code", |v| {
                        (1..=64).contains(&v.len())
                            && v.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
                    })
                };
                if let Some(value) = data.get(field).and_then(Value::as_str).filter(|v| valid(v)) {
                    self.push_event(Event {
                        name: name.to_owned(),
                        data: json!({ field: value }),
                    });
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn verify_profile(&self, directory: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        let (Some(pid), Some(start)) = (self.process.id(), self.owner_start.as_ref()) else {
            return false;
        };
        let Ok(info) = std::fs::symlink_metadata(directory) else {
            return false;
        };
        if !info.is_dir() || info.uid() != reap::current_uid() {
            return false;
        }
        std::fs::read_to_string(directory.join(reap::OWNER_MARKER))
            .is_ok_and(|marker| marker == format!("{pid} {start}\n"))
    }

    // ---- parked decisions (Core side) -----------------------------------------------

    fn on_decision(self: &Arc<Self>, data: &Value) {
        let kind = data
            .get("kind")
            .and_then(Value::as_str)
            .and_then(DecisionKind::parse);
        let target = data.get("target").filter(|t| object(t));
        let correlation_text = data.get("correlation").cloned().unwrap_or(Value::Null);
        let correlation = decimal(&correlation_text);
        let expires = data.get("expires").and_then(decimal);
        let (Some(kind), Some(target), Some(correlation), Some(expires)) =
            (kind, target, correlation, expires)
        else {
            return;
        };
        let now = now_ms();
        if expires <= now || expires > now + MAX_EXPIRY_AHEAD_MS {
            return;
        }
        let Some(policy) = self.cfg.policy.clone() else {
            return;
        };
        enum Ask {
            Destination(String, u16),
            Origin(String),
            Site(String),
        }
        let ask = match kind {
            DecisionKind::Destination => {
                let host = target.get("hostname").and_then(Value::as_str);
                let port = target.get("port").and_then(Value::as_u64);
                match (host, port) {
                    (Some(host), Some(port))
                        if host.len() <= 253 && (1..=65535).contains(&port) =>
                    {
                        Ask::Destination(host.to_owned(), port as u16)
                    }
                    _ => return,
                }
            }
            DecisionKind::SiteDestination => match target.get("hostname").and_then(Value::as_str) {
                Some(host) if !host.is_empty() && host.len() <= 253 => Ask::Site(host.to_owned()),
                _ => return,
            },
            DecisionKind::RegisteredOrigin => match target.get("origin").and_then(Value::as_str) {
                Some(origin) if origin.len() <= 2048 => Ask::Origin(origin.to_owned()),
                _ => return,
            },
        };
        {
            let mut st = lock(&self.st);
            if st.closing
                || st.draining
                || st.lost
                || st.decisions >= DECISION_LIMIT
                || correlation <= st.last_correlation
            {
                return;
            }
            st.last_correlation = correlation;
            st.decisions += 1;
        }
        let core = Arc::clone(self);
        let member = self.cfg.member.clone();
        thread::spawn(move || {
            let (tx, rx) = mpsc::channel();
            thread::spawn(move || {
                let value = match ask {
                    Ask::Destination(host, port) => policy.destination_for(&member, &host, port),
                    Ask::Origin(origin) => policy.registered_origin_for(&member, &origin),
                    Ask::Site(host) => policy.site_destination_for(&member, &host),
                };
                let _ = tx.send(value);
            });
            let mut decided = None;
            loop {
                let now = now_ms();
                if now >= expires || core.is_lost() {
                    break;
                }
                match rx.recv_timeout(Duration::from_millis((expires - now).min(20))) {
                    Ok(value) => {
                        decided = Some(value);
                        break;
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    // A policy that panicked decided nothing.
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            if let Some(value) = decided {
                let alive = expires > now_ms() && !core.is_lost() && !core.is_closing();
                let valid = decision_value(kind, &value);
                // A registry failure must leave the worker parked until it denies.
                if alive && !(kind == DecisionKind::RegisteredOrigin && !valid) {
                    let answer = if valid { value } else { Value::Null };
                    core.submit(
                        "decision",
                        json!({ "correlation": correlation_text, "value": answer }),
                        expires,
                        None,
                    );
                }
            }
            lock(&core.st).decisions -= 1;
        });
    }

    fn is_lost(&self) -> bool {
        lock(&self.st).lost
    }

    fn is_closing(&self) -> bool {
        lock(&self.st).closing
    }

    // ---- heartbeat ------------------------------------------------------------------

    fn heartbeat_loop(self: Arc<Self>, interval: Duration) {
        loop {
            let mut st = lock(&self.st);
            let (guard, _) = self.cv.wait_timeout(st, interval).expect("link lock");
            st = guard;
            if st.lost || st.ended.is_some() {
                return;
            }
            if !st.accepted {
                continue;
            }
            if st.ping.is_some() {
                drop(st);
                self.lose(true);
                return;
            }
            if std::mem::take(&mut st.activity) {
                continue;
            }
            st.ping_sequence += 1;
            let nonce = st.ping_sequence;
            st.ping = Some(nonce);
            drop(st);
            if self
                .send_control(Kind::Ping, &json!({ "nonce": nonce.to_string() }), 0)
                .is_err()
            {
                self.lose(true);
                return;
            }
        }
    }

    // ---- close ----------------------------------------------------------------------

    /// Two-phase close: `snapshot`, then `dispose`, then GOODBYE; the worker is killed
    /// if it has not exited a second later. Returns whether cleanup was confirmed
    /// complete (worker gone, browser tree reaped, profile directory deleted).
    /// Writes one credential record (RDP worker only) on the worker's private stream, outside the v1 codec,
    /// request IDs and credit. The record is wiped after the write and on every refusal.
    pub fn send_secret(&self, mut record: Vec<u8>) -> Result<(), ErrorCode> {
        let usable = {
            let st = lock(&self.st);
            self.cfg.kind == WorkerKind::Rdp && st.accepted && !st.lost && !st.closing
        };
        if !usable {
            wipe(&mut record);
            return Err(ErrorCode::BAD_CONTROL);
        }
        self.raw_write_marked(record, true)
    }

    pub fn close(&self, graceful: bool) -> bool {
        let first = {
            let mut st = lock(&self.st);
            let first = !st.closing;
            st.closing = true;
            first
        };
        if first {
            let proceed = {
                let st = lock(&self.st);
                graceful && !st.lost && st.accepted && !st.draining
            };
            if proceed {
                let deadline = now_ms() + 1800;
                self.submit("close", json!({ "phase": "snapshot" }), deadline, None);
                self.submit("close", json!({ "phase": "dispose" }), deadline, None);
                lock(&self.st).draining = true;
                let _ = self.send_control(Kind::Goodbye, &json!({}), 0);
            }
            if !graceful {
                self.lose(true);
            }
        }
        if let Some(clean) = self.wait_ended(Duration::from_millis(1000)) {
            return clean;
        }
        self.lose(true);
        self.wait_ended(Duration::from_secs(10)).unwrap_or(false)
    }

    pub fn ended(&self) -> Option<bool> {
        lock(&self.st).ended
    }

    pub fn wait_ended_for(&self, timeout: Duration) -> Option<bool> {
        self.wait_ended(timeout)
    }
}

#[cfg(test)]
mod wipe_tests {
    thread_local! {
        pub(super) static DROPPED: std::cell::Cell<Option<Vec<u8>>> = const { std::cell::Cell::new(None) };
    }

    #[test]
    fn losing_the_worker_wipes_queued_credentials() {
        let (tx, rx) = std::sync::mpsc::channel();
        tx.send(super::Outgoing {
            bytes: vec![42; 32],
            secret: true,
        })
        .unwrap();
        drop(rx);
        drop(tx);
        assert_eq!(DROPPED.with(|seen| seen.take()), Some(vec![0; 32]));
    }

    #[test]
    fn credential_bytes_are_zeroed_in_place() {
        let mut bytes = b"hunter2-with-more".to_vec();
        super::wipe(&mut bytes);
        assert_eq!(bytes, vec![0u8; 17]);
        super::wipe(&mut []);
    }
}
