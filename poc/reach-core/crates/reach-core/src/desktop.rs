//! Desktop (RDP) sessions through the pinned IronRDP worker (MS-6E / NR integration).
//!
//! The behavioural reference is the Node gateway's `desktop_targets.mjs`, `desktop_manager.mjs`,
//! `rdp_worker_supervisor.mjs`, `rdp_session.mjs` and `desktop_tools.mjs`:
//!
//! * `Targets` validates the roster's `rdp` block (address policy, pins, aliases, members).
//! * `Spawner` starts one worker per (member, Work generation, target): the executable is hashed before every start, the worker
//!   connects to a private socket in a 0700 directory beside a 0700 `frames` spool, with an empty environment.
//! * `Manager` owns the session state machine, the retry limits, the one-use credential hand-over and cleanup.
//! * `Desktop` serves `desktop_list`, `desktop_login` and `desktop_close`, and is the login backend.
//!
//! There is no fallback path: when the worker cannot be started or verified the session fails closed. RDP
//! credentials only ever arrive from the human Native Login form and are written once to the worker's private
//! stream.
use self::policy::{AccountKey, Ledger, LedgerStore, Verdict};
use crate::config::{invalid, private_dir, DesktopRoster, DesktopRuntime};
use crate::observe;
use futures_util::future::BoxFuture;
use reach_artifact::{ArtifactStore, Env, SharedUsage};
use reach_gateway::desktop_login::{self, Budget, Credentials, DesktopLogin, Issue, Outcome};
use reach_gateway::desktop_viewer::DesktopViewer;
use reach_gateway::member::{
    console::portal::{DesktopCertificate, DesktopRefusal},
    MemberRecord,
};
use reach_netproxy::ip::{any_contains, Cidr, Ip};
use reach_scheduler::{Limits, LinuxUsageReader, Scheduler};
use reach_supervisor::{
    current_uid, process_start, ChildProcess, CloseMode, Launch, ProcessControl, RequestOptions,
    SpawnError, Supervisor, SupervisorConfig, WorkerHandle, WorkerKind, WorkerLimits,
};
use reach_sync::Mutex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    fs, io,
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, PermissionsExt},
        net::UnixListener,
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::sync::Notify;
use zeroize::Zeroizing;

const MINUTE: u64 = 60_000;
/// A session nobody touched for this long is closed, unless the configuration says otherwise (`rdp.idle_ms`).
pub(crate) const IDLE: u64 = 5 * MINUTE;
/// A session older than this is closed, unless the configuration says otherwise (`rdp.lifetime_ms`).
pub(crate) const LIFETIME: u64 = 60 * MINUTE;
const HELLO: Duration = Duration::from_secs(5);
// The clocks of a sign-in are four, and none of them is another's. The link (`LINK_TTL`, 30 minutes) and the form
// the person opens from it (`TTL`, 10 minutes after the page was opened) are the gateway's, and nothing here is
// held for either: no worker, no connection and no slot exist until the person submits the form. What follows is
// what Core keeps once they have.
/// How long the worker may take to reach the desktop and read its certificate, before any credential exists.
const CONNECT_DEADLINE_MS: u64 = 30_000;
/// How long a credential attempt may run once the credentials are with the worker (TLS, CredSSP and the desktop's
/// answer). It counts from the hand-over and never from the link, so a person who is slow to open a link loses nothing.
const AUTH_WAIT: Duration = Duration::from_secs(120);
const SECRET_BYTES: usize = 2048;

/// The fixed result vocabulary of a desktop session (`desktopResults`).
const RESULTS: [&str; 26] = [
    "CAPACITY_WAIT",
    "AUTH_REQUIRED",
    "ACTIVE",
    "AUTH_FAILED",
    "ACCOUNT_LOCKED",
    "ACCOUNT_DISABLED",
    "PASSWORD_EXPIRED",
    "AUTH_RESULT_UNKNOWN",
    "ACCOUNT_RESTRICTED",
    "CERTIFICATE_MISMATCH",
    "CONNECT_FAILED",
    "CONNECT_TIMEOUT",
    "PROTOCOL_REJECTED",
    "SESSION_LIMIT",
    "DISCONNECTED_BY_SERVER",
    "CANCELLED",
    "ADDRESS_REQUIRED",
    "BAD_FRAME",
    "BAD_CONTROL",
    "NOT_READY",
    "BAD_SECRET",
    "NOT_AUTHENTICATING",
    "NOT_IMPLEMENTED",
    "SESSION_BUSY",
    "RETRY_LATER",
    "CLEANUP_FAILED",
];

/// What the worker may report for a credential attempt (`AUTH_RESULTS`).
const AUTH_RESULTS: [&str; 13] = [
    "AUTH_FAILED",
    "ACCOUNT_LOCKED",
    "ACCOUNT_DISABLED",
    "PASSWORD_EXPIRED",
    "ACCOUNT_RESTRICTED",
    "SESSION_LIMIT",
    "DISCONNECTED_BY_SERVER",
    "CANCELLED",
    "CONNECT_TIMEOUT",
    "CONNECT_FAILED",
    "CERTIFICATE_MISMATCH",
    "PROTOCOL_REJECTED",
    "NOT_IMPLEMENTED",
];

fn fixed(code: &str) -> &'static str {
    RESULTS
        .iter()
        .copied()
        .find(|known| *known == code)
        .unwrap_or("CONNECT_FAILED")
}

pub(crate) fn is_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn outcome(status: &'static str) -> Outcome {
    Outcome::new(status)
}

// ---- targets ------------------------------------------------------------------------------------

/// One desktop a member may open. The certificate pin and address never leave Core.
#[derive(Clone)]
pub(crate) struct Row {
    binding: Option<(Arc<Row>, reach_lease::work::Scope)>,
    pub(crate) id: String,
    pub(crate) alias: String,
    host: String,
    port: u16,
    certificate_sha256: String,
}

impl Row {
    pub(crate) fn key(&self) -> String {
        match &self.binding {
            Some((_, scope)) => format!("{}:{}:{}", scope.work, scope.generation, self.id),
            None => self.id.clone(),
        }
    }
    /// The desktop as the pages for the person name it.
    pub(crate) fn target(&self, session: uuid::Uuid) -> desktop_login::Target {
        desktop_login::Target {
            id: self.key(),
            alias: self.alias.clone(),
            session: Some(session),
            fingerprint_prefix: self.fingerprint_prefix().to_owned(),
            authority: self.authority(),
        }
    }

    pub(crate) fn bind(self: &Arc<Self>, scope: Option<&reach_lease::work::Scope>) -> Arc<Self> {
        match scope {
            None => self.clone(),
            Some(scope) => Arc::new(Self {
                binding: Some((self.clone(), scope.clone())),
                ..(**self).clone()
            }),
        }
    }

    /// Whether both are the same desktop with the same address, certificate and name.
    fn same(&self, other: &Row) -> bool {
        (&self.id, &self.alias, &self.host, self.port)
            == (&other.id, &other.alias, &other.host, other.port)
            && self.certificate_sha256 == other.certificate_sha256
    }

    /// Where this is and what proves it, as one digest: it changes when an administrator changes either.
    pub(crate) fn authority(&self) -> String {
        let place = format!(
            "{}|{}|{}",
            self.host.to_ascii_lowercase(),
            self.port,
            self.certificate_sha256
        );
        format!("{:x}", Sha256::digest(place))
    }

    pub(crate) fn fingerprint_prefix(&self) -> &str {
        &self.certificate_sha256[..12]
    }
}

pub(crate) struct Targets {
    pub(crate) works: std::sync::OnceLock<Arc<reach_lease::work::WorkRegistry>>,
    /// The networks in force. Replaced as a whole while the server runs; whoever asks holds the one of that moment.
    allowed: std::sync::RwLock<Arc<networks::Allowed>>,
    /// What the roster file says. Replaced when the file is read again.
    file: std::sync::RwLock<Arc<OfFile>>,
    /// Those an administrator registered in the portal, and where they are kept.
    kept: std::sync::RwLock<Vec<Arc<Row>>>,
    shelf: std::sync::OnceLock<registry::Shelf>,
    changing: Mutex<()>,
    /// Who may use which one, where an administrator chose. Bound once the accounts are there.
    people: std::sync::OnceLock<reach_gateway::member::MemberAuth>,
}

/// The desktops of the roster file.
pub(crate) struct OfFile {
    networks: networks::Allowed,
    by_member: HashMap<String, Vec<Arc<Row>>>,
    /// Every desktop, in the order of the file.
    rows: Vec<Arc<Row>>,
}

/// An address block as the RDP policy reads it: an IPv4-mapped IPv6 block of at least /96 is the IPv4 block.
fn parse_cidr(text: &str) -> Option<Cidr> {
    let cidr = Cidr::parse(text)?;
    let (address, bits) = text.split_once('/')?;
    let ip = Ip::parse(address)?;
    let prefix: u8 = bits.parse().ok()?;
    if ip.is_v6() && prefix >= 96 {
        if let Ip::V4(_) = ip.normalized() {
            return Cidr::new(ip.normalized(), prefix - 96);
        }
    }
    Some(cidr)
}

impl OfFile {
    /// Reads the desktop section. One that did not change stays the row it was, because sessions hold on to it.
    fn read(
        roster: &DesktopRoster,
        members: &[MemberRecord],
        before: Option<&OfFile>,
    ) -> io::Result<Self> {
        let bad = || invalid("invalid RDP targets");
        // No network is a server where an administrator still has to allow one. A desktop in none is a mistake of the file.
        if roster.targets.len() > registry::LIMIT
            || (roster.allow_cidrs.is_empty() && !roster.targets.is_empty())
        {
            return Err(bad());
        }
        let networks = networks::Allowed::as_written(roster.allow_cidrs.iter()).ok_or_else(bad)?;
        let mut rows: Vec<Arc<Row>> = Vec::new();
        let mut by_member: HashMap<String, Vec<Arc<Row>>> = members
            .iter()
            .map(|member| (member.id.clone(), Vec::new()))
            .collect();
        // A desktop is known by its name. Where the file gives one name to several places, each of them is a desktop of its own
        // and its place is a part of what it is known by, so that choosing one for a person never gives them another.
        let place = |entry: &crate::config::DesktopTarget| {
            (
                entry.host.to_ascii_lowercase(),
                entry.port,
                entry.certificate_sha256.clone(),
            )
        };
        let mut places: HashMap<String, std::collections::HashSet<_>> = HashMap::new();
        for entry in &roster.targets {
            let name = entry.alias.trim().to_lowercase();
            places.entry(name).or_default().insert(place(entry));
        }
        for entry in &roster.targets {
            let mut distinct = entry.members.clone();
            distinct.sort();
            distinct.dedup();
            let alias = entry.alias.trim();
            let host = entry.host.to_ascii_lowercase();
            if distinct.len() != entry.members.len()
                || entry.members.iter().any(|id| !by_member.contains_key(id))
                || entry.alias.chars().any(char::is_control)
                || alias.is_empty()
                || alias.encode_utf16().count() > 64
                || Ip::parse(&host).is_none()
                || entry.port == 0
                || !is_sha256(&entry.certificate_sha256)
                || !networks.allows(&host)
            {
                return Err(bad());
            }
            let name = alias.to_lowercase();
            let known = if places[&name].len() > 1 {
                let (host, port, certificate) = place(entry);
                format!("{name}\0{host}\0{port}\0{certificate}")
            } else {
                name
            };
            let row = Row {
                binding: None,
                id: format!("{:x}", Sha256::digest(known)),
                alias: alias.to_owned(),
                host,
                port: entry.port,
                certificate_sha256: entry.certificate_sha256.clone(),
            };
            let row = before
                .and_then(|before| before.rows.iter().find(|old| old.same(&row)))
                .cloned()
                .unwrap_or_else(|| Arc::new(row));
            rows.push(row.clone());
            for id in &entry.members {
                let theirs = by_member.get_mut(id).expect("checked member");
                if theirs
                    .iter()
                    .any(|existing| existing.alias.to_lowercase() == row.alias.to_lowercase())
                {
                    return Err(bad());
                }
                theirs.push(row.clone());
            }
        }
        Ok(Self {
            networks,
            by_member,
            rows,
        })
    }

    /// Every desktop's alias, in lower case.
    pub(crate) fn aliases(&self) -> std::collections::HashSet<String> {
        self.rows
            .iter()
            .map(|row| row.alias.trim().to_lowercase())
            .collect()
    }
}

impl Targets {
    pub(crate) fn new(roster: &DesktopRoster, members: &[MemberRecord]) -> io::Result<Self> {
        let file = OfFile::read(roster, members, None)?;
        Ok(Targets {
            works: Default::default(),
            allowed: std::sync::RwLock::new(Arc::new(file.networks.clone())),
            file: std::sync::RwLock::new(Arc::new(file)),
            kept: Default::default(),
            shelf: Default::default(),
            changing: Mutex::new(()),
            people: Default::default(),
        })
    }

    fn file(&self) -> Arc<OfFile> {
        self.file.read().unwrap().clone()
    }

    /// The networks in force at this moment.
    fn allowed(&self) -> Arc<networks::Allowed> {
        self.allowed.read().unwrap().clone()
    }

    /// The dial-time address check: not a forbidden range and inside the allow-list.
    fn address_allowed(&self, host: &str) -> bool {
        self.allowed().allows(host)
    }

    pub(crate) fn aliases(&self) -> std::collections::HashSet<String> {
        self.file().aliases()
    }

    pub(crate) fn bind_people(&self, people: reach_gateway::member::MemberAuth) {
        let _ = self.people.set(people);
    }

    /// Those of the file, then those registered in the portal.
    pub(crate) fn all(&self) -> Vec<Arc<Row>> {
        let kept = self.kept.read().unwrap();
        self.file()
            .rows
            .iter()
            .chain(kept.iter())
            .cloned()
            .collect()
    }

    /// The desktops of the owner: those an administrator chose for the person, else those the roster file names.
    pub(crate) fn for_member(&self, member: &str) -> Vec<Arc<Row>> {
        match self.people.get().and_then(|p| p.chosen_desktops(member)) {
            Some(chosen) => {
                let mut rows: Vec<Arc<Row>> = vec![];
                for row in self.listed(member).iter().chain(&self.all()) {
                    if chosen.contains(&row.id) && !rows.iter().any(|known| known.id == row.id) {
                        rows.push(row.clone());
                    }
                }
                rows
            }
            None => self.listed(member),
        }
    }

    /// Those the roster file names.
    pub(crate) fn listed(&self, member: &str) -> Vec<Arc<Row>> {
        let file = self.file();
        file.by_member.get(member).cloned().unwrap_or_default()
    }

    fn allows(&self, member: &str, row: &Arc<Row>) -> bool {
        let original = match &row.binding {
            Some((original, scope))
                if scope.member == member && self.works.get().is_some_and(|w| w.current(scope)) =>
            {
                original
            }
            None if self.works.get().is_none() => row,
            _ => return false,
        };
        self.for_member(member)
            .iter()
            .any(|candidate| Arc::ptr_eq(candidate, original))
    }

    fn ticket_row(&self, member: &str, key: &str) -> Option<Arc<Row>> {
        let row = self.key_row(member, key)?;
        self.allows(member, &row).then_some(row)
    }

    fn key_row(&self, member: &str, key: &str) -> Option<Arc<Row>> {
        let (id, scope) = if let Some((work, rest)) = key.split_once(':') {
            let (generation, id) = rest.split_once(':')?;
            (
                id,
                Some(reach_lease::work::Scope {
                    member: member.into(),
                    work: work.into(),
                    generation: generation.parse().ok()?,
                }),
            )
        } else {
            (key, None)
        };
        self.for_member(member)
            .iter()
            .find(|row| row.id == id)
            .map(|row| row.bind(scope.as_ref()))
    }

    /// A target by its ID, or by its alias without regard to case.
    pub(crate) fn resolve(&self, member: &str, selector: &str) -> Option<Arc<Row>> {
        let rows = self.for_member(member);
        let lowered = selector.to_lowercase();
        rows.iter()
            .find(|row| row.id == selector)
            .or_else(|| rows.iter().find(|row| row.alias.to_lowercase() == lowered))
            .cloned()
    }
}

// ---- workers ------------------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// The scheduler or a capacity limit refused.
    Refused,
    /// The worker did not complete the capability HELLO in time.
    Hello,
    /// The executable is not the pinned build.
    Binary,
    Launch,
}

/// One running worker and the private directory it owns.
pub(crate) struct Live {
    handle: WorkerHandle,
    dir: Option<PathBuf>,
    /// The worker's process, for reading its use of memory and files.
    pid: Option<u32>,
    outcome: Mutex<Option<bool>>,
}

impl Live {
    #[cfg(test)]
    pub(crate) fn new(handle: WorkerHandle, dir: Option<PathBuf>) -> Arc<Self> {
        Self::with_pid(handle, dir, None)
    }

    pub(crate) fn with_pid(
        handle: WorkerHandle,
        dir: Option<PathBuf>,
        pid: Option<u32>,
    ) -> Arc<Self> {
        Arc::new(Self {
            handle,
            dir,
            pid,
            outcome: Mutex::new(None),
        })
    }

    fn alive(&self) -> bool {
        self.handle.status().live
    }

    fn retired(&self) -> bool {
        self.outcome.lock().unwrap().is_some()
    }

    /// Ends the worker and removes its directory. `true` only when the worker is confirmed gone and its directory removed: whoever
    /// asks while that is under way waits for it and gets the same answer. What was not confirmed is tried again by the next.
    fn retire(&self, disconnect: bool) -> bool {
        let mut done = self.outcome.lock().unwrap();
        if *done == Some(true) {
            return true;
        }
        if disconnect && done.is_none() && self.alive() {
            let _ = self.handle.request(
                "disconnect",
                json!({}),
                RequestOptions {
                    deadline_ms: 2_000,
                    cancel: None,
                },
            );
        }
        let clean = self.handle.close(CloseMode::Immediate);
        let removed = match &self.dir {
            Some(dir) => match fs::remove_dir_all(dir) {
                Ok(()) => true,
                Err(error) => error.kind() == io::ErrorKind::NotFound,
            },
            None => true,
        };
        let result = clean && removed;
        *done = Some(result);
        result
    }
}

pub(crate) trait Spawner: Send + Sync {
    fn budget(&self) -> Option<&Arc<Scheduler<LinuxUsageReader>>> {
        None
    }
    fn spawn(&self, member: &str) -> Result<Arc<Live>, Failure>;
    fn start_reserved(
        &self,
        member: &str,
        _grant: Option<reach_scheduler::Grant>,
    ) -> Result<Arc<Live>, Failure> {
        self.spawn(member)
    }
    /// The certificate the desktop at an address shows. Blocks.
    fn certificate(
        &self,
        _address: &str,
        _port: u16,
    ) -> Result<DesktopCertificate, DesktopRefusal> {
        Err(DesktopRefusal::Unavailable)
    }
}

/// The budget grant of a worker that has not been attached yet: given back if the worker never gets that far (its process
/// is confirmed gone by then).
struct Held(Option<reach_scheduler::Grant>);

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(grant) = self.0.as_mut() {
            grant.release();
        }
    }
}

/// Starts real IronRDP workers.
pub(crate) struct WorkerSpawner {
    runtime: DesktopRuntime,
    prefix: String,
    hello: Duration,
    /// The host's worker budget, shared with the browser workers; without one a worker is limited by the manager's
    /// capacity alone.
    scheduler: Option<Arc<Scheduler<LinuxUsageReader>>>,
}

pub(crate) fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut digest = Sha256::new();
    io::copy(&mut file, &mut digest)?;
    Ok(format!("{:x}", digest.finalize()))
}

fn boot_prefix() -> io::Result<String> {
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    boot.get(..8)
        .map(str::to_owned)
        .ok_or_else(|| io::Error::other("boot identity unavailable"))
}

/// Directory names are `r-<pid>-<start>-<boot>-<random>`; the worker proves its parent from the pid.
fn directory_identity(name: &str) -> Option<(u32, &str, &str)> {
    let mut parts = name.split('-');
    let (marker, pid, start, boot, random) = (
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
    );
    let digits = |text: &str, max: usize| {
        !text.is_empty() && text.len() <= max && text.bytes().all(|b| b.is_ascii_digit())
    };
    if parts.next().is_some()
        || marker != "r"
        || !digits(pid, 10)
        || pid.starts_with('0')
        || !digits(start, 20)
        || boot.len() != 8
        || !boot.bytes().all(|b| b.is_ascii_hexdigit())
        || random.len() != 6
        || !random.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return None;
    }
    Some((pid.parse().ok()?, start, boot))
}

impl WorkerSpawner {
    pub(crate) fn new(runtime: DesktopRuntime) -> io::Result<Self> {
        private_dir(&runtime.directory)?;
        let boot = boot_prefix()?;
        let pid = std::process::id();
        let start = process_start(pid)?.ok_or_else(|| io::Error::other("process identity"))?;
        // Directories of workers whose launcher is gone belong to nobody; the live ones are left alone.
        for entry in fs::read_dir(&runtime.directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some((owner, owner_start, owner_boot)) = name.to_str().and_then(directory_identity)
            else {
                continue;
            };
            // One whose launcher cannot be looked at may be in use.
            if owner_boot == boot
                && process_start(owner).map_or(true, |start| start.as_deref() == Some(owner_start))
            {
                continue;
            }
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.is_dir()
                && metadata.uid() == current_uid()
                && metadata.mode() & 0o777 == 0o700
            {
                fs::remove_dir_all(&path)?;
            }
        }
        Ok(Self {
            prefix: format!("r-{pid}-{start}-{boot}-"),
            runtime,
            hello: HELLO,
            scheduler: None,
        })
    }

    /// Admits the workers it starts from the host's budget, shared with the browser workers.
    pub(crate) fn with_scheduler(mut self, scheduler: Arc<Scheduler<LinuxUsageReader>>) -> Self {
        self.scheduler = Some(scheduler);
        self
    }

    #[cfg(test)]
    fn with_hello(mut self, hello: Duration) -> Self {
        self.hello = hello;
        self
    }

    /// The supervisor that admits and attaches the workers: over the host's shared budget when there is one.
    fn supervisor(&self) -> Result<Supervisor<LinuxUsageReader>, Failure> {
        // The desktop manager's capacity limits what a member and the service hold; the host's budget, which the
        // browser workers use too, limits what the machine can carry.
        let scheduler = match &self.scheduler {
            Some(shared) => shared.clone(),
            None => Arc::new(
                Scheduler::new(
                    Limits {
                        max_workers: usize::MAX,
                        min_free_memory_bytes: 0,
                        max_tree_rss_bytes: None,
                        max_open_fds: None,
                        max_spool_bytes: None,
                        retry_after_seconds: 5,
                        cpu: None,
                    },
                    LinuxUsageReader,
                )
                .map_err(|_| Failure::Launch)?,
            ),
        };
        Ok(Supervisor::new(scheduler, SupervisorConfig::default()))
    }

    fn start(
        &self,
        member: &str,
        dir: &Path,
        supervisor: &Supervisor<LinuxUsageReader>,
        held: &mut Held,
    ) -> Result<Arc<Live>, Failure> {
        if crate::capacity::enabled() {
            fs::write(dir.join("measure"), b"1").map_err(|_| Failure::Launch)?;
        }
        let socket = dir.join("w.sock");
        // Linux sun_path has 108 bytes including its terminator.
        if socket.as_os_str().len() > 107 {
            return Err(Failure::Launch);
        }
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir.join("frames"))
            .map_err(|_| Failure::Launch)?;
        let listener = UnixListener::bind(&socket).map_err(|_| Failure::Launch)?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))
            .map_err(|_| Failure::Launch)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| Failure::Launch)?;
        let launch = Launch {
            program: self.runtime.worker.clone(),
            args: vec![socket.into_os_string()],
            env: BTreeMap::new(),
            cwd: None,
        };
        let (process, _stdout, _stdin) =
            ChildProcess::spawn(&launch).map_err(|_| Failure::Launch)?;
        let abandon = |process: &Arc<ChildProcess>| {
            process.kill();
            process.wait();
        };
        let deadline = Instant::now() + self.hello;
        let stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        abandon(&process);
                        return Err(Failure::Hello);
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => {
                    abandon(&process);
                    return Err(Failure::Launch);
                }
            }
        };
        // Nobody else may connect once the worker has.
        drop(listener);
        if stream.set_nonblocking(false).is_err() {
            abandon(&process);
            return Err(Failure::Launch);
        }
        let Ok(reader) = stream.try_clone() else {
            abandon(&process);
            return Err(Failure::Launch);
        };
        let Some(grant) = held.0.take() else {
            abandon(&process);
            return Err(Failure::Launch);
        };
        let attached = supervisor.attach_granted(
            grant,
            WorkerKind::Rdp,
            member,
            WorkerLimits {
                hello_timeout: self.hello,
                ..WorkerLimits::default()
            },
            Box::new(reader),
            Box::new(stream),
            process.clone(),
        );
        match attached {
            Ok(handle) => Ok(Live::with_pid(handle, Some(dir.to_owned()), process.id())),
            Err(error) => {
                abandon(&process);
                Err(match error {
                    SpawnError::Refused(_) => Failure::Refused,
                    SpawnError::Hello => Failure::Hello,
                    _ => Failure::Launch,
                })
            }
        }
    }
}

impl Spawner for WorkerSpawner {
    fn spawn(&self, member: &str) -> Result<Arc<Live>, Failure> {
        self.start_reserved(member, None)
    }
    fn certificate(&self, address: &str, port: u16) -> Result<DesktopCertificate, DesktopRefusal> {
        self.show_certificate(address, port)
    }

    fn budget(&self) -> Option<&Arc<Scheduler<LinuxUsageReader>>> {
        self.scheduler.as_ref()
    }
    fn start_reserved(
        &self,
        member: &str,
        grant: Option<reach_scheduler::Grant>,
    ) -> Result<Arc<Live>, Failure> {
        let mut held = Held(grant);
        // The file on disk is hashed before every start, so a replaced binary is refused instead of trusted on the
        // worker's own word.
        match sha256_file(&self.runtime.worker) {
            Ok(digest) if digest == self.runtime.worker_sha256 => (),
            _ => return Err(Failure::Binary),
        }
        // The host's budget is asked before anything starts: a refusal costs no process.
        let supervisor = self.supervisor()?;
        if held.0.is_none() {
            held.0 = Some(
                supervisor
                    .admit(WorkerKind::Rdp, member)
                    .map_err(|_| Failure::Refused)?,
            );
        }
        let name = uuid::Uuid::new_v4().simple().to_string();
        let dir = self
            .runtime
            .directory
            .join(format!("{}{}", self.prefix, &name[..6]));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|_| Failure::Launch)?;
        let result = self.start(member, &dir, &supervisor, &mut held);
        if result.is_err() {
            let _ = fs::remove_dir_all(&dir);
        }
        result
    }
}

// ---- sessions -----------------------------------------------------------------------------------

/// Counts the workers that exist, for the session limits. Dropping a reservation frees its slot; a worker whose
/// cleanup could not be confirmed keeps it (the reservation is forgotten).
#[derive(Default)]
struct Counts(Mutex<(usize, HashMap<String, usize>)>);

struct Reservation {
    counts: Arc<Counts>,
    member: String,
}

impl Counts {
    /// Whether a worker could be admitted now. Nothing is taken: the slot is reserved when the worker is started.
    fn has_room(&self, member: &str, capacity: usize, member_capacity: usize) -> bool {
        let counts = self.0.lock().unwrap();
        counts.0 < capacity && counts.1.get(member).copied().unwrap_or(0) < member_capacity
    }

    fn reserve(
        self: &Arc<Self>,
        member: &str,
        capacity: usize,
        member_capacity: usize,
    ) -> Option<Reservation> {
        let mut counts = self.0.lock().unwrap();
        let own = counts.1.get(member).copied().unwrap_or(0);
        if counts.0 >= capacity || own >= member_capacity {
            return None;
        }
        counts.0 += 1;
        *counts.1.entry(member.to_owned()).or_default() += 1;
        Some(Reservation {
            counts: self.clone(),
            member: member.to_owned(),
        })
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut counts = self.counts.0.lock().unwrap();
        counts.0 = counts.0.saturating_sub(1);
        if let Some(own) = counts.1.get_mut(&self.member) {
            *own = own.saturating_sub(1);
            if *own == 0 {
                counts.1.remove(&self.member);
            }
        }
    }
}

struct Session {
    state: &'static str,
    last_result: Option<&'static str>,
    live: Option<Arc<Live>>,
    reservation: Option<Reservation>,
    cancelled: bool,
    ai_input: Option<reach_supervisor::CancelToken>,
    started: u64,
    touched: u64,
    /// How the credential attempt ended, reported by the worker's events.
    auth: Option<&'static str>,
    /// Who may send input to the desktop, and which inputs are still waiting for an answer.
    gate: control::Gate,
    /// `state == "active"`, readable without the session lock (by the artifact store's environment).
    active: Arc<AtomicBool>,
    /// When the last resize went to the worker.
    last_resize: Option<u64>,
    /// Whose session it is, for the lines the journal keeps of it.
    member: String,
    target_id: String,
    alias: String,
    /// The address it was connected to. A name may lead elsewhere later; what is open is judged by this.
    address: Option<String>,
    clock: fn() -> u64,
    sink: observe::Sink,
    /// The one line that says how the session ended has been written (`transition` writes it once).
    ended: bool,
    /// Why Core ended it, in one fixed word, until the line is written.
    reason: Option<&'static str>,
    /// The last thing the worker said, in the worker's own fixed words.
    last_word: String,
}

/// The most inputs that may wait for the worker's answer at once.
const MAX_PENDING_INPUTS: usize = 8;

/// What the artifact store of one desktop session needs to know.
struct SessionEnv {
    active: Arc<AtomicBool>,
}

impl Env for SessionEnv {
    fn now_ms(&self) -> i64 {
        crate::now() as i64
    }

    fn new_id(&self) -> String {
        uuid::Uuid::new_v4().to_string()
    }

    fn authenticated(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }
}

struct Entry {
    id: uuid::Uuid,
    taking: AtomicBool,
    notify: Notify,
    state: Mutex<Session>,
    /// Held while an input or a hand-over is in flight, so what reaches the worker keeps its order.
    order: Arc<tokio::sync::Mutex<()>>,
    /// Inputs that were taken in and wait for their turn, at most `MAX_PENDING_INPUTS`.
    waiting: std::sync::atomic::AtomicUsize,
    /// One picture is made at a time. The AI waits for the one that is being made for a viewer; a viewer never waits, and never keeps
    /// the AI waiting for more than that one.
    looking: Mutex<()>,
    /// Requests of the AI for this desktop that are running now.
    asked: std::sync::atomic::AtomicUsize,
    /// Somebody wants to move control or end the session: inputs that still wait make way.
    moving: std::sync::atomic::AtomicUsize,
    /// Captured frames, kept as artifacts for as long as the session lives.
    store: Mutex<Option<ArtifactStore<SessionEnv>>>,
    /// What the AI has seen of the desktop through the MCP tools (revisions and the surface it acts on).
    observed: Mutex<mcp::Observed>,
}

/// A request of the AI that is under way.
pub(crate) struct Asked(Arc<Entry>);

tokio::task_local! {
    // Only the admitted tool future is bound. A lookup outside it (for example a viewer) has its own admission.
    static ADMITTED: Option<uuid::Uuid>;
}

impl Drop for Asked {
    fn drop(&mut self) {
        self.0.asked.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Entry {
    fn new(
        last_result: Option<&'static str>,
        now: u64,
        (member, alias, target_id): (&str, &str, &str),
        clock: fn() -> u64,
        sink: observe::Sink,
    ) -> Arc<Self> {
        Arc::new(Self {
            id: uuid::Uuid::new_v4(),
            taking: AtomicBool::new(false),
            notify: Notify::new(),
            order: Default::default(),
            waiting: Default::default(),
            moving: Default::default(),
            looking: Mutex::new(()),
            asked: Default::default(),
            store: Mutex::new(None),
            observed: Mutex::new(mcp::Observed::default()),
            state: Mutex::new(Session {
                state: "connecting",
                last_result,
                live: None,
                reservation: None,
                cancelled: false,
                ai_input: None,
                started: now,
                touched: now,
                auth: None,
                gate: control::Gate::new(MAX_PENDING_INPUTS),
                active: Arc::new(AtomicBool::new(false)),
                last_resize: None,
                member: member.to_owned(),
                alias: alias.to_owned(),
                target_id: target_id.to_owned(),
                address: None,
                clock,
                sink,
                ended: false,
                reason: None,
                last_word: String::from("none"),
            }),
        })
    }

    fn session(&self) -> std::sync::MutexGuard<'_, Session> {
        self.state.lock().unwrap()
    }
}

/// Moves a session to `state`. Every change leaves one line, written here and nowhere else: a state it enters, or, for
/// the end of the session, the one line `desktop_ended` (`end` gives the reason), once however many paths reach it.
fn transition(session: &mut Session, state: &'static str, result: Option<&'static str>) {
    let from = session.state;
    if state == "disconnected" {
        if !session.ended {
            session.ended = true;
            let how = result.or(session.last_result).unwrap_or("none");
            let alive =
                session
                    .live
                    .as_ref()
                    .map_or("none", |live| if live.alive() { "yes" } else { "no" });
            let lasted = (session.clock)().saturating_sub(session.started) / 1000;
            session.sink.event(
                "desktop_ended",
                &[
                    ("member", &session.member),
                    ("target", &session.alias),
                    ("phase", &from),
                    ("reason", &session.reason.unwrap_or("unspecified")),
                    ("how", &how),
                    ("last", &session.last_word),
                    ("worker_alive", &alive),
                    ("lasted_s", &lasted),
                ],
            );
        }
    } else if from != state {
        session.sink.event(
            "desktop_state",
            &[
                ("member", &session.member),
                ("target", &session.alias),
                ("from", &from),
                ("to", &state),
            ],
        );
    }
    session.state = state;
    session.active.store(state == "active", Ordering::Release);
    if state == "disconnected" {
        // Inputs that were waiting end as unknown; nothing more is let through.
        session.gate.close();
    }
    if result.is_some() {
        session.last_result = result;
    }
}

/// Ends a session in `reason`, one fixed word that the journal keeps with the line of its end. The first reason is
/// the one kept: a session that has ended does not end again.
fn end(session: &mut Session, reason: &'static str, result: Option<&'static str>) {
    if !session.ended {
        session.reason = Some(reason);
    }
    transition(session, "disconnected", result);
}

#[derive(Default)]
struct Inner {
    sessions: HashMap<(String, String), Arc<Entry>>,
    shutdown: bool,
}

/// The clock of the sessions (monotonic) and the time of day, for what must outlive a restart.
type Clocks = (fn() -> u64, fn() -> u64);

/// The time of day in milliseconds, for what must outlive a restart.
fn epoch_ms() -> u64 {
    crate::now()
}

fn monotonic_ms() -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

pub(crate) struct Manager {
    targets: Arc<Targets>,
    spawner: Arc<dyn Spawner>,
    capacity: usize,
    member_capacity: usize,
    clock: fn() -> u64,
    /// The time of day, for the failed-attempt record (which outlives the process).
    pub(crate) wall: fn() -> u64,
    operating: std::sync::OnceLock<Arc<crate::operating::Live>>,
    policies: Policies,
    record_key: [u8; 32],
    pub(crate) ledger: Mutex<Ledger>,
    store: Arc<dyn LedgerStore>,
    auth_wait_ms: std::sync::atomic::AtomicU64,
    /// The time a session may go unused and the time it may last.
    limits: Mutex<(u64, u64)>,
    counts: Arc<Counts>,
    /// Sessions that are over and whose worker or directory is not confirmed as gone. Each still holds its place.
    left: Mutex<Vec<Arc<Entry>>>,
    retire_view: std::sync::OnceLock<Arc<dyn Fn(uuid::Uuid) + Send + Sync>>,
    inner: Mutex<Inner>,
    /// Byte counters the session artifact stores share (with the browser sessions, once the Core has assembled).
    usage: Mutex<Arc<SharedUsage>>,
    /// What a member asked to keep of a desktop's frames lives here, after the session that took them.
    evidence: Mutex<Option<Arc<crate::evidence::EvidenceVault>>>,
    meter: Mutex<Arc<dyn budget::Meter>>,
    /// Where the lines of the sessions' lives go (the journal; a test reads them back).
    sink: Mutex<observe::Sink>,
}

/// What was tried on a server that is recovered elsewhere is not known there: see `policy::forget`.
pub(crate) fn forget_attempts(txn: &mut reach_state::Txn, limits: &Policies) -> io::Result<()> {
    policy::forget(txn, limits, epoch_ms())
}

impl Manager {
    /// The manager of a running Core: the failed-attempt record is kept in `store` (and survives a restart), and
    /// the account names in it are hashed under a key derived from `state_key`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn configured(
        targets: Arc<Targets>,
        spawner: Arc<dyn Spawner>,
        capacity: usize,
        member_capacity: usize,
        policies: Policies,
        state_key: &[u8; 32],
        store: Arc<dyn LedgerStore>,
    ) -> Arc<Self> {
        Self::build(
            targets,
            spawner,
            capacity,
            member_capacity,
            (monotonic_ms, epoch_ms),
            policies,
            policy::record_key(state_key),
            store,
        )
    }

    pub(crate) fn bind_operating(&self, live: Arc<crate::operating::Live>) {
        assert!(self.operating.set(live).is_ok());
    }
    pub(crate) fn enabled(&self) -> bool {
        self.operating.get().is_none_or(|s| s.get().enabled())
    }
    fn times(&self, id: &str) -> (u64, u64) {
        self.operating
            .get()
            .map_or_else(|| *self.limits.lock().unwrap(), |s| s.get().times(id))
    }
    pub(crate) fn rows(&self) -> Vec<Arc<Row>> {
        self.targets.all()
    }
    pub(crate) fn review<T>(
        &self,
        next: &crate::operating::Effective,
        apply: impl FnOnce(usize) -> T,
    ) -> T {
        let inner = self.lock();
        let now = (self.clock)();
        let count = inner
            .sessions
            .values()
            .filter(|e| {
                let s = e.session();
                let (idle, life) = next.times(&s.target_id);
                s.state != "disconnected"
                    && (!next.enabled()
                        || now.saturating_sub(s.started) >= life
                        || now.saturating_sub(s.touched) >= idle)
            })
            .count();
        apply(count)
    }
    #[cfg(test)]
    pub(crate) fn limit_sessions(&self, idle_ms: Option<u64>, lifetime_ms: Option<u64>) {
        *self.limits.lock().unwrap() = (idle_ms.unwrap_or(IDLE), lifetime_ms.unwrap_or(LIFETIME));
    }

    #[cfg(test)]
    pub(crate) fn new(
        targets: Arc<Targets>,
        spawner: Arc<dyn Spawner>,
        capacity: usize,
        member_capacity: usize,
    ) -> Arc<Self> {
        Self::with_clock(targets, spawner, capacity, member_capacity, monotonic_ms)
    }

    #[cfg(test)]
    pub(crate) fn with_clock(
        targets: Arc<Targets>,
        spawner: Arc<dyn Spawner>,
        capacity: usize,
        member_capacity: usize,
        clock: fn() -> u64,
    ) -> Arc<Self> {
        Self::with_ledger(
            targets,
            spawner,
            capacity,
            member_capacity,
            clock,
            Policies::builtin(),
            Arc::new(policy::MemoryLedger::default()),
        )
    }

    /// A manager with its own limits and its own record, which a test can hand to the next manager (a restart).
    #[cfg(test)]
    pub(crate) fn with_ledger(
        targets: Arc<Targets>,
        spawner: Arc<dyn Spawner>,
        capacity: usize,
        member_capacity: usize,
        clock: fn() -> u64,
        policies: Policies,
        store: Arc<dyn LedgerStore>,
    ) -> Arc<Self> {
        Self::build(
            targets,
            spawner,
            capacity,
            member_capacity,
            (clock, clock),
            policies,
            [7; 32],
            store,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        targets: Arc<Targets>,
        spawner: Arc<dyn Spawner>,
        capacity: usize,
        member_capacity: usize,
        (clock, wall): Clocks,
        policies: Policies,
        record_key: [u8; 32],
        store: Arc<dyn LedgerStore>,
    ) -> Arc<Self> {
        // A record that is there and cannot be read may hold a spent allowance or a lockout. Nobody signs in until that would be
        // over; then a new record begins.
        let lost = |why: &str| {
            let ledger = Ledger::lost(&policies, wall());
            observe::event(
                "desktop_attempts_lost",
                &[("reason", &why), ("until", &ledger.unknown_until())],
            );
            ledger
        };
        let ledger = match store.load() {
            Ok(Some(bytes)) => match Ledger::restore(&bytes, &policies, wall()) {
                Ok(ledger) => {
                    observe::event(
                        "desktop_attempts_loaded",
                        &[("accounts", &ledger.accounts())],
                    );
                    ledger
                }
                Err(_) => {
                    // Kept at once: another restart does not begin the wait anew.
                    let ledger = lost("unreadable");
                    if ledger.save().and_then(|bytes| store.save(bytes)).is_err() {
                        observe::event("desktop_attempts_unsaved", &[]);
                    }
                    ledger
                }
            },
            Ok(None) => Ledger::default(),
            Err(_) => lost("unavailable"),
        };
        Arc::new(Self {
            targets,
            spawner,
            capacity,
            member_capacity,
            clock,
            wall,
            operating: Default::default(),
            policies,
            record_key,
            ledger: Mutex::new(ledger),
            store,
            auth_wait_ms: std::sync::atomic::AtomicU64::new(AUTH_WAIT.as_millis() as u64),
            limits: Mutex::new((IDLE, LIFETIME)),
            counts: Arc::default(),
            left: Mutex::default(),
            retire_view: Default::default(),
            inner: Mutex::default(),
            usage: Mutex::new(Arc::default()),
            evidence: Mutex::default(),
            meter: Mutex::new(Arc::new(budget::ProcMeter)),
            sink: Mutex::default(),
        })
    }

    /// The Core counts the files of a member over browsers and desktops together: they share one set of counters.
    pub(crate) fn share_usage(&self, usage: Arc<SharedUsage>) {
        *self.usage.lock().unwrap() = usage;
    }

    pub(crate) fn artifact_usage(&self) -> Arc<SharedUsage> {
        self.usage.lock().unwrap().clone()
    }

    /// The member's evidence store of the Core, the one the browsers keep to as well.
    pub(crate) fn share_evidence(&self, vault: Arc<crate::evidence::EvidenceVault>) {
        *self.evidence.lock().unwrap() = Some(vault);
    }

    pub(crate) fn evidence(&self) -> Option<Arc<crate::evidence::EvidenceVault>> {
        self.evidence.lock().unwrap().clone()
    }

    #[cfg(test)]
    pub(crate) fn set_meter(&self, meter: Arc<dyn budget::Meter>) {
        *self.meter.lock().unwrap() = meter;
    }

    #[cfg(test)]
    pub(crate) fn set_auth_wait(&self, wait: Duration) {
        self.auth_wait_ms
            .store(wait.as_millis() as u64, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn sink(&self) -> observe::Sink {
        self.sink.lock().unwrap().clone()
    }

    /// From now on the sessions' lines are kept in the returned list instead of the journal.
    #[cfg(test)]
    pub(crate) fn record_events(&self) -> Arc<Mutex<Vec<String>>> {
        let (sink, list) = observe::Sink::recording();
        *self.sink.lock().unwrap() = sink;
        list
    }

    /// Whether a sign-in could begin now, answered without starting anything: no worker, no connection and no slot is
    /// taken. A login link is issued on this answer, and the worker comes when the person submits the form
    /// (`begin_login`), so that a link nobody has opened costs nothing and cannot run out under a worker.
    pub(crate) fn check_login(&self, member: &str, row: &Arc<Row>) -> Outcome {
        let key = (member.to_owned(), row.key());
        let ledger = self.ledger.lock().unwrap();
        let inner = self.lock();
        if !self.enabled() {
            return outcome("DESKTOP_OFF");
        }
        if inner.shutdown || !self.targets.allows(member, row) {
            return outcome("CONNECT_FAILED");
        }
        let previous = inner.sessions.get(&key).map(|entry| entry.session().state);
        if previous == Some("active") {
            return outcome("ACTIVE");
        }
        if previous.is_some_and(|state| !["auth_required", "disconnected"].contains(&state)) {
            return outcome("SESSION_BUSY");
        }
        if let Some(wait) = self.gate(&ledger, member, row) {
            return wait;
        }
        if self.spawner.budget().is_none()
            && previous != Some("auth_required")
            && !self
                .counts
                .has_room(member, self.capacity, self.member_capacity)
        {
            return outcome("SESSION_LIMIT");
        }
        outcome("AUTH_REQUIRED")
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap()
    }

    /// Whether the member has this same desktop open in another work session. Windows gives one account one desktop session
    /// unless it is told otherwise, so a second sign-in with it ends the first.
    pub(crate) fn open_elsewhere(&self, member: &str, row: &Arc<Row>) -> bool {
        let (own, end) = (row.key(), format!(":{}", row.id));
        let others: Vec<Arc<Entry>> = self
            .lock()
            .sessions
            .iter()
            .filter(|((owner, key), _)| owner == member && *key != own && key.ends_with(&end))
            .map(|(_, entry)| entry.clone())
            .collect();
        others.iter().any(|entry| entry.session().state == "active")
    }

    fn entry(&self, member: &str, row: &Arc<Row>) -> Option<Arc<Entry>> {
        if !self.targets.allows(member, row) {
            return None;
        }
        self.lock()
            .sessions
            .get(&(member.to_owned(), row.key()))
            .filter(|entry| {
                ADMITTED
                    .try_with(|id| *id == Some(entry.id))
                    .unwrap_or(true)
            })
            .cloned()
    }

    /// Counts a request of the AI for the desktop for as long as it is held.
    pub(crate) fn asked(
        &self,
        member: &str,
        row: &Arc<Row>,
    ) -> Result<Option<Asked>, &'static str> {
        let Some(entry) = self
            .lock()
            .sessions
            .get(&(member.to_owned(), row.key()))
            .cloned()
        else {
            return Ok(None);
        };
        // Count before checking admission. A takeover closes admission before counting.
        entry.asked.fetch_add(1, Ordering::SeqCst);
        let asked = Asked(entry);
        if asked.0.taking.load(Ordering::SeqCst) {
            return Err("HUMAN_CONTROL");
        }
        Ok(Some(asked))
    }

    /// How the desktop stands for whoever looks at it.
    pub(crate) fn standing(
        &self,
        expected: Option<uuid::Uuid>,
        member: &str,
        row: &Arc<Row>,
    ) -> reach_gateway::desktop_viewer::Standing {
        use reach_gateway::desktop_viewer::{Controller, Standing};
        let entry = self
            .lock()
            .sessions
            .get(&(member.to_owned(), row.key()))
            .cloned();
        let Some(entry) = entry else {
            return Standing::Ended("closed");
        };
        if Some(entry.id) != expected {
            return Standing::Ended("closed");
        }
        if entry.taking.load(Ordering::SeqCst) {
            return Standing::Taking;
        }
        let working = entry.asked.load(Ordering::Acquire) > 0;
        let (idle, lifetime) = self.times(&row.id);
        let now = (self.clock)();
        let session = entry.session();
        if session.state == "disconnected" || session.cancelled {
            return Standing::Ended(match session.reason {
                Some("idle" | "prepared_idle") => "idle",
                Some("lifetime") => "expired",
                Some("closed") => "closed",
                Some("turned_off") => "turned_off",
                Some("core_shutdown") => "restart",
                _ => "lost",
            });
        }
        let unused = now.saturating_sub(session.touched);
        let left = idle
            .saturating_sub(unused)
            .min(lifetime.saturating_sub(now.saturating_sub(session.started)));
        Standing::Live {
            controller: session.gate.controller().map(|now| Controller {
                owner: now.owner.name(),
                epoch: now.epoch,
            }),
            working,
            idle_s: unused / 1000,
            keeps_s: left / 1000,
        }
    }

    pub(crate) fn state(
        &self,
        member: &str,
        row: &Arc<Row>,
    ) -> (&'static str, Option<&'static str>) {
        let entry = self
            .lock()
            .sessions
            .get(&(member.to_owned(), row.key()))
            .cloned();
        entry.map_or(("none", None), |entry| {
            let session = entry.session();
            (session.state, session.last_result)
        })
    }

    /// Whether a sign-in link may be issued now: the member's own allowance and, when this member last tried an
    /// account on this desktop, that account's. Nothing is tried here, so nothing is counted.
    fn gate(&self, ledger: &Ledger, member: &str, row: &Row) -> Option<Outcome> {
        let now = (self.wall)();
        let current = self.operating.get().map(|s| s.get());
        let policies = current.as_ref().map_or(&self.policies, |s| s.policies());
        let limit = current.as_ref().map_or_else(
            || policies.account(&row.alias),
            |s| s.account(&row.id, &row.alias),
        );
        let wait = ledger.form_wait(member, &row.id, limit, policies, now)?;
        Some(Outcome {
            status: "RETRY_LATER",
            capacity: None,
            retry_in_s: Some(wait.seconds(now)),
            budget: None,
        })
    }

    fn shown(&self, budget: policy::Budget, account: &AccountKey) -> Budget {
        Budget {
            left: budget.left,
            of: budget.of,
            window_s: budget.window_s,
            shared: account.shared(),
        }
    }

    /// Writes the record. A failure is reported and returned; the caller decides what it means.
    fn keep(&self, ledger: &Ledger) -> std::io::Result<()> {
        ledger.save().and_then(|bytes| self.store.save(bytes))
    }

    /// Records how an attempt ended and tells the person what is left.
    fn settle_attempt(
        &self,
        member: &str,
        row: &Row,
        account: &AccountKey,
        reservation: policy::Reservation,
        verdict: Verdict,
        status: &str,
    ) -> Budget {
        let current = self.operating.get().map(|s| s.get());
        let policies = current.as_ref().map_or(&self.policies, |s| s.policies());
        let limit = current.as_ref().map_or_else(
            || policies.account(&row.alias),
            |s| s.account(&row.id, &row.alias),
        );
        let now = (self.wall)();
        let (budget, kept) = {
            let mut ledger = self.ledger.lock().unwrap();
            ledger.settle(account, reservation, verdict, limit, now);
            (ledger.budget(account, limit, now), self.keep(&ledger))
        };
        if kept.is_err() {
            observe::event(
                "desktop_attempts_unsaved",
                &[("member", &member), ("after", &"settle")],
            );
        }
        self.report_attempt(member, row, account, verdict, status, budget)
    }

    fn report_attempt(
        &self,
        member: &str,
        row: &Row,
        account: &AccountKey,
        verdict: Verdict,
        status: &str,
        budget: policy::Budget,
    ) -> Budget {
        let verdict = format!("{verdict:?}").to_lowercase();
        observe::event(
            "desktop_auth_attempt",
            &[
                ("member", &member),
                ("target", &row.alias),
                ("account", &account.short()),
                ("result", &status),
                ("verdict", &verdict),
                ("left", &budget.left),
                ("shared", &account.shared()),
            ],
        );
        self.shown(budget, account)
    }

    /// Ends the entry's worker (blocking). `true` when nothing is left behind.
    ///
    /// The session keeps its worker and its place until that is confirmed. So somebody who ends it at the same time waits for
    /// the same end, and what could not be confirmed is tried again (`tick`) and gives its place back then.
    fn retire_entry(self: &Arc<Self>, entry: &Arc<Entry>, disconnect: bool) -> bool {
        if let Some(retire) = self.retire_view.get() {
            retire(entry.id);
        }
        let live = entry.session().live.clone();
        if let Some(mut store) = entry.store.lock().unwrap().take() {
            store.close();
        }
        let Some(live) = live else {
            return true;
        };
        let clean = live.retire(disconnect);
        let first = {
            let mut session = entry.session();
            let current = session
                .live
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &live));
            if current && clean {
                session.live = None;
                session.reservation = None;
            }
            current && clean
        };
        let known = {
            let mut left = self.left.lock().unwrap();
            let known = left.iter().any(|other| Arc::ptr_eq(other, entry));
            if clean {
                left.retain(|other| !Arc::ptr_eq(other, entry));
            } else if !known {
                left.push(entry.clone());
            }
            known
        };
        // What the session held (its worker, its directory, its place) is given back, or the line says once that it was not
        // confirmed, and the place stays taken until it is.
        if first || !clean && !known {
            let session = entry.session();
            session.sink.event(
                "desktop_reclaimed",
                &[
                    ("member", &session.member),
                    ("target", &session.alias),
                    ("clean", &clean),
                ],
            );
        }
        clean
    }

    /// Tries again to end what could not be confirmed as ended.
    async fn retire_left(self: &Arc<Self>) {
        let left = self.left.lock().unwrap().clone();
        for entry in left {
            self.retire(&entry, false).await;
        }
    }

    async fn retire(self: &Arc<Self>, entry: &Arc<Entry>, disconnect: bool) -> bool {
        let (manager, entry) = (self.clone(), entry.clone());
        tokio::task::spawn_blocking(move || manager.retire_entry(&entry, disconnect))
            .await
            .unwrap_or(false)
    }

    /// Reads the worker's events for the life of the session and keeps the session in step with them.
    fn pump(self: Arc<Self>, entry: Arc<Entry>, live: Arc<Live>) {
        let apply = |event: reach_supervisor::Event| {
            let code = event.data.get("code").and_then(Value::as_str).unwrap_or("");
            let state = event
                .data
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("");
            let mut session = entry.session();
            if !session
                .live
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &live))
            {
                return false;
            }
            if event.name == "diagnostic" {
                // Where a failed session was, in the words the worker was allowed to send.
                let word = |key: &str| {
                    event
                        .data
                        .get(key)
                        .and_then(Value::as_str)
                        .unwrap_or("none")
                        .to_owned()
                };
                observe::event(
                    "desktop_diagnostic",
                    &[
                        ("kind", &word("kind")),
                        ("cause", &word("cause")),
                        ("stage", &word("stage")),
                    ],
                );
                return false;
            }
            let mut ended = false;
            // The last thing the worker said, in the worker's own fixed words, for the line that records how the session ended.
            if matches!(event.name.as_str(), "error" | "status") {
                session.last_word = format!(
                    "{}:{}",
                    event.name,
                    if code.is_empty() { state } else { code }
                );
            }
            match (session.state, event.name.as_str()) {
                ("authenticating", "error") => {
                    // A capture can be refused while the credential attempt is still running.
                    if code != "NOT_READY" {
                        session.auth = Some(if AUTH_RESULTS.contains(&code) {
                            fixed(code)
                        } else {
                            "CONNECT_FAILED"
                        });
                    }
                }
                ("authenticating", "status") => match state {
                    "active" => session.auth = Some("ACTIVE"),
                    "disconnected" => session.auth = Some("DISCONNECTED_BY_SERVER"),
                    "authenticating" => (),
                    _ => session.auth = Some("CONNECT_FAILED"),
                },
                // A worker reports an error of its own accord only when the session cannot go on; the session ends in the
                // code it gave, not as an active session with no worker behind it.
                ("active", "error") if !code.is_empty() => {
                    end(&mut session, "worker_error", Some(fixed(code)));
                    ended = true;
                }
                ("active", "status") if state == "disconnected" => {
                    end(
                        &mut session,
                        "server_disconnect",
                        Some("DISCONNECTED_BY_SERVER"),
                    );
                    ended = true;
                }
                _ => (),
            }
            drop(session);
            entry.notify.notify_one();
            ended
        };
        'life: loop {
            if let Some(event) = live.handle.next_event(Duration::from_millis(250)) {
                if apply(event) {
                    break 'life;
                }
            }
            if live.retired() || !live.alive() {
                break;
            }
        }
        while let Some(event) = live.handle.next_event(Duration::ZERO) {
            if apply(event) {
                break;
            }
        }
        {
            let mut session = entry.session();
            let current = session
                .live
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &live));
            if current {
                if session.state == "authenticating" && session.auth.is_none() {
                    session.auth = Some("CONNECT_FAILED");
                }
                // The line that says how a session ended is written where it ends (`transition`), whoever ends it: the
                // worker's word, the person, the tick, the Core's stop. Here only a worker that is gone and said nothing is
                // left, which is what an operator needs to tell a host that hung up from a worker that failed.
                if session.state != "disconnected" && !session.cancelled {
                    // An active session whose worker is gone without a word did not end well: it must not go on
                    // saying it was active (`last_result` still holds the word of the sign-in).
                    let lost = session.state == "active";
                    end(
                        &mut session,
                        "worker_gone",
                        lost.then_some("CONNECT_FAILED"),
                    );
                }
            }
        }
        entry.notify.notify_one();
        self.retire_entry(&entry, false);
    }

    pub(crate) async fn begin_login(self: &Arc<Self>, member: &str, row: &Arc<Row>) -> Outcome {
        let key = (member.to_owned(), row.key());
        let (entry, previous) = {
            let ledger = self.ledger.lock().unwrap();
            let mut inner = self.lock();
            if !self.enabled() {
                return outcome("DESKTOP_OFF");
            }
            if inner.shutdown || !self.targets.allows(member, row) {
                return outcome("CONNECT_FAILED");
            }
            let previous = inner.sessions.get(&key).cloned();
            let previous_state = previous.as_ref().map(|entry| entry.session().state);
            if previous_state == Some("active") {
                return outcome("ACTIVE");
            }
            if previous_state
                .is_some_and(|state| !["auth_required", "disconnected"].contains(&state))
            {
                return outcome("SESSION_BUSY");
            }
            if let Some(wait) = self.gate(&ledger, member, row) {
                return wait;
            }
            if previous_state == Some("auth_required") {
                return outcome("AUTH_REQUIRED");
            }
            let last = previous
                .as_ref()
                .and_then(|entry| entry.session().last_result);
            let entry = Entry::new(
                last,
                (self.clock)(),
                (member, &row.alias, &row.id),
                self.clock,
                self.sink(),
            );
            entry.session().sink.event(
                "desktop_state",
                &[
                    ("member", &member),
                    ("target", &row.alias),
                    ("from", &"none"),
                    ("to", &"connecting"),
                ],
            );
            inner.sessions.insert(key.clone(), entry.clone());
            (entry, previous)
        };
        if let Some(previous) = previous {
            if !self.retire(&previous, false).await {
                end(
                    &mut entry.session(),
                    "cleanup_failed",
                    Some("CLEANUP_FAILED"),
                );
                return outcome("CLEANUP_FAILED");
            }
        }
        let fail = |status: &'static str, reason: &'static str| {
            end(&mut entry.session(), reason, Some(status));
            outcome(status)
        };
        {
            let ledger = self.ledger.lock().unwrap();
            let inner = self.lock();
            if entry.session().cancelled || inner.shutdown {
                return outcome("CANCELLED");
            }
            if let Some(wait) = self.gate(&ledger, member, row) {
                end(&mut entry.session(), "retry_later", None);
                return wait;
            }
        }
        // Only standalone spawners without a host scheduler use the local counts.
        let (grant, reservation) = if let Some(scheduler) = self.spawner.budget() {
            match crate::admission::reserve(scheduler, member, true).await {
                Ok(g) => (Some(g), None),
                Err(r) => {
                    let mut out = fail("CAPACITY_WAIT", r.reason);
                    out.capacity = Some((r.reason, r.place));
                    out.retry_in_s = Some(r.retry_after_seconds);
                    return out;
                }
            }
        } else {
            let Some(slot) = self
                .counts
                .reserve(member, self.capacity, self.member_capacity)
            else {
                return fail("SESSION_LIMIT", "session_limit");
            };
            (None, Some(slot))
        };
        if self.lock().shutdown || entry.session().cancelled {
            return fail("CANCELLED", "cancelled");
        }
        let spawned = {
            let (spawner, member) = (self.spawner.clone(), member.to_owned());
            tokio::task::spawn_blocking(move || {
                spawner.start_reserved(&member, grant.map(crate::admission::Reserved::start))
            })
            .await
            .unwrap_or(Err(Failure::Launch))
        };
        let live = match spawned {
            Ok(live) => live,
            Err(failure) => {
                drop(reservation);
                return fail(
                    match failure {
                        Failure::Refused => "SESSION_LIMIT",
                        Failure::Hello => "CONNECT_TIMEOUT",
                        Failure::Binary | Failure::Launch => "CONNECT_FAILED",
                    },
                    "spawn_failed",
                );
            }
        };
        {
            let mut session = entry.session();
            session.live = Some(live.clone());
            session.reservation = reservation;
        }
        let stopping = {
            let inner = self.lock();
            entry.session().cancelled || inner.shutdown
        };
        if stopping {
            self.retire(&entry, false).await;
            return outcome("CANCELLED");
        }
        {
            let (manager, entry, live) = (self.clone(), entry.clone(), live.clone());
            std::thread::spawn(move || manager.pump(entry, live));
        }
        // The address policy is asked again at dial time, as the Node session does, and a name is looked up now.
        let address = {
            let (targets, host) = (self.targets.clone(), row.host.clone());
            tokio::task::spawn_blocking(move || targets.dial(&host))
                .await
                .unwrap_or(Err(DesktopRefusal::Unavailable))
        };
        // Written before it is asked once more: a network that is taken away in between either refuses here or finds the
        // address of this session.
        let address = address.and_then(|address| {
            entry.session().address = Some(address.clone());
            if self.targets.address_allowed(&address) {
                Ok(address)
            } else {
                Err(DesktopRefusal::Outside)
            }
        });
        let address = match address {
            Ok(address) => address,
            Err(why) => {
                let what = if matches!(why, DesktopRefusal::Outside | DesktopRefusal::Never) {
                    "address_blocked"
                } else {
                    "address_unresolved"
                };
                let status = fail("CONNECT_FAILED", what);
                self.retire(&entry, false).await;
                return status;
            }
        };
        let reply = {
            let (live, row) = (live.clone(), row.clone());
            tokio::task::spawn_blocking(move || {
                live.handle.request(
                    "connect",
                    json!({"host": address, "port": row.port, "certificateSha256": row.certificate_sha256}),
                    RequestOptions {
                        deadline_ms: CONNECT_DEADLINE_MS,
                        cancel: None,
                    },
                )
            })
            .await
        };
        let status = match reply {
            Ok(reply) if reply.is_ok() => {
                let waiting = reply
                    .result
                    .as_ref()
                    .and_then(|result| result.get("state"))
                    .and_then(Value::as_str)
                    == Some("auth_required");
                if waiting {
                    "AUTH_REQUIRED"
                } else {
                    "CONNECT_FAILED"
                }
            }
            Ok(reply) if reply.status == "DEADLINE_EXCEEDED" => "CONNECT_TIMEOUT",
            Ok(reply) => fixed(&reply.status),
            Err(_) => "CONNECT_FAILED",
        };
        let stopping = {
            let inner = self.lock();
            entry.session().cancelled || inner.shutdown
        };
        if stopping {
            return outcome("CANCELLED");
        }
        {
            let mut session = entry.session();
            if status == "AUTH_REQUIRED" && session.state == "connecting" {
                transition(&mut session, "auth_required", Some(status));
                session.touched = (self.clock)();
                return outcome(status);
            }
        }
        let status = if status == "AUTH_REQUIRED" {
            "CONNECT_FAILED"
        } else {
            status
        };
        end(
            &mut entry.session(),
            if status == "CONNECT_TIMEOUT" {
                "connect_timeout"
            } else {
                "connect_failed"
            },
            Some(status),
        );
        self.retire(&entry, false).await;
        outcome(status)
    }

    /// Hands the one-use credentials to the worker and waits for the attempt to end.
    ///
    /// The attempt is reserved against the account's allowance (and the member's) before anything is sent, and the
    /// record is written before the credentials leave Core. An attempt that the allowance does not permit is
    /// refused with the time it may be made, and the credentials are dropped unused.
    pub(crate) async fn submit(
        self: &Arc<Self>,
        member: &str,
        row: &Arc<Row>,
        credentials: Credentials,
    ) -> Outcome {
        let key = (member.to_owned(), row.key());
        let account = {
            let (username, _, domain) = credentials.fields();
            policy::account_key(&self.record_key, &row.id, domain, username)
        };
        let Some(account) = account else {
            drop(credentials);
            return outcome("BAD_SECRET");
        };
        let entry = {
            let inner = self.lock();
            if !self.enabled() {
                return outcome("DESKTOP_OFF");
            }
            if inner.shutdown || !self.targets.allows(member, row) {
                return outcome("NOT_AUTHENTICATING");
            }
            let Some(entry) = inner.sessions.get(&key).cloned() else {
                return outcome("NOT_AUTHENTICATING");
            };
            let now = (self.clock)();
            {
                let mut session = entry.session();
                if session.state != "auth_required" {
                    return outcome("NOT_AUTHENTICATING");
                }
                transition(&mut session, "authenticating", None);
                session.auth = None;
                session.touched = now;
            }
            entry
        };
        enum Dispatch {
            Sent(policy::Reservation),
            Refused(&'static str, policy::Budget),
            Blocked(Option<(policy::Wait, u64, policy::Budget)>),
        }
        // Always take the ledger before the manager. Review and shutdown can proceed during the save.
        let reserved = {
            let (username, password, domain) = credentials.fields();
            let record = secret_record(username, password, domain);
            drop(credentials);
            let mut ledger = self.ledger.lock().unwrap();
            loop {
                let current = self.operating.get().map(|s| s.get());
                let policies = current.as_ref().map_or(&self.policies, |s| s.policies());
                let limit = current.as_ref().map_or_else(
                    || policies.account(&row.alias),
                    |s| s.account(&row.id, &row.alias),
                );
                let now = (self.wall)();
                // Settling an uncounted attempt alone would still spend the member's allowance.
                let mut next = ledger.clone();
                let reservation =
                    match next.reserve(member, &row.id, &account, limit, policies, now) {
                        Ok(reservation) => reservation,
                        Err(wait) => {
                            break Dispatch::Blocked(Some((
                                wait,
                                now,
                                ledger.budget(&account, limit, now),
                            )))
                        }
                    };
                if self.keep(&next).is_err() {
                    break Dispatch::Blocked(None);
                }
                let inner = self.lock();
                let session = entry.session();
                let status = if !self.enabled() {
                    "DESKTOP_OFF"
                } else if inner.shutdown || session.cancelled {
                    "CANCELLED"
                } else if !inner
                    .sessions
                    .get(&key)
                    .is_some_and(|e| Arc::ptr_eq(e, &entry))
                    || session.state != "authenticating"
                    || !self.targets.allows(member, row)
                {
                    "NOT_AUTHENTICATING"
                } else if self.operating.get().is_some_and(|s| {
                    current
                        .as_ref()
                        .is_none_or(|old| !Arc::ptr_eq(old, &s.get()))
                }) {
                    // Only the reservation is repeated, before handing any bytes to the supervisor.
                    drop(session);
                    drop(inner);
                    if self.keep(&ledger).is_err() {
                        break Dispatch::Blocked(None);
                    }
                    continue;
                } else if let Some(mut record) = record {
                    if session.live.as_ref().is_some_and(|live| {
                        live.handle
                            .send_secret(std::mem::take(&mut *record))
                            .is_ok()
                    }) {
                        *ledger = next;
                        break Dispatch::Sent(reservation);
                    }
                    "CONNECT_FAILED"
                } else {
                    "BAD_SECRET"
                };
                drop(session);
                drop(inner);
                if self.keep(&ledger).is_err() {
                    observe::event(
                        "desktop_attempts_unsaved",
                        &[("member", &member), ("after", &"rollback")],
                    );
                }
                break Dispatch::Refused(status, ledger.budget(&account, limit, now));
            }
        };
        let reservation = match reserved {
            Dispatch::Sent(reservation) => reservation,
            Dispatch::Refused(status, budget) => {
                self.report_attempt(member, row, &account, Verdict::Uncounted, status, budget);
                let reason = if status == "DESKTOP_OFF" {
                    "turned_off"
                } else {
                    "connect_failed"
                };
                end(&mut entry.session(), reason, Some(status));
                self.retire(&entry, false).await;
                return outcome(status);
            }
            Dispatch::Blocked(blocked) => {
                let status = if blocked.is_some() {
                    "RETRY_LATER"
                } else {
                    "CONNECT_FAILED"
                };
                end(
                    &mut entry.session(),
                    if blocked.is_some() {
                        "retry_later"
                    } else {
                        "attempts_unsaved"
                    },
                    Some(status),
                );
                self.retire(&entry, false).await;
                return match blocked {
                    Some((wait, now, budget)) => {
                        observe::event(
                            "desktop_auth_blocked",
                            &[
                                ("member", &member),
                                ("target", &row.alias),
                                ("account", &account.short()),
                                ("why", &wait.why.name()),
                                ("retry_in_s", &wait.seconds(now)),
                            ],
                        );
                        Outcome {
                            status,
                            capacity: None,
                            retry_in_s: Some(wait.seconds(now)),
                            budget: Some(self.shown(budget, &account)),
                        }
                    }
                    None => {
                        // Credentials are never sent that the record could not be told about.
                        observe::event(
                            "desktop_attempts_unsaved",
                            &[("member", &member), ("after", &"reserve")],
                        );
                        outcome(status)
                    }
                };
            }
        };
        let status = self.await_attempt(&entry).await;
        // The credentials are with the worker and the wait for its answer ran out: the one case of the three clocks that
        // is this one's (`AUTH_WAIT`), and the one the journal names apart.
        let timed_out = status == "CONNECT_TIMEOUT";
        let (verdict, mut status) = policy::judge(status, true);
        let budget = self.settle_attempt(member, row, &account, reservation, verdict, status);
        let stopping = {
            let inner = self.lock();
            entry.session().cancelled || inner.shutdown
        };
        if stopping {
            return outcome("CANCELLED");
        }
        let activated = {
            let mut session = entry.session();
            let activated = status == "ACTIVE" && session.state == "authenticating";
            if activated {
                transition(&mut session, "active", Some("ACTIVE"));
                session.touched = (self.clock)();
            }
            activated
        };
        if !activated {
            if status == "ACTIVE" {
                status = "CONNECT_FAILED";
            }
            let reason = if timed_out {
                "auth_wait_expired"
            } else if matches!(
                status,
                "AUTH_FAILED"
                    | "ACCOUNT_LOCKED"
                    | "ACCOUNT_DISABLED"
                    | "PASSWORD_EXPIRED"
                    | "ACCOUNT_RESTRICTED"
            ) {
                "auth_rejected"
            } else if status == "AUTH_RESULT_UNKNOWN" {
                "auth_unknown"
            } else {
                "connect_failed"
            };
            end(&mut entry.session(), reason, Some(fixed(status)));
            self.retire(&entry, false).await;
        }
        Outcome {
            status,
            capacity: None,
            retry_in_s: None,
            budget: Some(budget),
        }
    }

    async fn await_attempt(&self, entry: &Arc<Entry>) -> &'static str {
        let wait =
            Duration::from_millis(self.auth_wait_ms.load(std::sync::atomic::Ordering::SeqCst));
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            {
                let session = entry.session();
                if let Some(result) = session.auth {
                    return result;
                }
                if session.cancelled || session.state == "disconnected" {
                    return "CANCELLED";
                }
            }
            if tokio::time::timeout_at(deadline, entry.notify.notified())
                .await
                .is_err()
            {
                return "CONNECT_TIMEOUT";
            }
        }
    }

    /// `OK` when nothing is left behind, `CLEANUP_FAILED` otherwise.
    pub(crate) async fn close(self: &Arc<Self>, member: &str, row: &Arc<Row>) -> &'static str {
        // Cleanup also applies to an ended Work. Still require the exact roster allocation.
        let original = row.binding.as_ref().map_or(row, |(original, _)| original);
        if !self
            .targets
            .for_member(member)
            .iter()
            .any(|r| Arc::ptr_eq(r, original))
            || row
                .binding
                .as_ref()
                .is_some_and(|(_, scope)| scope.member != member)
        {
            return "CONNECT_FAILED";
        }
        let entry = self
            .lock()
            .sessions
            .get(&(member.to_owned(), row.key()))
            .cloned();
        let Some(entry) = entry else {
            return "OK";
        };
        if self.end_entry(&entry).await {
            "OK"
        } else {
            "CLEANUP_FAILED"
        }
    }

    async fn end_entry(self: &Arc<Self>, entry: &Arc<Entry>) -> bool {
        {
            let mut session = entry.session();
            session.cancelled = true;
            end(&mut session, "closed", None);
        }
        entry.notify.notify_one();
        self.retire(entry, true).await
    }

    /// Closes every desktop the member has open. `false` when a cleanup could not be confirmed.
    pub(crate) async fn close_member(self: &Arc<Self>, member: &str) -> bool {
        // Also one that was taken away from the member just now, which is what it is closed for.
        let entries: Vec<_> = self
            .lock()
            .sessions
            .iter()
            .filter(|((m, _), _)| m == member)
            .map(|(_, entry)| entry.clone())
            .collect();
        let mut clean = true;
        for entry in entries {
            clean &= self.end_entry(&entry).await;
        }
        clean
    }

    pub(crate) fn owner_captures(&self, member: &str) -> Vec<Value> {
        let entries: Vec<_> = self
            .lock()
            .sessions
            .iter()
            .filter(|((m, _), _)| m == member)
            .map(|((_, key), entry)| (key.clone(), entry.clone()))
            .collect();
        let mut rows = Vec::new();
        for (key, entry) in entries {
            let Some(row) = self.targets.ticket_row(member, &key) else {
                continue;
            };
            let Some((_, scope)) = &row.binding else {
                continue;
            };
            let mut guard = entry.store.lock().unwrap();
            if let Some(store) = guard.as_mut() {
                rows.extend(crate::artifacts::live_items(
                    store.list().data,
                    &scope.work,
                    &row.id,
                ));
            }
        }
        rows
    }

    pub(crate) fn capacity_samples(&self) -> Vec<serde_json::Value> {
        let rows: Vec<_> = self
            .lock()
            .sessions
            .iter()
            .filter_map(|((_, key), entry)| {
                let (work, _) = key.split_once(':')?;
                let live = entry.session().live.clone()?;
                Some((crate::evidence::digest(work), live))
            })
            .collect();
        rows.into_iter()
            .map(|(work, live)| {
                let sample=live.dir.as_ref().and_then(|d|crate::capacity::rdp_sample(d));
                json!({"work":work,"cpu_ticks":sample.map(|s|s[0]),"rss_bytes":sample.map(|s|s[1]),"fds":sample.map(|s|s[2]),"payload_bytes":sample.map(|s|s[3]),"processes":u8::from(live.alive())})
            })
            .collect()
    }

    pub(crate) async fn close_ended(self: &Arc<Self>) {
        let Some(registry) = self.targets.works.get() else {
            return;
        };
        let keys: Vec<_> = self.lock().sessions.keys().cloned().collect();
        let mut by_member = HashMap::new();
        let stale: Vec<_> = keys
            .into_iter()
            .filter_map(|(member, key)| {
                let row = self.targets.key_row(&member, &key)?;
                let (_, scope) = row.binding.as_ref()?;
                let open = by_member
                    .entry(member.clone())
                    .or_insert_with(|| registry.open_of(&member).ok())
                    .as_ref()?;
                (!open
                    .iter()
                    .any(|r| r.id == scope.work && r.generation == scope.generation))
                .then_some((member, row))
            })
            .collect();
        for (member, row) in stale {
            let key = (member, row.key());
            let entry = self.lock().sessions.get(&key).cloned();
            if let Some(entry) = entry {
                self.end_entries(vec![(key, entry)]).await;
            }
        }
    }

    fn expiry(&self, session: &Session) -> Option<&'static str> {
        let now = (self.clock)();
        let (idle, lifetime) = self.times(&session.target_id);
        if session.state == "disconnected" {
            None
        } else if !self.enabled() {
            Some("turned_off")
        } else if now.saturating_sub(session.started) >= lifetime {
            Some("lifetime")
        } else if now.saturating_sub(session.touched) >= idle {
            Some(if session.state == "auth_required" {
                "prepared_idle"
            } else {
                "idle"
            })
        } else {
            None
        }
    }

    /// Closes sessions that sat idle or lived past their lifetime.
    pub(crate) async fn tick(self: &Arc<Self>) {
        self.close_ended().await;
        self.retire_left().await;
        let expired: Vec<Arc<Entry>> = self
            .lock()
            .sessions
            .values()
            .filter(|entry| self.expiry(&entry.session()).is_some())
            .cloned()
            .collect();
        for entry in expired {
            let _order = entry.order.lock().await;
            {
                let _inner = self.lock();
                let mut session = entry.session();
                let Some(reason) = self.expiry(&session) else {
                    continue;
                };
                session.cancelled = true;
                end(&mut session, reason, None);
            }
            entry.notify.notify_one();
            self.retire(&entry, true).await;
        }
        // What a session kept for looking at outlives its use only until its lifetime ends.
        let entries: Vec<Arc<Entry>> = self.lock().sessions.values().cloned().collect();
        for entry in entries {
            if let Some(store) = entry.store.lock().unwrap().as_mut() {
                store.tick();
            }
        }
        self.enforce_budgets().await;
    }

    /// Stops accepting sessions and ends every worker. `true` when all cleanups are confirmed.
    pub(crate) async fn shutdown(self: &Arc<Self>) -> bool {
        let entries: Vec<Arc<Entry>> = {
            let mut inner = self.lock();
            inner.shutdown = true;
            inner.sessions.values().cloned().collect()
        };
        let mut clean = true;
        for entry in entries {
            {
                let mut session = entry.session();
                session.cancelled = true;
                end(&mut session, "core_shutdown", None);
            }
            entry.notify.notify_one();
            clean &= self.retire(&entry, false).await;
        }
        clean
    }
}

/// `u32 length | kind 3 | {"username":"…","password":"…","domain":"…"}` with only quotes and backslashes escaped,
/// at most 2048 bytes, built in one buffer that is wiped on every refusal.
fn secret_record(username: &[u8], password: &[u8], domain: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut record = Zeroizing::new(Vec::with_capacity(SECRET_BYTES));
    record.extend_from_slice(&[0; 4]);
    record.push(3);
    for (index, (name, value, min, max)) in [
        ("username", username, 1, 256),
        ("password", password, 1, 512),
        ("domain", domain, 0, 255),
    ]
    .into_iter()
    .enumerate()
    {
        let text = std::str::from_utf8(value).ok()?;
        if !(min..=max).contains(&value.len()) || text.chars().any(char::is_control) {
            return None;
        }
        record.push(if index == 0 { b'{' } else { b',' });
        record.push(b'"');
        record.extend_from_slice(name.as_bytes());
        record.extend_from_slice(b"\":\"");
        for byte in value {
            if *byte == b'"' || *byte == b'\\' {
                record.push(b'\\');
            }
            record.push(*byte);
        }
        record.push(b'"');
        if record.len() >= SECRET_BYTES {
            return None;
        }
    }
    record.push(b'}');
    if record.len() > SECRET_BYTES {
        return None;
    }
    let length = (record.len() - 4) as u32;
    record[..4].copy_from_slice(&length.to_be_bytes());
    Some(record)
}

// ---- tools and login ----------------------------------------------------------------------------

pub(crate) fn routed(name: &str) -> bool {
    mcp::ROUTED.contains(&name)
}
pub(crate) fn is_desktop_tool(name: &str) -> bool {
    matches!(name, "desktop_list" | "desktop_login" | "desktop_close")
}

/// What the gateway's login page and the tools share: the targets, the session manager and the login tickets.
#[derive(Clone)]
pub(crate) struct Desktop {
    auth: reach_gateway::member::MemberAuth,
    scope: Option<reach_lease::work::Scope>,
    /// The call it serves was given up: what is left of a batch is not sent.
    cancel: tokio_util::sync::CancellationToken,
    pub(crate) targets: Arc<Targets>,
    pub(crate) manager: Arc<Manager>,
    pub(crate) login: DesktopLogin,
    #[cfg(test)]
    pub(crate) login_calls: Arc<Mutex<Vec<Option<reach_lease::work::Scope>>>>,
    #[cfg(test)]
    pub(crate) issued_digest: Arc<Mutex<Option<[u8; 32]>>>,
    /// The person's own view of a desktop, which the AI asks for with `site_request_control`.
    pub(crate) view: DesktopViewer,
}

struct Backend {
    targets: Arc<Targets>,
    manager: Arc<Manager>,
}

impl Backend {
    /// The desktop a link was made for: the same place with the same certificate. When an administrator changed either since, what
    /// the person reads on the page is not what they would sign in to.
    fn row(&self, member: &str, target: &desktop_login::Target) -> Option<Arc<Row>> {
        self.targets
            .ticket_row(member, &target.id)
            .filter(|row| row.authority() == target.authority)
    }

    /// Why there is no such row: the member still has the desktop and only the Work that asked for it has ended or the desktop
    /// was registered anew, or it is not the member's.
    fn refusal(&self, member: &str, target: &desktop_login::Target) -> Outcome {
        let ended = self
            .targets
            .key_row(member, &target.id)
            .is_some_and(|row| row.binding.is_some() || row.authority() != target.authority);
        outcome(if ended { "CANCELLED" } else { "CONNECT_FAILED" })
    }
}

fn off() -> Value {
    json!({"status":"DESKTOP_OFF","message":desktop_login::OFF})
}
impl desktop_login::Backend for Backend {
    fn enabled(&self) -> bool {
        self.manager.enabled()
    }
    fn begin<'a>(
        &'a self,
        member: &'a str,
        target: &'a desktop_login::Target,
    ) -> BoxFuture<'a, Outcome> {
        Box::pin(async move {
            match self.row(member, target) {
                Some(row) => self.manager.begin_login(member, &row).await,
                None => self.refusal(member, target),
            }
        })
    }

    fn check<'a>(
        &'a self,
        member: &'a str,
        target: &'a desktop_login::Target,
    ) -> BoxFuture<'a, Outcome> {
        Box::pin(async move {
            match self.row(member, target) {
                Some(row) => self.manager.check_login(member, &row),
                None => self.refusal(member, target),
            }
        })
    }

    fn note(&self, member: &str, target: &desktop_login::Target, what: &'static str) {
        self.manager.sink().event(
            "desktop_login",
            &[
                ("member", &member),
                ("target", &target.alias),
                ("what", &what),
            ],
        );
    }

    fn submit<'a>(
        &'a self,
        member: &'a str,
        target: &'a desktop_login::Target,
        credentials: Credentials,
    ) -> BoxFuture<'a, Outcome> {
        Box::pin(async move {
            match self.row(member, target) {
                Some(row) => self.manager.submit(member, &row, credentials).await,
                None => outcome("NOT_AUTHENTICATING"),
            }
        })
    }

    fn close_member<'a>(&'a self, member: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move { self.manager.close_member(member).await })
    }
}

impl Desktop {
    pub(crate) fn scoped(&self, scope: Option<reach_lease::work::Scope>) -> Self {
        Self {
            scope,
            ..self.clone()
        }
    }

    pub(crate) fn until(self, cancel: tokio_util::sync::CancellationToken) -> Self {
        Self { cancel, ..self }
    }

    pub(crate) fn new(
        auth: reach_gateway::member::MemberAuth,
        targets: Arc<Targets>,
        manager: Arc<Manager>,
    ) -> Self {
        let backend = Arc::new(Backend {
            targets: targets.clone(),
            manager: manager.clone(),
        });
        let view = DesktopViewer::new(
            auth.clone(),
            Arc::new(view::ViewBackend::new(targets.clone(), manager.clone())),
        );
        let _ = manager.retire_view.set(view.retirement());
        Self {
            targets,
            manager,
            scope: None,
            cancel: Default::default(),
            auth: auth.clone(),
            login: DesktopLogin::new(auth, backend),
            #[cfg(test)]
            login_calls: Default::default(),
            #[cfg(test)]
            issued_digest: Default::default(),
            view,
        }
    }

    pub(crate) fn has_targets(&self, member: &str) -> bool {
        !self.targets.for_member(member).is_empty()
    }

    pub(crate) async fn tool(&self, member: &str, name: &str, arguments: &Value) -> Value {
        if !self.manager.enabled() {
            return off();
        }
        let invalid_input = || json!({"status": "INVALID_INPUT"});
        let empty = arguments.is_null() || arguments.as_object().is_some_and(|map| map.is_empty());
        if !self
            .auth
            .allows(member, reach_gateway::member::team::Engine::Rdp)
        {
            return json!({"status":"ROUTE_UNAVAILABLE"});
        }
        if name == "desktop_list" {
            if !empty {
                return invalid_input();
            }
            let mut rows: Vec<Value> = Vec::new();
            for target in self.targets.for_member(member) {
                let row = &target.bind(self.scope.as_ref());
                // Control that is on its way to the person is not taken back, and the desktops are told as they stand.
                let asked = self.manager.asked(member, row);
                if let Ok(Some(admitted)) = &asked {
                    self.reclaim(member, row, admitted.0.id).await;
                }
                let (state, last_result) = self.manager.state(member, row);
                let control = self
                    .manager
                    .controller(member, row)
                    .map_or("none", |controller| controller.owner.name());
                // `login` is where a sign-in link stands while no session exists yet: nothing is started for a link, so
                // the person's progress is told here and the session's own state starts when they submit.
                let mut entry = json!({"target_id": row.id, "alias": row.alias, "state": state,
                                 "last_result": last_result, "control": control});
                if let Some(login) = self.login.progress(member, &row.key()) {
                    entry["login"] = json!(login);
                }
                rows.push(entry);
            }
            return json!({"status": "OK", "desktops": rows});
        }
        let selector = arguments
            .as_object()
            .filter(|map| map.len() == 1)
            .and_then(|map| map.get("target"))
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty() && text.encode_utf16().count() <= 64);
        let Some(selector) = selector else {
            return invalid_input();
        };
        let Some(row) = self.targets.resolve(member, selector) else {
            return json!({"status": "TARGET_UNAVAILABLE"});
        };
        let row = row.bind(self.scope.as_ref());
        let Ok(_asked) = self.manager.asked(member, &row) else {
            return json!({"status":"HUMAN_CONTROL"});
        };
        if name == "desktop_login" {
            return self.login_target(member, &row).await;
        }
        self.login.clear(member, Some(&row.key()));
        self.view.clear(member, Some(&row.key()));
        json!({"status": self.manager.close(member, &row).await})
    }

    // The caller has already admitted the whole request, including any forced sign-in.
    async fn login_target(&self, member: &str, row: &Arc<Row>) -> Value {
        #[cfg(test)]
        self.login_calls.lock().unwrap().push(self.scope.clone());
        let target = desktop_login::Target {
            id: row.key(),
            alias: row.alias.clone(),
            session: None,
            fingerprint_prefix: row.fingerprint_prefix().to_owned(),
            authority: row.authority(),
        };
        match self.login.issue(member, target).await {
            Issue::Login { url, expires_in_s } => {
                #[cfg(test)]
                {
                    *self.issued_digest.lock().unwrap() = Some(Sha256::digest(&url).into());
                }
                let mut answer = json!({"status": "AUTH_REQUIRED", "login_url": url, "expires_in_s": expires_in_s});
                if self.manager.open_elsewhere(member, row) {
                    answer["data"] = json!({"open_in_another_work_session": true,
                            "note": "This desktop is open in another work session. Unless Windows allows several sessions per account, signing in with the same account ends that one: use another account, or close it there first."});
                }
                answer
            }
            Issue::Status(result) => match result.retry_in_s {
                Some(seconds) => json!({"status": result.status, "retry_in_s": seconds}),
                None => json!({"status": result.status}),
            },
        }
    }
}

mod budget;
pub(crate) use policy::{Policies, StateLedger};
/// What a desktop does for the AI is the public tool catalogue's own tools, routed by `mcp`; what it does for the
/// person is the native viewer's, in `view`. Both are driven through `drive`, under the one gate in `control`.
mod control;
mod drive;
mod frame;
mod mcp;
pub(crate) mod networks;
pub(crate) mod policy;
mod registry;
mod steps;
pub(crate) use registry::{carry_access, recovery_desktops};
#[cfg(test)]
mod tests;
mod view;

impl Desktop {
    pub(crate) fn portal_file(
        &self,
        vault: &crate::evidence::EvidenceVault,
        a: &reach_gateway::member::console::portal::Actor,
        s: &reach_gateway::member::console::portal::Scope,
        op: crate::runtime::portal::Operation,
        work: &reach_lease::work::Scope,
    ) -> Result<crate::runtime::portal::Answer, &'static str> {
        // The session of a desktop belongs to the Work that opened it: only the Work's own bound row names it.
        if work.member != a.member || work.work != s.work || work.generation != s.generation {
            return Err("DENIED");
        }
        let row = self
            .targets
            .for_member(&a.member)
            .iter()
            .find(|r| r.id == s.site)
            .ok_or("DENIED")?
            .bind(Some(work));
        let entry = self
            .manager
            .lock()
            .sessions
            .get(&(a.member.clone(), row.key()))
            .cloned()
            .ok_or("DENIED")?;
        let mut guard = entry.store.lock().unwrap();
        match guard.as_mut() {
            Some(store) => crate::runtime::portal::access(store, vault, a, s, op),
            // The store exists from the session's first capture: a session without one has no files yet, which is not a refusal.
            None if matches!(op, crate::runtime::portal::Operation::List) => {
                Ok(crate::runtime::portal::Answer::Files(Vec::new()))
            }
            None => Err("DENIED"),
        }
    }
}
