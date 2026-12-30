//! Byte-preserving transactional storage for a dedicated Linux state directory.
//! All writers must use this store. The directory and its staging sibling must
//! be on a filesystem supporting atomic directory exchange.
pub mod legacy;

use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Component, Path, PathBuf},
};
use uuid::Uuid;

// Opt-in sizing instrumentation; compiled out of the production Core.
#[cfg(test)]
mod sizing_profile {
    use std::{cell::RefCell, collections::BTreeMap, time::Instant};
    thread_local! {
        static PHASES: RefCell<Option<BTreeMap<&'static str, f64>>> = const { RefCell::new(None) };
    }
    pub fn start() {
        PHASES.with(|p| *p.borrow_mut() = Some(BTreeMap::new()));
    }
    pub fn measure<T>(phase: &'static str, f: impl FnOnce() -> T) -> T {
        if !PHASES.with(|p| p.borrow().is_some()) {
            return f();
        }
        let now = Instant::now();
        let result = f();
        PHASES.with(|p| {
            if let Some(phases) = p.borrow_mut().as_mut() {
                *phases.entry(phase).or_default() += now.elapsed().as_secs_f64() * 1000.0;
            }
        });
        result
    }
    pub fn finish() -> BTreeMap<&'static str, f64> {
        PHASES.with(|p| p.borrow_mut().take().unwrap_or_default())
    }
}
macro_rules! sizing_phase {
    ($name:literal, $expr:expr) => {{
        #[cfg(test)]
        let result = crate::sizing_profile::measure($name, || $expr);
        #[cfg(not(test))]
        let result = $expr;
        result
    }};
}

pub mod guard;
#[cfg(test)]
mod head_witness_candidate;
pub mod native_intent;
#[cfg(all(test, feature = "sqlite-candidate"))]
mod sqlite_candidate;

/// How the one lock of the state directory is used by this process: how often it is taken, how long takers waited for
/// it and how long they kept it. Every transaction of every member goes through this lock, so these numbers say how much
/// of a call's time is the store's. Counters only; nothing here decides anything.
pub mod lock_stats {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    use std::time::Instant;

    static EXCLUSIVE: AtomicU64 = AtomicU64::new(0);
    static SHARED: AtomicU64 = AtomicU64::new(0);
    static WAIT_US: AtomicU64 = AtomicU64::new(0);
    static WAIT_MAX_US: AtomicU64 = AtomicU64::new(0);
    static HOLD_US: AtomicU64 = AtomicU64::new(0);
    static HOLD_MAX_US: AtomicU64 = AtomicU64::new(0);

    /// The totals since the process started. Times are in microseconds.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Snapshot {
        pub exclusive: u64,
        pub shared: u64,
        pub wait_us: u64,
        pub wait_max_us: u64,
        pub hold_us: u64,
        pub hold_max_us: u64,
    }

    pub fn snapshot() -> Snapshot {
        Snapshot {
            exclusive: EXCLUSIVE.load(Relaxed),
            shared: SHARED.load(Relaxed),
            wait_us: WAIT_US.load(Relaxed),
            wait_max_us: WAIT_MAX_US.load(Relaxed),
            hold_us: HOLD_US.load(Relaxed),
            hold_max_us: HOLD_MAX_US.load(Relaxed),
        }
    }

    fn micros(since: Instant) -> u64 {
        u64::try_from(since.elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    /// One taking of the lock, from the moment it was granted until it is dropped with its transaction.
    pub(crate) struct Held(Option<Instant>);

    impl Held {
        /// The lock was granted now, to a taker that began to wait at `waited`.
        pub(crate) fn taken(exclusive: bool, waited: Instant) -> Held {
            let wait = micros(waited);
            if exclusive { &EXCLUSIVE } else { &SHARED }.fetch_add(1, Relaxed);
            WAIT_US.fetch_add(wait, Relaxed);
            WAIT_MAX_US.fetch_max(wait, Relaxed);
            Held(Some(Instant::now()))
        }

        /// A view built on a lock that is already held (a restore's snapshot): it counts nothing of its own.
        pub(crate) fn within() -> Held {
            Held(None)
        }
    }

    impl Drop for Held {
        fn drop(&mut self) {
            if let Some(taken) = self.0 {
                let hold = micros(taken);
                HOLD_US.fetch_add(hold, Relaxed);
                HOLD_MAX_US.fetch_max(hold, Relaxed);
            }
        }
    }
}

const MANIFEST: &str = ".reach-backup.json";
const CONTINUITY_NAMESPACE: &str = "continuity-candidate";

fn has_continuity_marker(tree: &Tree) -> bool {
    tree.keys()
        .any(|path| path.starts_with(CONTINUITY_NAMESPACE))
}

type Tree = BTreeMap<PathBuf, Entry>;

#[derive(Clone, PartialEq, Eq)]
struct Entry {
    mode: u32,
    bytes: Option<Vec<u8>>,
}

/// The existing Core instance lock, owned for the entire lifetime of an
/// instance-bound store (including cloned handles and outstanding transactions).
/// This is a cooperating-process fence, not an external anti-rollback witness.
pub struct StateInstance {
    root: PathBuf,
    _lock: File,
    owner_pid: u32,
}

impl Drop for StateInstance {
    fn drop(&mut self) {
        // The final Arc owner has completed all serving/maintenance work.
        // A concurrent fork/exec can transiently inherit this open-file
        // description before CLOEXEC closes its copy. Closing ours alone
        // would then leave a spurious admission lock. Explicitly release
        // only our own description at the owner's lifetime boundary.
        // A fork child must not unlock the parent's admission.
        if self.owner_pid == std::process::id() {
            loop {
                // SAFETY: _lock still owns this descriptor.
                if unsafe { libc::flock(self._lock.as_raw_fd(), libc::LOCK_UN) } == 0 {
                    break;
                }
                if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                    // Closing the descriptor remains the fail-closed fallback.
                    break;
                }
            }
        }
    }
}

impl StateInstance {
    pub fn acquire(root: impl AsRef<Path>) -> io::Result<Self> {
        let root = root.as_ref();
        let metadata = fs::symlink_metadata(root)?;
        // SAFETY: geteuid has no arguments or memory preconditions.
        let uid = unsafe { libc::geteuid() };
        if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o7777 != 0o700 {
            return Err(invalid("state directory must be owner-only"));
        }
        let root = root.canonicalize()?;
        let path = root.join("core.lock");
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)?;
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.uid() != uid
            || meta.mode() & 0o7777 != 0o600
            || meta.nlink() != 1
        {
            return Err(invalid("invalid state ownership lock"));
        }
        // SAFETY: file owns an open descriptor. Nonblocking acquisition must
        // fail closed if a serving instance or maintenance operation owns it.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::other("state directory is in use"));
        }
        let current = fs::symlink_metadata(&path)?;
        if current.dev() != meta.dev() || current.ino() != meta.ino() || current.nlink() != 1 {
            return Err(invalid("state ownership lock changed"));
        }
        Ok(Self {
            root,
            _lock: file,
            owner_pid: std::process::id(),
        })
    }

    /// Consume the unique instance admission; it cannot also be used for
    /// a concurrent maintenance/cutover operation.
    pub fn open_metadata(self, create: bool) -> io::Result<StateStore> {
        let mut store = StateStore::open_directory(&self.root.join("metadata"), create)?;
        store._instance = Some(std::sync::Arc::new(self));
        Ok(store)
    }
}

#[derive(Clone)]
pub struct StateStore {
    root: PathBuf,
    lock: PathBuf,
    _instance: Option<std::sync::Arc<StateInstance>>,
    // The state as this handle and its clones last read or committed it.
    known: std::sync::Arc<std::sync::Mutex<Option<Known>>>,
    #[cfg(test)]
    head_witness: Option<std::sync::Arc<head_witness_candidate::Guard>>,
    #[cfg(all(test, feature = "sqlite-candidate"))]
    sqlite_candidate: bool,
}

/// A complete, validated state and what its files looked like on disk. Every commit writes new files into a new
/// directory, by whichever process makes it, so state whose every entry still has the same identity, size and times is
/// byte for byte the state that was read and validated then.
struct Known {
    seen: Seen,
    tree: std::sync::Arc<Tree>,
}

/// Device, inode, mode, size, and the times of the last write and the last change, per entry.
type Seen = BTreeMap<PathBuf, [i64; 8]>;

fn looks(metadata: &fs::Metadata) -> [i64; 8] {
    [
        metadata.dev() as i64,
        metadata.ino() as i64,
        i64::from(metadata.mode()),
        metadata.size() as i64,
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    ]
}

fn look(root: &Path, relative: &Path, seen: &mut Seen) -> io::Result<()> {
    let path = root.join(relative);
    let metadata = fs::symlink_metadata(&path)?;
    seen.insert(relative.to_owned(), looks(&metadata));
    if metadata.is_dir() {
        for child in fs::read_dir(path)? {
            look(root, &relative.join(child?.file_name()), seen)?;
        }
    }
    Ok(())
}

fn look_at(root: &Path) -> io::Result<Seen> {
    let mut seen = Seen::new();
    look(root, Path::new(""), &mut seen)?;
    Ok(seen)
}

pub struct Txn {
    store: StateStore,
    _held: lock_stats::Held,
    _lock: File,
    tree: std::sync::Arc<Tree>,
    // Ordinary transactions validate the complete tree under their lock.
    // Native projection privately defers history JSON until authenticated scan.
    // Only put/delete can change entries; no mutable bytes escape the Txn.
    changed: BTreeSet<PathBuf>,
    // Only opted-in native transactions retain the exact parsed JSON from
    // begin validation. Values are consumed on demand, never shared between
    // transactions, and invalidated on every mutation of their source.
    native_json: std::sync::Mutex<BTreeMap<PathBuf, serde_json::Value>>,
}

/// A validated immutable snapshot under a shared file lock. It only exposes
/// an immutable transaction reference to existing authorization readers;
/// there is no conversion to an owned or mutable Txn, or lock upgrade.
pub struct ReadTxn(Txn);

#[derive(Clone, Copy, PartialEq, Eq)]
enum NativeJsonMode {
    Discard,
    Retain,
    // Only read_projected in native_intent may request this; it must complete
    // authenticated history reconstruction before exposing the ReadTxn.
    Deferred,
}

impl std::ops::Deref for ReadTxn {
    type Target = Txn;
    fn deref(&self) -> &Txn {
        &self.0
    }
}

/// The directories of the Node gateway's state that the Core takes over. Anything else under the legacy root
/// (locks, browser profiles, scratch files) is left where it is.
const LEGACY_ROOTS: [&str; 3] = ["oauth", "registered-sites", "session-state"];

#[derive(Debug, PartialEq, Eq)]
pub struct AdoptReport {
    /// Files written into the store.
    pub copied: usize,
    /// Files already present with exactly the same bytes.
    pub identical: usize,
    /// Top-level names of the legacy root that are not Core state and were not read.
    pub ignored: Vec<String>,
    /// The verified backup of the store as it was before, when anything was written.
    pub backup: Option<PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct MigrationReport {
    pub from_format: u32,
    pub to_format: u32,
    pub files_changed: usize,
    pub backup: PathBuf,
}

pub(crate) fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)
}

fn visit(root: &Path, relative: &Path, tree: &mut Tree) -> io::Result<()> {
    let path = root.join(relative);
    let metadata = fs::symlink_metadata(&path)?;
    let mode = metadata.permissions().mode() & 0o777;
    let bytes = if metadata.is_dir() {
        None
    } else if metadata.is_file() {
        Some(fs::read(&path)?)
    } else {
        return Err(invalid("state contains a non-regular entry"));
    };
    tree.insert(relative.to_owned(), Entry { mode, bytes });
    if metadata.is_dir() {
        for child in fs::read_dir(path)? {
            visit(root, &relative.join(child?.file_name()), tree)?;
        }
    }
    Ok(())
}

fn read_tree(root: &Path) -> io::Result<Tree> {
    let mut tree = Tree::new();
    visit(root, Path::new(""), &mut tree)?;
    if tree
        .get(Path::new(""))
        .is_none_or(|entry| entry.bytes.is_some())
    {
        return Err(invalid("state root must be a directory"));
    }
    Ok(tree)
}

fn write_file(path: &Path, mode: u32, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn write_tree(root: &Path, tree: &Tree) -> io::Result<()> {
    write_tree_over(root, tree, None)
}

/// Writes the tree into the new directory `root`. `unchanged` names the current state and the paths that differ from it:
/// every other file is already on disk, durable and never written again, so the new directory takes a second name for it
/// instead of a copy. A backup has no such source; its files are its own.
fn write_tree_over(
    root: &Path,
    tree: &Tree,
    unchanged: Option<(&Path, &BTreeSet<PathBuf>)>,
) -> io::Result<()> {
    for (path, entry) in tree {
        let target = root.join(path);
        if let Some(bytes) = &entry.bytes {
            if unchanged.is_some_and(|(current, changed)| {
                !changed.contains(path) && fs::hard_link(current.join(path), &target).is_ok()
            }) {
                continue;
            }
            write_file(&target, entry.mode, bytes)?;
        } else if !path.as_os_str().is_empty() {
            private_dir(&target)?;
        }
    }
    for (path, entry) in tree.iter().rev().filter(|(_, entry)| entry.bytes.is_none()) {
        let dir = File::open(root.join(path))?;
        dir.set_permissions(fs::Permissions::from_mode(entry.mode))?;
        dir.sync_all()?;
    }
    Ok(())
}

fn exchange(left: &Path, right: &Path) -> io::Result<()> {
    let left = CString::new(left.as_os_str().as_bytes())?;
    let right = CString::new(right.as_os_str().as_bytes())?;
    // SAFETY: Both path arguments are live, NUL-terminated strings.
    if unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            left.as_ptr(),
            libc::AT_FDCWD,
            right.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    } == 0
    {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BackupPoint {
    Created,
    Synced,
    Renamed,
}

const STAGE: &str = ".reach-stage-";
const BACKUP_STAGE: &str = ".reach-backup-";
/// A tree the disk could not say about whether it is the state. It is never removed by itself.
const KEPT: &str = ".reach-kept-";

/// What interrupted changes and backups left next to the state and in the directories of its backups.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Leftovers {
    pub removed: usize,
    /// They could not be removed, and are tried again next time.
    pub failed: usize,
    /// Trees that are kept because it is not known whether they count.
    pub kept: usize,
}

struct Stage(PathBuf);
impl Drop for Stage {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Whether a name is one this store gives: the prefix and a random identity.
fn own(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|rest| Uuid::parse_str(rest).is_ok_and(|id| id.to_string() == rest))
}

fn manifest(tree: &Tree) -> io::Result<serde_json::Value> {
    let mut entries = serde_json::Map::new();
    for (path, entry) in tree {
        let key = path
            .to_str()
            .ok_or_else(|| invalid("non-UTF-8 state path"))?;
        let hash = entry
            .bytes
            .as_ref()
            .map(|bytes| format!("{:x}", Sha256::digest(bytes)));
        entries.insert(key.to_owned(), serde_json::json!([entry.mode, hash]));
    }
    Ok(entries.into())
}

fn verified_backup(path: &Path) -> io::Result<Tree> {
    let entries = fs::read_dir(path)?.collect::<io::Result<Vec<_>>>()?;
    if entries.len() != 2 || !fs::symlink_metadata(path.join(MANIFEST))?.is_file() {
        return Err(invalid("invalid backup layout"));
    }
    let proof = fs::read(path.join(MANIFEST))?;
    let expected: serde_json::Value = serde_json::from_slice(&proof)?;
    let restored = read_tree(&path.join("data"))?;
    if manifest(&restored)? != expected {
        return Err(invalid("backup manifest mismatch"));
    }
    Ok(restored)
}

impl StateStore {
    pub fn open(root: impl AsRef<Path>) -> io::Result<Self> {
        Self::open_directory(root.as_ref(), true)
    }

    /// Maintenance and recovery must never manufacture a new authority at
    /// a missing canonical state path. Recheck after admission; a vanished
    /// root is an error, not permission to provision.
    pub fn open_existing(root: impl AsRef<Path>) -> io::Result<Self> {
        Self::open_directory(root.as_ref(), false)
    }

    fn open_directory(root: &Path, create: bool) -> io::Result<Self> {
        let name = root
            .file_name()
            .ok_or_else(|| invalid("state root needs a name"))?;
        let parent = root
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()?;
        let mut lock_name = name.to_os_string();
        lock_name.push(".reach-lock");
        let store = Self {
            root: parent.join(name),
            lock: parent.join(lock_name),
            _instance: None,
            known: Default::default(),
            #[cfg(test)]
            head_witness: None,
            #[cfg(all(test, feature = "sqlite-candidate"))]
            sqlite_candidate: false,
        };
        if !create && !fs::symlink_metadata(&store.root)?.is_dir() {
            return Err(invalid("state root must be a directory"));
        }
        let _lock = store.lock()?;
        if create {
            match private_dir(&store.root) {
                Ok(()) => File::open(parent)?.sync_all()?,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
                Err(error) => return Err(error),
            }
        }
        if !fs::symlink_metadata(&store.root)?.is_dir() {
            return Err(invalid("state root must be a directory"));
        }
        Ok(store)
    }

    fn lock(&self) -> io::Result<File> {
        self.lock_mode(libc::LOCK_EX)
    }

    fn lock_mode(&self, mode: libc::c_int) -> io::Result<File> {
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&self.lock)?;
        // An OFD byte-range lock on the existing lock inode serializes
        // admission, independently of the whole-file flock on Linux local
        // filesystems. Once a writer owns this gate, new readers cannot
        // acquire flock ahead of it. Existing readers keep their snapshots.
        // Both locks are descriptor-owned and released on process death.
        Self::admission_lock(&file, libc::F_WRLCK as _)?;
        loop {
            // SAFETY: The descriptor is open and owned by this File until the lock is dropped.
            if unsafe { libc::flock(file.as_raw_fd(), mode) } == 0 {
                break;
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
        // Release only admission, not the transaction's flock. If release
        // fails, dropping the descriptor releases both locks and fails closed.
        Self::admission_lock(&file, libc::F_UNLCK as _)?;
        Ok(file)
    }

    fn admission_lock(file: &File, kind: libc::c_short) -> io::Result<()> {
        // SAFETY: flock contains only integer fields. OFD locks require pid 0.
        let mut range: libc::flock = unsafe { std::mem::zeroed() };
        range.l_type = kind;
        range.l_whence = libc::SEEK_SET as _;
        range.l_len = 1;
        loop {
            // SAFETY: Live descriptor and initialized byte-range descriptor.
            if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_SETLKW, &range) } == 0 {
                return Ok(());
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    pub fn begin(&self) -> io::Result<Txn> {
        self.begin_locked(libc::LOCK_EX, NativeJsonMode::Discard)
    }

    /// Concurrent readers see a complete committed snapshot. Writers and
    /// restoration remain exclusive, and cannot run while this view exists.
    ///
    /// ```compile_fail
    /// # fn cannot_mutate(store: &reach_state::StateStore) -> std::io::Result<()> {
    /// let mut snapshot = store.begin_read()?;
    /// snapshot.put("lease", "state.json", b"{}".to_vec())?;
    /// # Ok(()) }
    /// ```
    pub fn begin_read(&self) -> io::Result<ReadTxn> {
        self.begin_locked(libc::LOCK_SH, NativeJsonMode::Discard)
            .map(ReadTxn)
    }

    fn begin_native(&self) -> io::Result<Txn> {
        self.begin_locked(libc::LOCK_EX, NativeJsonMode::Retain)
    }

    fn begin_locked(&self, mode: libc::c_int, json_mode: NativeJsonMode) -> io::Result<Txn> {
        let waited = std::time::Instant::now();
        let lock = sizing_phase!("lock_wait", self.lock_mode(mode))?;
        let held = lock_stats::Held::taken(mode == libc::LOCK_EX, waited);
        let mut native_json = BTreeMap::new();
        let tree = match self.known_tree() {
            Some(tree) => tree,
            None => {
                // Looked at before it is read, under the lock: a file written meanwhile by whatever ignores the lock no
                // longer looks like this and is read again the next time.
                let seen = self.look_now();
                let tree = std::sync::Arc::new(sizing_phase!("read_tree", self.read_snapshot())?);
                sizing_phase!(
                    "validate_read",
                    validate_contents_mode(
                        &tree,
                        None,
                        (json_mode == NativeJsonMode::Retain).then_some(&mut native_json),
                        json_mode == NativeJsonMode::Deferred
                    )
                )?;
                // What was not validated as a whole is not remembered as validated.
                if json_mode != NativeJsonMode::Deferred {
                    self.remember(seen, &tree);
                }
                tree
            }
        };
        let txn = Txn {
            store: self.clone(),
            _held: held,
            _lock: lock,
            tree,
            changed: BTreeSet::new(),
            native_json: std::sync::Mutex::new(native_json),
        };
        #[cfg(test)]
        head_witness_candidate::check_open(&txn)?;
        // An unsupported continuity format is not legacy state. Production
        // must refuse it until the independently qualified provider is enabled.
        #[cfg(not(test))]
        if has_continuity_marker(&txn.tree) {
            return Err(invalid("continuity provider required"));
        }
        Ok(txn)
    }

    /// Whether this store's files may stand for what was read from them. The test-only stores keep their own rules.
    fn remembers(&self) -> bool {
        #[cfg(all(test, feature = "sqlite-candidate"))]
        let own_rules = self.sqlite_candidate;
        #[cfg(not(all(test, feature = "sqlite-candidate")))]
        let own_rules = false;
        #[cfg(test)]
        let own_rules = own_rules || self.head_witness.is_some();
        !own_rules
    }

    fn look_now(&self) -> Option<Seen> {
        self.remembers().then(|| look_at(&self.root).ok()).flatten()
    }

    /// The state as it was last read or committed, when the files are still the same ones. Called under the lock.
    fn known_tree(&self) -> Option<std::sync::Arc<Tree>> {
        let seen = self.look_now()?;
        self.known
            .lock()
            .ok()?
            .as_ref()
            .filter(|known| known.seen == seen)
            .map(|known| known.tree.clone())
    }

    fn remember(&self, seen: Option<Seen>, tree: &std::sync::Arc<Tree>) {
        // The state may be remembered only as what it is on disk: the same entries, each of the size that was read.
        let seen = seen.filter(|seen| {
            seen.len() == tree.len()
                && tree.iter().all(|(path, entry)| {
                    seen.get(path).is_some_and(|look| {
                        entry
                            .bytes
                            .as_ref()
                            .is_none_or(|bytes| look[3] == bytes.len() as i64)
                    })
                })
        });
        if let Ok(mut known) = self.known.lock() {
            *known = seen.map(|seen| Known {
                seen,
                tree: tree.clone(),
            });
        }
    }

    fn read_snapshot(&self) -> io::Result<Tree> {
        #[cfg(all(test, feature = "sqlite-candidate"))]
        if self.sqlite_candidate {
            return sqlite_candidate::read(&self.root);
        }
        read_tree(&self.root)
    }

    fn publish(
        &self,
        tree: &Tree,
        changed: Option<&BTreeSet<PathBuf>>,
        before_rename: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        sizing_phase!("validate_publish", validate_contents(tree, changed, None))?;
        #[cfg(all(test, feature = "sqlite-candidate"))]
        if self.sqlite_candidate {
            return sizing_phase!(
                "sqlite_delta",
                sqlite_candidate::publish(&self.root, tree, changed, before_rename)
            );
        }
        let parent = self.root.parent().expect("open resolves a parent");
        let dir = File::open(parent)?;
        let stage = Stage(parent.join(format!("{STAGE}{}", Uuid::new_v4())));
        private_dir(&stage.0)?;
        sizing_phase!(
            "write_tree",
            write_tree_over(
                &stage.0,
                tree,
                changed.map(|changed| (self.root.as_path(), changed))
            )
        )?;
        sizing_phase!("sync_before_exchange", dir.sync_all())?;
        before_rename()?;
        sizing_phase!("exchange", exchange(&stage.0, &self.root))?;
        if let Err(error) = sizing_phase!("sync_after_exchange", dir.sync_all()) {
            if exchange(&stage.0, &self.root)
                .and_then(|()| dir.sync_all())
                .is_err()
            {
                // The filesystem cannot confirm rollback. Preserve the staged tree for recovery, under a name that says so: what
                // is called a stage is taken away at the next start.
                let _ = fs::rename(&stage.0, parent.join(format!("{KEPT}{}", Uuid::new_v4())));
                std::mem::forget(stage);
                return Err(io::Error::other(
                    "state commit outcome unknown after directory sync and rollback failure",
                ));
            }
            return Err(error);
        }
        sizing_phase!("stage_cleanup", drop(stage));
        Ok(())
    }

    fn backup(&self, target: &Path, tree: &Tree) -> io::Result<()> {
        self.backup_staged(
            target,
            tree,
            &format!("{BACKUP_STAGE}{}", Uuid::new_v4()),
            |_| Ok(()),
        )
    }

    /// Counts what `clear_leftovers` would look at next to the state, without touching it.
    pub fn leftovers(&self) -> io::Result<Leftovers> {
        let parent = self.root.parent().expect("open resolves a parent");
        let mut found = Leftovers::default();
        for entry in fs::read_dir(parent)? {
            let name = entry?.file_name();
            let name = name.to_string_lossy();
            found.kept += usize::from(own(&name, KEPT));
            found.failed += usize::from(own(&name, STAGE) || own(&name, BACKUP_STAGE));
        }
        Ok(found)
    }

    /// Removes the trees that a change or a backup left when it was cut off. Whoever calls it has seen that the state is whole.
    /// Nobody writes while the lock is held, so a stage that lies there is either a change that never became the state or a state
    /// that was replaced, and a copy without its final name was never a backup. Anything else, by its name, its kind or its
    /// owner, is left alone.
    pub fn clear_leftovers(&self, backups: &[&Path]) -> io::Result<Leftovers> {
        let _lock = self.lock()?;
        validate_contents(&read_tree(&self.root)?, None, None)?;
        let parent = self.root.parent().expect("open resolves a parent");
        let mut found = Leftovers::default();
        for (directory, stages) in std::iter::once((parent, true))
            .chain(backups.iter().map(|directory| (*directory, false)))
        {
            let entries = match fs::read_dir(directory) {
                Ok(entries) => entries,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            for entry in entries {
                let entry = entry?;
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if stages && own(&name, KEPT) {
                    found.kept += 1;
                    continue;
                }
                if !(stages && own(&name, STAGE) || own(&name, BACKUP_STAGE)) {
                    continue;
                }
                let metadata = fs::symlink_metadata(entry.path())?;
                // SAFETY: geteuid has no preconditions.
                if !metadata.is_dir() || metadata.uid() != unsafe { libc::geteuid() } {
                    continue;
                }
                match fs::remove_dir_all(entry.path()) {
                    Ok(()) => found.removed += 1,
                    Err(_) => found.failed += 1,
                }
            }
        }
        Ok(found)
    }

    // A caller with a recovery protocol may supply a verifiable staging
    // identity. Ordinary backups retain the same random temporary names.
    fn backup_staged(
        &self,
        target: &Path,
        tree: &Tree,
        stage_name: &str,
        mut hook: impl FnMut(BackupPoint) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut components = Path::new(stage_name).components();
        if !matches!(components.next(), Some(Component::Normal(name)) if name == stage_name)
            || components.next().is_some()
        {
            return Err(invalid("invalid backup stage name"));
        }
        let name = target
            .file_name()
            .ok_or_else(|| invalid("backup needs a name"))?;
        let parent = target
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()?;
        if parent.starts_with(&self.root) {
            return Err(invalid("backup must be outside the state root"));
        }
        let target = parent.join(name);
        if target.exists() {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        let path = parent.join(stage_name);
        if path == target {
            return Err(invalid("backup stage aliases target"));
        }
        // Own cleanup only after exclusive creation succeeds. Never remove
        // a previously existing stage on create failure.
        private_dir(&path)?;
        let stage = Stage(path);
        hook(BackupPoint::Created)?;
        private_dir(&stage.0.join("data"))?;
        write_tree(&stage.0.join("data"), tree)?;
        write_file(
            &stage.0.join(MANIFEST),
            0o600,
            &serde_json::to_vec(&manifest(tree)?)?,
        )?;
        File::open(&stage.0)?.sync_all()?;
        hook(BackupPoint::Synced)?;
        let old = CString::new(stage.0.as_os_str().as_bytes())?;
        let new = CString::new(target.as_os_str().as_bytes())?;
        // SAFETY: Both paths are live, terminated C strings. NOREPLACE prevents clobbering a backup.
        if unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                old.as_ptr(),
                libc::AT_FDCWD,
                new.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        hook(BackupPoint::Renamed)?;
        File::open(parent)?.sync_all()?;
        verified_backup(&target)?;
        Ok(())
    }

    /// Upgrade the Work document atomically, preserving all other namespaces and
    /// keeping the exact pre-upgrade tree for offline restore_backup.
    pub fn upgrade_work_document(&self) -> io::Result<Option<PathBuf>> {
        let mut txn = self.begin()?;
        let Some(bytes) = txn.get("reach-lease", "works.json")? else {
            return Ok(None);
        };
        let mut doc: serde_json::Value = serde_json::from_slice(bytes)?;
        if !doc["works"].is_object() {
            return Err(invalid("invalid Work document"));
        }
        match doc.get("work_format") {
            Some(v) if v == 2 => return Ok(None),
            None => (),
            _ => return Err(invalid("unsupported Work document version")),
        }
        let backup = self
            .root
            .with_extension(format!("work-v1-{}", Uuid::new_v4()));
        self.backup(&backup, &txn.tree)?;
        doc["work_format"] = serde_json::json!(2);
        txn.put("reach-lease", "works.json", serde_json::to_vec(&doc)?)?;
        txn.commit()?;
        Ok(Some(backup))
    }

    pub fn snapshot_backup(&self, dir: impl AsRef<Path>) -> io::Result<()> {
        self.snapshot_backup_checked(dir, |_| Ok(()))
    }

    /// The caller's authentication check and backup publication observe
    /// exactly the same immutable, locked snapshot.
    pub fn snapshot_backup_checked(
        &self,
        dir: impl AsRef<Path>,
        check: impl FnOnce(&Txn) -> io::Result<()>,
    ) -> io::Result<()> {
        let txn = self.begin_read()?;
        check(&txn)?;
        self.backup(dir.as_ref(), &txn.tree)
    }

    /// Structural eligibility only. Core authenticates both snapshots under the restore lock.
    pub fn backup_fits(&self, dir: impl AsRef<Path>) -> io::Result<bool> {
        let restored = verified_backup(dir.as_ref())?;
        validate(&restored)?;
        let now = self.begin_read()?;
        Ok(native_intent::namespace_present(&now)
            || !restored.keys().any(|p| p.starts_with("native-intents")))
    }

    /// New installation only. Verify the entire backup before exposing a mutable
    /// candidate. The callback must authenticate and quarantine it before publication.
    pub fn recover_empty(
        &self,
        dir: &Path,
        prepare: impl FnOnce(&mut Txn) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut txn = self.begin()?;
        if txn.tree.len() != 1 {
            return Err(invalid("recovery requires empty metadata"));
        }
        let tree = verified_backup(dir)?;
        validate(&tree)?;
        if has_continuity_marker(&tree) {
            return Err(invalid("unsupported recovery protocol"));
        }
        txn.tree = std::sync::Arc::new(tree);
        prepare(&mut txn)?;
        self.publish(&txn.tree, None, || Ok(()))
    }

    pub fn restore_backup(&self, dir: impl AsRef<Path>) -> io::Result<()> {
        self.restore_backup_checked(dir, |_| Ok(()))
    }

    /// Verify the exact authenticated recovery material under the existing
    /// exclusive lock, without requiring unrelated damaged state to parse.
    pub fn restore_backup_checked(
        &self,
        dir: impl AsRef<Path>,
        check: impl FnOnce(&Txn) -> io::Result<()>,
    ) -> io::Result<()> {
        self.restore_backup_carrying(dir, check, |_, _| Ok(()))
    }

    /// Restores a backup without undoing what was ended after it was taken: `carry` is shown the state as it is and the
    /// backup's, and puts into the backup's whatever must not go back, before anything is published. The state as it is
    /// may be damaged; only what `carry` reads of it has to be readable.
    pub fn restore_backup_carrying(
        &self,
        dir: impl AsRef<Path>,
        check: impl FnOnce(&Txn) -> io::Result<()>,
        carry: impl FnOnce(&Txn, &mut Txn) -> io::Result<()>,
    ) -> io::Result<()> {
        self.restore_inner(dir, None, check, carry)
    }

    pub fn restore_preserving_native(
        &self,
        dir: impl AsRef<Path>,
        key: &native_intent::NativeIntentKey,
        check: impl FnOnce(&Txn) -> io::Result<()>,
        carry: impl FnOnce(&Txn, &mut Txn) -> io::Result<()>,
    ) -> io::Result<()> {
        self.restore_inner(dir, Some(key), check, carry)
    }

    fn restore_inner(
        &self,
        dir: impl AsRef<Path>,
        key: Option<&native_intent::NativeIntentKey>,
        check: impl FnOnce(&Txn) -> io::Result<()>,
        carry: impl FnOnce(&Txn, &mut Txn) -> io::Result<()>,
    ) -> io::Result<()> {
        let lock = self.lock()?;
        if !fs::symlink_metadata(dir.as_ref())?.is_dir() {
            return Err(invalid("backup root must be a directory"));
        }
        let backup = dir.as_ref().canonicalize()?;
        if backup.starts_with(&self.root) {
            return Err(invalid("backup must be outside the state root"));
        }
        let restored = verified_backup(&backup)?;
        let current = self.read_snapshot()?;
        #[cfg(test)]
        if self.head_witness.is_some() {
            return Err(invalid(
                "witness candidate requires its exact recovery protocol",
            ));
        }
        if has_continuity_marker(&current) || has_continuity_marker(&restored) {
            return Err(invalid(
                "witness candidate requires its exact recovery protocol",
            ));
        }
        // A valid backup can still predate an external native effect. Restoring
        // its ledger would erase dispatch markers or request tombstones and
        // allow an already dispatched intent to obtain a fresh permit.
        // Ordinary rollback is allowed only with identical intent history.
        // A missing or divergent ledger requires separate recovery; an old
        // backup alone cannot prove that no later effect occurred.
        let namespace = Path::new("native-intents");
        if key.is_none()
            && !current
                .iter()
                .filter(|(path, _)| path.starts_with(namespace))
                .eq(restored
                    .iter()
                    .filter(|(path, _)| path.starts_with(namespace)))
        {
            return Err(invalid("backup would change native intent history"));
        }
        validate(&restored)?;
        let view = |lock: File, tree: Tree| Txn {
            store: self.clone(),
            _held: lock_stats::Held::within(),
            _lock: lock,
            tree: std::sync::Arc::new(tree),
            changed: BTreeSet::new(),
            native_json: std::sync::Mutex::new(BTreeMap::new()),
        };
        let current = view(lock.try_clone()?, current);
        let mut snapshot = view(lock, restored);
        if let Some(key) = key {
            key.verify_if_present(&current)?;
            key.verify_if_present(&snapshot)?;
            if native_intent::namespace_present(&snapshot)
                && !native_intent::namespace_present(&current)
            {
                return Err(invalid("live native history missing"));
            }
            let tree = std::sync::Arc::make_mut(&mut snapshot.tree);
            tree.retain(|p, _| !p.starts_with(namespace));
            tree.extend(
                current
                    .tree
                    .iter()
                    .filter(|(p, _)| p.starts_with(namespace))
                    .map(|(p, e)| (p.clone(), e.clone())),
            );
            snapshot.native_json.get_mut().unwrap().clear();
        }
        check(&snapshot)?;
        carry(&current, &mut snapshot)?;
        if snapshot
            .changed
            .iter()
            .any(|path| path.starts_with(namespace))
        {
            return Err(invalid("restoring cannot change native intent history"));
        }
        self.publish(&snapshot.tree, None, || Ok(()))
    }

    /// Takes over the Node gateway's `oauth`, `registered-sites` and `session-state` directories from `source`
    /// without touching them. The Node writers must be stopped. Files already in the store must be byte-identical;
    /// a different live file is a conflict and nothing is written, so a Core's own state is never overwritten by an
    /// older copy. The store is backed up to `backup` first, validated as a whole before it is published and read
    /// back afterwards.
    pub fn adopt_legacy(
        &self,
        source: impl AsRef<Path>,
        backup: impl AsRef<Path>,
    ) -> io::Result<AdoptReport> {
        let source = source.as_ref();
        if !fs::symlink_metadata(source)?.is_dir() {
            return Err(invalid("legacy state root must be a directory"));
        }
        let source = source.canonicalize()?;
        if source.starts_with(&self.root) || self.root.starts_with(&source) {
            return Err(invalid("legacy state and the store must be separate trees"));
        }
        let mut found = Tree::new();
        for name in LEGACY_ROOTS {
            match fs::symlink_metadata(source.join(name)) {
                Ok(_) => visit(&source, Path::new(name), &mut found)?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
        }
        if !found.values().any(|entry| entry.bytes.is_some()) {
            return Err(invalid("no legacy state files found"));
        }
        let mut ignored = Vec::new();
        for entry in fs::read_dir(&source)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if !LEGACY_ROOTS.contains(&name.as_str()) {
                ignored.push(name);
            }
        }
        ignored.sort();
        let mut txn = self.begin()?;
        // Even a present empty or invalid Native namespace is a fence.
        // Direct CLI adoption must obey the same boundary as deploy scripts;
        // check while holding the same exclusive lock as publication.
        if native_intent::namespace_present(&txn) {
            return Err(invalid(
                "legacy adoption over native intent history is forbidden",
            ));
        }
        let before = txn.tree.clone();
        let (mut copied, mut identical) = (0, 0);
        for (path, entry) in &found {
            let Some(bytes) = &entry.bytes else { continue };
            match before.get(path) {
                Some(Entry {
                    bytes: Some(live), ..
                }) if live == bytes => identical += 1,
                Some(_) => return Err(invalid("live state differs from the legacy file")),
                None => {
                    let namespace = path
                        .parent()
                        .and_then(Path::to_str)
                        .ok_or_else(|| invalid("non-UTF-8 state path"))?;
                    let key = path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .ok_or_else(|| invalid("non-UTF-8 state path"))?;
                    txn.put(namespace, key, bytes.clone())?;
                    copied += 1;
                }
            }
        }
        if copied == 0 {
            return Ok(AdoptReport {
                copied,
                identical,
                ignored,
                backup: None,
            });
        }
        validate(&txn.tree)?;
        let backup = backup.as_ref().to_owned();
        self.backup(&backup, &before)?;
        txn.commit()?;
        let after = self.begin()?;
        for (path, entry) in &found {
            if let Some(bytes) = &entry.bytes {
                if after.tree.get(path).and_then(|live| live.bytes.as_ref()) != Some(bytes) {
                    return Err(invalid("adopted state does not read back"));
                }
            }
        }
        Ok(AdoptReport {
            copied,
            identical,
            ignored,
            backup: Some(backup),
        })
    }

    /// Version 1 is the shipped format. Adoption verifies a backup and retains
    /// the existing representation byte for byte. Unknown versions fail closed.
    pub fn migrate(&self, from_format: u32) -> io::Result<MigrationReport> {
        #[cfg(all(test, feature = "sqlite-candidate"))]
        if self.sqlite_candidate {
            return Err(invalid("candidate format migration is not implemented"));
        }
        if from_format != 1 {
            return Err(invalid("unsupported state format version"));
        }
        let backup = self
            .root
            .with_extension(format!("reach-backup-{}", Uuid::new_v4()));
        self.snapshot_backup(&backup)?;
        Ok(MigrationReport {
            from_format,
            to_format: 1,
            files_changed: 0,
            backup,
        })
    }
}

fn relative(namespace: &str, key: &str) -> io::Result<PathBuf> {
    if key.is_empty()
        || namespace
            .split('/')
            .chain(key.split('/'))
            .any(|part| part == "." || part == ".." || part.contains('\0'))
        || (!namespace.is_empty() && namespace.split('/').any(str::is_empty))
        || key.split('/').any(str::is_empty)
    {
        return Err(invalid("invalid state path"));
    }
    let path = Path::new(namespace).join(key);
    if !path
        .components()
        .all(|component| matches!(component, Component::Normal(_)))
    {
        return Err(invalid("invalid state path"));
    }
    Ok(path)
}

impl Txn {
    pub fn snapshot_bytes(&self) -> u64 {
        self.tree
            .values()
            .map(|entry| entry.bytes.as_ref().map_or(0, |b| b.len() as u64) + 8192)
            .sum()
    }

    pub fn get(&self, namespace: &str, key: &str) -> io::Result<Option<&[u8]>> {
        match self.tree.get(&relative(namespace, key)?) {
            Some(Entry {
                bytes: Some(bytes), ..
            }) => Ok(Some(bytes)),
            Some(_) => Err(invalid("state key is a directory")),
            None => Ok(None),
        }
    }

    // The caller still authenticates the original bytes before using the
    // parsed value. A second decode or non-native snapshot parses normally.
    fn decode_native_json(&self, namespace: &str, key: &str) -> io::Result<serde_json::Value> {
        let bytes = self
            .get(namespace, key)?
            .ok_or_else(|| invalid("native JSON file missing"))?;
        let path = relative(namespace, key)?;
        if let Some(value) = self
            .native_json
            .lock()
            .map_err(|_| invalid("native JSON snapshot unavailable"))?
            .remove(&path)
        {
            return Ok(value);
        }
        Ok(serde_json::from_slice(bytes)?)
    }

    fn invalidate_native_json(&mut self, path: &Path) -> io::Result<()> {
        self.native_json
            .get_mut()
            .map_err(|_| invalid("native JSON snapshot unavailable"))?
            .remove(path);
        Ok(())
    }

    /// The keys of the files under `namespace`, nested ones written with `/`, in order.
    pub fn keys(&self, namespace: &str) -> io::Result<Vec<String>> {
        let root = relative(namespace, "-")?
            .parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| invalid("invalid state path"))?;
        Ok(self
            .tree
            .iter()
            .filter(|(path, entry)| entry.bytes.is_some() && path.starts_with(&root))
            .filter_map(|(path, _)| path.strip_prefix(&root).ok())
            .map(|key| key.to_string_lossy().into_owned())
            .collect())
    }

    /// Whether the file is there and has the form its place calls for.
    pub fn is_sound(&self, namespace: &str, key: &str) -> bool {
        relative(namespace, key).is_ok_and(|path| {
            matches!(self.get(namespace, key), Ok(Some(bytes)) if legacy::validate_file(&path, bytes).is_ok())
        })
    }

    /// Makes a namespace what it is in `other`. A file that is damaged there stays as it is here.
    pub fn copy_namespace(&mut self, other: &Txn, namespace: &str) -> io::Result<()> {
        let there = other.keys(namespace)?;
        for key in self.keys(namespace)? {
            if !there.contains(&key) {
                self.delete(namespace, &key)?;
            }
        }
        for key in other.keys(namespace)? {
            if other.is_sound(namespace, &key) {
                let bytes = other.get(namespace, &key)?.unwrap_or_default().to_vec();
                self.put(namespace, &key, bytes)?;
            }
        }
        Ok(())
    }

    pub fn put(&mut self, namespace: &str, key: &str, bytes: Vec<u8>) -> io::Result<()> {
        if let Some(restriction) = guard::set_by(namespace, key) {
            guard::mark(self, restriction)?;
        }
        let path = relative(namespace, key)?;
        if self
            .tree
            .get(&path)
            .is_some_and(|entry| entry.bytes.is_none())
            || path.ancestors().skip(1).any(|parent| {
                self.tree
                    .get(parent)
                    .is_some_and(|entry| entry.bytes.is_some())
            })
        {
            return Err(invalid("state file conflicts with directory"));
        }
        self.invalidate_native_json(&path)?;
        for parent in path.ancestors().skip(1) {
            if let std::collections::btree_map::Entry::Vacant(entry) =
                std::sync::Arc::make_mut(&mut self.tree).entry(parent.to_owned())
            {
                self.changed.insert(parent.to_owned());
                entry.insert(Entry {
                    mode: 0o700,
                    bytes: None,
                });
            }
        }
        self.changed.insert(path.clone());
        std::sync::Arc::make_mut(&mut self.tree).insert(
            path,
            Entry {
                mode: 0o600,
                bytes: Some(bytes),
            },
        );
        Ok(())
    }

    pub fn delete(&mut self, namespace: &str, key: &str) -> io::Result<()> {
        let path = relative(namespace, key)?;
        if self
            .tree
            .get(&path)
            .is_some_and(|entry| entry.bytes.is_none())
        {
            return Err(invalid("state key is a directory"));
        }
        self.invalidate_native_json(&path)?;
        if self.tree.contains_key(&path) {
            std::sync::Arc::make_mut(&mut self.tree).remove(&path);
            self.changed.insert(path);
        }
        Ok(())
    }

    pub fn commit(self) -> io::Result<()> {
        self.commit_with(|| Ok(()))
    }

    fn commit_with(self, before_rename: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        #[cfg(test)]
        if let Some(guard) = self.store.head_witness.clone() {
            return guard.commit(self, before_rename);
        }
        if has_continuity_marker(&self.tree) {
            return Err(invalid("witness candidate requires its guard"));
        }
        if !self.changed.is_empty() {
            self.store
                .publish(&self.tree, Some(&self.changed), before_rename)?;
            // The next transaction starts from what this one just wrote, still under this one's lock.
            self.store.remember(self.store.look_now(), &self.tree);
        }
        Ok(())
    }
}

fn validate(tree: &Tree) -> io::Result<()> {
    validate_contents(tree, None, None)
}

fn validate_contents(
    tree: &Tree,
    changed: Option<&BTreeSet<PathBuf>>,
    native_json: Option<&mut BTreeMap<PathBuf, serde_json::Value>>,
) -> io::Result<()> {
    validate_contents_mode(tree, changed, native_json, false)
}

fn validate_contents_mode(
    tree: &Tree,
    changed: Option<&BTreeSet<PathBuf>>,
    mut native_json: Option<&mut BTreeMap<PathBuf, serde_json::Value>>,
    defer_history: bool,
) -> io::Result<()> {
    for (path, entry) in tree {
        if let Some(bytes) = &entry.bytes {
            // File-local syntax/shape depends only on the path and exact bytes.
            // Reuse validation only inside this locked transaction, never across
            // transactions or for restored state. Cross-file and mode checks
            // below still run for every entry, including unchanged ciphertext.
            if changed.is_none_or(|paths| paths.contains(path))
                && !(defer_history && native_intent::is_history_json(path))
            {
                let parsed = legacy::validate_file(path, bytes)?;
                if let (Some(values), Some(value)) = (native_json.as_deref_mut(), parsed) {
                    if native_intent::is_history_json(path) {
                        values.insert(path.clone(), value);
                    }
                }
            }
            if legacy::private_file(path)
                && (entry.mode != 0o600
                    || path
                        .parent()
                        .and_then(|parent| tree.get(parent))
                        .is_some_and(|parent| parent.mode & 0o077 != 0))
            {
                return Err(invalid("legacy state file is not private"));
            }
            if path
                .file_name()
                .is_some_and(|name| name == "oauth-grants.enc")
            {
                if let Some(key_entry) = tree.get(&path.with_file_name("oauth-grants.key")) {
                    let key = key_entry
                        .bytes
                        .as_deref()
                        .and_then(|key| key.try_into().ok())
                        .ok_or_else(|| invalid("invalid OAuth grant key"))?;
                    legacy::open_envelope(key, legacy::OAUTH_AAD, bytes)?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        process::{Command, Stdio},
        sync::Barrier,
        thread,
        time::{Duration, Instant},
    };

    struct Directory(PathBuf);

    impl Directory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("reach-state-test-{}", Uuid::new_v4()));
            private_dir(&path).unwrap();
            Self(path)
        }

        fn store(&self) -> StateStore {
            StateStore::open(self.0.join("state")).unwrap()
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn put(store: &StateStore, value: &[u8]) {
        let mut txn = store.begin().unwrap();
        txn.put("", "one.json", value.to_vec()).unwrap();
        txn.put("", "two.json", value.to_vec()).unwrap();
        txn.commit().unwrap();
    }

    fn inode(path: &Path) -> u64 {
        fs::metadata(path).unwrap().ino()
    }

    #[test]
    fn a_commit_writes_what_changed_and_keeps_the_other_files() {
        let dir = Directory::new();
        let store = dir.store();
        put(&store, b"{\"n\":1}");
        let (one, two) = (store.root.join("one.json"), store.root.join("two.json"));
        let before = (inode(&one), inode(&two));
        let mut txn = store.begin().unwrap();
        txn.put("", "one.json", b"{\"n\":2}".to_vec()).unwrap();
        txn.commit().unwrap();
        assert_ne!(inode(&one), before.0);
        assert_eq!(
            inode(&two),
            before.1,
            "an unchanged file is not written again"
        );
        assert_eq!(
            fs::metadata(&two).unwrap().nlink(),
            1,
            "its old name is gone"
        );
        // A fresh handle reads the same state from the disk as the one that knows it.
        let fresh = StateStore::open(&store.root).unwrap();
        for handle in [&store, &fresh] {
            let txn = handle.begin_read().unwrap();
            assert_eq!(txn.get("", "one.json").unwrap(), Some(&b"{\"n\":2}"[..]));
            assert_eq!(txn.get("", "two.json").unwrap(), Some(&b"{\"n\":1}"[..]));
        }
        // A backup is a copy: what happens to the live files never reaches it.
        let backup = dir.0.join("backup");
        store.snapshot_backup(&backup).unwrap();
        assert_ne!(inode(&backup.join("data/two.json")), inode(&two));
    }

    #[test]
    fn a_known_state_is_only_used_while_its_files_are_the_same() {
        let dir = Directory::new();
        let store = dir.store();
        put(&store, b"{\"n\":1}");
        let one = store.root.join("one.json");
        assert!(store.known_tree().is_some());
        // Another handle's commit.
        let other = StateStore::open(&store.root).unwrap();
        put(&other, b"{\"n\":2}");
        assert!(store.known_tree().is_none());
        assert_eq!(
            store.begin_read().unwrap().get("", "one.json").unwrap(),
            Some(&b"{\"n\":2}"[..])
        );
        assert!(store.known_tree().is_some());
        // A write that goes around the store, of the same length, and one that breaks the file.
        thread::sleep(Duration::from_millis(20));
        fs::write(&one, b"{\"n\":3}").unwrap();
        assert_eq!(
            store.begin_read().unwrap().get("", "one.json").unwrap(),
            Some(&b"{\"n\":3}"[..])
        );
        thread::sleep(Duration::from_millis(20));
        fs::write(&one, b"{\"n\":}}").unwrap();
        assert!(store.begin_read().is_err());
        assert!(store.begin().is_err());
        // A transaction that is dropped changes nothing that is known.
        fs::write(&one, b"{\"n\":4}").unwrap();
        let mut txn = store.begin().unwrap();
        txn.put("", "one.json", b"{\"n\":5}".to_vec()).unwrap();
        drop(txn);
        assert_eq!(
            store.begin_read().unwrap().get("", "one.json").unwrap(),
            Some(&b"{\"n\":4}"[..])
        );
    }

    #[test]
    fn work_upgrade_is_idempotent_and_rolls_back_exactly() {
        let dir = Directory::new();
        let store = dir.store();
        let before = br#"{"works":{}}"#;
        let mut txn = store.begin().unwrap();
        txn.put("reach-lease", "works.json", before.to_vec())
            .unwrap();
        txn.commit().unwrap();
        let backup = store.upgrade_work_document().unwrap().unwrap();
        assert!(store.upgrade_work_document().unwrap().is_none());
        store.restore_backup(backup).unwrap();
        assert_eq!(
            store
                .begin()
                .unwrap()
                .get("reach-lease", "works.json")
                .unwrap(),
            Some(before.as_slice())
        );
    }

    #[test]
    fn instance_admission_lasts_through_store_clones_and_transactions() {
        let dir = Directory::new();
        let instance = StateInstance::acquire(&dir.0).unwrap();
        let store = instance.open_metadata(true).unwrap();
        put(&store, b"1");
        let clone = store.clone();
        let txn = clone.begin_read().unwrap();
        drop(store);
        drop(clone);
        assert!(StateInstance::acquire(&dir.0).is_err());
        assert_eq!(txn.get("", "one.json").unwrap(), Some(b"1".as_slice()));
        drop(txn);
        let reopened = StateInstance::acquire(&dir.0)
            .unwrap()
            .open_metadata(false)
            .unwrap();
        assert_eq!(
            reopened.begin_read().unwrap().get("", "one.json").unwrap(),
            Some(b"1".as_slice())
        );
    }

    #[test]
    fn instance_release_is_not_delayed_by_an_inherited_open_description() {
        let dir = Directory::new();
        let instance = StateInstance::acquire(&dir.0).unwrap();
        // dup has the same open-file description as a descriptor transiently
        // inherited by a concurrent fork/exec. CLOEXEC alone is not enough:
        // another thread may release and reacquire before that exec happens.
        let inherited = instance._lock.try_clone().unwrap();
        let store = instance.open_metadata(true).unwrap();
        let txn = store.begin_read().unwrap();
        drop(store);
        assert!(StateInstance::acquire(&dir.0).is_err());
        drop(txn);
        let successor = StateInstance::acquire(&dir.0).unwrap();
        drop(inherited);
        assert!(StateInstance::acquire(&dir.0).is_err());
        drop(successor);
        assert!(StateInstance::acquire(&dir.0).is_ok());
    }

    #[test]
    fn backup_stage_collision_does_not_remove_existing_material() {
        let dir = Directory::new();
        let store = dir.store();
        put(&store, b"1");
        let tree = store.read_snapshot().unwrap();
        let target = dir.0.join("backup");
        let stage = dir.0.join("known-stage");
        private_dir(&stage).unwrap();
        write_file(&stage.join("marker"), 0o600, b"retained").unwrap();
        assert!(store
            .backup_staged(&target, &tree, "known-stage", |_| Ok(()))
            .is_err());
        assert_eq!(fs::read(stage.join("marker")).unwrap(), b"retained");
        assert!(!target.exists());
        for name in ["../escape", ".", "backup", "/absolute", "nested/name"] {
            assert!(store
                .backup_staged(&target, &tree, name, |_| Ok(()))
                .is_err());
            assert!(!target.exists());
        }
        store
            .backup_staged(&target, &tree, "new-stage", |_| Ok(()))
            .unwrap();
        assert!(verified_backup(&target).unwrap() == tree);
    }

    #[test]
    fn existing_open_does_not_create_missing_state_or_follow_other_formats() {
        let dir = Directory::new();
        let root = dir.0.join("state");
        assert_eq!(
            StateStore::open_existing(&root).err().unwrap().kind(),
            io::ErrorKind::NotFound
        );
        assert!(!root.exists());
        assert!(!dir.0.join("state.reach-lock").exists());
        fs::write(&root, b"not a directory").unwrap();
        assert!(StateStore::open_existing(&root).is_err());
        assert_eq!(fs::read(&root).unwrap(), b"not a directory");
        fs::remove_file(&root).unwrap();
        let store = dir.store();
        put(&store, b"1");
        let alias = dir.0.join("alias");
        std::os::unix::fs::symlink(&root, &alias).unwrap();
        assert!(StateStore::open_existing(&alias).is_err());
        let held = store.lock().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let path = root.clone();
        let reader =
            thread::spawn(move || tx.send(StateStore::open_existing(path).is_err()).unwrap());
        assert!(rx.recv_timeout(Duration::from_millis(80)).is_err());
        let retired = dir.0.join("retired");
        fs::rename(&root, &retired).unwrap();
        drop(held);
        assert!(rx.recv_timeout(Duration::from_secs(5)).unwrap());
        reader.join().unwrap();
        assert!(!root.exists());
        assert_eq!(fs::read(retired.join("one.json")).unwrap(), b"1");
        fs::rename(&retired, &root).unwrap();
        assert_eq!(
            StateStore::open_existing(&root)
                .unwrap()
                .begin_read()
                .unwrap()
                .get("", "one.json")
                .unwrap(),
            Some(b"1".as_slice())
        );
    }

    #[test]
    fn checked_backup_and_restore_bind_validation_to_the_published_snapshot() {
        let dir = Directory::new();
        let store = dir.store();
        put(&store, b"1");
        let backup = dir.0.join("backup");
        let rejected = dir.0.join("rejected");
        assert!(store
            .snapshot_backup_checked(&rejected, |_| Err(invalid("fixture rejection")))
            .is_err());
        assert!(!rejected.exists());
        let writer = store.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let mut task = None;
        store
            .snapshot_backup_checked(&backup, |snapshot| {
                assert_eq!(snapshot.get("", "one.json")?, Some(b"1".as_slice()));
                task = Some(thread::spawn(move || {
                    put(&writer, b"2");
                    tx.send(()).unwrap();
                }));
                assert!(rx.recv_timeout(Duration::from_millis(80)).is_err());
                Ok(())
            })
            .unwrap();
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        task.unwrap().join().unwrap();
        assert_eq!(fs::read(backup.join("data/one.json")).unwrap(), b"1");
        assert_eq!(fs::read(store.root.join("one.json")).unwrap(), b"2");
        assert!(store
            .restore_backup_checked(&backup, |snapshot| {
                assert_eq!(snapshot.get("", "one.json")?, Some(b"1".as_slice()));
                Err(invalid("fixture rejection"))
            })
            .is_err());
        assert_eq!(fs::read(store.root.join("one.json")).unwrap(), b"2");
        store
            .restore_backup_checked(&backup, |snapshot| {
                assert_eq!(snapshot.get("", "one.json")?, Some(b"1".as_slice()));
                Ok(())
            })
            .unwrap();
        assert_eq!(fs::read(store.root.join("one.json")).unwrap(), b"1");
    }

    #[test]
    fn backup_verifies_and_rolls_back_and_rejects_tampering() {
        let dir = Directory::new();
        let store = dir.store();
        put(&store, b"1");
        let backup = dir.0.join("backup");
        store.snapshot_backup(&backup).unwrap();
        let report = store.migrate(1).unwrap();
        assert_eq!(report.files_changed, 0);
        assert_eq!(report.to_format, 1);
        assert!(store.migrate(0).is_err());
        let mut txn = store.begin().unwrap();
        txn.delete("", "one.json").unwrap();
        txn.put("", "three.json", b"3".to_vec()).unwrap();
        txn.commit().unwrap();
        store.restore_backup(&backup).unwrap();
        assert_eq!(fs::read(store.root.join("one.json")).unwrap(), b"1");
        assert!(!store.root.join("three.json").exists());
        fs::write(backup.join("data/one.json"), b"2").unwrap();
        assert!(store.restore_backup(&backup).is_err());
        assert_eq!(fs::read(store.root.join("one.json")).unwrap(), b"1");
        fs::write(store.root.join("one.json"), b"{").unwrap();
        assert!(store.begin().is_err());
        let reopened = StateStore::open(&store.root).unwrap();
        assert!(reopened.begin().is_err());
        assert_eq!(fs::read(store.root.join("one.json")).unwrap(), b"{");
        reopened.restore_backup(report.backup).unwrap();
        assert_eq!(fs::read(store.root.join("one.json")).unwrap(), b"1");
    }

    #[test]
    fn backup_cannot_erase_or_rewind_native_dispatch_history() {
        use native_intent::{Admission, NativeIntent, Settlement};

        let dir = Directory::new();
        let store = dir.store();
        put(&store, b"1");
        let empty = dir.0.join("before-native");
        store.snapshot_backup(&empty).unwrap();
        let intent = NativeIntent::new(
            Uuid::new_v4(),
            &"a".repeat(64),
            &"b".repeat(64),
            &"c".repeat(64),
        )
        .unwrap();
        let permit =
            match native_intent::reserve_checked(&store, &intent, "lease", |_| Ok(())).unwrap() {
                Admission::Reserved(permit) => permit,
                other => panic!("expected reservation, got {other:?}"),
            };
        let reserved = dir.0.join("reserved");
        store.snapshot_backup(&reserved).unwrap();
        let started = native_intent::begin_dispatch_checked(&store, permit, "lease", |_| Ok(()));
        assert!(started.unwrap());
        let dispatched = dir.0.join("dispatched");
        store.snapshot_backup(&dispatched).unwrap();

        for backup in [&empty, &reserved] {
            assert!(store.restore_backup(backup).is_err());
            assert_eq!(
                native_intent::reserve_checked(&store, &intent, "lease", |_| Ok(())).unwrap(),
                Admission::Pending
            );
        }
        // Ordinary rollback of unrelated state is still possible if the
        // complete native history is identical.
        put(&store, b"2");
        store.restore_backup(&dispatched).unwrap();
        assert_eq!(fs::read(store.root.join("one.json")).unwrap(), b"1");
        assert_eq!(
            native_intent::confirm_checked(&store, &intent, &"d".repeat(64), |_| Ok(())).unwrap(),
            Settlement::Verified
        );
        assert!(store.restore_backup(&dispatched).is_err());
        assert_eq!(
            native_intent::reserve_checked(&store, &intent, "lease", |_| Ok(())).unwrap(),
            Admission::Verified
        );
        // A fresh store cannot establish the absence of newer native effects
        // solely from an older backup containing a ledger.
        let fresh = StateStore::open(dir.0.join("fresh")).unwrap();
        assert!(fresh.restore_backup(&dispatched).is_err());
    }

    #[test]
    fn failed_commit_preserves_both_files() {
        let dir = Directory::new();
        let store = dir.store();
        put(&store, b"1");
        let mut txn = store.begin().unwrap();
        txn.put("", "one.json", b"2".to_vec()).unwrap();
        txn.delete("", "two.json").unwrap();
        assert!(txn
            .commit_with(|| Err(io::Error::other("injected before rename")))
            .is_err());
        assert_eq!(fs::read(store.root.join("one.json")).unwrap(), b"1");
        assert_eq!(fs::read(store.root.join("two.json")).unwrap(), b"1");
    }

    #[test]
    fn incremental_publication_rejects_changed_content_and_cross_file_key_mismatch() {
        let dir = Directory::new();
        let store = dir.store();
        let mut txn = store.begin().unwrap();
        txn.put("native-intents", "archive-00.json", b"{}".to_vec())
            .unwrap();
        txn.put("oauth", "oauth-grants.key", vec![42; 32]).unwrap();
        txn.put("oauth", "oauth-grants.enc", GRANTS.to_vec())
            .unwrap();
        txn.commit().unwrap();

        let mut txn = store.begin().unwrap();
        txn.put("native-intents", "archive-00.json", b"{".to_vec())
            .unwrap();
        assert!(txn.commit().is_err());

        let mut txn = store.begin().unwrap();
        txn.put("oauth", "oauth-grants.key", vec![43; 32]).unwrap();
        assert!(
            txn.commit().is_err(),
            "unchanged grant ciphertext must authenticate with the new key"
        );

        let mut txn = store.begin().unwrap();
        assert_eq!(
            txn.get("native-intents", "archive-00.json").unwrap(),
            Some(b"{}".as_slice())
        );
        assert_eq!(
            txn.get("oauth", "oauth-grants.key").unwrap(),
            Some([42; 32].as_slice())
        );
        txn.put("lease", "state.json", b"1".to_vec()).unwrap();
        txn.commit().unwrap();

        // The next transaction must still validate all current disk bytes.
        fs::write(store.root.join("native-intents/archive-00.json"), b"{").unwrap();
        assert!(store.begin().is_err());
    }

    #[test]
    fn keys_lists_the_files_of_one_namespace_in_order() {
        let dir = Directory::new();
        let store = dir.store();
        let mut txn = store.begin().unwrap();
        for (namespace, key) in [
            ("a", "z.json"),
            ("a", "m/n.json"),
            ("a", "b.json"),
            ("ab", "other.json"),
            ("b", "x.json"),
            ("", "root.json"),
        ] {
            txn.put(namespace, key, b"1".to_vec()).unwrap();
        }
        // A pending change is visible, and a deleted file is not listed.
        txn.delete("a", "b.json").unwrap();
        assert_eq!(txn.keys("a").unwrap(), ["m/n.json", "z.json"]);
        assert_eq!(txn.keys("ab").unwrap(), ["other.json"]);
        assert_eq!(txn.keys("b").unwrap(), ["x.json"]);
        assert!(txn.keys("missing").unwrap().is_empty());
        assert!(txn.keys("..").is_err());
        assert!(txn.keys("a//b").is_err());
        txn.commit().unwrap();
        // After the commit the same listing comes from disk.
        let txn = store.begin().unwrap();
        assert_eq!(txn.keys("a").unwrap(), ["m/n.json", "z.json"]);
        assert_eq!(txn.keys("").unwrap().len(), 5);
    }

    #[test]
    fn crash_child() {
        let Some(root) = std::env::var_os("REACH_TEST_CRASH_ROOT") else {
            return;
        };
        let store = StateStore::open(PathBuf::from(root)).unwrap();
        let mut txn = store.begin().unwrap();
        txn.put("", "one.json", b"9".to_vec()).unwrap();
        txn.delete("", "two.json").unwrap();
        txn.commit_with(|| {
            File::create(store.root.with_extension("ready"))?.sync_all()?;
            loop {
                thread::park();
            }
        })
        .unwrap();
    }

    #[test]
    fn killed_between_synced_write_and_rename() {
        let dir = Directory::new();
        let store = dir.store();
        put(&store, b"1");
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::crash_child"])
            .env("REACH_TEST_CRASH_ROOT", &store.root)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while !store.root.with_extension("ready").exists()
            && start.elapsed() < Duration::from_secs(5)
        {
            thread::sleep(Duration::from_millis(5));
        }
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
        assert!(
            store.root.with_extension("ready").exists(),
            "child never reached injected fault point"
        );
        let txn = dir.store().begin().unwrap();
        assert_eq!(txn.get("", "one.json").unwrap(), Some(b"1".as_slice()));
        assert_eq!(txn.get("", "two.json").unwrap(), Some(b"1".as_slice()));
    }

    #[test]
    fn parsed_native_snapshot_is_transaction_local_and_invalidated_by_mutation() {
        let dir = Directory::new();
        let store = dir.store();
        let mut txn = store.begin().unwrap();
        txn.put("native-intents", "ledger.json", b"1".to_vec())
            .unwrap();
        txn.put("native-intents", "archive-00.json", b"2".to_vec())
            .unwrap();
        txn.put("lease", "state.json", b"3".to_vec()).unwrap();
        txn.commit().unwrap();
        // A state that is known is not validated again, so nothing of it was parsed; it is read all the same.
        let txn = store.begin_native().unwrap();
        assert!(txn.native_json.lock().unwrap().is_empty());
        assert_eq!(
            txn.decode_native_json("native-intents", "ledger.json")
                .unwrap(),
            serde_json::json!(1)
        );
        drop(txn);
        let store = StateStore::open(&store.root).unwrap();
        let mut txn = store.begin_native().unwrap();
        assert_eq!(txn.native_json.lock().unwrap().len(), 2);
        assert_eq!(
            txn.decode_native_json("native-intents", "ledger.json")
                .unwrap(),
            serde_json::json!(1)
        );
        assert_eq!(txn.native_json.lock().unwrap().len(), 1);
        txn.put("native-intents", "archive-00.json", b"4".to_vec())
            .unwrap();
        assert!(txn.native_json.lock().unwrap().is_empty());
        assert_eq!(
            txn.decode_native_json("native-intents", "archive-00.json")
                .unwrap(),
            serde_json::json!(4)
        );
        txn.put("native-intents", "ledger.json", b"{".to_vec())
            .unwrap();
        assert!(txn
            .decode_native_json("native-intents", "ledger.json")
            .is_err());
        assert!(txn.commit().is_err());
        let mut txn = store.begin_native().unwrap();
        txn.delete("native-intents", "archive-00.json").unwrap();
        assert!(txn
            .decode_native_json("native-intents", "archive-00.json")
            .is_err());
        drop(txn);
        let txn = store.begin_read().unwrap();
        assert_eq!(
            txn.decode_native_json("native-intents", "archive-00.json")
                .unwrap(),
            serde_json::json!(2)
        );
        assert_eq!(
            txn.decode_native_json("native-intents", "archive-00.json")
                .unwrap(),
            serde_json::json!(2)
        );
        drop(txn);
        fs::write(store.root.join("native-intents/archive-00.json"), b"{").unwrap();
        assert!(store.begin_read().is_err());
    }

    #[test]
    fn shared_snapshots_coexist_and_exclude_atomic_writer() {
        use std::sync::mpsc;
        let dir = Directory::new();
        let store = dir.store();
        let separate_reader = dir.store();
        let separate_writer = dir.store();
        put(&store, b"1");
        let first = store.begin_read().unwrap();
        thread::scope(|scope| {
            let (reader_ready, reader_wait) = mpsc::channel();
            let (release, reader_release) = mpsc::channel();
            scope.spawn(move || {
                let second = separate_reader.begin_read().unwrap();
                reader_ready.send(()).unwrap();
                reader_release.recv_timeout(Duration::from_secs(5)).unwrap();
                assert_eq!(second.get("", "one.json").unwrap(), Some(b"1".as_slice()));
                assert_eq!(second.get("", "two.json").unwrap(), Some(b"1".as_slice()));
            });
            if reader_wait.recv_timeout(Duration::from_secs(5)).is_err() {
                drop(first);
                let _ = release.send(());
                panic!("shared readers could not coexist");
            }
            let writer_probe = OpenOptions::new()
                .write(true)
                .open(&separate_writer.lock)
                .unwrap();
            // A separate open file description cannot acquire exclusive lock.
            assert_eq!(
                unsafe { libc::flock(writer_probe.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                -1
            );
            assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
            let (written, wait_written) = mpsc::channel();
            scope.spawn(move || {
                put(&separate_writer, b"2");
                written.send(()).unwrap();
            });
            assert_eq!(first.get("", "one.json").unwrap(), Some(b"1".as_slice()));
            drop(first);
            // The second reader still excludes writes.
            assert_eq!(
                unsafe { libc::flock(writer_probe.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                -1
            );
            assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
            release.send(()).unwrap();
            wait_written.recv_timeout(Duration::from_secs(5)).unwrap();
        });
        let after = store.begin_read().unwrap();
        assert_eq!(after.get("", "one.json").unwrap(), Some(b"2".as_slice()));
        assert_eq!(after.get("", "two.json").unwrap(), Some(b"2".as_slice()));
    }

    #[test]
    fn queued_writer_prevents_new_reader_bypass() {
        let dir = Directory::new();
        let store = dir.store();
        put(&store, b"1");
        let first = store.begin_read().unwrap();
        let probe = OpenOptions::new().write(true).open(&store.lock).unwrap();
        let writer_store = store.clone();
        thread::scope(|scope| {
            let writer = scope.spawn(move || put(&writer_store, b"2"));
            // The admission gate must be owned by the queued writer before
            // later readers arrive, while the original reader still holds flock.
            let until = Instant::now() + Duration::from_secs(3);
            let gated = loop {
                let mut range: libc::flock = unsafe { std::mem::zeroed() };
                range.l_type = libc::F_WRLCK as _;
                range.l_whence = libc::SEEK_SET as _;
                range.l_len = 1;
                // SAFETY: live fd and initialized OFD range.
                if unsafe { libc::fcntl(probe.as_raw_fd(), libc::F_OFD_SETLK, &range) } != 0 {
                    let error = io::Error::last_os_error();
                    assert!(matches!(
                        error.raw_os_error(),
                        Some(libc::EACCES | libc::EAGAIN)
                    ));
                    break true;
                }
                range.l_type = libc::F_UNLCK as _;
                assert_eq!(
                    unsafe { libc::fcntl(probe.as_raw_fd(), libc::F_OFD_SETLK, &range) },
                    0
                );
                if Instant::now() >= until {
                    break false;
                }
                thread::sleep(Duration::from_millis(5));
            };
            if !gated {
                drop(first);
                writer.join().unwrap();
                panic!("queued writer did not hold the admission gate");
            }
            let reader_store = store.clone();
            let late = scope.spawn(move || {
                let view = reader_store.begin_read().unwrap();
                assert_eq!(view.get("", "one.json").unwrap(), Some(b"2".as_slice()));
                assert_eq!(view.get("", "two.json").unwrap(), Some(b"2".as_slice()));
            });
            assert_eq!(first.get("", "one.json").unwrap(), Some(b"1".as_slice()));
            drop(first);
            writer.join().unwrap();
            late.join().unwrap();
        });
    }

    #[test]
    fn queued_writer_child() {
        let Some(root) = std::env::var_os("REACH_TEST_QUEUED_WRITER_ROOT") else {
            return;
        };
        let store = StateStore::open(PathBuf::from(root)).unwrap();
        put(&store, b"9");
    }

    #[test]
    fn killed_queued_writer_releases_admission_without_publishing() {
        let dir = Directory::new();
        let store = dir.store();
        put(&store, b"1");
        let first = store.begin_read().unwrap();
        let probe = OpenOptions::new().write(true).open(&store.lock).unwrap();
        let gate_locked = || {
            // SAFETY: the range contains only integer fields and the fd is live.
            let mut range: libc::flock = unsafe { std::mem::zeroed() };
            range.l_type = libc::F_WRLCK as _;
            range.l_whence = libc::SEEK_SET as _;
            range.l_len = 1;
            assert_eq!(
                unsafe { libc::fcntl(probe.as_raw_fd(), libc::F_OFD_GETLK, &mut range) },
                0
            );
            range.l_type != libc::F_UNLCK as libc::c_short
        };
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::queued_writer_child"])
            .env("REACH_TEST_QUEUED_WRITER_ROOT", &store.root)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while !gate_locked() && start.elapsed() < Duration::from_secs(5) {
            thread::sleep(Duration::from_millis(5));
        }
        let was_queued = gate_locked();
        // Always reap the child before asserting, including a failed setup.
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
        assert!(
            was_queued,
            "child never acquired OFD admission while waiting for flock"
        );
        assert!(!gate_locked(), "process death left admission locked");
        let second = store.begin_read().unwrap();
        assert_eq!(second.get("", "one.json").unwrap(), Some(b"1".as_slice()));
        assert_eq!(second.get("", "two.json").unwrap(), Some(b"1".as_slice()));
        drop(second);
        drop(first);
        put(&store, b"2");
        let after = store.begin_read().unwrap();
        assert_eq!(after.get("", "one.json").unwrap(), Some(b"2".as_slice()));
        assert_eq!(after.get("", "two.json").unwrap(), Some(b"2".as_slice()));
    }

    #[test]
    fn concurrent_transactions_on_independently_opened_stores() {
        let dir = Directory::new();
        let store = dir.store();
        put(&store, b"0");
        let barrier = Barrier::new(4);
        thread::scope(|scope| {
            for _ in 0..4 {
                let store = dir.store();
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    for _ in 0..12 {
                        let mut txn = store.begin().unwrap();
                        let previous: u32 =
                            serde_json::from_slice(txn.get("", "one.json").unwrap().unwrap())
                                .unwrap();
                        assert_eq!(
                            txn.get("", "one.json").unwrap(),
                            txn.get("", "two.json").unwrap()
                        );
                        let next = (previous + 1).to_string().into_bytes();
                        txn.put("", "one.json", next.clone()).unwrap();
                        txn.put("", "two.json", next).unwrap();
                        txn.commit().unwrap();
                    }
                });
            }
        });
        assert_eq!(fs::read(store.root.join("one.json")).unwrap(), b"48");
    }

    #[test]
    fn round_trips_node_files_and_authenticates_envelopes() {
        const MEMBER_HASH: &str =
            "49268fb2628ef218a24534c9ce02cf9c893e0a01cfccf997190205c370e8a264";
        const OAUTH: &[u8] = include_bytes!("../../../contract/state/oauth/oauth-grants.enc");
        const SITE: &[u8] = include_bytes!("../../../contract/state/registered-sites/49268fb2628ef218a24534c9ce02cf9c893e0a01cfccf997190205c370e8a264.json");
        const SIGN_IN: &[u8] = include_bytes!("../../../contract/state/session-state/49268fb2628ef218a24534c9ce02cf9c893e0a01cfccf997190205c370e8a264/synthetic-site.enc");
        const MEMBERS: &[u8] = include_bytes!("../../../contract/state/members.json");
        let dir = Directory::new();
        let store = dir.store();
        let registry_key = format!("{MEMBER_HASH}.json");
        let sign_in_key = format!("{MEMBER_HASH}/synthetic-site.enc");
        let files = [
            ("oauth", "oauth-grants.enc", OAUTH),
            ("registered-sites", registry_key.as_str(), SITE),
            ("session-state", sign_in_key.as_str(), SIGN_IN),
            ("", "members.json", MEMBERS),
        ];
        let mut txn = store.begin().unwrap();
        for (namespace, key, bytes) in files {
            txn.put(namespace, key, bytes.to_vec()).unwrap();
        }
        txn.commit().unwrap();
        let txn = store.begin().unwrap();
        for (namespace, key, bytes) in files {
            assert_eq!(txn.get(namespace, key).unwrap(), Some(bytes));
        }
        assert_eq!(legacy::member_hash("synthetic-member"), MEMBER_HASH);
        let saved_aad = legacy::saved_sign_in_aad(
            "synthetic-member",
            "synthetic-site",
            "https://synthetic.invalid",
        )
        .unwrap();
        let key = [42; 32];
        for (aad, ciphertext) in [(legacy::OAUTH_AAD, OAUTH), (&saved_aad, SIGN_IN)] {
            let opened = legacy::open_envelope(&key, aad, ciphertext).unwrap();
            assert_eq!(opened["savedAt"], 1700000000000u64);
            legacy::assert_node_ciphertext(&key, aad, ciphertext);
            let sealed = legacy::seal_envelope(&key, aad, &opened).unwrap();
            assert_eq!(legacy::open_envelope(&key, aad, &sealed).unwrap(), opened);
            assert!(legacy::open_envelope(&[43; 32], aad, ciphertext).is_err());
            assert!(legacy::open_envelope(&key, b"other owner", ciphertext).is_err());
            let mut corrupt = ciphertext.to_vec();
            let tag_byte = corrupt.last_mut().unwrap();
            *tag_byte ^= 1;
            assert!(legacy::open_envelope(&key, aad, &corrupt).is_err());
        }
    }

    const MEMBER: &str = "49268fb2628ef218a24534c9ce02cf9c893e0a01cfccf997190205c370e8a264";
    const GRANTS: &[u8] = include_bytes!("../../../contract/state/oauth/oauth-grants.enc");
    const SITES: &[u8] = include_bytes!(
        "../../../contract/state/registered-sites/49268fb2628ef218a24534c9ce02cf9c893e0a01cfccf997190205c370e8a264.json"
    );
    const SAVED: &[u8] = include_bytes!(
        "../../../contract/state/session-state/49268fb2628ef218a24534c9ce02cf9c893e0a01cfccf997190205c370e8a264/synthetic-site.enc"
    );

    /// A legacy root as the Node gateway leaves it, plus things the Core does not own.
    fn legacy_root(dir: &Directory) -> PathBuf {
        let root = dir.0.join("legacy");
        let files: [(String, Vec<u8>); 5] = [
            ("oauth/oauth-grants.enc".into(), GRANTS.to_vec()),
            ("oauth/oauth-grants.key".into(), vec![42; 32]),
            (format!("registered-sites/{MEMBER}.json"), SITES.to_vec()),
            (
                format!("session-state/{MEMBER}/synthetic-site.enc"),
                SAVED.to_vec(),
            ),
            ("session-state/state.key".into(), vec![7; 32]),
        ];
        for (name, bytes) in files {
            let path = root.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        }
        // Not Core state, so never read: a symlink here would fail a read of it.
        fs::create_dir_all(root.join("browser-profile")).unwrap();
        std::os::unix::fs::symlink("/nonexistent", root.join("browser-profile/link")).unwrap();
        fs::write(root.join("notes.txt"), b"operator note").unwrap();
        root
    }

    #[test]
    fn legacy_adoption_refuses_present_native_namespace_under_publication_lock() {
        let dir = Directory::new();
        let source = legacy_root(&dir);
        let store = dir.store();
        let ns = store.root.join("native-intents");
        let backup = dir.0.join("backup");
        // Empty and structurally invalid namespace are still a fence.
        private_dir(&ns).unwrap();
        assert!(store.adopt_legacy(&source, &backup).is_err());
        assert!(!backup.exists());
        assert!(!store.root.join("oauth").exists());
        fs::remove_dir(&ns).unwrap();
        fs::write(&ns, b"invalid namespace").unwrap();
        assert!(store.adopt_legacy(&source, &backup).is_err());
        assert!(!backup.exists());
        fs::remove_file(&ns).unwrap();
        let key = native_intent::NativeIntentKey::from_state_key(&[7; 32]);
        key.provision_new(&store).unwrap();
        let before = store.read_snapshot().unwrap();
        assert!(store.adopt_legacy(&source, &backup).is_err());
        assert!(!backup.exists());
        assert!(store.read_snapshot().unwrap() == before);
    }

    #[test]
    fn adopting_legacy_state_copies_only_core_state_and_leaves_the_source_alone() {
        let dir = Directory::new();
        let source = legacy_root(&dir);
        let before = read_tree_ignoring_profile(&source);
        let store = dir.store();
        // The Core already holds a file of its own, which stays.
        let mut txn = store.begin().unwrap();
        txn.put("registered-sites", "core-only.json", b"[]".to_vec())
            .unwrap();
        txn.commit().unwrap();
        let backup = dir.0.join("before-adopt");
        let report = store.adopt_legacy(&source, &backup).unwrap();
        assert_eq!(report.copied, 5);
        assert_eq!(report.identical, 0);
        assert_eq!(report.ignored, ["browser-profile", "notes.txt"]);
        assert_eq!(report.backup.as_deref(), Some(backup.as_path()));
        assert!(read_tree_ignoring_profile(&source) == before);
        let txn = store.begin().unwrap();
        assert_eq!(
            txn.get("oauth", "oauth-grants.key").unwrap(),
            Some(&[42u8; 32][..])
        );
        assert_eq!(txn.get("oauth", "oauth-grants.enc").unwrap(), Some(GRANTS));
        assert_eq!(
            txn.get("session-state", "state.key").unwrap(),
            Some(&[7u8; 32][..])
        );
        assert_eq!(
            txn.get(&format!("session-state/{MEMBER}"), "synthetic-site.enc")
                .unwrap(),
            Some(SAVED)
        );
        assert_eq!(
            txn.get("registered-sites", &format!("{MEMBER}.json"))
                .unwrap(),
            Some(SITES)
        );
        assert!(txn
            .get("registered-sites", "core-only.json")
            .unwrap()
            .is_some());
        assert!(!txn
            .tree
            .keys()
            .any(|path| path.starts_with("browser-profile")));
        for (path, entry) in txn.tree.iter() {
            if entry.bytes.is_some() {
                assert_eq!(entry.mode, 0o600, "{path:?}");
            }
        }
        drop(txn);
        // The backup is the store as it was: restoring it removes everything adopted.
        store.restore_backup(&backup).unwrap();
        let txn = store.begin().unwrap();
        assert!(txn.get("oauth", "oauth-grants.key").unwrap().is_none());
        assert!(txn
            .get("registered-sites", "core-only.json")
            .unwrap()
            .is_some());
    }

    fn read_tree_ignoring_profile(root: &Path) -> Tree {
        let mut tree = Tree::new();
        for name in LEGACY_ROOTS {
            visit(root, Path::new(name), &mut tree).unwrap();
        }
        tree
    }

    #[test]
    fn adopting_again_changes_nothing_and_a_different_live_file_is_a_conflict() {
        let dir = Directory::new();
        let source = legacy_root(&dir);
        let store = dir.store();
        store.adopt_legacy(&source, dir.0.join("first")).unwrap();
        let again = store.adopt_legacy(&source, dir.0.join("second")).unwrap();
        assert_eq!((again.copied, again.identical, again.backup), (0, 5, None));
        assert!(!dir.0.join("second").exists());
        // A Core that has since changed a file is never overwritten by the older legacy copy.
        let mut txn = store.begin().unwrap();
        txn.put(
            "registered-sites",
            &format!("{MEMBER}.json"),
            b"[]".to_vec(),
        )
        .unwrap();
        txn.commit().unwrap();
        let live = read_tree(&store.root).unwrap();
        let error = store
            .adopt_legacy(&source, dir.0.join("third"))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(read_tree(&store.root).unwrap() == live);
        assert!(!dir.0.join("third").exists());
    }

    #[test]
    fn adopting_refuses_bad_sources_without_writing_anything() {
        let dir = Directory::new();
        let store = dir.store();
        let empty = dir.0.join("empty");
        fs::create_dir(&empty).unwrap();
        fs::write(empty.join("notes.txt"), b"x").unwrap();
        for source in [
            empty.clone(),
            dir.0.join("missing"),
            empty.join("notes.txt"),
        ] {
            assert!(store.adopt_legacy(&source, dir.0.join("backup")).is_err());
        }
        // The store and the legacy root must be separate trees.
        assert!(store
            .adopt_legacy(&store.root, dir.0.join("backup"))
            .is_err());
        assert!(store.adopt_legacy(&dir.0, dir.0.join("backup")).is_err());
        // A symlink inside Core state, an unreadable shape, or a key of the wrong length stops the adoption.
        let before = read_tree(&store.root).unwrap();
        for (name, bytes) in [
            ("registered-sites/bad.json", &b"{}"[..]),
            ("session-state/state.key", &b"short"[..]),
            ("session-state/x/y.enc", &b"not an envelope"[..]),
        ] {
            let source = legacy_root(&dir);
            let path = source.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, bytes).unwrap();
            assert!(
                store.adopt_legacy(&source, dir.0.join("backup")).is_err(),
                "{name}"
            );
            fs::remove_dir_all(&source).unwrap();
        }
        let source = legacy_root(&dir);
        std::os::unix::fs::symlink("/etc/passwd", source.join("oauth/link")).unwrap();
        assert!(store.adopt_legacy(&source, dir.0.join("backup")).is_err());
        assert!(read_tree(&store.root).unwrap() == before);
        assert!(!dir.0.join("backup").exists());
    }

    #[test]
    fn the_store_is_never_its_own_legacy_source_nor_inside_it() {
        let dir = Directory::new();
        let source = legacy_root(&dir);
        let store = dir.store();
        store.adopt_legacy(&source, dir.0.join("first")).unwrap();
        // Adopted state looks like legacy state, so the store's own root must be refused as a source.
        assert!(store
            .adopt_legacy(&store.root, dir.0.join("second"))
            .is_err());
        // And a store placed inside the legacy tree would be read as part of it.
        let inside = StateStore::open(source.join("metadata")).unwrap();
        assert!(inside.adopt_legacy(&source, dir.0.join("third")).is_err());
        assert!(!dir.0.join("second").exists() && !dir.0.join("third").exists());
    }

    #[test]
    fn what_a_cut_off_change_left_is_taken_away_and_nothing_else() {
        let root = std::env::temp_dir().join(format!("reach-leftovers-{}", Uuid::new_v4()));
        let backups = root.join("backups");
        fs::create_dir_all(&backups).unwrap();
        let store = StateStore::open(root.join("metadata")).unwrap();
        let mut txn = store.begin().unwrap();
        txn.put("fixture", "value.json", b"1".to_vec()).unwrap();
        txn.commit().unwrap();
        store.snapshot_backup(backups.join("b1")).unwrap();
        let make = |directory: &Path, name: String| {
            fs::create_dir_all(directory.join(&name).join("fixture")).unwrap();
            fs::write(directory.join(&name).join("fixture/value.json"), "0").unwrap();
            directory.join(name)
        };
        let id = || Uuid::new_v4();
        let gone = [
            make(&root, format!("{STAGE}{}", id())),
            make(&root, format!("{BACKUP_STAGE}{}", id())),
            make(&backups, format!("{BACKUP_STAGE}{}", id())),
        ];
        let stays = [
            make(&root, format!("{KEPT}{}", id())),
            make(&root, format!("{STAGE}mine")),
            make(&root, "other".into()),
            // No state is ever staged among the backups, so nobody here made this one.
            make(&backups, format!("{STAGE}{}", id())),
            backups.join("b1"),
        ];
        assert_eq!(
            store.leftovers().unwrap(),
            Leftovers {
                removed: 0,
                failed: 2,
                kept: 1
            }
        );
        assert_eq!(
            store.clear_leftovers(&[&backups]).unwrap(),
            Leftovers {
                removed: 3,
                failed: 0,
                kept: 1
            }
        );
        assert!(gone.iter().all(|path| !path.exists()));
        assert!(stays.iter().all(|path| path.exists()));
        // While the state itself cannot be read, any of them may be what is left of it.
        let stage = make(&root, format!("{STAGE}{}", id()));
        fs::remove_dir_all(root.join("metadata")).unwrap();
        assert!(store.clear_leftovers(&[&backups]).is_err());
        assert!(stage.exists());
        fs::remove_dir_all(&root).unwrap();
    }
}
