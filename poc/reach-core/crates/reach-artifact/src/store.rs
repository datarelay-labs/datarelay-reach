//! A private, per-binding artifact store: captures held in memory, files held
//! in a tmpfs spool, quotas, expiry, delivery bookkeeping and attachments.
//! Port of `browser/session_artifacts.mjs`; artifact bytes never leave through
//! a public path without the binding being re-verified (`Env::authenticated`).
//!
//! The store is single-threaded by construction (`&mut self`); a caller that
//! shares it wraps it in a mutex. Time is read from `Env::now_ms`, and expiry
//! of idle entries happens lazily or in `tick`, which the owner calls
//! periodically (the Node store used one timer per entry).

use reach_sync::Mutex;
use std::collections::{HashMap, HashSet};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::png;
use crate::text::{decode_uri_component, download_mime, is_file_id, is_mime_value, iso, safe_leaf};

pub const MAX_CAPTURE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_STORED_CAPTURE_BYTES: u64 = 24 * 1024 * 1024;
pub const MAX_CAPTURE_ITEMS: usize = 8;
const MAX_EXPIRED_RECORDS: usize = 64;
/// Artifacts kept on request across one store, so that room for new observations always remains.
pub const MAX_PINNED_ITEMS: usize = 4;
/// What a member's evidence store holds: evidence kept on request outlives the session it was taken in, so that it needs
/// a bound of its own over all of the member's sessions.
pub const MAX_EVIDENCE_ITEMS: usize = 32;
pub const MAX_EVIDENCE_BYTES: u64 = 512 * 1024 * 1024;
/// The name of the sealed record that is written beside a kept artifact.
pub const EVIDENCE_RECORD: &str = "record.rcev";
/// How many of the newest unread observation batches are given up last when room is needed.
const RECENT_BATCHES: usize = 1;
pub const FILE_CHUNK: u64 = 512 * 1024; // as `reach_gateway::limits::FILE_CHUNK`; a test of the Core holds them together
const ATTACH_FROM_PATH_BYTES: u64 = 45 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    pub file: u64,
    pub binding: u64,
    pub global: u64,
    pub items: u64,
    pub ttl: i64,
    pub max_lifetime: i64,
    pub relay: u64,
    /// How long a fully delivered file stays readable for a client retry.
    pub redelivery: i64,
    /// What one member may hold in files across all of their sessions.
    pub member: u64,
    /// How long an artifact kept on request lives (it still ends with its session).
    pub pinned_lifetime: i64,
}

impl Default for Limits {
    fn default() -> Limits {
        const MIB: u64 = 1024 * 1024;
        Limits {
            file: 320 * MIB,
            binding: 384 * MIB,
            global: 1536 * MIB,
            // The evidence of one Case with 1,000 Alerts is 48 files (an analysis, its review and its handover for every 64) beside
            // what was read for it. What they may hold together is bounded in bytes.
            items: 96,
            ttl: 3_600_000,
            max_lifetime: 3_600_000,
            relay: 1024 * MIB,
            redelivery: 600_000,
            member: 640 * MIB,
            pinned_lifetime: 86_400_000,
        }
    }
}

/// What an artifact is for, and so what may take its place when room is needed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retention {
    /// A picture taken to look at: replaced by a newer one whenever room is needed.
    Observation,
    /// A file that was asked for (download, upload, adoption): kept until it was delivered in full.
    Deliverable,
    /// Kept on request as evidence: never given up for room, only by its lifetime or the end of the session.
    Pinned,
}

pub trait Env {
    fn now_ms(&self) -> i64;
    fn new_id(&self) -> String;
    /// Whether the binding is still authenticated. Called before every read, list and write.
    fn authenticated(&self) -> bool;
}

pub type DiskReservation = Arc<dyn Send + Sync>;

pub trait FilePolicy: Send + Sync {
    fn limits(&self) -> Limits;
    fn kept(&self) -> (usize, u64);
    fn reserve(&self, path: &Path, bytes: u64) -> Option<DiskReservation>;
}

struct Picture(Vec<u8>);
impl Drop for Picture {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}
impl std::ops::Deref for Picture {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
type Pictures = HashMap<(String, usize), std::sync::Weak<Picture>>;

/// Byte counters shared by every store in the process (`globalFileBytes`, `attachmentBytes`).
#[derive(Default)]
pub struct SharedUsage {
    pictures: Mutex<HashMap<String, Pictures>>,
    names: Mutex<HashMap<String, HashMap<String, std::sync::Weak<()>>>>,
    policy: std::sync::OnceLock<Arc<dyn FilePolicy>>,
    global_file_bytes: AtomicU64,
    sealed_bytes: AtomicU64,
    attachment_bytes: AtomicU64,
    /// Browser downloads that are still in a download directory, across every spool.
    temporary: Mutex<HashMap<PathBuf, u64>>,
    /// File bytes held per member, across every session of the member.
    owners: Mutex<HashMap<String, u64>>,
    reclaimed_items: AtomicU64,
    reclaimed_bytes: AtomicU64,
    /// Pictures held in memory by every store: Browser captures and desktop pictures together, and the desktop's share.
    capture_bytes: AtomicU64,
    rdp_capture_bytes: AtomicU64,
    /// What of them was kept on request (evidence).
    pinned_bytes: AtomicU64,
    /// Picture bytes held per member, across every session of the member.
    owner_captures: Mutex<HashMap<String, u64>>,
    /// Held while room is looked for and taken: two stores must not both find the last of it.
    reserving: Mutex<()>,
    /// What was given up and is still on the disk, because it could not be deleted. It goes on counting until it is gone.
    undeleted: Mutex<Vec<Undeleted>>,
}

struct Undeleted {
    directory: PathBuf,
    owner: Option<String>,
    bytes: u64,
}

fn delete_directory(directory: &Path) -> bool {
    match fs::remove_dir_all(directory) {
        Ok(()) => true,
        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
    }
}

impl SharedUsage {
    pub fn set_policy(&self, policy: Arc<dyn FilePolicy>) {
        assert!(self.policy.set(policy).is_ok());
    }
    fn kept(&self) -> (usize, u64) {
        self.policy
            .get()
            .map_or((MAX_EVIDENCE_ITEMS, MAX_EVIDENCE_BYTES), |p| p.kept())
    }

    /// Pictures held in memory now (Browser captures and desktop pictures).
    pub fn capture_bytes(&self) -> u64 {
        self.capture_bytes.load(Ordering::SeqCst)
    }

    /// The desktop's share of `capture_bytes`.
    pub fn rdp_capture_bytes(&self) -> u64 {
        self.rdp_capture_bytes.load(Ordering::SeqCst)
    }

    /// What of the pictures was kept on request.
    pub fn pinned_bytes(&self) -> u64 {
        self.pinned_bytes.load(Ordering::SeqCst)
    }

    pub fn owner_capture_bytes(&self, owner: &str) -> u64 {
        self.owner_captures
            .lock()
            .map_or(0, |owners| owners.get(owner).copied().unwrap_or(0))
    }

    /// Every member that holds files, with the bytes: for an operator, never for a connector.
    pub fn files_by_owner(&self) -> Vec<(String, u64)> {
        self.owners.lock().map_or_else(
            |_| Vec::new(),
            |owners| {
                owners
                    .iter()
                    .map(|(owner, bytes)| (owner.clone(), *bytes))
                    .collect()
            },
        )
    }

    /// Every member that holds pictures, with the bytes: for an operator, never for a connector.
    pub fn captures_by_owner(&self) -> Vec<(String, u64)> {
        self.owner_captures.lock().map_or_else(
            |_| Vec::new(),
            |owners| {
                owners
                    .iter()
                    .map(|(owner, bytes)| (owner.clone(), *bytes))
                    .collect()
            },
        )
    }

    /// Tries again to delete what could not be deleted, and gives its room back where that works. Returns how much is left:
    /// files and bytes.
    pub fn delete_again(&self) -> (usize, u64) {
        let Ok(mut undeleted) = self.undeleted.lock() else {
            return (0, 0);
        };
        undeleted.retain(|left| {
            if !delete_directory(&left.directory) {
                return true;
            }
            self.free(left.owner.as_deref(), left.bytes);
            false
        });
        (
            undeleted.len(),
            undeleted.iter().map(|left| left.bytes).sum(),
        )
    }

    fn free(&self, owner: Option<&str>, bytes: u64) {
        Self::sub(&self.global_file_bytes, bytes);
        if let Some(owner) = owner {
            self.owner_sub(owner, bytes);
        }
    }

    fn owner_captures_add(&self, owner: &str, bytes: u64) {
        if let Ok(mut owners) = self.owner_captures.lock() {
            *owners.entry(owner.to_owned()).or_insert(0) += bytes;
        }
    }

    fn owner_captures_sub(&self, owner: &str, bytes: u64) {
        if let Ok(mut owners) = self.owner_captures.lock() {
            if let Some(held) = owners.get_mut(owner) {
                *held = held.saturating_sub(bytes);
                if *held == 0 {
                    owners.remove(owner);
                }
            }
        }
    }

    /// `(items, bytes)` given back for room since the process started.
    pub fn reclaimed(&self) -> (u64, u64) {
        (
            self.reclaimed_items.load(Ordering::SeqCst),
            self.reclaimed_bytes.load(Ordering::SeqCst),
        )
    }

    /// File bytes held by every store now.
    /// Room in the vault for a save that begins, counted at once so that two saves never count on the same room. The store counts the
    /// bytes from then on when it takes the item (`accept_reserved`), and whoever reserved gives the room back when it does not.
    pub fn reserve_sealed(&self, bytes: u64) {
        Self::add(&self.sealed_bytes, bytes);
    }

    pub fn release_sealed(&self, bytes: u64) {
        Self::sub(&self.sealed_bytes, bytes);
    }

    pub fn sealed_bytes(&self) -> u64 {
        self.sealed_bytes.load(Ordering::SeqCst)
    }
    pub fn held_bytes(&self) -> u64 {
        self.global_file_bytes.load(Ordering::SeqCst)
    }

    pub fn owner_bytes(&self, owner: &str) -> u64 {
        self.owners.lock().map_or(u64::MAX / 4, |owners| {
            owners.get(owner).copied().unwrap_or(0)
        })
    }

    fn owner_add(&self, owner: &str, bytes: u64) {
        if let Ok(mut owners) = self.owners.lock() {
            *owners.entry(owner.to_owned()).or_insert(0) += bytes;
        }
    }

    fn owner_sub(&self, owner: &str, bytes: u64) {
        if let Ok(mut owners) = self.owners.lock() {
            if let Some(held) = owners.get_mut(owner) {
                *held = held.saturating_sub(bytes);
                if *held == 0 {
                    owners.remove(owner);
                }
            }
        }
    }

    fn add(counter: &AtomicU64, bytes: u64) {
        counter.fetch_add(bytes, Ordering::SeqCst);
    }

    fn sub(counter: &AtomicU64, bytes: u64) {
        let mut current = counter.load(Ordering::SeqCst);
        while let Err(seen) = counter.compare_exchange(
            current,
            current.saturating_sub(bytes),
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            current = seen;
        }
    }
}

/// The tmpfs directory that holds file artifacts. Browser downloads still in
/// its download directory count against the quotas until they are ingested.
pub struct Spool {
    pub directory: PathBuf,
    shared: Arc<SharedUsage>,
}

impl Spool {
    pub fn new(directory: PathBuf, shared: Arc<SharedUsage>) -> Spool {
        Spool { directory, shared }
    }

    pub fn set_temporary(&self, path: PathBuf, size: u64) {
        if let Ok(mut temporary) = self.shared.temporary.lock() {
            temporary.insert(path, size);
        }
    }

    fn forget_temporary(&self, path: &Path) {
        if let Ok(mut temporary) = self.shared.temporary.lock() {
            temporary.remove(path);
        }
    }

    /// `(this spool, all spools)` temporary bytes, leaving out `except`.
    fn usage(&self, except: Option<&Path>) -> (u64, u64) {
        let Ok(temporary) = self.shared.temporary.lock() else {
            return (u64::MAX / 4, u64::MAX / 4);
        };
        let (mut binding, mut global) = (0, 0);
        for (path, size) in temporary
            .iter()
            .filter(|(path, _)| Some(path.as_path()) != except)
        {
            global += size;
            if path.starts_with(&self.directory) {
                binding += size;
            }
        }
        (binding, global)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Reply {
    pub status: &'static str,
    pub data: Option<Value>,
}

impl Reply {
    fn status(status: &'static str) -> Reply {
        Reply { status, data: None }
    }

    /// A refusal from outside the store (a worker that would not hand its artifact over).
    pub fn refused(status: &'static str) -> Reply {
        Reply::status(status)
    }

    fn ok(data: Value) -> Reply {
        Reply {
            status: "OK",
            data: Some(data),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ticket {
    id: String,
    serial: u64,
}

#[derive(Debug)]
pub enum ReadOutcome {
    Status(&'static str),
    Expired(Value),
    Data {
        metadata: Value,
        bytes: Vec<u8>,
        range_start: Option<u64>,
        ticket: Option<Ticket>,
    },
}

#[derive(Clone, Debug, Default)]
pub struct ReadOptions {
    pub offset: Option<i64>,
    pub limit: Option<u64>,
    pub defer_delivery: bool,
}

#[derive(Clone, Debug)]
pub struct Capture {
    pub bytes: Vec<u8>,
    pub expected: Option<(u32, u32)>,
    pub tile: Option<Value>,
}

/// What the RDP worker reported about a frame it captured.
#[derive(Clone, Debug)]
pub struct RdpEvidence {
    /// The captured picture's own size (the region's when the capture was cropped).
    pub width: u32,
    pub height: u32,
    pub sha256: String,
    pub captured_at: String,
    /// The cropped region and the whole desktop's size.
    pub region: Option<Value>,
    pub desktop_width: u32,
    pub desktop_height: u32,
}

#[derive(Clone, Debug)]
pub struct OriginalDownload {
    pub url: String,
    pub kind: String,
    pub mime_type: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug)]
pub enum Payload {
    Path(PathBuf),
    Buffer {
        name: String,
        mime_type: String,
        bytes: Vec<u8>,
    },
}

#[derive(Debug)]
pub struct AttachedFile {
    pub payload: Payload,
    pub metadata: Value,
}

#[derive(Debug)]
pub enum AttachOutcome {
    Status(&'static str),
    Files {
        files: Vec<AttachedFile>,
        release: u64,
    },
}

struct Release {
    ids: Vec<String>,
    from_paths: bool,
    size: u64,
}

#[derive(Clone)]
struct Disk {
    directory: PathBuf,
    path: PathBuf,
    reserved: u64,
}

#[derive(Clone)]
struct Entry {
    id: String,
    serial: u64,
    kind: &'static str,
    retention: Retention,
    /// The operation that made it: the pictures of one capture belong together.
    batch: u64,
    data: Option<Arc<Picture>>,
    path: Option<PathBuf>,
    directory: Option<PathBuf>,
    leaf: String,
    reserved: u64,
    created: i64,
    last_access: u64,
    delivered: bool,
    delivered_at: i64,
    redeliver_until: Option<i64>,
    ranges: Vec<(u64, u64)>,
    expires_at: i64,
    metadata: Option<Map<String, Value>>,
    uses: u32,
    attachment: Option<Disk>,
    size: u64,
    hash: Sha256,
    upload: Option<(String, String)>,
    writing: Option<DiskReservation>,
    name_lease: Option<Arc<()>>,
    /// Only sealed files use the original collection binding.
    sealed: bool,
    original: Option<(String, String)>,
}

impl Entry {
    fn binding(&self) -> (&str, &str) {
        self.original
            .as_ref()
            .map(|(site, id)| (site.as_str(), id.as_str()))
            .unwrap_or_else(|| {
                (
                    self.metadata
                        .as_ref()
                        .and_then(|m| m.get("site_id"))
                        .and_then(Value::as_str)
                        .unwrap_or_default(),
                    &self.id,
                )
            })
    }
    fn aad(&self, owner: Option<&str>) -> Vec<u8> {
        let (site, id) = self.binding();
        seal_aad(owner, site, id)
    }

    fn on_disk(&self) -> bool {
        self.path.is_some()
    }

    fn bytes(&self) -> u64 {
        self.metadata
            .as_ref()
            .and_then(|meta| meta.get("bytes"))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    }
}

fn refresh(entry: &mut Entry, limits: &Limits, now: i64) {
    let expires = if entry.retention == Retention::Pinned {
        if entry.expires_at != i64::MIN {
            return;
        }
        entry.created + limits.pinned_lifetime
    } else {
        (entry.created + limits.max_lifetime)
            .min(now + limits.ttl)
            .min(entry.redeliver_until.unwrap_or(i64::MAX))
    };
    if entry.expires_at == expires {
        return;
    }
    entry.expires_at = expires;
    if let Some(meta) = entry.metadata.as_mut() {
        meta.insert("expires_at".into(), Value::String(iso(expires)));
    }
}

fn retain_delivered(entry: &mut Entry, limits: &Limits, now: i64) {
    entry.delivered = true;
    entry.ranges.clear();
    entry.delivered_at = now;
    entry.redeliver_until = Some(now + limits.redelivery);
    refresh(entry, limits, now);
}

/// Merge a delivered range. Receiving the final chunk alone does not make a capture eligible for eviction.
fn record_delivery(entry: &mut Entry, limits: &Limits, start: i64, length: i64, now: i64) {
    let size = entry.bytes() as i64;
    if entry.on_disk() && size == 0 && start == 0 && length == 0 {
        if !entry.delivered {
            retain_delivered(entry, limits, now);
        }
        return;
    }
    let (mut start, mut end) = (start, start.saturating_add(length));
    if entry.delivered || start < 0 || length < 1 || end > size {
        return;
    }
    let mut kept: Vec<(u64, u64)> = Vec::new();
    for &(from, to) in &entry.ranges {
        if (to as i64) < start || (from as i64) > end {
            kept.push((from, to));
        } else {
            start = start.min(from as i64);
            end = end.max(to as i64);
        }
    }
    entry.delivered = start == 0 && end == size;
    entry.ranges = if entry.delivered {
        Vec::new()
    } else {
        kept.push((start as u64, end as u64));
        kept.sort_unstable_by_key(|range| range.0);
        kept
    };
    if entry.on_disk() && entry.delivered {
        retain_delivered(entry, limits, now);
    }
}

fn read_range(path: &Path, buffer: &mut [u8], start: u64) -> std::io::Result<()> {
    File::open(path)?.read_exact_at(buffer, start)
}

fn private_directory(path: &Path) -> std::io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)
}

/// Largest description (in JSON bytes) a worker may attach to an artifact it hands over.
const MAX_DESCRIPTION_BYTES: usize = 16 * 1024;
/// Fields the store always issues itself; whatever a worker says about them is dropped.
/// Why a download did not arrive, in the store's own vocabulary whatever the browser said.
pub fn download_failure(said: &Value) -> &'static str {
    let said = said.as_str().unwrap_or_default();
    [
        "DOWNLOAD_CANCELED",
        "FILE_TOO_LARGE",
        "FILE_QUOTA",
        "DISK_FULL",
        "ARTIFACT_LIMIT",
    ]
    .into_iter()
    .find(|known| *known == said)
    .unwrap_or("DOWNLOAD_FAILED")
}

const STORE_FIELDS: &[&str] = &[
    "id",
    "uri",
    "kind",
    "name",
    "name_adjusted",
    "bytes",
    "sha256",
    "scope",
    "expires_at",
    "evicted_artifact_ids",
    "site_id",
    "room",
    "will_remove_next",
    "evidence",
];

/// Copy exactly `size` bytes from `source` to `sink`. A source that is short, long or fails is `DOWNLOAD_FAILED`; a sink
/// that fails with "no space" is `DISK_FULL`, any other sink failure `DOWNLOAD_FAILED`.
fn pump(
    source: &mut dyn Read,
    size: u64,
    mut sink: impl FnMut(&[u8]) -> std::io::Result<()>,
) -> Result<(), &'static str> {
    let mut buffer = vec![0u8; FILE_CHUNK as usize];
    let mut counted = 0u64;
    loop {
        // One byte past the stated size is read so that a longer source is noticed, never stored.
        let want = (size + 1 - counted).min(buffer.len() as u64) as usize;
        let read = source
            .read(&mut buffer[..want])
            .map_err(|_| "DOWNLOAD_FAILED")?;
        if read == 0 {
            break;
        }
        counted += read as u64;
        if counted > size {
            return Err("DOWNLOAD_FAILED");
        }
        sink(&buffer[..read]).map_err(|e| storage_error(&e, "DOWNLOAD_FAILED"))?;
    }
    if counted == size {
        Ok(())
    } else {
        Err("DOWNLOAD_FAILED")
    }
}

fn storage_error(error: &std::io::Error, fallback: &'static str) -> &'static str {
    if error.raw_os_error() == Some(28) {
        "DISK_FULL"
    } else {
        fallback
    }
}

/// A picture that was asked to be kept, on its way from the session it was taken in to the member's evidence store.
#[derive(Clone)]
pub struct Evidence {
    entry: Entry,
}

impl Evidence {
    /// The same evidence with a fact of the caller's about why it is kept.
    pub fn noted(mut self, name: &str, value: Value) -> Evidence {
        if let Some(meta) = self.entry.metadata.as_mut() {
            meta.insert(name.to_owned(), value);
        }
        self
    }

    /// How many bytes the artifact has.
    pub fn size(&self) -> u64 {
        self.entry
            .data
            .as_ref()
            .map_or(self.entry.size, |data| data.len() as u64)
    }
}

/// What puts an artifact that is kept for a long time on disk without a plain byte of it ever being there. The cipher and
/// its key are the caller's; the store only says what is bound to the bytes (`aad`: whose, where it was taken, which one) and
/// reads through it, so that a sealed file is never taken for another's.
pub trait Sealer: Send + Sync {
    /// Seals the file at `from` into `to` in one pass, and says how many bytes it had and their SHA-256.
    fn seal_file(&self, from: &Path, to: &Path, aad: &[u8]) -> std::io::Result<(u64, String)>;
    /// Seals bytes held in memory into `to`.
    fn seal_bytes(&self, bytes: &[u8], to: &Path, aad: &[u8]) -> std::io::Result<()>;
    /// Reads plain bytes `start..start + buf.len()` of what the sealed file at `path` holds; an error when any of them is
    /// not what was sealed.
    fn read_at(&self, path: &Path, aad: &[u8], buf: &mut [u8], start: u64) -> std::io::Result<()>;
}

/// What an operation that wrote to disk says when it failed.
pub fn storage_status(error: &std::io::Error, fallback: &'static str) -> &'static str {
    storage_error(error, fallback)
}

/// What a sealed file is bound to: whose it is, where it was taken, which one.
pub fn seal_aad(owner: Option<&str>, site: &str, id: &str) -> Vec<u8> {
    format!(
        "reach-evidence-v1\0{}\0{site}\0{id}",
        owner.unwrap_or_default()
    )
    .into_bytes()
}

/// What one store holds: pictures in memory and files on disk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreUsage {
    pub items: u64,
    pub bytes: u64,
    pub pinned_items: u64,
    pub pinned_bytes: u64,
    pub file_items: u64,
    pub file_bytes: u64,
}

pub struct ArtifactStore<E: Env> {
    env: E,
    origin: String,
    evict_delivered: bool,
    spool: Option<Spool>,
    limits: Limits,
    shared: Arc<SharedUsage>,
    entries: Vec<Entry>,
    orphans: Vec<Entry>,
    expired: Vec<(String, Value)>,
    /// What was taken over from a worker, by the worker's own name for it: the same file is announced when it is finished
    /// and named again by the call that waited for it, and is taken over once.
    taken: Vec<(String, String)>,
    releases: HashMap<u64, Release>,
    next_release: u64,
    access_order: u64,
    next_serial: u64,
    next_batch: u64,
    owner: Option<String>,
    sealer: Option<Arc<dyn Sealer>>,
    closed: bool,
    total: u64,
    file_bytes: u64,
    file_items: u64,
}

pub struct StoreConfig {
    pub origin: String,
    pub evict_delivered: bool,
    pub spool: Option<Spool>,
    pub limits: Limits,
    pub shared: Arc<SharedUsage>,
}

impl<E: Env> ArtifactStore<E> {
    pub fn new(env: E, config: StoreConfig) -> ArtifactStore<E> {
        ArtifactStore {
            env,
            origin: config.origin,
            evict_delivered: config.evict_delivered,
            spool: config.spool,
            limits: config.limits,
            shared: config.shared,
            entries: Vec::new(),
            orphans: Vec::new(),
            expired: Vec::new(),
            taken: Vec::new(),
            releases: HashMap::new(),
            next_release: 1,
            access_order: 0,
            next_serial: 0,
            next_batch: 0,
            owner: None,
            sealer: None,
            closed: false,
            total: 0,
            file_bytes: 0,
            file_items: 0,
        }
    }

    /// The member the store belongs to: what the member holds in files over all sessions is limited together.
    pub fn with_owner(mut self, owner: impl Into<String>) -> Self {
        self.owner = Some(owner.into());
        self
    }

    /// What a kept artifact is put on disk through: with it, `accept_evidence` writes only sealed bytes (a picture that was
    /// held in memory included) and every read of such a file goes through it.
    pub fn with_sealer(mut self, sealer: Arc<dyn Sealer>) -> Self {
        self.sealer = Some(sealer);
        self
    }

    pub fn spool(&self) -> Option<&Spool> {
        self.spool.as_ref()
    }

    pub fn file_usage(&self) -> (u64, u64) {
        (
            self.file_bytes,
            self.shared.global_file_bytes.load(Ordering::SeqCst),
        )
    }

    fn limits(&self) -> Limits {
        let Some(policy) = self.shared.policy.get() else {
            return self.limits.clone();
        };
        let mut l = policy.limits();
        if self.origin.starts_with("rdp:") {
            l.file = l.file.min(self.limits.file);
            l.binding = l.binding.min(self.limits.binding);
        }
        l
    }

    fn now(&self) -> i64 {
        self.env.now_ms()
    }

    fn authorized(&self) -> bool {
        !self.closed && self.env.authenticated()
    }

    fn position(&self, id: &str) -> Option<usize> {
        self.entries.iter().position(|entry| entry.id == id)
    }

    // ---- counters -----------------------------------------------------------------------------

    /// Counts a picture held in memory in (or out of) the process-wide counters. Bytes only ever change hands here, so that
    /// the counters equal what the stores hold.
    fn track(&self, entry: &Entry, held: bool) {
        let Some(data) = entry.data.as_ref() else {
            return;
        };
        let bytes = data.len() as u64;
        let rdp = entry
            .metadata
            .as_ref()
            .and_then(|meta| meta.get("source"))
            .is_some_and(|source| source == "rdp");
        let pinned = entry.retention == Retention::Pinned;
        if held {
            SharedUsage::add(&self.shared.capture_bytes, bytes);
            if rdp {
                SharedUsage::add(&self.shared.rdp_capture_bytes, bytes);
            }
            if pinned {
                SharedUsage::add(&self.shared.pinned_bytes, bytes);
            }
            if let Some(owner) = &self.owner {
                self.shared.owner_captures_add(owner, bytes);
            }
        } else {
            SharedUsage::sub(&self.shared.capture_bytes, bytes);
            if rdp {
                SharedUsage::sub(&self.shared.rdp_capture_bytes, bytes);
            }
            if pinned {
                SharedUsage::sub(&self.shared.pinned_bytes, bytes);
            }
            if let Some(owner) = &self.owner {
                self.shared.owner_captures_sub(owner, bytes);
            }
        }
    }

    // ---- removal ------------------------------------------------------------------------------

    fn remove(&mut self, id: &str, expired_at: Option<i64>) {
        let Some(at) = self.position(id) else { return };
        let mut entry = self.entries.remove(at);
        if entry.sealed && entry.reserved > 0 && self.origin == "evidence" {
            if let Some(next) = self
                .entries
                .iter_mut()
                .find(|e| e.binding() == entry.binding())
            {
                next.reserved = std::mem::take(&mut entry.reserved);
            }
        }
        self.track(&entry, false);
        if let Some(data) = entry.data.take() {
            self.total -= data.len() as u64;
        }
        if let (Some(at), Some(meta)) = (expired_at, entry.metadata.as_ref()) {
            let _ = meta;
            let record = json!({"kind": entry.kind, "expired_at": iso(at)});
            if let Some(slot) = self
                .expired
                .iter_mut()
                .find(|(known, _)| known == &entry.id)
            {
                slot.1 = record;
            } else {
                self.expired.push((entry.id.clone(), record));
                if self.expired.len() > MAX_EXPIRED_RECORDS {
                    self.expired.remove(0);
                }
            }
        }
        if entry.uses == 0 {
            self.remove_file(&entry);
        } else {
            self.orphans.push(entry);
        }
    }

    fn remove_file(&mut self, entry: &Entry) {
        if entry.sealed && self.origin == "evidence" {
            SharedUsage::sub(&self.shared.sealed_bytes, entry.reserved);
        }
        if entry.on_disk() {
            if let Some(directory) = &entry.directory {
                self.drop_disk(directory, entry.reserved, true);
            }
        } else if let Some(disk) = &entry.attachment {
            self.drop_disk(&disk.directory, disk.reserved, false);
        }
    }

    fn charge(&mut self, bytes: u64) {
        self.file_bytes += bytes;
        SharedUsage::add(&self.shared.global_file_bytes, bytes);
        if let Some(owner) = &self.owner {
            self.shared.owner_add(owner, bytes);
        }
    }

    fn refund(&mut self, bytes: u64) {
        self.file_bytes = self.file_bytes.saturating_sub(bytes);
        self.shared.free(self.owner.as_deref(), bytes);
    }

    fn drop_disk(&mut self, directory: &Path, reserved: u64, item: bool) {
        // Its room is free when it is really gone. This store lets go of it either way.
        if delete_directory(directory) {
            self.refund(reserved);
        } else {
            self.file_bytes = self.file_bytes.saturating_sub(reserved);
            if let Ok(mut undeleted) = self.shared.undeleted.lock() {
                undeleted.push(Undeleted {
                    directory: directory.to_path_buf(),
                    owner: self.owner.clone(),
                    bytes: reserved,
                });
            }
        }
        if item {
            self.file_items = self.file_items.saturating_sub(1);
        }
    }

    /// Removes every entry whose lifetime has ended (the Node store's per-entry timers).
    pub fn tick(&mut self) {
        let now = self.now();
        let mut due: Vec<(i64, u64, String)> = self
            .entries
            .iter()
            .filter(|entry| entry.expires_at <= now)
            .map(|entry| (entry.expires_at, entry.serial, entry.id.clone()))
            .collect();
        due.sort();
        for (expires_at, _, id) in due {
            self.remove(&id, Some(expires_at));
        }
    }

    pub fn clear(&mut self) {
        self.expired.clear();
        let ids: Vec<String> = self.entries.iter().map(|entry| entry.id.clone()).collect();
        for id in ids {
            self.remove(&id, None);
        }
    }

    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.clear();
    }

    // ---- quota --------------------------------------------------------------------------------

    /// Whether an entry may be given back for room. What something else is reading or holds, and what was kept on request,
    /// never is; a file that was asked for only once it was delivered; a picture taken to look at whenever it is not
    /// being read.
    fn reclaimable(entry: &Entry) -> bool {
        entry.metadata.is_some()
            && entry.uses == 0
            && match entry.retention {
                Retention::Pinned => false,
                Retention::Deliverable => entry.delivered,
                Retention::Observation => entry.delivered || entry.ranges.is_empty(),
            }
    }

    /// The newest observations nobody has read yet: given up last, because the person is most likely about to read them.
    fn recent_batches(&self) -> HashSet<u64> {
        let mut batches: Vec<u64> = self
            .entries
            .iter()
            .filter(|entry| {
                entry.retention == Retention::Observation
                    && !entry.delivered
                    && entry.metadata.is_some()
            })
            .map(|entry| entry.batch)
            .collect();
        batches.sort_unstable();
        batches.dedup();
        batches.into_iter().rev().take(RECENT_BATCHES).collect()
    }

    /// What may be given back, in the order it is given back: what was delivered first, then older unread
    /// observations, the newest unread observation last.
    fn ranked(&self, files: bool) -> Vec<(u8, i64, String, u64)> {
        let recent = self.recent_batches();
        let mut found: Vec<(u8, i64, String, u64)> = self
            .entries
            .iter()
            .filter(|entry| {
                entry.on_disk() == files
                    && Self::reclaimable(entry)
                    && (self.sealer.is_none() || entry.delivered)
            })
            .map(|entry| {
                let (rank, order) = if entry.delivered {
                    (0, entry.delivered_at)
                } else if recent.contains(&entry.batch) {
                    (2, entry.serial as i64)
                } else {
                    (1, entry.serial as i64)
                };
                let held = if files {
                    entry.reserved
                } else {
                    entry.data.as_ref().map_or(0, |data| data.len() as u64)
                };
                (rank, order, entry.id.clone(), held)
            })
            .collect();
        found.sort();
        found
    }

    /// Gives back files for room, in the order of `ranked`, only when that frees enough: a refusal keeps every
    /// retry intact.
    fn reclaim(
        &mut self,
        enough: &dyn Fn(&Self) -> bool,
        would_fit: &dyn Fn(&Self, u64, u64) -> bool,
    ) -> bool {
        let candidates = self.ranked(true);
        let freeable: u64 = candidates.iter().map(|item| item.3).sum();
        if !would_fit(self, freeable, candidates.len() as u64) {
            return false;
        }
        for (_, _, id, held) in candidates {
            if enough(self) {
                return true;
            }
            let now = self.now();
            self.remove(&id, Some(now));
            SharedUsage::add(&self.shared.reclaimed_items, 1);
            SharedUsage::add(&self.shared.reclaimed_bytes, held);
        }
        enough(self)
    }

    fn refusal(&self, status: &'static str, bytes: u64) -> Reply {
        let mut reply = Reply::status(status);
        if self.shared.policy.get().is_none() {
            return reply;
        }
        let l = self.limits();
        let personal = self
            .owner
            .as_deref()
            .map_or(0, |m| self.shared.owner_bytes(m));
        reply.data = match status {
            "FILE_TOO_LARGE" => Some(json!({"limit_bytes":l.file})),
            "FILE_QUOTA" => {
                let (quota, held, limit) = if personal + bytes > l.member {
                    ("member", personal, l.member)
                } else if self.file_bytes + bytes > l.binding {
                    ("browser", self.file_bytes, l.binding)
                } else {
                    ("server", self.shared.held_bytes(), l.global)
                };
                Some(
                    json!({"quota":quota,"held_bytes":held,"limit_bytes":limit,"action":"Delete working files or wait for them to expire."}),
                )
            }
            _ => None,
        };
        reply
    }

    fn reserve(
        &mut self,
        bytes: u64,
        path: Option<&Path>,
    ) -> Result<Option<DiskReservation>, &'static str> {
        if bytes > self.limits().file {
            return Err("FILE_TOO_LARGE");
        }
        let shared = self.shared.clone();
        let writing = match (shared.policy.get(), &self.spool) {
            (Some(policy), Some(spool)) => {
                Some(policy.reserve(&spool.directory, bytes).ok_or("DISK_FULL")?)
            }
            _ => None,
        };
        let _reserving = shared.reserving.lock();
        let (temp_binding, temp_global) = self
            .spool
            .as_ref()
            .map_or((0, 0), |spool| spool.usage(path));
        let (binding, global, member) = (
            self.limits().binding,
            self.limits().global,
            self.limits().member,
        );
        let held_by_member = move |store: &Self| {
            store
                .owner
                .as_deref()
                .map_or(0, |owner| store.shared.owner_bytes(owner))
        };
        let fits = move |store: &Self| {
            store.file_bytes + temp_binding + bytes <= binding
                && store.shared.global_file_bytes.load(Ordering::SeqCst) + temp_global + bytes
                    <= global
                && held_by_member(store) + bytes <= member
        };
        if self.file_bytes > binding
            || held_by_member(self) > member
            || shared.held_bytes() > global
        {
            return Err("FILE_QUOTA");
        }
        if !fits(self)
            && !self.reclaim(&fits, &move |store, freed, _| {
                store.file_bytes.saturating_sub(freed) + temp_binding + bytes <= binding
                    && store
                        .shared
                        .global_file_bytes
                        .load(Ordering::SeqCst)
                        .saturating_sub(freed)
                        + temp_global
                        + bytes
                        <= global
                    && held_by_member(store).saturating_sub(freed) + bytes <= member
            })
        {
            return Err("FILE_QUOTA");
        }
        self.charge(bytes);
        Ok(writing)
    }

    fn spill(&mut self, id: &str) -> Result<(), &'static str> {
        let size = self.entries[self.position(id).ok_or("NOT_OBSERVED")?].bytes();
        let items = self.limits().items;
        if self.file_items >= items
            && !self.reclaim(&|s| s.file_items < items, &|s, _, n| {
                s.file_items.saturating_sub(n) < items
            })
        {
            return Err("FILE_QUOTA");
        }
        let _writing = self.reserve(size, None)?;
        let at = self.position(id).expect("memory entry");
        let mut entry = self.entries.remove(at);
        self.track(&entry, false);
        let result = self.seal_in(&mut entry, size, "", true, true);
        if result.is_ok() {
            self.total -= size;
        } else {
            self.refund(size);
            self.track(&entry, true);
        }
        self.entries.insert(at, entry);
        result
    }

    fn room(&self, data: &mut Value) {
        let used = self.total + self.file_bytes;
        let limit = MAX_STORED_CAPTURE_BYTES + self.limits().binding;
        let items = self.limits().items + MAX_CAPTURE_ITEMS as u64;
        let left = items.saturating_sub(self.file_items + self.capture_usage().items);
        data["room"] = json!({"used":used,"limit":limit,"items_left":left});
        if left * 5 <= items || used * 5 >= limit * 4 || data.get("action").is_some() {
            data["will_remove_next"] = json!(self
                .ranked(true)
                .into_iter()
                .chain(self.ranked(false))
                .map(|r| r.2)
                .collect::<Vec<_>>());
        }
    }
    fn full(&self) -> Reply {
        if self.sealer.is_none() {
            return Reply::status("ARTIFACT_LIMIT");
        }
        let mut data = json!({"action":"Fetch originals, keep important ones or delete files in Evidence, then capture again."});
        self.room(&mut data);
        Reply {
            status: "CAPTURE_STORE_FULL",
            data: Some(data),
        }
    }

    fn reserve_memory(&mut self, count: usize, bytes: u64) -> Option<Vec<String>> {
        let now = self.now();
        let stale: Vec<(String, i64)> = self
            .entries
            .iter()
            .filter(|entry| entry.data.is_some() && entry.expires_at <= now)
            .map(|entry| (entry.id.clone(), entry.expires_at))
            .collect();
        for (id, expires_at) in stale {
            self.remove(&id, Some(expires_at));
        }
        if self.sealer.is_some() {
            self.tick();
            while self.capture_usage().items + count as u64 > MAX_CAPTURE_ITEMS as u64
                || self.total + bytes > MAX_STORED_CAPTURE_BYTES
            {
                let candidate = self
                    .entries
                    .iter()
                    .filter(|e| e.data.is_some() && e.uses == 0 && e.attachment.is_none())
                    .min_by_key(|e| e.bytes())
                    .map(|e| e.id.clone());
                if !candidate.is_some_and(|id| self.spill(&id).is_ok()) {
                    break;
                }
            }
        }
        let held = self
            .entries
            .iter()
            .filter(|entry| entry.data.is_some())
            .count();
        let mut remaining = self.total;
        let mut evictions: Vec<String> = Vec::new();
        for (_, _, id, size) in self.ranked(false) {
            if held - evictions.len() + count <= MAX_CAPTURE_ITEMS
                && remaining + bytes <= MAX_STORED_CAPTURE_BYTES
            {
                break;
            }
            evictions.push(id);
            remaining -= size;
        }
        if held - evictions.len() + count > MAX_CAPTURE_ITEMS
            || remaining + bytes > MAX_STORED_CAPTURE_BYTES
        {
            return None;
        }
        for id in &evictions {
            self.remove(id, Some(now));
            SharedUsage::add(&self.shared.reclaimed_items, 1);
        }
        Some(evictions)
    }

    // ---- creation -----------------------------------------------------------------------------

    fn bump_serial(&mut self) -> u64 {
        self.next_serial += 1;
        self.next_serial
    }

    fn create_entry(
        &mut self,
        id: String,
        name: &str,
        retention: Retention,
    ) -> Result<usize, Reply> {
        let items = self.limits().items;
        if self.file_items > items {
            return Err(Reply::status("ARTIFACT_LIMIT"));
        }
        if self.file_items >= items
            && !self.reclaim(
                &move |store| store.file_items < items,
                &move |store, _, count| store.file_items.saturating_sub(count) < items,
            )
        {
            return Err(Reply::status("ARTIFACT_LIMIT"));
        }
        let Some(spool) = self.spool.as_ref() else {
            return Err(Reply::status("AUTH_REQUIRED"));
        };
        let leaf = safe_leaf(name);
        let directory = spool.directory.join(&id);
        let path = directory.join(&leaf);
        private_directory(&directory)
            .map_err(|error| Reply::status(storage_error(&error, "UPLOAD_FAILED")))?;
        let now = self.now();
        let serial = self.bump_serial();
        self.next_batch += 1;
        let mut entry = Entry {
            id,
            serial,
            kind: "",
            retention,
            batch: self.next_batch,
            data: None,
            path: Some(path),
            directory: Some(directory),
            leaf,
            reserved: 0,
            created: now,
            last_access: 0,
            delivered: false,
            delivered_at: 0,
            redeliver_until: None,
            ranges: Vec::new(),
            expires_at: i64::MIN,
            metadata: None,
            uses: 0,
            attachment: None,
            size: 0,
            hash: Sha256::new(),
            upload: None,
            writing: None,
            name_lease: None,
            sealed: false,
            original: None,
        };
        self.file_items += 1;
        refresh(&mut entry, &self.limits(), now);
        self.entries.push(entry);
        Ok(self.entries.len() - 1)
    }

    fn append(&mut self, id: &str, bytes: &[u8]) -> std::io::Result<()> {
        let at = self
            .position(id)
            .ok_or_else(|| std::io::Error::other("entry is gone"))?;
        let entry = &mut self.entries[at];
        let path = entry
            .path
            .clone()
            .ok_or_else(|| std::io::Error::other("not a file"))?;
        OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(path)?
            .write_all(bytes)?;
        entry.size += bytes.len() as u64;
        entry.hash.update(bytes);
        Ok(())
    }

    fn commit(
        &mut self,
        id: &str,
        kind: &'static str,
        name: &str,
        mime: Map<String, Value>,
        sha256: String,
        scope: Value,
    ) -> Reply {
        let Some(at) = self.position(id) else {
            return Reply::status("DOWNLOAD_FAILED");
        };
        let entry = &mut self.entries[at];
        entry.writing = None;
        entry.kind = kind;
        let mut meta = Map::new();
        meta.insert("id".into(), json!(entry.id));
        meta.insert(
            "uri".into(),
            json!(format!("isoc-artifact://{kind}/{}", entry.id)),
        );
        meta.insert("kind".into(), json!(kind));
        meta.insert("name".into(), json!(name));
        if entry.leaf != name {
            meta.insert("name_adjusted".into(), json!(true));
        }
        let captured_at = mime
            .get("captured_at")
            .cloned()
            .unwrap_or_else(|| json!(iso(entry.created)));
        for (key, value) in mime {
            meta.insert(key, value);
        }
        meta.insert("bytes".into(), json!(entry.size));
        meta.insert("sha256".into(), json!(sha256));
        meta.insert("scope".into(), scope);
        meta.insert("captured_at".into(), captured_at);
        meta.insert("expires_at".into(), json!(iso(entry.expires_at)));
        entry.metadata = Some(meta.clone());
        Reply::ok(Value::Object(meta))
    }

    fn scope(&self, surface: Option<&str>) -> Value {
        // The public Web context is of no one origin: its artifacts say so, as the browser's own do.
        let origin = (!self.origin.is_empty()).then_some(self.origin.as_str());
        match surface {
            Some(surface) => json!({"origin": origin, "surface": surface}),
            None => json!({"origin": origin}),
        }
    }

    pub fn describe_collection(&mut self, id: &str, facts: &mut Map<String, Value>) {
        let Some(i) = self.position(id) else { return };
        let entry = &mut self.entries[i];
        if let (Some(owner), Some(name)) = (&self.owner, facts.get("name").and_then(Value::as_str))
        {
            let mut all = self.shared.names.lock().unwrap();
            let names = all.entry(owner.clone()).or_default();
            names.retain(|_, lease| lease.strong_count() > 0);
            let mut unique = name.to_owned();
            let mut n = 1;
            while names.contains_key(&unique.to_lowercase()) {
                n += 1;
                unique = format!("{} ({n}).png", name.trim_end_matches(".png"));
            }
            let token = Arc::new(());
            names.insert(unique.to_lowercase(), Arc::downgrade(&token));
            entry.name_lease = Some(token);
            facts.insert("name".into(), json!(unique));
        }
        if let Some(meta) = entry.metadata.as_mut() {
            for key in [
                "name",
                "application",
                "ai_client",
                "work_label",
                "connection_ref",
                "kept",
            ] {
                if let Some(value) = facts.get(key) {
                    meta.insert(key.into(), value.clone());
                }
            }
        }
    }

    /// The answer the take-over of a worker's artifact came to, while the store still holds what it was.
    pub fn taken_over(&self, worker_artifact: &str) -> Option<Reply> {
        let (_, id) = self
            .taken
            .iter()
            .find(|(worker, _)| worker == worker_artifact)?;
        let metadata = self.entries[self.position(id)?].metadata.clone()?;
        Some(Reply::ok(Value::Object(metadata)))
    }

    /// Remembers under which identity a worker's artifact was taken over.
    pub fn note_taken(&mut self, worker_artifact: &str, id: &str) {
        self.taken
            .retain(|(_, held)| self.entries.iter().any(|entry| &entry.id == held));
        self.taken.push((worker_artifact.to_owned(), id.to_owned()));
    }

    // ---- memory captures ----------------------------------------------------------------------

    fn save_memory(
        &mut self,
        bytes: &[u8],
        kind: &'static str,
        fields: Map<String, Value>,
        batch: u64,
    ) -> Value {
        let id = self.env.new_id();
        let now = self.now();
        let mut meta = Map::new();
        meta.insert("id".into(), json!(id));
        meta.insert("uri".into(), json!(format!("isoc-artifact://{kind}/{id}")));
        let captured = fields.get("captured_at").cloned();
        for (key, value) in fields {
            meta.insert(key, value);
        }
        meta.insert("bytes".into(), json!(bytes.len()));
        let sha = hex(&Sha256::digest(bytes));
        meta.insert("sha256".into(), json!(sha));
        // A reference never grants access. Each Work still has its own item and memory budget.
        let mut picture = Arc::new(Picture(bytes.to_vec()));
        if let Some(owner) = &self.owner {
            let mut index = self.shared.pictures.lock().unwrap();
            let pictures = index.entry(owner.clone()).or_default();
            pictures.retain(|_, p| p.strong_count() > 0);
            let slot = pictures.entry((sha, bytes.len())).or_default();
            if let Some(existing) = slot.upgrade() {
                picture = existing
            } else {
                *slot = Arc::downgrade(&picture)
            }
        }
        meta.insert(
            "captured_at".into(),
            captured.unwrap_or_else(|| json!(iso(now))),
        );
        self.access_order += 1;
        let serial = self.bump_serial();
        let mut entry = Entry {
            id,
            serial,
            kind,
            retention: Retention::Observation,
            batch,
            data: Some(picture),
            path: None,
            directory: None,
            leaf: String::new(),
            reserved: 0,
            created: now,
            last_access: self.access_order,
            delivered: false,
            delivered_at: 0,
            redeliver_until: None,
            ranges: Vec::new(),
            expires_at: i64::MIN,
            metadata: Some(meta),
            uses: 0,
            attachment: None,
            size: bytes.len() as u64,
            hash: Sha256::new(),
            upload: None,
            writing: None,
            name_lease: None,
            sealed: false,
            original: None,
        };
        refresh(&mut entry, &self.limits(), now);
        self.total += bytes.len() as u64;
        self.track(&entry, true);
        let metadata = Value::Object(entry.metadata.clone().unwrap_or_default());
        self.entries.push(entry);
        metadata
    }

    pub fn store_captures(
        &mut self,
        captures: &[Capture],
        surface: &str,
        render: Option<&Value>,
        source: Option<&Value>,
        browser_settings: Option<&Value>,
    ) -> Reply {
        if self.closed {
            return Reply::status("AUTH_REQUIRED");
        }
        if captures.len() > MAX_CAPTURE_ITEMS {
            return Reply::status("ARTIFACT_LIMIT");
        }
        if captures.is_empty() || surface.is_empty() {
            return Reply::status("INVALID_CAPTURE");
        }
        let safe_render = match render.filter(|value| !value.is_null()) {
            Some(value) => match png::project_render(value) {
                Some(projected) => Some(projected),
                None => return Reply::status("INVALID_CAPTURE"),
            },
            None => None,
        };
        let Some(safe_source) = png::project_source(source) else {
            return Reply::status("INVALID_CAPTURE");
        };
        let scope = json!({"origin": self.origin, "surface": surface});
        let mut extra = safe_source;
        if let Some(Value::Object(settings)) = browser_settings {
            extra.extend(settings.clone());
        }
        let mut all_fields = Vec::new();
        for capture in captures {
            match png::capture_fields(capture, &scope, safe_render.as_ref(), &extra) {
                Some(fields) => all_fields.push(fields),
                None => return Reply::status("INVALID_CAPTURE"),
            }
        }
        let bytes: u64 = captures
            .iter()
            .map(|capture| capture.bytes.len() as u64)
            .sum();
        let Some(evicted) = self.reserve_memory(captures.len(), bytes) else {
            return self.full();
        };
        self.next_batch += 1;
        let batch = self.next_batch;
        let stored: Vec<Value> = captures
            .iter()
            .zip(all_fields)
            .map(|(capture, fields)| self.save_memory(&capture.bytes, "capture", fields, batch))
            .collect();
        let mut data = if stored.len() == 1 {
            stored.into_iter().next().unwrap_or(Value::Null)
        } else {
            let mut map = Map::new();
            map.insert("render".into(), safe_render.unwrap_or(Value::Null));
            if let Some(Value::Object(settings)) = browser_settings {
                map.extend(settings.clone());
            }
            map.insert("tiles".into(), Value::Array(stored));
            Value::Object(map)
        };
        if self.sealer.is_some() {
            self.room(&mut data);
        }
        if !evicted.is_empty() {
            if let Value::Object(map) = &mut data {
                map.insert("evicted_artifact_ids".into(), json!(evicted));
            }
        }
        Reply::ok(data)
    }

    // ---- original downloads and uploads -------------------------------------------------------

    pub fn store_original_download(
        &mut self,
        chunks: &[Vec<u8>],
        contract: &OriginalDownload,
        surface: &str,
    ) -> Reply {
        if self.closed {
            return Reply::status("AUTH_REQUIRED");
        }
        let limit = if contract.kind == "image" {
            (MAX_CAPTURE_BYTES as u64).min(self.limits().file)
        } else {
            self.limits().file
        };
        if self.spool.is_none()
            || !is_mime_value(&contract.mime_type)
            || !["image", "link"].contains(&contract.kind.as_str())
            || surface.is_empty()
        {
            return Reply::status("INVALID_DOWNLOAD");
        }
        if contract.bytes > limit {
            return Reply::status("FILE_TOO_LARGE");
        }
        let Ok(destination) = url::Url::parse(&contract.url) else {
            return Reply::status("INVALID_DOWNLOAD");
        };
        let source = format!(
            "{}{}",
            destination.origin().ascii_serialization(),
            destination.path()
        );
        let leaf = destination.path().rsplit('/').next().unwrap_or("");
        let name = safe_leaf(&decode_uri_component(leaf).unwrap_or_else(|| leaf.to_string()));
        let mut fields = Map::new();
        fields.insert("mime_type".into(), json!(contract.mime_type));
        fields.insert("mime_source".into(), json!("response"));
        fields.insert("source".into(), json!(source));
        fields.insert("source_kind".into(), json!(contract.kind));
        fields.insert("complete".into(), json!(true));
        let scope = self.scope(Some(surface));
        let pieces: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
        self.store_original_file(
            &pieces,
            &name,
            contract.bytes,
            &contract.sha256,
            fields,
            scope,
            Retention::Deliverable,
        )
    }

    /// Keeps a frame the RDP worker captured (`storeRdpEvidence`). `png` is the worker's own encoded PNG, checked by
    /// the caller against the digest the worker reported; a frame within the capture limit is held in memory like a
    /// browser capture, a larger one as an original file in the spool.
    pub fn store_rdp_evidence(
        &mut self,
        png: &[u8],
        surface: &str,
        evidence: &RdpEvidence,
    ) -> Reply {
        if self.closed {
            return Reply::status("AUTH_REQUIRED");
        }
        if surface.is_empty() {
            return Reply::status("INVALID_CAPTURE");
        }
        let scope = self.scope(Some(surface));
        let mut source = Map::new();
        source.insert("mime_type".into(), json!("image/png"));
        source.insert("width".into(), json!(evidence.width));
        source.insert("height".into(), json!(evidence.height));
        source.insert("captured_at".into(), json!(evidence.captured_at));
        source.insert("source".into(), json!("rdp"));
        if let Some(region) = &evidence.region {
            source.insert("region".into(), region.clone());
            source.insert("desktop_width".into(), json!(evidence.desktop_width));
            source.insert("desktop_height".into(), json!(evidence.desktop_height));
        }
        if png.len() <= MAX_CAPTURE_BYTES {
            let capture = Capture {
                bytes: png.to_vec(),
                expected: Some((evidence.width, evidence.height)),
                tile: None,
            };
            let Some(mut fields) = png::capture_fields(&capture, &scope, None, &Map::new()) else {
                return Reply::status("INVALID_CAPTURE");
            };
            if self.reserve_memory(1, png.len() as u64).is_none() {
                return Reply::status("ARTIFACT_LIMIT");
            }
            fields.extend(source);
            self.next_batch += 1;
            let batch = self.next_batch;
            return Reply::ok(self.save_memory(png, "capture", fields, batch));
        }
        if png.len() as u64 > self.limits().file.min(64 * 1024 * 1024) {
            return Reply::status("ARTIFACT_LIMIT");
        }
        if self.spool.is_none() {
            return Reply::status("INVALID_DOWNLOAD");
        }
        source.insert("complete".into(), json!(true));
        self.store_original_file(
            &[png],
            "rdp-frame.png",
            png.len() as u64,
            &evidence.sha256,
            source,
            scope,
            Retention::Observation,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn store_original_file(
        &mut self,
        chunks: &[&[u8]],
        name: &str,
        bytes: u64,
        sha256: &str,
        fields: Map<String, Value>,
        scope: Value,
        retention: Retention,
    ) -> Reply {
        let id = self.env.new_id();
        let result = (|| -> Result<Reply, &'static str> {
            if let Err(reply) = self.create_entry(id.clone(), name, retention) {
                return Ok(reply);
            }
            let _writing = match self.reserve(bytes, None) {
                Ok(guard) => guard,
                Err(status) => return Ok(self.refusal(status, bytes)),
            };
            self.set_reserved(&id, bytes);
            if chunks.is_empty() {
                self.append(&id, &[])
                    .map_err(|e| storage_error(&e, "DOWNLOAD_FAILED"))?;
            }
            for chunk in chunks {
                let size = self.position(&id).map_or(0, |at| self.entries[at].size);
                if size + chunk.len() as u64 > bytes {
                    return Ok(Reply::status("DOWNLOAD_FAILED"));
                }
                self.append(&id, chunk)
                    .map_err(|e| storage_error(&e, "DOWNLOAD_FAILED"))?;
            }
            let Some(at) = self.position(&id) else {
                return Ok(Reply::status("DOWNLOAD_FAILED"));
            };
            if self.entries[at].size != bytes {
                return Ok(Reply::status("DOWNLOAD_FAILED"));
            }
            let digest = hex(&self.entries[at].hash.clone().finalize());
            if digest != sha256 {
                return Ok(Reply::status("FILE_HASH_MISMATCH"));
            }
            Ok(self.commit(&id, "download", name, fields, digest, scope))
        })();
        let reply = result.unwrap_or_else(Reply::status);
        self.discard_unfinished(&id);
        reply
    }

    fn set_reserved(&mut self, id: &str, bytes: u64) {
        if let Some(at) = self.position(id) {
            self.entries[at].reserved += bytes;
        }
    }

    /// An entry that never reached `commit` is removed (the Node `finally` blocks).
    fn discard_unfinished(&mut self, id: &str) {
        if self
            .position(id)
            .is_some_and(|at| self.entries[at].metadata.is_none())
        {
            self.remove(id, None);
        }
    }

    pub fn put(&mut self, input: &Value) -> Reply {
        if self.spool.is_none() || !self.authorized() {
            return Reply::status("AUTH_REQUIRED");
        }
        let empty = Map::new();
        let object = input.as_object().unwrap_or(&empty);
        let upload_id = object
            .get("upload_id")
            .and_then(Value::as_str)
            .filter(|id| is_file_id(id));
        let Some(upload_id) = upload_id else {
            return Reply::status("INVALID_INPUT");
        };
        let staged = self
            .entries
            .iter()
            .find(|entry| {
                entry.upload.as_ref().is_some_and(|(id, _)| id == upload_id)
                    && entry.metadata.is_none()
            })
            .map(|entry| entry.id.clone());
        // What was taken stays taken: a call that does not fit says where the upload stands, and the next right part goes on from
        // there. Only a file that cannot become the one that was announced is given up.
        let refuse = |store: &Self, status: &'static str| {
            let at = staged.as_ref().and_then(|id| store.position(id));
            Reply {
                status,
                data: at.map(
                    |at| json!({"upload_id": upload_id, "next_offset": store.entries[at].size}),
                ),
            }
        };
        const FIELDS: [&str; 7] = [
            "upload_id",
            "name",
            "mime_type",
            "total_bytes",
            "sha256",
            "offset",
            "data_base64",
        ];
        if !input.is_object()
            || object.len() != FIELDS.len()
            || FIELDS.iter().any(|key| !object.contains_key(*key))
        {
            return refuse(self, "INVALID_INPUT");
        }
        let name = object["name"].as_str();
        let mime = object["mime_type"].as_str();
        let total = safe_integer(&object["total_bytes"]).filter(|total| *total >= 0);
        let offset = safe_integer(&object["offset"]).filter(|offset| *offset >= 0);
        let sha = object["sha256"].as_str();
        let data = object["data_base64"].as_str();
        let valid = name.is_some_and(|name| {
            !name.is_empty()
                && name.encode_utf16().count() <= 1024
                && !name.chars().any(|c| c <= '\u{1f}' || c == '\u{7f}')
        }) && mime.is_some_and(is_mime_value)
            && sha.is_some_and(|sha| {
                sha.len() == 64
                    && sha
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            });
        let (Some(name), Some(mime), Some(total), Some(sha), Some(data), Some(offset), true) =
            (name, mime, total, sha, data, offset, valid)
        else {
            return refuse(self, "INVALID_INPUT");
        };
        let (total, offset) = (total as u64, offset as u64);
        if total > self.limits().file || data.len() as u64 > FILE_CHUNK.div_ceil(3) * 4 {
            let mut reply = refuse(self, "FILE_TOO_LARGE");
            if self.shared.policy.get().is_some() {
                reply.data.get_or_insert(json!({}))["limit_bytes"] = json!(self.limits().file);
            }
            return reply;
        }
        let decoded = STANDARD.decode(data).ok();
        let lenient = data
            .bytes()
            .filter(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/')
            .count()
            * 3
            / 4;
        let length = decoded.as_ref().map_or(lenient, Vec::len) as u64;
        if length > FILE_CHUNK || offset + length > total {
            let mut reply = refuse(self, "FILE_TOO_LARGE");
            if self.shared.policy.get().is_some() {
                reply.data.get_or_insert(json!({}))["limit_bytes"] = json!(self.limits().file);
            }
            return reply;
        }
        let bytes = match decoded {
            Some(bytes) if STANDARD.encode(&bytes) == data && (!bytes.is_empty() || total == 0) => {
                bytes
            }
            _ => return refuse(self, "INVALID_INPUT"),
        };
        let description = (name.to_string(), mime.to_string(), total, sha.to_string());
        let known = self
            .entries
            .iter()
            .find(|entry| entry.upload.as_ref().is_some_and(|(id, _)| id == upload_id));
        if known.is_some_and(|entry| {
            entry.upload.as_ref().map(|(_, known)| known) != Some(&format!("{description:?}"))
        }) {
            return refuse(self, "INVALID_INPUT");
        }
        // The answer to a part can get lost, and then the same part comes again. The same bytes at a place that is taken change
        // nothing.
        if let Some(entry) = known.filter(|entry| {
            offset + length <= entry.size
                && (offset < entry.size || length == 0 && entry.metadata.is_some())
        }) {
            let mut there = vec![0; bytes.len()];
            let read = match &entry.path {
                Some(path) if !entry.sealed => fs::File::open(path).and_then(|file| {
                    std::os::unix::fs::FileExt::read_exact_at(&file, &mut there, offset)
                }),
                _ => return Reply::status("ARTIFACT_UNAVAILABLE"),
            };
            return match (read, &entry.metadata) {
                (Err(_), _) => Reply::status("ARTIFACT_UNAVAILABLE"),
                (Ok(()), _) if there != bytes => refuse(self, "INVALID_INPUT"),
                (Ok(()), Some(metadata)) => Reply::ok(Value::Object(metadata.clone())),
                (Ok(()), None) => Reply::ok(
                    json!({"upload_id": upload_id, "next_offset": entry.size, "complete": false}),
                ),
            };
        }
        if offset
            != known
                .filter(|entry| entry.metadata.is_none())
                .map_or(0, |entry| entry.size)
            || known.is_some_and(|entry| entry.metadata.is_some())
        {
            return refuse(self, "INVALID_OFFSET");
        }
        let id = match staged {
            Some(id) => id,
            None => {
                let id = self.env.new_id();
                if let Err(reply) = self.create_entry(id.clone(), name, Retention::Deliverable) {
                    return reply;
                }
                let writing = match self.reserve(total, None) {
                    Ok(guard) => guard,
                    Err(status) => {
                        self.remove(&id, None);
                        return self.refusal(status, total);
                    }
                };
                if let Some(at) = self.position(&id) {
                    self.entries[at].writing = writing;
                    self.entries[at].reserved += total;
                    self.entries[at].upload =
                        Some((upload_id.to_string(), format!("{description:?}")));
                }
                id
            }
        };
        if let Err(error) = self.append(&id, &bytes) {
            self.remove(&id, None);
            return Reply::status(storage_error(&error, "UPLOAD_FAILED"));
        }
        let Some(at) = self.position(&id) else {
            return Reply::status("UPLOAD_FAILED");
        };
        if self.entries[at].size < total {
            return Reply::ok(
                json!({"upload_id": upload_id, "next_offset": self.entries[at].size, "complete": false}),
            );
        }
        let digest = hex(&self.entries[at].hash.clone().finalize());
        if digest != sha {
            self.remove(&id, None);
            return Reply::status("FILE_HASH_MISMATCH");
        }
        let mut mime_fields = Map::new();
        mime_fields.insert("mime_type".into(), json!(mime));
        mime_fields.insert("mime_source".into(), json!("client"));
        let scope = self.scope(None);
        self.commit(&id, "upload", name, mime_fields, digest, scope)
    }

    /// Takes a finished browser download from `path` (inside the spool's download directory) into the store.
    pub fn ingest(&mut self, path: &Path, name: &str, response_mime: Option<&str>) -> Reply {
        if self.spool.is_none() || !self.authorized() {
            return Reply::status("AUTH_REQUIRED");
        }
        let id = self.env.new_id();
        let reply = self.ingest_into(&id, path, name, response_mime);
        self.discard_unfinished(&id);
        reply
    }

    fn ingest_into(
        &mut self,
        id: &str,
        path: &Path,
        name: &str,
        response_mime: Option<&str>,
    ) -> Reply {
        if let Err(reply) = self.create_entry(id.to_string(), name, Retention::Deliverable) {
            return reply;
        }
        let Ok(info) = fs::metadata(path) else {
            return Reply::status("DOWNLOAD_FAILED");
        };
        let size = info.len();
        let _writing = match self.reserve(size, Some(path)) {
            Ok(guard) => guard,
            Err(status) => return self.refusal(status, size),
        };
        self.set_reserved(id, size);
        if let Some(spool) = self.spool.as_ref() {
            spool.forget_temporary(path);
        }
        let mut file = match File::open(path) {
            Ok(file) => file,
            Err(error) => return Reply::status(storage_error(&error, "DOWNLOAD_FAILED")),
        };
        let mut hasher = Sha256::new();
        let mut counted = 0u64;
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let read = match file.read(&mut buffer) {
                Ok(read) => read,
                Err(error) => return Reply::status(storage_error(&error, "DOWNLOAD_FAILED")),
            };
            if read == 0 {
                break;
            }
            counted += read as u64;
            if counted > size {
                return Reply::status("DOWNLOAD_FAILED");
            }
            hasher.update(&buffer[..read]);
        }
        if counted != size {
            return Reply::status("DOWNLOAD_FAILED");
        }
        if !self.authorized() || self.position(id).is_none() {
            return Reply::status("AUTH_REQUIRED");
        }
        let Some(at) = self.position(id) else {
            return Reply::status("AUTH_REQUIRED");
        };
        let Some(destination) = self.entries[at].path.clone() else {
            return Reply::status("DOWNLOAD_FAILED");
        };
        if let Err(error) = fs::rename(path, destination) {
            return Reply::status(storage_error(&error, "DOWNLOAD_FAILED"));
        }
        self.entries[at].size = counted;
        let (mime_type, mime_source) = download_mime(name, response_mime);
        let mut mime = Map::new();
        mime.insert("mime_type".into(), json!(mime_type));
        mime.insert("mime_source".into(), json!(mime_source));
        let scope = self.scope(None);
        self.commit(id, "download", name, mime, hex(&hasher.finalize()), scope)
    }

    // ---- taking over what a worker holds ------------------------------------------------------

    /// Take over an artifact a worker produced. The bytes come from `source` (an exported file of the worker, read once);
    /// the store checks that they are exactly `size` bytes with digest `sha256` while it copies, so nothing is read twice
    /// and no frame carries them. Identity, size, hash and expiry are the store's own; the worker's descriptive fields
    /// (name, mime, picture facts, source) are carried, within the scope of this binding. A capture's dimensions are read
    /// from the picture, never taken from the worker's claim.
    pub fn adopt(
        &mut self,
        described: &Value,
        source: &mut dyn Read,
        size: u64,
        sha256: &str,
    ) -> Reply {
        if !self.authorized() {
            return Reply::status("AUTH_REQUIRED");
        }
        let Some(described) = described.as_object() else {
            return Reply::status("INVALID_INPUT");
        };
        // A capture's description names its kind only in its URI (`isoc-artifact://capture/<id>`); a file's also says it.
        let named = described
            .get("uri")
            .and_then(Value::as_str)
            .and_then(|uri| uri.strip_prefix("isoc-artifact://"))
            .and_then(|rest| rest.split('/').next());
        let kind: &'static str = match (named, described.get("kind").and_then(Value::as_str)) {
            (Some("capture"), None | Some("capture")) => "capture",
            (Some("download"), None | Some("download")) => "download",
            (Some("upload"), None | Some("upload")) => "upload",
            _ => return Reply::status("INVALID_INPUT"),
        };
        let scope = described.get("scope").and_then(Value::as_object);
        let surface = scope
            .and_then(|scope| scope.get("surface"))
            .and_then(Value::as_str)
            .filter(|surface| !surface.is_empty() && surface.len() <= 256);
        if scope
            .and_then(|scope| scope.get("origin"))
            .map(|origin| origin.as_str().unwrap_or_default())
            != Some(self.origin.as_str())
            || serde_json::to_vec(described).map_or(true, |text| text.len() > MAX_DESCRIPTION_BYTES)
            || sha256.len() != 64
            || !sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Reply::status("INVALID_INPUT");
        }
        let mut carried = described.clone();
        for key in STORE_FIELDS {
            carried.remove(*key);
        }
        if kind == "capture" {
            self.adopt_capture(carried, surface, source, size, sha256)
        } else {
            let Some(name) = described
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| !name.is_empty() && name.len() <= 255)
            else {
                return Reply::status("INVALID_INPUT");
            };
            let name = name.to_owned();
            self.adopt_file(kind, &name, carried, surface, source, size, sha256, || {
                Ok(())
            })
        }
    }

    fn adopt_capture(
        &mut self,
        mut fields: Map<String, Value>,
        surface: Option<&str>,
        source: &mut dyn Read,
        size: u64,
        sha256: &str,
    ) -> Reply {
        if size > MAX_CAPTURE_BYTES as u64 {
            return Reply::status("ARTIFACT_LIMIT");
        }
        let mut bytes = Vec::with_capacity(size as usize);
        let mut hasher = Sha256::new();
        if let Err(status) = pump(source, size, |chunk| {
            hasher.update(chunk);
            bytes.extend_from_slice(chunk);
            Ok(())
        }) {
            return Reply::status(status);
        }
        if hex(&hasher.finalize()) != sha256 {
            return Reply::status("FILE_HASH_MISMATCH");
        }
        let Some((width, height)) = png::dimensions(&bytes) else {
            return Reply::status("INVALID_CAPTURE");
        };
        let Some(evicted) = self.reserve_memory(1, size) else {
            return self.full();
        };
        fields.insert("mime_type".into(), json!("image/png"));
        fields.insert("width".into(), json!(width));
        fields.insert("height".into(), json!(height));
        if !fields
            .get("captured_at")
            .and_then(Value::as_str)
            .is_some_and(|at| at.len() <= 40)
        {
            fields.remove("captured_at");
        }
        fields.insert("scope".into(), self.scope(surface));
        self.next_batch += 1;
        let batch = self.next_batch;
        let mut data = self.save_memory(&bytes, "capture", fields, batch);
        if self.sealer.is_some() {
            self.room(&mut data);
        }
        if !evicted.is_empty() {
            if let Value::Object(map) = &mut data {
                map.insert("evicted_artifact_ids".into(), json!(evicted));
            }
        }
        Reply::ok(data)
    }

    /// The caller holds this store for both lookup and commit. A retained
    /// step belongs to this allocation, and expires with its artifact.
    pub fn generated_step(&mut self, key: &str) -> Option<Value> {
        if !self.authorized() {
            return None;
        }
        let now = self.now();
        self.entries
            .iter()
            .filter(|e| e.expires_at > now)
            .filter_map(|e| e.metadata.as_ref())
            .find(|m| m.get("native_step").and_then(Value::as_str) == Some(key))
            .cloned()
            .map(Value::Object)
    }

    pub fn store_generated_step(
        &mut self,
        key: &str,
        value: &Value,
        authorize: impl FnOnce() -> Result<(), &'static str>,
    ) -> Reply {
        if let Some(data) = self.generated_step(key) {
            return match authorize() {
                Ok(()) => Reply::ok(data),
                Err(code) => Reply::refused(code),
            };
        }
        let mut reply = self.store_generated_json(value, authorize);
        if let Some(data) = reply.data.as_mut().filter(|_| reply.status == "OK") {
            let at = self
                .position(data["id"].as_str().expect("committed id"))
                .expect("committed artifact");
            data["native_step"] = json!(key);
            self.entries[at].metadata = data.as_object().cloned();
        }
        reply
    }

    /// A Core-generated JSON deliverable, using the same range-readable file
    /// store, quotas, digest and lifetime as an ordinary download. The
    /// producer supplies a final authorization fence, not artifact metadata.
    /// The download URI denotes a downloadable file, not a remote-site GET.
    pub fn store_generated_json(
        &mut self,
        value: &Value,
        authorize: impl FnOnce() -> Result<(), &'static str>,
    ) -> Reply {
        if !self.authorized() {
            return Reply::status("AUTH_REQUIRED");
        }
        let Ok(bytes) = serde_json::to_vec(value) else {
            return Reply::status("INVALID_INPUT");
        };
        // Never expand the existing 4 MiB Worker evidence envelope.
        if !value.is_object() || bytes.len() > 4 * 1024 * 1024 {
            return Reply::status("FILE_TOO_LARGE");
        }
        let fields = Map::from_iter([
            ("mime_type".to_owned(), json!("application/json")),
            ("mime_source".to_owned(), json!("core_generated")),
            ("source".to_owned(), json!("native_api")),
        ]);
        let digest = hex(&Sha256::digest(&bytes));
        let size = bytes.len() as u64;
        self.adopt_file(
            "download",
            "native-soc-report.json",
            fields,
            Some("native_api"),
            &mut bytes.as_slice(),
            size,
            &digest,
            authorize,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn adopt_file(
        &mut self,
        kind: &'static str,
        name: &str,
        mut fields: Map<String, Value>,
        surface: Option<&str>,
        source: &mut dyn Read,
        size: u64,
        sha256: &str,
        authorize: impl FnOnce() -> Result<(), &'static str>,
    ) -> Reply {
        if self.spool.is_none() || !self.authorized() {
            return Reply::status("AUTH_REQUIRED");
        }
        if !fields
            .get("mime_type")
            .and_then(Value::as_str)
            .is_some_and(is_mime_value)
        {
            let (mime_type, mime_source) = download_mime(name, None);
            fields.insert("mime_type".into(), json!(mime_type));
            fields.insert("mime_source".into(), json!(mime_source));
        }
        let scope = self.scope(surface);
        let id = self.env.new_id();
        let reply = (|| -> Result<Reply, &'static str> {
            if let Err(reply) = self.create_entry(id.clone(), name, Retention::Deliverable) {
                return Ok(reply);
            }
            let _writing = match self.reserve(size, None) {
                Ok(guard) => guard,
                Err(status) => return Ok(self.refusal(status, size)),
            };
            self.set_reserved(&id, size);
            if size == 0 {
                self.append(&id, &[])
                    .map_err(|e| storage_error(&e, "DOWNLOAD_FAILED"))?;
            }
            pump(source, size, |chunk| self.append(&id, chunk))?;
            let Some(at) = self.position(&id) else {
                return Ok(Reply::status("DOWNLOAD_FAILED"));
            };
            let digest = hex(&self.entries[at].hash.clone().finalize());
            if self.entries[at].size != size {
                return Ok(Reply::status("DOWNLOAD_FAILED"));
            }
            if digest != sha256 {
                return Ok(Reply::status("FILE_HASH_MISMATCH"));
            }
            if !self.authorized() {
                return Ok(Reply::status("AUTH_REQUIRED"));
            }
            authorize()?;
            Ok(self.commit(&id, kind, name, fields, digest, scope))
        })()
        .unwrap_or_else(Reply::status);
        self.discard_unfinished(&id);
        reply
    }

    // ---- reading ------------------------------------------------------------------------------

    pub fn read(&mut self, id: &str, options: &ReadOptions) -> ReadOutcome {
        if !is_file_id(id) {
            return ReadOutcome::Status("INVALID_INPUT");
        }
        if self.closed || !self.env.authenticated() {
            return ReadOutcome::Status("AUTH_REQUIRED");
        }
        let now = self.now();
        let mut at = self.position(id);
        if let Some(index) = at {
            if self.entries[index].expires_at <= now {
                let expires_at = self.entries[index].expires_at;
                self.remove(id, Some(expires_at));
                at = None;
            }
        }
        let Some(index) = at else {
            return match self.expired.iter().find(|(known, _)| known == id) {
                Some((_, record)) => {
                    let mut record = record.clone();
                    let message = if record["kind"] == "capture" {
                        "Capture it again."
                    } else {
                        "Create or download the file again."
                    };
                    record["message"] = json!(message);
                    record["status"] = json!("ARTIFACT_EXPIRED");
                    ReadOutcome::Expired(record)
                }
                None => ReadOutcome::Status("NOT_OBSERVED"),
            };
        };
        if self.entries[index].metadata.is_none() {
            return ReadOutcome::Status("NOT_OBSERVED");
        }
        let limit = options.limit.unwrap_or(FILE_CHUNK);
        let evict_delivered = self.evict_delivered;
        let limits = self.limits();
        let sealer = self.sealer.clone();
        let owner = self.owner.clone();
        let entry = &mut self.entries[index];
        let ticket = Ticket {
            id: entry.id.clone(),
            serial: entry.serial,
        };
        // A picture that was kept sealed on disk is still a picture: it is served whole, whatever range is asked, exactly as
        // when it was held in memory. Only a file (an upload, or the frame of a desktop) is served by range.
        let mut picture = None;
        if entry.sealed
            && !matches!(
                entry
                    .metadata
                    .as_ref()
                    .and_then(|meta| meta.get("kind"))
                    .and_then(Value::as_str),
                Some("upload" | "download")
            )
        {
            let (Some(path), Some(sealer)) = (entry.path.clone(), &sealer) else {
                return ReadOutcome::Status("ARTIFACT_UNAVAILABLE");
            };

            let mut bytes = vec![0u8; entry.bytes() as usize];
            if sealer
                .read_at(&path, &entry.aad(owner.as_deref()), &mut bytes, 0)
                .is_err()
            {
                return ReadOutcome::Status("ARTIFACT_UNAVAILABLE");
            }
            picture = Some(bytes);
        }
        if let Some(path) = entry.path.clone().filter(|_| picture.is_none()) {
            let start = options.offset.unwrap_or(0);
            let size = entry.bytes();
            if start < 0 || (start as u64 >= size && start != 0) {
                return ReadOutcome::Status("INVALID_OFFSET");
            }
            if options.offset.is_none() && size > limit {
                return ReadOutcome::Status("ARTIFACT_READ_BUSY");
            }
            let mut bytes = vec![0u8; limit.min(size - start as u64) as usize];
            let read = if entry.sealed {
                match &sealer {
                    Some(sealer) => sealer.read_at(
                        &path,
                        &entry.aad(owner.as_deref()),
                        &mut bytes,
                        start as u64,
                    ),
                    None => Err(std::io::Error::other("no sealer")),
                }
            } else {
                read_range(&path, &mut bytes, start as u64)
            };
            if read.is_err() {
                return ReadOutcome::Status("ARTIFACT_UNAVAILABLE");
            }
            refresh(entry, &limits, now);
            let metadata = Value::Object(entry.metadata.clone().unwrap_or_default());
            let delivered = (start, bytes.len() as i64);
            let ticket = if options.defer_delivery {
                Some(ticket)
            } else {
                record_delivery(entry, &limits, delivered.0, delivered.1, now);
                None
            };
            return ReadOutcome::Data {
                metadata,
                bytes,
                range_start: Some(start as u64),
                ticket,
            };
        }
        let length = picture
            .as_ref()
            .map_or_else(|| entry.data.as_ref().map_or(0, |p| p.len()), Vec::len)
            as i64;
        if options
            .offset
            .is_none_or(|offset| offset >= 0 && offset < length)
        {
            self.access_order += 1;
            entry.last_access = self.access_order;
            refresh(entry, &limits, now);
        }
        let metadata = Value::Object(entry.metadata.clone().unwrap_or_default());
        let bytes = picture
            .or_else(|| entry.data.as_ref().map(|p| p.to_vec()))
            .unwrap_or_default();
        let mut ticket_out = None;
        if evict_delivered {
            if options.defer_delivery {
                ticket_out = Some(ticket);
            } else {
                record_delivery(entry, &limits, 0, length, now);
            }
        }
        ReadOutcome::Data {
            metadata,
            bytes,
            range_start: None,
            ticket: ticket_out,
        }
    }

    /// Keeps an artifact on request: it is no longer given up for room, only by its lifetime or the end of the session.
    /// At most `MAX_PINNED_ITEMS` are kept, so that room for new observations always remains.
    pub fn retain(&mut self, id: &str) -> Reply {
        if !is_file_id(id) {
            return Reply::status("INVALID_INPUT");
        }
        if !self.authorized() {
            return Reply::status("AUTH_REQUIRED");
        }
        let now = self.now();
        let Some(at) = self.position(id) else {
            return Reply::status("NOT_OBSERVED");
        };
        if self.entries[at].expires_at <= now {
            let expires_at = self.entries[at].expires_at;
            self.remove(id, Some(expires_at));
            return Reply::status("ARTIFACT_EXPIRED");
        }
        if self.entries[at].metadata.is_none() {
            return Reply::status("NOT_OBSERVED");
        }
        if self.entries[at].retention != Retention::Pinned {
            let pinned = self
                .entries
                .iter()
                .filter(|entry| entry.retention == Retention::Pinned)
                .count();
            if pinned >= MAX_PINNED_ITEMS {
                return Reply::status("ARTIFACT_LIMIT");
            }
            let limits = self.limits();
            let held = self.entries[at]
                .data
                .as_ref()
                .map_or(0, |data| data.len() as u64);
            SharedUsage::add(&self.shared.pinned_bytes, held);
            let entry = &mut self.entries[at];
            entry.retention = Retention::Pinned;
            entry.expires_at = i64::MIN;
            refresh(entry, &limits, now);
            if let Some(meta) = entry.metadata.as_mut() {
                meta.insert("retained".into(), Value::Bool(true));
            }
        }
        Reply::ok(Value::Object(
            self.entries[at].metadata.clone().unwrap_or_default(),
        ))
    }

    /// Whether the store holds the artifact (readable or not yet expired away).
    pub fn holds(&self, id: &str) -> bool {
        self.position(id).is_some()
    }

    /// A copy of an artifact that was asked to be kept, for the member's evidence store: a picture held in memory, or a file
    /// in the session's spool (a large frame). The session's own copy stays until the evidence store accepted the copy and
    /// `release_preserved` gives it up, so that a refusal loses nothing.
    pub fn preserve(&mut self, id: &str) -> Result<Evidence, &'static str> {
        if !is_file_id(id) {
            return Err("INVALID_INPUT");
        }
        if !self.authorized() {
            return Err("AUTH_REQUIRED");
        }
        let now = self.now();
        let at = self.position(id).ok_or("NOT_OBSERVED")?;
        if self.entries[at].expires_at <= now {
            let expires_at = self.entries[at].expires_at;
            self.remove(id, Some(expires_at));
            return Err("ARTIFACT_EXPIRED");
        }
        if self.entries[at].metadata.is_none() {
            return Err("NOT_OBSERVED");
        }
        let mut copy = self.entries[at].clone();
        if copy.sealed && self.origin != "evidence" {
            let mut bytes = vec![0; copy.bytes() as usize];
            self.unseal(&copy, &mut bytes)?;
            copy.data = Some(Arc::new(Picture(bytes)));
            copy.sealed = false;
            copy.path = None;
            copy.directory = None;
            copy.reserved = 0;
        }
        copy.retention = Retention::Pinned;
        Ok(Evidence { entry: copy })
    }

    /// Gives up the session's copy of a picture its evidence store holds now.
    pub fn release_preserved(&mut self, id: &str) {
        self.remove(id, None);
    }

    /// Takes a kept picture into this store (the member's evidence store) from the session it was taken in. It lives for its
    /// own lifetime from now, whatever happens to that session. `site` says where it was taken.
    pub fn accept_evidence(&mut self, evidence: Evidence, site: &str) -> Reply {
        self.accept_work_evidence(evidence, site, "", &[])
    }

    fn matching_original(&self, entry: &Entry) -> Option<&Entry> {
        self.owner.as_ref()?;
        let sha = entry.metadata.as_ref()?.get("sha256")?.as_str()?;
        self.entries.iter().find(|e| {
            e.sealed
                && e.size == entry.bytes()
                && e.metadata
                    .as_ref()
                    .and_then(|m| m.get("sha256"))
                    .and_then(Value::as_str)
                    == Some(sha)
        })
    }

    /// Whether this member keeps the same original already: then only a record is added, no bytes.
    pub fn shares_original(&self, evidence: &Evidence) -> bool {
        self.matching_original(&evidence.entry).is_some()
    }

    /// What the disk gives back when all of `gone` go: an original that somebody else of them still names stays.
    fn freed_by(&self, gone: &[String], keeps: Option<(&str, &str)>) -> u64 {
        let mut counted = HashSet::new();
        self.entries
            .iter()
            .filter(|held| gone.contains(&held.id))
            .filter(|held| {
                if !held.sealed {
                    return true;
                }
                let shared = keeps == Some(held.binding())
                    || self.entries.iter().any(|other| {
                        !gone.contains(&other.id) && other.binding() == held.binding()
                    });
                !shared && counted.insert(held.binding())
            })
            .map(Entry::bytes)
            .sum()
    }

    pub fn additional_bytes(&self, evidence: &Evidence) -> u64 {
        if self.shares_original(evidence) {
            0
        } else {
            evidence.size()
        }
    }

    fn link_original(&self, entry: &mut Entry, source: &Entry) -> Result<(), &'static str> {
        // A file can change between adoption and retention. Never let a matching label bypass verification.
        if let Some(path) = entry.path.as_deref() {
            let (size, sha) = file_digest(path).map_err(|_| "DOWNLOAD_FAILED")?;
            if size != entry.bytes()
                || entry
                    .metadata
                    .as_ref()
                    .and_then(|m| m.get("sha256"))
                    .and_then(Value::as_str)
                    != Some(&sha)
            {
                return Err("FILE_HASH_MISMATCH");
            }
        }
        let directory = self
            .spool
            .as_ref()
            .ok_or("DOWNLOAD_FAILED")?
            .directory
            .join(&entry.id);
        let path = directory.join("original");
        let from = source.path.as_deref().ok_or("DOWNLOAD_FAILED")?;
        if !fs::symlink_metadata(from).is_ok_and(|m| m.is_file()) {
            return Err("DOWNLOAD_FAILED");
        }
        private_directory(&directory).map_err(|_| "DOWNLOAD_FAILED")?;
        if fs::hard_link(from, &path).is_err() {
            let _ = fs::remove_dir(&directory);
            return Err("DOWNLOAD_FAILED");
        }
        let (site, id) = source.binding();
        entry.original = Some((site.into(), id.into()));
        entry.path = Some(path);
        entry.directory = Some(directory);
        entry.leaf = "original".into();
        entry.sealed = true;
        entry.size = source.size;
        entry.reserved = 0;
        entry.data = None;
        Ok(())
    }

    /// What has to go so that `size` more bytes can be kept as `id`: nothing, or the oldest of what `spare` names. `None` when that
    /// is not enough. `over` is how much the vaults of all members would be over their limit. Nothing is removed here.
    pub fn room_for_evidence(
        &self,
        id: &str,
        size: u64,
        over: u64,
        spare: impl Fn(&Map<String, Value>) -> bool,
    ) -> Option<Vec<String>> {
        if self.position(id).is_some() {
            return Some(Vec::new());
        }
        let kept = self.entries.iter().filter_map(|entry| {
            let metadata = entry.metadata.as_ref()?;
            Some((entry, metadata))
        });
        let mut items = kept.clone().count();
        let mut held = self.total + self.file_bytes;
        let (mut spared, mut freed) = (Vec::new(), 0);
        // After a restart they stand in the order in which the directory gave them.
        let mut oldest: Vec<_> = kept.filter(|(_, metadata)| spare(metadata)).collect();
        oldest.sort_by(|(a, _), (b, _)| (a.created, &a.id).cmp(&(b.created, &b.id)));
        let mut oldest = oldest.into_iter();
        while items >= self.shared.kept().0 || held + size > self.shared.kept().1 || freed < over {
            let (entry, _) = oldest.next()?;
            let bytes = if entry.sealed
                && self.entries.iter().any(|other| {
                    other.id != entry.id
                        && other.binding() == entry.binding()
                        && !spared.contains(&other.id)
                }) {
                0
            } else {
                entry.bytes()
            };
            items -= 1;
            held = held.saturating_sub(bytes);
            freed += bytes;
            spared.push(entry.id.clone());
        }
        Some(spared)
    }

    /// `spared` go once this one is safe (`room_for_evidence`): until then both are held, and the limits count without them.
    pub fn accept_work_evidence(
        &mut self,
        evidence: Evidence,
        site: &str,
        work: &str,
        spared: &[String],
    ) -> Reply {
        self.accept_reserved(evidence, site, work, spared, false)
    }

    /// `reserved`: the room for the sealed bytes was counted before (`SharedUsage::reserve_sealed`).
    pub fn accept_reserved(
        &mut self,
        evidence: Evidence,
        site: &str,
        work: &str,
        spared: &[String],
        reserved: bool,
    ) -> Reply {
        if !self.authorized() {
            return Reply::status("AUTH_REQUIRED");
        }
        let mut entry = evidence.entry;
        if let Some(at) = self.position(&entry.id) {
            return Reply::ok(Value::Object(
                self.entries[at].metadata.clone().unwrap_or_default(),
            ));
        }
        let size = entry
            .data
            .as_ref()
            .map_or(entry.size, |data| data.len() as u64);
        let items = self
            .entries
            .iter()
            .filter(|held| held.metadata.is_some() && !spared.contains(&held.id))
            .count();
        let source = self.matching_original(&entry);
        let leaving = self.freed_by(spared, source.map(Entry::binding));
        let held = (self.total + self.file_bytes).saturating_sub(leaving);
        if items >= self.shared.kept().0
            || held + if source.is_some() { 0 } else { size } > self.shared.kept().1
        {
            return Reply::status("ARTIFACT_LIMIT");
        }
        if let Some(source) = source {
            if let Err(status) = self.link_original(&mut entry, source) {
                return Reply::status(status);
            }
            self.file_items += 1;
        } else if self.sealer.is_some() {
            if let Err(status) = self.seal_in(&mut entry, size, site, false, reserved) {
                return Reply::status(status);
            }
        } else if entry.data.is_none() {
            if let Err(status) = self.move_in(&mut entry, size) {
                return Reply::status(status);
            }
        }
        let now = self.now();
        entry.serial = self.bump_serial();
        self.access_order += 1;
        entry.last_access = self.access_order;
        entry.created = now;
        entry.retention = Retention::Pinned;
        entry.uses = 0;
        entry.delivered = false;
        entry.delivered_at = 0;
        entry.redeliver_until = None;
        entry.ranges.clear();
        entry.expires_at = i64::MIN;
        if let Some(meta) = entry.metadata.as_mut() {
            meta.insert("retained".into(), Value::Bool(true));
            meta.insert("site_id".into(), Value::String(site.to_owned()));
            meta.remove("work_session");
            if !work.is_empty() {
                meta.insert("work_session".into(), Value::String(work.to_owned()));
            }
        }
        refresh(&mut entry, &self.limits(), now);
        if entry.data.is_some() {
            self.total += size;
            self.track(&entry, true);
        }
        let metadata = Value::Object(entry.metadata.clone().unwrap_or_default());
        self.entries.push(entry);
        Reply::ok(metadata)
    }

    /// Takes the file of a kept artifact into this store's spool. The bytes are read once to check them against the digest
    /// the artifact was stored under; the file then changes directories with a rename (nothing is copied, nothing is held
    /// in memory), or, when the two spools are on different file systems, is copied in pieces to a partial file that is
    /// checked and renamed. A move that cannot be done leaves nothing behind in this spool and the file where it was.
    fn move_in(&mut self, entry: &mut Entry, size: u64) -> Result<(), &'static str> {
        let Some(spool) = self.spool.as_ref() else {
            return Err("ARTIFACT_LIMIT");
        };
        let Some(from) = entry.path.clone() else {
            return Err("NOT_OBSERVED");
        };
        let directory = spool.directory.join(&entry.id);
        let to = directory.join(&entry.leaf);
        let expected = entry
            .metadata
            .as_ref()
            .and_then(|meta| meta.get("sha256"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or("NOT_OBSERVED")?;
        let (found_size, found) =
            file_digest(&from).map_err(|error| storage_error(&error, "DOWNLOAD_FAILED"))?;
        if found_size != size || found != expected {
            return Err("FILE_HASH_MISMATCH");
        }
        private_directory(&directory).map_err(|error| storage_error(&error, "DOWNLOAD_FAILED"))?;
        if fs::rename(&from, &to).is_err() {
            if let Err(status) = copy_verified(&from, &to, &expected) {
                let _ = fs::remove_dir_all(&directory);
                return Err(status);
            }
        }
        // The bytes are counted here once the file is here; the session gives its count up when it lets go.
        self.charge(size);
        self.file_items += 1;
        entry.path = Some(to);
        entry.directory = Some(directory);
        entry.reserved = size;
        Ok(())
    }

    /// Takes what was kept into this store's spool sealed, whatever it was in the session: a picture held in memory or the
    /// file of a large frame, the latter streamed through the sealer in one pass that also yields its digest. Nothing plain
    /// is written; a refusal leaves nothing behind in this spool and the session's copy where it was.
    fn seal_in(
        &mut self,
        entry: &mut Entry,
        size: u64,
        site: &str,
        charged: bool,
        counted: bool,
    ) -> Result<(), &'static str> {
        let (Some(spool), Some(sealer)) = (self.spool.as_ref(), self.sealer.clone()) else {
            // What is kept has no place on the disk: that is a failure of the disk, not a limit somebody reached.
            return Err("DOWNLOAD_FAILED");
        };
        let expected = entry
            .metadata
            .as_ref()
            .and_then(|meta| meta.get("sha256"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or("NOT_OBSERVED")?;
        let name = entry
            .metadata
            .as_ref()
            .and_then(|meta| meta.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("evidence");
        let leaf = if entry.leaf.is_empty() {
            safe_leaf(name)
        } else {
            entry.leaf.clone()
        };
        // The record that commits the artifact lies beside it, also under names that begin like its own; a file that happens to have
        // such a name gets another.
        let leaf = if leaf.starts_with(EVIDENCE_RECORD) {
            format!("file-{leaf}")
        } else {
            leaf
        };
        let directory = spool.directory.join(&entry.id);
        let to = directory.join(&leaf);
        let aad = seal_aad(self.owner.as_deref(), site, &entry.id);
        private_directory(&directory).map_err(|error| storage_error(&error, "DOWNLOAD_FAILED"))?;
        let sealed = match (&entry.data, &entry.path) {
            (Some(bytes), _) => {
                if format!("{:x}", Sha256::digest(&bytes[..])) != expected {
                    Err("FILE_HASH_MISMATCH")
                } else {
                    sealer
                        .seal_bytes(bytes, &to, &aad)
                        .map_err(|error| storage_error(&error, "DOWNLOAD_FAILED"))
                }
            }
            (None, Some(from)) => match sealer.seal_file(from, &to, &aad) {
                Ok((found_size, found)) if found_size == size && found == expected => Ok(()),
                Ok(_) => Err("FILE_HASH_MISMATCH"),
                Err(error) => Err(storage_error(&error, "DOWNLOAD_FAILED")),
            },
            (None, None) => Err("NOT_OBSERVED"),
        };
        if let Err(status) = sealed {
            let _ = fs::remove_dir_all(&directory);
            return Err(status);
        }
        if !charged {
            self.charge(size);
        }
        self.file_items += 1;
        entry.data = None;
        entry.path = Some(to);
        entry.directory = Some(directory);
        entry.leaf = leaf;
        entry.reserved = size;
        entry.size = size;
        if !counted {
            SharedUsage::add(&self.shared.sealed_bytes, size);
        }
        entry.sealed = true;
        Ok(())
    }

    /// What is needed to take a kept artifact back after a restart: who it is the member's, where it was taken, and what
    /// the store knows of it. `None` unless it is a sealed file.
    pub fn evidence_record(&self, id: &str) -> Option<Value> {
        let entry = self
            .entries
            .iter()
            .find(|entry| entry.id == id && entry.sealed)?;
        let metadata = entry.metadata.clone()?;
        Some(json!({
            "id": entry.id,
            "member": self.owner,
            "evidence_version": if entry.original.is_some(){3}else{2},
            "original":entry.original,
            "site": metadata.get("site_id").cloned().unwrap_or(Value::Null),
            "leaf": entry.leaf,
            "size": entry.size,
            "created": entry.created,
            "expires_at": entry.expires_at,
            "metadata": Value::Object(metadata),
        }))
    }

    /// Takes a kept artifact back from its record and the directory that holds its sealed file (after a restart). Nothing is
    /// read: whether the bytes are still what was sealed is for the one who made the record to have checked. A record that
    /// is not this member's, or whose file is not there under its own name, is refused.
    pub fn adopt_sealed(&mut self, record: &Value, directory: &Path) -> Result<(), &'static str> {
        match record.get("evidence_version") {
            None if record["metadata"].get("work_session").is_none() => (),
            Some(v) if (v == 2 || v == 3) && record["site"] == record["metadata"]["site_id"] => (),
            _ => return Err("INVALID_INPUT"),
        }
        if !self.authorized() {
            return Err("AUTH_REQUIRED");
        }
        if self.sealer.is_none() {
            return Err("ARTIFACT_UNAVAILABLE");
        }
        let field = |name: &str| record.get(name);
        let id = field("id").and_then(Value::as_str).ok_or("INVALID_INPUT")?;
        let leaf = field("leaf")
            .and_then(Value::as_str)
            .ok_or("INVALID_INPUT")?;
        let size = field("size")
            .and_then(Value::as_u64)
            .ok_or("INVALID_INPUT")?;
        let created = field("created")
            .and_then(Value::as_i64)
            .ok_or("INVALID_INPUT")?;
        let expires_at = field("expires_at")
            .and_then(Value::as_i64)
            .ok_or("INVALID_INPUT")?;
        let metadata = field("metadata")
            .and_then(Value::as_object)
            .cloned()
            .ok_or("INVALID_INPUT")?;
        if !is_file_id(id)
            || safe_leaf(leaf) != leaf
            || field("member").and_then(Value::as_str) != self.owner.as_deref()
            || directory.file_name().and_then(|name| name.to_str()) != Some(id)
            || metadata.get("id").and_then(Value::as_str) != Some(id)
            || metadata.get("bytes").and_then(Value::as_u64) != Some(size)
        {
            return Err("ARTIFACT_UNAVAILABLE");
        }
        let path = directory.join(leaf);
        if !fs::symlink_metadata(&path).is_ok_and(|found| found.is_file()) {
            return Err("ARTIFACT_UNAVAILABLE");
        }
        if self.position(id).is_some() {
            return Ok(());
        }
        let now = self.now();
        let serial = self.bump_serial();
        self.next_batch += 1;
        self.access_order += 1;
        let entry = Entry {
            id: id.to_owned(),
            serial,
            kind: "",
            retention: Retention::Pinned,
            batch: self.next_batch,
            data: None,
            path: Some(path),
            directory: Some(directory.to_path_buf()),
            leaf: leaf.to_owned(),
            reserved: size,
            created: created.min(now),
            last_access: self.access_order,
            delivered: false,
            delivered_at: 0,
            redeliver_until: None,
            ranges: Vec::new(),
            expires_at,
            metadata: Some(metadata),
            uses: 0,
            attachment: None,
            size,
            hash: Sha256::new(),
            upload: None,
            writing: None,
            name_lease: None,
            sealed: true,
            original: if record["evidence_version"] == 3 {
                Some(
                    serde_json::from_value(record["original"].clone())
                        .map_err(|_| "INVALID_INPUT")?,
                )
            } else {
                None
            },
        };
        let mut entry = entry;
        if self.entries.iter().any(|e| e.binding() == entry.binding()) {
            entry.reserved = 0;
        }
        SharedUsage::add(&self.shared.sealed_bytes, entry.reserved);
        self.charge(entry.reserved);
        self.file_items += 1;
        self.entries.push(entry);
        Ok(())
    }

    pub fn has(&self, id: &str) -> bool {
        self.position(id).is_some()
    }

    /// Gives an artifact up without a word to anyone (what was kept could not be made safe): its files and its counts go.
    pub fn discard(&mut self, id: &str) {
        self.remove(id, None);
    }

    /// What this store holds, for an operator.
    pub fn capture_usage(&self) -> StoreUsage {
        let mut usage = StoreUsage {
            file_items: self.file_items,
            file_bytes: self.file_bytes,
            ..Default::default()
        };
        for entry in self.entries.iter().filter(|entry| entry.metadata.is_some()) {
            let Some(data) = entry.data.as_ref() else {
                continue;
            };
            usage.items += 1;
            usage.bytes += data.len() as u64;
            if entry.retention == Retention::Pinned {
                usage.pinned_items += 1;
                usage.pinned_bytes += data.len() as u64;
            }
        }
        usage
    }

    /// The client confirmed receipt of `length` bytes from `start` of a deferred read.
    pub fn acknowledge(&mut self, ticket: &Ticket, start: i64, length: i64) {
        let now = self.now();
        let limits = self.limits();
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.id == ticket.id && entry.serial == ticket.serial)
        {
            record_delivery(entry, &limits, start, length, now);
        }
    }

    pub fn list(&mut self) -> Reply {
        if !self.authorized() {
            return Reply::status("AUTH_REQUIRED");
        }
        let now = self.now();
        let mut artifacts: Vec<Value> = self
            .entries
            .iter()
            .filter(|entry| entry.metadata.is_some() && entry.expires_at > now)
            .filter_map(|entry| entry.metadata.clone().map(Value::Object))
            .collect();
        if self.shared.policy.get().is_some() {
            for item in &mut artifacts {
                item["preserved"] = json!(if self.origin == "evidence" {
                    "member"
                } else {
                    "work_session"
                });
            }
        }
        Reply::ok(json!({"artifacts": artifacts}))
    }

    // ---- attachments --------------------------------------------------------------------------

    fn unseal(&self, entry: &Entry, buffer: &mut [u8]) -> Result<(), &'static str> {
        let site = entry
            .metadata
            .as_ref()
            .and_then(|m| m.get("site_id"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        self.sealer
            .as_ref()
            .ok_or("ARTIFACT_UNAVAILABLE")?
            .read_at(
                entry.path.as_deref().ok_or("ARTIFACT_UNAVAILABLE")?,
                &seal_aad(self.owner.as_deref(), site, &entry.id),
                buffer,
                0,
            )
            .map_err(|_| "ARTIFACT_UNAVAILABLE")
    }
    fn capture_path(&mut self, id: &str) -> Result<PathBuf, &'static str> {
        let at = self.position(id).ok_or("NOT_OBSERVED")?;
        if let Some(disk) = &self.entries[at].attachment {
            return Ok(disk.path.clone());
        }
        let bytes = self.entries[at].bytes();
        let directory = self
            .spool
            .as_ref()
            .ok_or("UPLOAD_TARGET_UNSUPPORTED")?
            .directory
            .join(id);
        let path = directory.join(format!("{id}.png"));
        let _writing = self.reserve(bytes, None)?;
        let disk = Disk {
            directory: directory.clone(),
            path: path.clone(),
            reserved: bytes,
        };
        let at = self.position(id).ok_or("NOT_OBSERVED")?;
        self.entries[at].attachment = Some(disk);
        let written = private_directory(&directory).and_then(|()| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            file.write_all(self.entries[at].data.as_ref().map_or(&[][..], |p| &p[..]))
        });
        if let Err(error) = written {
            if let Some(disk) = self.entries[at].attachment.take() {
                self.drop_disk(&disk.directory, disk.reserved, false);
            }
            return Err(storage_error(&error, "UPLOAD_FAILED"));
        }
        Ok(path)
    }

    pub fn attachments(&mut self, ids: &[String]) -> AttachOutcome {
        if !self.authorized() {
            return AttachOutcome::Status("AUTH_REQUIRED");
        }
        let now = self.now();
        let mut selected = Vec::new();
        for id in ids {
            match self.position(id) {
                Some(at)
                    if self.entries[at].metadata.is_some() && self.entries[at].expires_at > now =>
                {
                    selected.push(id.clone())
                }
                _ => return AttachOutcome::Status("NOT_OBSERVED"),
            }
        }
        let size: u64 = selected
            .iter()
            .filter_map(|id| self.position(id))
            .map(|at| self.entries[at].bytes())
            .sum();
        if size > self.limits().binding {
            return AttachOutcome::Status("FILE_QUOTA");
        }
        let from_paths = size >= ATTACH_FROM_PATH_BYTES
            && !selected
                .iter()
                .any(|id| self.position(id).is_some_and(|at| self.entries[at].sealed));
        if from_paths && self.spool.is_none() {
            return AttachOutcome::Status("UPLOAD_TARGET_UNSUPPORTED");
        }
        if !from_paths
            && self.shared.attachment_bytes.load(Ordering::SeqCst) + size > self.limits().relay
        {
            return AttachOutcome::Status("FILE_QUOTA");
        }
        if from_paths {
            for id in &selected {
                if let Some(at) = self.position(id) {
                    self.entries[at].uses += 1;
                }
            }
        } else {
            SharedUsage::add(&self.shared.attachment_bytes, size);
        }
        let release = self.next_release;
        self.next_release += 1;
        self.releases.insert(
            release,
            Release {
                ids: selected.clone(),
                from_paths,
                size,
            },
        );
        let mut files = Vec::new();
        for id in &selected {
            match self.attach_one(id, from_paths) {
                Ok(file) => files.push(file),
                Err(status) => {
                    self.release(release);
                    return AttachOutcome::Status(status);
                }
            }
        }
        AttachOutcome::Files { files, release }
    }

    fn attach_one(&mut self, id: &str, from_paths: bool) -> Result<AttachedFile, &'static str> {
        let at = self.position(id).ok_or("UPLOAD_FAILED")?;
        let meta = self.entries[at].metadata.clone().unwrap_or_default();
        let text = |key: &str| meta.get(key).and_then(Value::as_str).map(str::to_string);
        let name = text("name").unwrap_or_else(|| format!("{id}.png"));
        let bytes = meta.get("bytes").and_then(Value::as_u64).unwrap_or(0);
        let mut metadata = Map::new();
        metadata.insert("id".into(), json!(id));
        metadata.insert("name".into(), json!(name));
        metadata.insert("bytes".into(), json!(bytes));
        metadata.insert(
            "sha256".into(),
            meta.get("sha256").cloned().unwrap_or(Value::Null),
        );
        metadata.insert(
            "mime_type".into(),
            meta.get("mime_type").cloned().unwrap_or(Value::Null),
        );
        metadata.insert(
            "mime_source".into(),
            json!(if from_paths {
                "browser_path_inference"
            } else {
                "artifact"
            }),
        );
        let entry_leaf = self.entries[at].leaf.clone();
        let entry_path = self.entries[at].path.clone();
        if from_paths && !entry_leaf.is_empty() && name != entry_leaf {
            metadata.insert("attached_name".into(), json!(entry_leaf));
        }
        let metadata = Value::Object(metadata);
        if from_paths {
            let path = match entry_path {
                Some(path) => path,
                None => self.capture_path(id)?,
            };
            return Ok(AttachedFile {
                payload: Payload::Path(path),
                metadata,
            });
        }
        let mut buffer = vec![0u8; bytes as usize];
        match (&self.entries[at].path, &self.entries[at].data) {
            _ if self.entries[at].sealed => self.unseal(&self.entries[at], &mut buffer)?,
            (Some(path), _) => read_range(path, &mut buffer, 0).map_err(|_| "UPLOAD_FAILED")?,
            (None, Some(data)) => buffer.copy_from_slice(data),
            _ => return Err("UPLOAD_FAILED"),
        }
        Ok(AttachedFile {
            payload: Payload::Buffer {
                name,
                mime_type: text("mime_type").unwrap_or_default(),
                bytes: buffer,
            },
            metadata,
        })
    }

    /// Gives back what an attachment held. Calling it again is harmless.
    pub fn release(&mut self, release: u64) {
        let Some(held) = self.releases.remove(&release) else {
            return;
        };
        if !held.from_paths {
            SharedUsage::sub(&self.shared.attachment_bytes, held.size);
            return;
        }
        for id in held.ids {
            if let Some(at) = self.position(&id) {
                self.entries[at].uses = self.entries[at].uses.saturating_sub(1);
            } else if let Some(at) = self.orphans.iter().position(|entry| entry.id == id) {
                self.orphans[at].uses = self.orphans[at].uses.saturating_sub(1);
                if self.orphans[at].uses == 0 {
                    let entry = self.orphans.remove(at);
                    self.remove_file(&entry);
                }
            }
        }
    }
}

/// The size and SHA-256 of a file, read in pieces.
fn file_digest(path: &Path) -> std::io::Result<(u64, String)> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; FILE_CHUNK as usize];
    let mut size = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        size += read as u64;
    }
    Ok((size, hex(&hasher.finalize())))
}

/// Copies a file in pieces to a partial file next to `to`, checks its digest and renames it into place; nothing is left
/// at `to` or beside it when the copy fails or the digest differs.
fn copy_verified(from: &Path, to: &Path, expected: &str) -> Result<(), &'static str> {
    let mut partial = to.as_os_str().to_owned();
    partial.push(".part");
    let partial = PathBuf::from(partial);
    let copied = (|| -> std::io::Result<String> {
        let mut source = fs::File::open(from)?;
        let mut target = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&partial)?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; FILE_CHUNK as usize];
        let mut unwritten = 0;
        loop {
            let read = source.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
            target.write_all(&buffer[..read])?;
            unwritten += read;
            // Whoever saves something small meanwhile waits for what is not on the disk yet: that is never the whole file.
            if unwritten >= 4 << 20 {
                target.sync_data()?;
                unwritten = 0;
            }
        }
        target.sync_all()?;
        Ok(hex(&hasher.finalize()))
    })();
    let outcome = match copied {
        Ok(digest) if digest == expected => {
            fs::rename(&partial, to).map_err(|error| storage_error(&error, "DOWNLOAD_FAILED"))
        }
        Ok(_) => Err("FILE_HASH_MISMATCH"),
        Err(error) => Err(storage_error(&error, "DOWNLOAD_FAILED")),
    };
    if outcome.is_err() {
        let _ = fs::remove_file(&partial);
    }
    outcome
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn safe_integer(value: &Value) -> Option<i64> {
    let number = value.as_i64().or_else(|| {
        value
            .as_f64()
            .filter(|f| f.fract() == 0.0 && f.abs() <= 9_007_199_254_740_991.0)
            .map(|f| f as i64)
    })?;
    (number.abs() <= 9_007_199_254_740_991).then_some(number)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directory(tag: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("reach-copy-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn a_copy_across_file_systems_is_checked_before_it_is_put_in_place() {
        let root = directory("ok");
        let from = root.join("from.bin");
        let bytes = vec![7u8; 3 * FILE_CHUNK as usize + 11];
        fs::write(&from, &bytes).unwrap();
        let digest = hex(&Sha256::digest(&bytes));
        let to = root.join("to.bin");
        assert_eq!(copy_verified(&from, &to, &digest), Ok(()));
        assert_eq!(fs::read(&to).unwrap(), bytes);
        assert!(from.exists(), "the source is the caller's to remove");
        assert!(!root.join("to.bin.part").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_copy_whose_digest_differs_leaves_nothing_behind() {
        let root = directory("bad");
        let from = root.join("from.bin");
        fs::write(&from, b"some bytes").unwrap();
        let to = root.join("to.bin");
        assert_eq!(
            copy_verified(&from, &to, &"0".repeat(64)),
            Err("FILE_HASH_MISMATCH")
        );
        assert!(!to.exists() && !root.join("to.bin.part").exists());
        assert_eq!(
            copy_verified(&root.join("missing.bin"), &to, &"0".repeat(64)),
            Err("DOWNLOAD_FAILED")
        );
        assert!(!to.exists() && !root.join("to.bin.part").exists());
        let _ = fs::remove_dir_all(&root);
    }
}
