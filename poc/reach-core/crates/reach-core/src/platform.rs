//! The server behind the accounts, for its administrators: the public address and certificates (carried out by
//! `reach-edge`), backups of the state, how long records are kept, and how the machine is doing.
//!
//! The gateway let only a platform administrator through, and only with the password given again for a change. What was done
//! is written to the journal here.
use crate::{
    config::EdgeLink,
    desktop, migrate,
    parcel::{self, Unfit},
    workers::Workers,
};
use axum::http::StatusCode;
use base64::{engine::general_purpose::STANDARD, Engine};
use futures_util::future::BoxFuture;
use reach_edge::service::{ask, WENT_BACK};
use reach_gateway::member::{
    console::api::{Asker, Platform, Refused},
    journal::{self, Entry},
    MemberAuth,
};
use reach_state::StateStore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs, io,
    io::{Read, Seek, Write},
    os::unix::fs::{DirBuilderExt, FileExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

pub(crate) type Answer = Result<Value, Refused>;

const DAY: u64 = 86_400_000;
/// How many backups are kept on the server at most.
pub(crate) const BACKUPS: usize = 50;

/// Somebody who runs commands on the server administers it as `operator`; what happens by itself is told as `reach`.
const ITSELF: &str = "reach";

pub(crate) struct Server {
    pub auth: MemberAuth,
    pub workers: Arc<Workers>,
    pub desktops: Option<Arc<desktop::Manager>>,
    pub store: StateStore,
    pub edge: Option<EdgeLink>,
    /// What messages are sent with.
    pub curl: Option<PathBuf>,
    pub state_dir: PathBuf,
    /// Checks a snapshot of the state before it is kept or taken back.
    pub key: Arc<reach_state::native_intent::NativeIntentKey>,
    pub mode: crate::config::StateStartup,
    /// Ends the Core so that the service manager starts it again.
    pub restart: CancellationToken,
    pub upload: Arc<reach_sync::Mutex<Transfer>>,
    pub started: Instant,
    pub engines: Vec<(&'static str, bool)>,
}

async fn restart_for_restore(calls: Arc<crate::restart::Restart>, restart: CancellationToken) {
    // Give the answer time to go out before refusing new calls.
    tokio::time::sleep(Duration::from_millis(800)).await;
    calls.drain(true);
    let until = Instant::now() + RESTORE_WAITS;
    while calls.calls() > 0 && Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    restart.cancel();
}

#[tokio::test]
async fn restore_drains_existing_calls_and_takes_no_new_ones() {
    let calls = Arc::new(crate::restart::Restart::default());
    let running = calls.enter().unwrap();
    let restart = CancellationToken::new();
    let task = tokio::spawn(restart_for_restore(calls.clone(), restart.clone()));
    tokio::time::timeout(Duration::from_secs(5), async {
        while !calls.draining() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(calls.enter().is_none());
        assert!(!restart.is_cancelled());
        drop(running);
        task.await.unwrap();
        assert!(restart.is_cancelled());
    })
    .await
    .unwrap();
}

#[derive(Default)]
pub(crate) struct Transfer {
    preparing: Option<String>,
    ready: Option<Upload>,
}

impl Transfer {
    fn available(&self, owner: &str) -> Result<(), Refused> {
        if let Some(who) = &self.preparing {
            return Err(Refused::conflict(if who == owner {
                "Your other window is preparing a backup. Wait for it to finish."
            } else {
                "Another administrator is preparing a backup. Try again later."
            }));
        }
        if let Some(u) = self
            .ready
            .as_ref()
            .filter(|u| !u.complete && u.owner != owner && u.at.elapsed() <= UPLOAD_TIME)
        {
            return Err(Refused::conflict(if u.download {
                "Another administrator is downloading a backup. Try again later."
            } else {
                "Another administrator is uploading a backup. Try again later."
            }));
        }
        Ok(())
    }
}

struct Preparing(Arc<reach_sync::Mutex<Transfer>>);

impl Preparing {
    fn start(slot: &Arc<reach_sync::Mutex<Transfer>>, owner: &str) -> Result<Self, Refused> {
        let mut transfer = slot.lock().unwrap();
        // What the same person began before goes on until the new one is there to take its place.
        transfer.available(owner)?;
        transfer.preparing = Some(owner.to_owned());
        Ok(Self(slot.clone()))
    }
}

impl Drop for Preparing {
    fn drop(&mut self) {
        self.0.lock().unwrap().preparing = None;
    }
}

#[test]
fn preparing_a_backup_blocks_both_administrators_until_packing_ends() {
    let slot = Arc::new(reach_sync::Mutex::new(Transfer {
        preparing: None,
        ready: Some(Upload {
            id: "first".into(),
            owner: "private-id".into(),
            file: tempfile::tempfile().unwrap(),
            offset: 0,
            last: None,
            complete: false,
            download: true,
            backup: String::new(),
            at: Instant::now(),
        }),
    }));
    let packing = Preparing::start(&slot, "private-id").unwrap();
    // Until there is something to take its place, what this person began before stays.
    assert!(slot.lock().unwrap().ready.is_some());
    for (owner, who) in [
        ("private-id", "Your other window"),
        ("other", "Another administrator"),
    ] {
        assert!(Preparing::start(&slot, owner).is_err());
        let refusal = slot.lock().unwrap().available(owner).unwrap_err();
        assert!(refusal.message.starts_with(who));
        assert!(!refusal.message.contains("private-id"));
    }
    drop(packing);
    assert!(Preparing::start(&slot, "private-id").is_ok());
}

pub(crate) struct Upload {
    id: String,
    owner: String,
    file: fs::File,
    offset: u64,
    last: Option<u64>,
    complete: bool,
    download: bool,
    backup: String,
    at: Instant,
}

impl Upload {
    fn part(&mut self, at: u64) -> Answer {
        if self.last != Some(at) && (self.complete || self.offset != at) {
            return Err(Refused::conflict(
                "Ask for the next part or repeat the last part.",
            ));
        }
        let bytes = self
            .file
            .metadata()
            .map_err(|_| unavailable("Backup unavailable."))?
            .len();
        let mut part = vec![0; (bytes - at).min(120_000) as usize];
        self.file
            .read_exact_at(&mut part, at)
            .map_err(|_| unavailable("Backup unavailable."))?;
        self.last = Some(at);
        self.offset = at + part.len() as u64;
        self.at = Instant::now();
        self.complete = self.offset == bytes;
        Ok(json!({"download":self.id,"at":self.offset,"bytes":bytes,"data":STANDARD.encode(part)}))
    }

    fn receive(&mut self, at: u64, part: &[u8], directory: &Path) -> Answer {
        if self.last == Some(at) {
            let mut previous = vec![0; part.len()];
            if at.checked_add(part.len() as u64) != Some(self.offset)
                || self.file.read_exact_at(&mut previous, at).is_err()
                || previous != part
            {
                return Err(Refused::conflict(
                    "This part differs from the one received. Send the same bytes again.",
                ));
            }
        } else {
            if self.offset != at {
                return Err(Refused::conflict(
                    "A part is missing. Send the next part in order.",
                ));
            }
            let _writing = crate::file_limits::reserve(directory, part.len() as u64)
                .ok_or_else(|| unavailable("Disk space is low. Free space before uploading."))?;
            if self.file.write_all_at(part, at).is_err() {
                self.file
                    .set_len(at)
                    .map_err(|_| unavailable("Cannot discard the partial upload."))?;
                return Err(unavailable(
                    "Cannot write the upload. Check the free disk space.",
                ));
            }
            self.last = Some(at);
            self.offset += part.len() as u64;
        }
        self.at = Instant::now();
        Ok(json!({"upload": self.id, "received": self.offset}))
    }
}

#[test]
fn a_lost_backup_reply_can_be_requested_again_in_either_direction() {
    let dir = tempfile::tempdir().unwrap();
    let mut u = Upload {
        id: "transfer".into(),
        owner: "owner".into(),
        file: tempfile::tempfile_in(dir.path()).unwrap(),
        offset: 0,
        last: None,
        complete: false,
        download: false,
        backup: String::new(),
        at: Instant::now(),
    };
    let first = vec![1; 120000];
    assert!(u.receive(0, &first, dir.path()).is_ok());
    let sent = u.receive(120000, b"end", dir.path()).ok().unwrap();
    assert!(u.receive(120000, b"bad", dir.path()).is_err());
    assert_eq!(u.receive(120000, b"end", dir.path()).ok().unwrap(), sent);
    assert_eq!(u.file.metadata().unwrap().len(), 120003);
    u.offset = 0;
    u.last = None;
    u.download = true;
    let part = u.part(0).ok().unwrap();
    assert_eq!(u.part(0).ok().unwrap(), part);
    assert!(u.part(1).is_err());
    let last = u.part(120000).ok().unwrap();
    assert_eq!(last["data"], STANDARD.encode(b"end"));
    assert!(u.complete);
    assert_eq!(u.part(120000).ok().unwrap(), last);
    assert!(u.part(0).is_err());
}

/// So long a restore waits for the calls under way. The longest one is given up by its client before that.
const RESTORE_WAITS: Duration = Duration::from_secs(150);
/// An upload nobody goes on with is dropped.
const UPLOAD_TIME: Duration = Duration::from_secs(600);

pub(crate) fn unavailable(text: &str) -> Refused {
    Refused::unavailable(text)
}

pub(crate) fn parsed<T: for<'de> Deserialize<'de>>(input: Value) -> Result<T, Refused> {
    serde_json::from_value(input).map_err(|_| Refused::invalid("Invalid request."))
}

pub(crate) async fn apart<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Refused> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| unavailable("The server could not do this. Try again in a moment."))
}

pub(crate) fn iso(ms: u64) -> String {
    reach_gateway::sites::iso_date(ms)
}

// ---- the edge

impl Server {
    async fn edge(&self, op: &'static str, input: Value) -> Answer {
        let socket = self
            .edge
            .as_ref()
            .ok_or_else(|| unavailable("This server has no reach-edge service."))?
            .socket
            .clone();
        match apart(move || ask(&socket, op, input, Duration::from_secs(90))).await? {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(refused)) => Err(Refused::conflict(refused.0)),
            Err(_) => Err(unavailable(
                "The service that manages the address (reach-edge) does not answer.",
            )),
        }
    }

    pub(crate) async fn network(&self) -> Answer {
        let mut state = self.edge("state", json!({})).await?;
        self.told(&state);
        let open = self.workers.session_counts().await;
        state["open"] = json!({"browsers": json!(open),
            "desktops": self.desktops.as_ref().map_or(0, |d| d.live_count())});
        Ok(state)
    }

    pub(crate) fn note(
        &self,
        asker: &str,
        action: &str,
        kind: &str,
        target: &str,
        good: bool,
        text: String,
    ) {
        let written = self.auth.note(Entry {
            actor: asker,
            action,
            kind,
            target,
            team: None,
            success: good,
            summary: text,
        });
        if written.is_err() {
            crate::observe::event("journal_not_written", &[("action", &action)]);
        }
    }

    async fn change_network(&self, asker: &Asker, action: &str, mut input: Value) -> Answer {
        let (op, event, kind): (&'static str, &str, &str) = match action {
            "preview" => return self.edge("preview", input).await,
            "save" => ("save", "network_saved", "network"),
            "apply" => ("apply", "network_applied", "network"),
            "confirm" => ("confirm", "network_confirmed", "network"),
            "restore" => ("restore", "network_restored", "network"),
            "forget" => ("forget_former", "former_address_forgotten", "network"),
            "import" => ("import", "certificate_imported", "certificate"),
            "make" => ("make", "certificate_made", "certificate"),
            "issue" => ("issue", "certificate_requested", "certificate"),
            "renew" => ("renew", "certificate_renewal_requested", "certificate"),
            _ => return Err(Refused::invalid("Invalid request.")),
        };
        if !input.is_object() {
            return Err(Refused::invalid("Invalid request."));
        }
        input["actor"] = json!(asker.id);
        // Stated by the edge itself on every request that came in through it, whatever the page says.
        input["through"] = json!(asker.edge);
        let answer = self.edge(op, input.clone()).await;
        let target = match (&answer, kind) {
            (Ok(done), "certificate") => done["certificate"]["names"]
                .as_array()
                .map(|names| {
                    let names: Vec<_> = names.iter().filter_map(Value::as_str).collect();
                    names.join(", ")
                })
                .or_else(|| input["host"].as_str().map(str::to_owned))
                .unwrap_or_else(|| "certificate".into()),
            (Ok(done), _) => done["origin"]
                .as_str()
                .or(done["active"]["host"].as_str())
                .unwrap_or("address")
                .to_owned(),
            (Err(_), _) => "address".into(),
        };
        let told = match (&answer, op) {
            (Err(why), _) => why.message.clone(),
            (Ok(done), "save") => format!(
                "Saved {} for later use",
                done["desiredOrigin"].as_str().unwrap_or("the address")
            ),
            (Ok(_), "apply") => "Put on trial until somebody confirms it".into(),
            (Ok(_), "confirm") => "Confirmed at the new address".into(),
            (Ok(_), "restore") => "Went back to the address of before".into(),
            (Ok(done), "import" | "make") => format!(
                "Valid until {}",
                done["certificate"]["notAfter"].as_str().unwrap_or("?")
            ),
            _ => "Started".into(),
        };
        self.note(&asker.id, event, kind, &target, answer.is_ok(), told);
        answer
    }

    /// Writes what the edge did by itself, which nobody asked the Core for.
    pub(crate) async fn catch_up(&self) {
        if self.edge.is_some() {
            if let Ok(state) = self.edge("state", json!({})).await {
                self.told(&state);
            }
        }
    }

    fn told(&self, state: &Value) {
        let last = &state["last"];
        if last["outcome"] != "restored" {
            return;
        }
        let (Some(revision), Some(reason)) = (last["revision"].as_u64(), last["reason"].as_str())
        else {
            return;
        };
        // That is in the journal already, with who did it.
        if reason == WENT_BACK {
            return;
        }
        let target = format!("revision {revision}");
        let known = journal::events(&self.store)
            .is_ok_and(|events| events.iter().any(|event| event.target == target));
        if !known {
            let gone = last["origin"].as_str().unwrap_or("the new address");
            self.note(
                ITSELF,
                "network_restored",
                "network",
                &target,
                true,
                format!("{gone} was taken back: {reason}"),
            );
        }
    }
}

// ---- backups

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Backup {
    id: String,
    created: u64,
    actor: String,
    /// `manual`, `before_restore` or `imported`.
    kind: String,
    bytes: u64,
    files: u64,
    #[serde(default)]
    checked: Option<u64>,
}

fn valid_backup(id: &str) -> bool {
    id.strip_prefix('b').is_some_and(|rest| {
        (1..=20).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_digit())
    })
}

/// Where the backups of a state are, next to it.
pub(crate) fn backups_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("backups")
}

fn size(root: &Path) -> io::Result<(u64, u64)> {
    let (mut bytes, mut files) = (0, 0);
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let kind = fs::symlink_metadata(entry.path())?;
        if kind.is_dir() {
            let (b, f) = size(&entry.path())?;
            (bytes, files) = (bytes + b, files + f);
        } else {
            (bytes, files) = (bytes + kind.len(), files + 1);
        }
    }
    Ok((bytes, files))
}

fn list(directory: &Path) -> Vec<Backup> {
    let Ok(entries) = fs::read_dir(directory) else {
        return vec![];
    };
    let mut all: Vec<Backup> = entries
        .flatten()
        .filter(|entry| {
            entry
                .path()
                .extension()
                .is_some_and(|extension| extension == "json")
        })
        .filter_map(|entry| serde_json::from_slice(&fs::read(entry.path()).ok()?).ok())
        .filter(|backup: &Backup| valid_backup(&backup.id) && directory.join(&backup.id).is_dir())
        .collect();
    all.sort_by(|a, b| (b.created, &b.id).cmp(&(a.created, &a.id)));
    all
}

/// Takes a verified copy of the state and says what it is.
fn take(
    store: &StateStore,
    directory: &Path,
    actor: &str,
    kind: &str,
    check: impl FnOnce(&reach_state::Txn) -> io::Result<()>,
) -> io::Result<Backup> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)?;
    let created = crate::now();
    let id = format!("b{created}");
    let place = directory.join(&id);
    let mut writing = None;
    store.snapshot_backup_checked(&place, |txn| {
        check(txn)?;
        writing = crate::file_limits::reserve(directory, txn.snapshot_bytes());
        if writing.is_none() {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        Ok(())
    })?;
    let (bytes, files) = size(&place)?;
    let backup = Backup {
        id: id.clone(),
        created,
        actor: actor.to_owned(),
        kind: kind.to_owned(),
        bytes,
        files,
        checked: Some(crate::now()),
    };
    describe(directory, &backup)?;
    Ok(backup)
}

/// Takes a backup out of the list at once and then its files away. What is left when that fails has a name of its own (`GONE`),
/// is no backup any more, and is tried again with every round (`clear_gone`).
fn remove(directory: &Path, id: &str) -> io::Result<()> {
    let gone = directory.join(format!("{id}{GONE}"));
    fs::rename(directory.join(id), &gone)?;
    fs::remove_file(directory.join(format!("{id}.json")))?;
    fs::remove_dir_all(gone)
}

const GONE: &str = ".gone";

/// Finishes what was interrupted in the directory of the backups: files of deleted backups go, and a whole copy whose
/// description was never written gets one. Says how many deleted ones are still there.
fn clear_gone(directory: &Path) -> usize {
    let Ok(entries) = fs::read_dir(directory) else {
        return 0;
    };
    let mut left = 0;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let described = |id: &str| directory.join(format!("{id}.json"));
        if let Some(id) = name.strip_suffix(GONE).filter(|id| valid_backup(id)) {
            // Its description may have outlived it.
            if !directory.join(id).exists() {
                let _ = fs::remove_file(described(id));
            }
            left += usize::from(fs::remove_dir_all(entry.path()).is_err());
        } else if valid_backup(&name) && entry.path().is_dir() && !described(&name).exists() {
            let created = name[1..].parse().unwrap_or(0);
            let found = size(&entry.path()).and_then(|(bytes, files)| {
                describe(
                    directory,
                    &Backup {
                        id: name.clone(),
                        created,
                        actor: ITSELF.into(),
                        kind: "interrupted".into(),
                        bytes,
                        files,
                        checked: None,
                    },
                )
            });
            if found.is_err() {
                crate::observe::event("backup_not_described", &[]);
            }
        }
    }
    left
}

/// Takes away what changes and backups that were cut off have left: at the start, when the state is known to be whole, and daily.
pub(crate) fn clear_leftovers(store: &StateStore, state_dir: &Path) {
    let directory = backups_dir(state_dir);
    match store.clear_leftovers(&[&directory]) {
        Ok(found) if found == Default::default() => (),
        Ok(found) => crate::observe::event(
            "leftovers_cleared",
            &[
                ("removed", &found.removed),
                ("failed", &found.failed),
                ("kept", &found.kept),
            ],
        ),
        Err(error) => crate::observe::event("leftovers_not_cleared", &[("error", &error)]),
    }
    clear_gone(&directory);
}

/// Writes a file so that after a power cut it is the one of before or this one.
fn write_whole(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let directory = path.parent().unwrap_or(Path::new("/"));
    let next = path.with_extension("next");
    let _ = fs::remove_file(&next);
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&next)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&next, path)?;
    fs::File::open(directory)?.sync_all()
}

fn describe(directory: &Path, backup: &Backup) -> io::Result<()> {
    write_whole(
        &directory.join(format!("{}.json", backup.id)),
        &serde_json::to_vec(backup)?,
    )
}

/// Putting one backup back, from the wish of an administrator to what came of it. There is one at a time; it is on the disk before
/// Reach starts again, and the page follows it by its id.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Restore {
    id: String,
    backup: String,
    actor: String,
    asked: u64,
    state: RestoreState,
    /// How often a start began with it. One that ends in the middle leaves the state as it was or as the backup has it, and
    /// putting the same backup back again comes to the same.
    #[serde(default)]
    tries: u32,
    /// The state of before, kept as a backup by the first try.
    #[serde(default)]
    before: Option<String>,
    #[serde(default)]
    ended: u64,
    #[serde(default)]
    text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RestoreState {
    Waiting,
    Running,
    Done,
    Failed,
}

const RESTORE: &str = "restore-job.json";
const RESTORE_TRIES: u32 = 3;
/// Held from looking whether a restore waits to writing the next one down.
static ASKING: std::sync::Mutex<()> = std::sync::Mutex::new(());

impl Restore {
    /// The last one there was. A file that cannot be read is an error and not "none": something was asked for.
    fn last(state_dir: &Path) -> io::Result<Option<Self>> {
        match fs::read(state_dir.join(RESTORE)) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn open(&self) -> bool {
        matches!(self.state, RestoreState::Waiting | RestoreState::Running)
    }

    fn keep(&self, state_dir: &Path) -> io::Result<()> {
        write_whole(&state_dir.join(RESTORE), &serde_json::to_vec(self)?)
    }

    /// The backup that must stay because it is to be put back.
    fn wanted(state_dir: &Path) -> io::Result<Option<String>> {
        Ok(Self::last(state_dir)?
            .filter(Self::open)
            .map(|job| job.backup))
    }
}

/// Puts a backup back that an administrator chose before this start. The state of now is backed up first, and a backup
/// that cannot be taken back leaves it as it is.
pub(crate) fn restore_if_asked(
    store: &StateStore,
    state_dir: &Path,
    restore: impl FnOnce(&Path) -> io::Result<()>,
    check: impl FnOnce(&reach_state::Txn) -> io::Result<()>,
) {
    let mut job = match Restore::last(state_dir) {
        Ok(Some(job)) if job.open() => job,
        Ok(_) => return,
        Err(error) => {
            crate::observe::event("restore_unreadable", &[("error", &error)]);
            return;
        }
    };
    let directory = backups_dir(state_dir);
    job.state = RestoreState::Running;
    job.tries += 1;
    // Nothing is touched before it is written down that it is begun: a start could otherwise repeat it for ever.
    if let Err(error) = job.keep(state_dir) {
        crate::observe::event("restore_not_begun", &[("error", &error)]);
        return;
    }
    let done = (|| {
        if job.tries > RESTORE_TRIES {
            return Err(io::Error::other(
                "Reach was interrupted each time. The state is the one of before or the one of the backup",
            ));
        }
        if !valid_backup(&job.backup) || !directory.join(&job.backup).is_dir() {
            return Err(io::Error::other("the backup is not there any more"));
        }
        if job.before.is_none() {
            let before = take(store, &directory, &job.actor, "before_restore", check)?;
            job.before = Some(before.id);
            job.keep(state_dir)?;
        }
        restore(&directory.join(&job.backup))
    })();
    let good = done.is_ok();
    job.ended = crate::now();
    (job.state, job.text) = match &done {
        Ok(()) => (
            RestoreState::Done,
            format!(
                "Restored. The state of before is backup {}",
                job.before.as_deref().unwrap_or_default()
            ),
        ),
        Err(error) => {
            crate::observe::event("restore_failed", &[("error", &error)]);
            (
                RestoreState::Failed,
                if job.tries > RESTORE_TRIES {
                    format!("Not finished: {error}")
                } else {
                    format!("Nothing was changed: {error}")
                },
            )
        }
    };
    if let Err(error) = job.keep(state_dir) {
        crate::observe::event("restore_result_not_written", &[("error", &error)]);
    }
    let entry = Entry {
        actor: &job.actor,
        action: "backup_restored",
        kind: "backup",
        target: &job.backup,
        team: None,
        success: good,
        summary: job.text.clone(),
    };
    let _ = journal::record(store, crate::now(), entry);
}

/// Writes a restore down that is to happen at the next start. While one waits or is under way there is no other.
fn ask_restore(state_dir: &Path, job: &Restore) -> Result<(), Refused> {
    let _turn = ASKING.lock().unwrap_or_else(|e| e.into_inner());
    let before = Restore::last(state_dir)
        .map_err(|_| unavailable("Whether another restore waits cannot be read."))?;
    if before.is_some_and(|job| job.open()) {
        return Err(Refused::conflict(
            "A restore was asked for already. Reach starts again for it.",
        ));
    }
    job.keep(state_dir)
        .map_err(|_| unavailable("The restore could not be prepared."))
}

impl Server {
    fn check(&self) -> impl FnOnce(&reach_state::Txn) -> io::Result<()> + Send + 'static {
        let (key, mode) = (self.key.clone(), self.mode.clone());
        let operating = self.workers.settings.operating.clone();
        move |txn| {
            operating.validate(txn)?;
            migrate::verify_startup_history(&mode, &key, txn)
        }
    }

    pub(crate) fn backup_count(&self) -> usize {
        list(&backups_dir(&self.state_dir)).len()
    }

    pub(crate) async fn backups(&self) -> Answer {
        let review = self.auth.recovery_review();
        let events =
            journal::events(&self.store).map_err(|_| unavailable("Cannot read backup history."))?;
        let desktops = crate::desktop::recovery_desktops(&self.store)
            .map_err(|_| unavailable("Cannot inspect desktop access."))?;
        let (directory, state) = (backups_dir(&self.state_dir), self.state_dir.clone());
        let limit = self.workers.evidence().limits.get().backups;
        apart(move || {
            let rows: Vec<_> = list(&directory)
                .into_iter()
                .map(|b| {
                    let fact=|action:&str|events.iter().filter(|e|e.action==action && e.target==b.id && e.success).map(|e|e.time).max();
                    json!({"made":b.created,"checked":b.checked,"exported":fact("backup_exported"),"trial_restored":fact("backup_trial"),"id": b.id, "created": iso(b.created), "actor": b.actor, "kind": b.kind,
                        "bytes": b.bytes, "files": b.files})
                })
                .collect();
            // The one that waits or is being put back, and the last that is over.
            let job = Restore::last(&state);
            let unknown = job.is_err();
            let job = job.ok().flatten();
            let waiting = unknown || job.as_ref().is_some_and(Restore::open);
            let last = job.as_ref().filter(|job| !job.open()).map(|job| {
                json!({"job": job.id, "good": job.state == RestoreState::Done, "id": job.backup,
                    "time": iso(job.ended), "text": job.text})
            });
            let current = job.filter(Restore::open).map(|job| {
                json!({"job": job.id, "id": job.backup, "actor": job.actor, "asked": iso(job.asked), "state": job.state})
            });
            json!({"contents":crate::parcel::contents(),"recovery_desktops":desktops,"recovery_review":review,"backups": rows, "limit": limit, "lastRestore": last, "restore": current,
                "waiting": waiting, "directory": directory.display().to_string()})
        })
        .await
    }

    async fn change_backups(&self, asker: &Asker, action: &str, input: Value) -> Answer {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Chosen {
            id: String,
        }
        let directory = backups_dir(&self.state_dir);
        match action {
            "trial" => {
                let chosen: Chosen = parsed(input)?;
                if !valid_backup(&chosen.id) {
                    return Err(Refused::invalid("Invalid backup."));
                }
                let path = directory.join(&chosen.id);
                let check = self.check();
                let result = apart(move || -> io::Result<()> {
                    let temp = tempfile::tempdir()?;
                    let store = StateStore::open(temp.path().join("metadata"))?;
                    store.recover_empty(&path, |txn| check(txn))?;
                    let _snapshot = store.begin_read()?;
                    Ok(())
                })
                .await?;
                self.note(
                    &asker.id,
                    "backup_trial",
                    "backup",
                    &chosen.id,
                    result.is_ok(),
                    "Trial restore into isolated metadata".into(),
                );
                result.map_err(|_| Refused::conflict("Trial restore failed."))?;
                self.backups().await
            }
            "review" => {
                let chosen: Chosen = parsed(input)?;
                self.auth
                    .release_recovered(&asker.id, &chosen.id)
                    .map_err(|_| Refused::conflict("Recovery review could not be completed."))?;
                self.backups().await
            }
            "create" => {
                let (store, check, actor) = (self.store.clone(), self.check(), asker.id.clone());
                let limits = self.workers.evidence().limits.clone();
                let made = apart(move || {
                    if list(&directory).len() >= limits.get().backups {
                        return Err("The server keeps no more backups. Delete one first.");
                    }
                    take(&store, &directory, &actor, "manual", check).map_err(|error| {
                        crate::observe::event("backup_failed", &[("error", &error)]);
                        "The backup could not be written. Look at the free space of the server."
                    })
                })
                .await?;
                let (good, target, text) = match &made {
                    Ok(b) => (
                        true,
                        b.id.clone(),
                        format!("{} files, {} bytes", b.files, b.bytes),
                    ),
                    Err(why) => (false, "backup".into(), (*why).to_owned()),
                };
                self.note(&asker.id, "backup_created", "backup", &target, good, text);
                made.map_err(Refused::conflict)?;
                self.backups().await
            }
            "delete" | "restore" => {
                let chosen: Chosen = parsed(input)?;
                if !valid_backup(&chosen.id) || !list(&directory).iter().any(|b| b.id == chosen.id)
                {
                    return Err(Refused::conflict("This backup is not there any more."));
                }
                if action == "delete" {
                    let id = chosen.id.clone();
                    let wanted = Restore::wanted(&self.state_dir)
                        .map_err(|_| unavailable("Whether a restore waits cannot be read."))?;
                    if wanted.as_deref() == Some(&*id) {
                        return Err(Refused::conflict("This backup is about to be restored."));
                    }
                    let gone = apart(move || remove(&directory, &id)).await?;
                    let text = if gone.is_ok() {
                        "Deleted"
                    } else {
                        "Not deleted"
                    };
                    self.note(
                        &asker.id,
                        "backup_deleted",
                        "backup",
                        &chosen.id,
                        gone.is_ok(),
                        text.into(),
                    );
                    gone.map_err(|_| unavailable("The backup could not be deleted."))?;
                    return self.backups().await;
                }
                let job = Restore {
                    id: uuid::Uuid::new_v4().to_string(),
                    backup: chosen.id.clone(),
                    actor: asker.id.clone(),
                    asked: crate::now(),
                    state: RestoreState::Waiting,
                    tries: 0,
                    before: None,
                    ended: 0,
                    text: String::new(),
                };
                ask_restore(&self.state_dir, &job)?;
                self.note(
                    &asker.id,
                    "restore_requested",
                    "backup",
                    &chosen.id,
                    true,
                    "Reach restarts and puts the backup back".into(),
                );
                tokio::spawn(restart_for_restore(
                    self.workers.restart.clone(),
                    self.restart.clone(),
                ));
                Ok(json!({"restarting": true, "job": job.id}))
            }
            "export" => self.export(asker, parsed(input)?).await,
            "upload" => self.receive(asker, parsed(input)?),
            "import" => self.import(asker, parsed(input)?).await,
            _ => Err(Refused::invalid("Invalid request.")),
        }
    }

    /// A backup as one sealed file.
    async fn export(&self, asker: &Asker, input: Export) -> Answer {
        if let Some(token) = input.download {
            return self.download(asker, &token, input.at);
        }
        passphrase_fits(&input.passphrase)?;
        let directory = backups_dir(&self.state_dir);
        let backup = list(&directory)
            .into_iter()
            .find(|b| valid_backup(&input.id) && b.id == input.id)
            .ok_or_else(|| Refused::conflict("This backup is not there any more."))?;
        let preparing = Preparing::start(&self.upload, &asker.id)?;
        let writing = crate::file_limits::reserve(
            &directory,
            backup.bytes + backup.bytes / 100 + backup.files * 8192 + 65536,
        )
        .ok_or_else(|| unavailable("Disk space is low. Free space before exporting a backup."))?;
        let backup_id = backup.id.clone();
        let name = format!(
            "reach-backup-{}-{}.reachbackup",
            &iso(backup.created)[..10],
            backup.id
        );
        let state_key = self.workers.settings.state_key.clone();
        let exporter = asker.id.clone();
        let (file, preparing) = apart(move || -> Result<_, Unfit> {
            let _writing = writing;
            let mut file = tempfile::tempfile_in(&directory)?;
            parcel::pack(
                &directory.join(&backup.id),
                backup.created,
                &exporter,
                &input.passphrase,
                &state_key,
                &mut file,
            )?;
            file.rewind()?;
            Ok((file, preparing))
        })
        .await?
        .map_err(|_| unavailable("The backup could not be sealed."))?;
        let id = uuid::Uuid::new_v4().to_string();
        let mut fresh = Upload {
            id: id.clone(),
            owner: asker.id.clone(),
            file,
            offset: 0,
            last: None,
            complete: false,
            download: true,
            backup: backup_id,
            at: Instant::now(),
        };
        // It takes the place of an earlier one only when it can be read.
        fresh.part(0)?;
        (fresh.offset, fresh.last, fresh.complete) = (0, None, false);
        self.upload.lock().unwrap().ready = Some(fresh);
        drop(preparing);
        let mut answer = self.download(asker, &id, 0)?;
        answer["name"] = json!(name);
        Ok(answer)
    }

    fn download(&self, asker: &Asker, id: &str, at: u64) -> Answer {
        let mut slot = self.upload.lock().unwrap();
        let transfer = slot
            .ready
            .as_mut()
            .filter(|u| {
                u.download && u.owner == asker.id && u.id == id && u.at.elapsed() <= UPLOAD_TIME
            })
            .ok_or_else(|| Refused::conflict("Start the download again."))?;
        let was_complete = transfer.complete;
        let result = transfer.part(at)?;
        if transfer.complete && !was_complete {
            let backup = transfer.backup.clone();
            drop(slot);
            self.note(
                &asker.id,
                "backup_exported",
                "backup",
                &backup,
                true,
                "Transferred the final part of the sealed backup".into(),
            );
        }
        Ok(result)
    }

    /// One part of a file. They come in their order, and what somebody began nobody else goes on with.
    fn receive(&self, asker: &Asker, input: Part) -> Answer {
        let part = STANDARD
            .decode(&input.data)
            .map_err(|_| Refused::invalid("Invalid request."))?;
        let mut slot = self.upload.lock().unwrap();
        if slot
            .ready
            .as_ref()
            .is_some_and(|up| up.at.elapsed() > UPLOAD_TIME)
        {
            slot.ready = None;
        }
        match &input.upload {
            None => {
                slot.available(&asker.id)?;
                slot.ready = Some(Upload {
                    id: uuid::Uuid::new_v4().to_string(),
                    owner: asker.id.clone(),
                    file: tempfile::tempfile_in(&self.state_dir)
                        .map_err(|_| unavailable("Cannot stage the upload."))?,
                    offset: 0,
                    last: None,
                    complete: false,
                    download: false,
                    backup: String::new(),
                    at: Instant::now(),
                });
            }
            Some(id) => {
                if !slot
                    .ready
                    .as_ref()
                    .is_some_and(|up| !up.download && up.id == *id && up.owner == asker.id)
                {
                    return Err(Refused::conflict("Choose the file again."));
                }
            }
        }
        let Some(upload) = slot.ready.as_mut() else {
            return Err(Refused::conflict("Choose the file again."));
        };
        upload.receive(input.at as u64, &part, &self.state_dir)
    }

    /// Makes the file that came in a backup of this server. Nothing of the state changes: putting it back is the next step.
    async fn import(&self, asker: &Asker, input: Import) -> Answer {
        let mut bytes = {
            let mut slot = self.upload.lock().unwrap();
            if !slot.ready.as_ref().is_some_and(|up| {
                !up.download
                    && up.id == input.upload
                    && up.owner == asker.id
                    && up.at.elapsed() <= UPLOAD_TIME
            }) {
                return Err(Refused::conflict("Choose the file again."));
            }
            slot.ready.take().unwrap().file
        };
        bytes
            .rewind()
            .map_err(|_| unavailable("Cannot read the upload."))?;
        let (directory, store) = (backups_dir(&self.state_dir), self.store.clone());
        let key = self.workers.settings.state_key.clone();
        let (auth, asked) = (self.auth.clone(), asker.id.clone());
        let limits = self.workers.evidence().limits.clone();
        let destination = if directory.exists() {
            &directory
        } else {
            &self.state_dir
        };
        let writing = bytes
            .metadata()
            .ok()
            .and_then(|m| crate::file_limits::reserve(destination, m.len()))
            .ok_or_else(|| unavailable("Disk space is low. Free space before importing."))?;
        let made = apart(move || {
            let _writing = writing;
            let still = || auth.server_admin(&asked);
            import_checked(
                &store,
                &directory,
                &bytes,
                &input.passphrase,
                &key,
                limits.get().backups,
                still,
            )
        })
        .await?;
        let (good, target, text) = match &made {
            Ok((backup, fits)) => (
                true,
                backup.id.clone(),
                format!(
                    "Brought in, made on {}{}",
                    &iso(backup.created)[..10],
                    if *fits {
                        ""
                    } else {
                        ", cannot be restored here now"
                    }
                ),
            ),
            Err(why) => (false, "backup".to_owned(), (*why).to_owned()),
        };
        self.note(&asker.id, "backup_imported", "backup", &target, good, text);
        let (backup, fits) = made.map_err(Refused::conflict)?;

        let mut answer = self.backups().await?;
        answer["imported"] = json!({"id": backup.id, "created": iso(backup.created), "fits": fits});
        Ok(answer)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Export {
    download: Option<String>,
    #[serde(default)]
    at: u64,
    #[serde(default)]
    id: String,
    #[serde(default)]
    passphrase: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Part {
    upload: Option<String>,
    /// How much came before it.
    at: usize,
    data: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Import {
    upload: String,
    passphrase: String,
}

fn passphrase_fits(passphrase: &str) -> Result<(), Refused> {
    let least = parcel::PASSPHRASE.start();
    let most = parcel::PASSPHRASE.end();
    if parcel::PASSPHRASE.contains(&passphrase.chars().count()) {
        Ok(())
    } else {
        Err(Refused::invalid(format!(
            "Use {least} to {most} characters for the passphrase."
        )))
    }
}

#[cfg(test)]
fn bring_in(
    store: &StateStore,
    directory: &Path,
    bytes: impl Read,
    passphrase: &str,
    key: &[u8; 32],
) -> Result<(Backup, bool), &'static str> {
    import_checked(store, directory, bytes, passphrase, key, BACKUPS, || true)
}

/// Takes a backup file in. Opening it takes a while, so whether the person may do this is asked again before it is listed.
fn import_checked(
    store: &StateStore,
    directory: &Path,
    bytes: impl Read,
    passphrase: &str,
    key: &[u8; 32],
    limit: usize,
    authorized: impl FnOnce() -> bool,
) -> Result<(Backup, bool), &'static str> {
    const IO: &str = "The file could not be written. Look at the free space of the server.";
    if list(directory).len() >= limit {
        return Err("The server keeps no more backups. Delete one first.");
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .map_err(|_| IO)?;
    let id = format!("b{}", crate::now());
    let staging = tempfile::tempdir_in(directory).map_err(|_| IO)?;
    let place = staging.path().join("import");
    let found = parcel::unpack(bytes, passphrase, &place)
        .map_err(|why| match why {
            Unfit::Foreign => "This is not a backup file of Reach.",
            Unfit::Sealed => {
                "The file does not open. The passphrase is another one, or the file is damaged."
            }

            Unfit::Io => IO,
        })
        .and_then(|(created, actor, wrapped)| {
            if *wrapped != *key {
                return Err("This file belongs to another installation.");
            }
            let fits = store
                .backup_fits(&place)
                .map_err(|_| "What is in the file is not a whole backup of Reach.")?;
            let (bytes, files) = size(&place).map_err(|_| IO)?;
            let backup = Backup {
                id: id.clone(),
                created: created.min(crate::now()),
                actor,
                kind: "imported".into(),
                bytes,
                files,
                checked: Some(crate::now()),
            };
            let text = serde_json::to_vec(&backup).map_err(|_| IO)?;
            if !authorized() {
                return Err(
                    "The person who sent the file does not administer this server any more.",
                );
            }
            let mut info = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(directory.join(format!("{id}.json")))
                .map_err(|_| IO)?;
            if info
                .write_all(&text)
                .and_then(|_| info.sync_all())
                .and_then(|_| fs::rename(&place, directory.join(&id)))
                .is_err()
            {
                let _ = fs::remove_file(directory.join(format!("{id}.json")));
                return Err(IO);
            }
            Ok((backup, fits))
        });
    found
}

// ---- how long records are kept

const RETENTION: &str = "retention.json";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Kept {
    enabled: bool,
    days: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Policy {
    audit: Kept,
    backups: Kept,
}

impl Default for Policy {
    /// Nothing is deleted because of its age until an administrator says so.
    fn default() -> Self {
        Self {
            audit: Kept {
                enabled: false,
                days: 365,
            },
            backups: Kept {
                enabled: false,
                days: 90,
            },
        }
    }
}

/// The shortest time each record can be set to.
const LEAST: [(&str, u32); 2] = [("audit", 30), ("backups", 7)];

fn policy(store: &StateStore) -> io::Result<Policy> {
    policy_in(&*store.begin_read()?)
}

fn policy_in(txn: &reach_state::Txn) -> io::Result<Policy> {
    match txn.get(journal::NAMESPACE, RETENTION)? {
        None => Ok(Policy::default()),
        Some(bytes) => {
            serde_json::from_slice(bytes).map_err(|_| io::Error::other("invalid retention policy"))
        }
    }
}

/// What the policy deletes at this moment. The newest backup always stays, and so does the one that is to be put back.
fn due(store: &StateStore, directory: &Path, policy: &Policy) -> io::Result<(usize, Vec<String>)> {
    let wanted = Restore::wanted(directory.parent().unwrap_or(directory))?;
    let now = crate::now();
    let before = |kept: &Kept| now.saturating_sub(u64::from(kept.days) * DAY);
    let events = if policy.audit.enabled {
        journal::older(store, before(&policy.audit))?
    } else {
        0
    };
    let backups = if policy.backups.enabled {
        list(directory)
            .into_iter()
            .skip(1)
            .filter(|b| b.created < before(&policy.backups) && Some(&b.id) != wanted.as_ref())
            .map(|b| b.id)
            .collect()
    } else {
        vec![]
    };
    Ok((events, backups))
}

/// What a round did: entries and backups that are gone, and deleted backups whose files could not all be taken away.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Swept {
    events: usize,
    backups: usize,
    left: usize,
}

/// Deletes one backup that was due, unless the policy is another one by now. Nobody changes it in between: the state is held
/// from the look at it until the backup is gone.
fn remove_due(
    store: &StateStore,
    directory: &Path,
    id: &str,
    begun: &Policy,
    before: impl FnOnce(),
) -> io::Result<bool> {
    before();
    let held = store.begin()?;
    if policy_in(&held)? != *begun {
        return Ok(false);
    }
    remove(directory, id)?;
    Ok(true)
}

#[test]
fn turning_retention_off_before_removal_keeps_the_backup() {
    let root = tempfile::tempdir().unwrap();
    let store = tests::store(root.path());
    let directory = backups_dir(root.path());
    let made = take(&store, &directory, "rick", "manual", |_| Ok(())).unwrap();
    let mut policy = Policy::default();
    policy.backups.enabled = true;
    let save = |p: &Policy| {
        let mut tx = store.begin().unwrap();
        tx.put(
            journal::NAMESPACE,
            RETENTION,
            serde_json::to_vec(p).unwrap(),
        )
        .unwrap();
        tx.commit().unwrap();
    };
    save(&policy);
    assert!(!remove_due(&store, &directory, &made.id, &policy, || save(
        &Policy::default()
    ))
    .unwrap());
    assert_eq!(list(&directory).len(), 1);
}

/// Deletes what is due. The policy that counts is the one of the moment something is deleted: an administrator who keeps records
/// longer from now on loses none to a round that had begun before.
fn sweep(store: &StateStore, directory: &Path, actor: &str) -> io::Result<Swept> {
    let mut swept = Swept::default();
    let begun = policy(store)?;
    for id in due(store, directory, &begun)?.1 {
        match remove_due(store, directory, &id, &begun, || {}) {
            Ok(false) => break,
            Ok(true) => swept.backups += 1,
            Err(error) => crate::observe::event("backup_not_deleted", &[("error", &error)]),
        }
    }
    swept.left = clear_gone(directory);
    let now = crate::now();
    let mut txn = store.begin()?;
    let kept = policy_in(&txn)?.audit;
    if kept.enabled {
        swept.events = journal::forget(&mut txn, now.saturating_sub(u64::from(kept.days) * DAY))?;
    }
    if swept == Swept::default() {
        return Ok(swept);
    }
    let Swept {
        events,
        backups,
        left,
    } = swept;
    let mut summary = format!("Deleted {events} audit entries and {backups} backups");
    if left > 0 {
        summary.push_str(&format!(
            ". Files of {left} deleted backups could not be removed and are tried again"
        ));
    }
    journal::append(
        &mut txn,
        now,
        Entry {
            actor,
            action: "retention_applied",
            kind: "retention",
            target: "records",
            team: None,
            success: left == 0,
            summary,
        },
    )?;
    txn.commit()?;
    Ok(swept)
}

impl Server {
    pub(crate) async fn retention(&self) -> Answer {
        let (store, directory) = (self.store.clone(), backups_dir(&self.state_dir));
        let key = self.key.clone();
        apart(move || {
            // The record of changes to products. A server that writes none has none.
            let txn = store.begin_read()?;
            let changes = reach_state::native_intent::NativeIntentKey::provisioned(&txn)
                .then(|| key.health(&txn))
                .transpose()?;
            drop(txn);
            let policy = policy(&store)?;
            let (events, backups) = due(&store, &directory, &policy)?;
            let kept = journal::events(&store)?;
            let last = kept
                .iter()
                .rev()
                .find(|e| e.action == "retention_applied")
                .map(|e| json!({"time": iso(e.time), "text": e.summary}));
            io::Result::Ok(
                json!({"policy": policy, "due": {"audit": events, "backups": backups.len()},
                "held": {"audit": kept.len(), "backups": list(&directory).len()},
                "least": {"audit": LEAST[0].1, "backups": LEAST[1].1}, "last": last, "changes": changes}),
            )
        })
        .await?
        .map_err(|_| unavailable("The retention policy cannot be read right now."))
    }

    async fn change_retention(&self, asker: &Asker, action: &str, input: Value) -> Answer {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            policy: Policy,
            expected: Policy,
        }
        let (store, directory) = (self.store.clone(), backups_dir(&self.state_dir));
        let actor = asker.id.clone();
        match action {
            "save" => {
                let input: Input = parsed(input)?;
                for ((name, least), kept) in LEAST
                    .iter()
                    .zip([&input.policy.audit, &input.policy.backups])
                {
                    if kept.days < *least || kept.days > 3650 {
                        return Err(Refused::invalid(format!(
                            "Keep {name} for {least} to 3650 days."
                        )));
                    }
                }
                apart(move || {
                    let mut txn = store.begin()?;
                    let now = policy_in(&txn)?;
                    if now != input.expected {
                        return Ok(false);
                    }
                    txn.put(
                        journal::NAMESPACE,
                        RETENTION,
                        serde_json::to_vec(&input.policy)?,
                    )?;
                    let say = |kept: &Kept| {
                        if kept.enabled {
                            format!("{} days", kept.days)
                        } else {
                            "without a limit".into()
                        }
                    };
                    journal::append(
                        &mut txn,
                        crate::now(),
                        Entry {
                            actor: &actor,
                            action: "retention_changed",
                            kind: "retention",
                            target: "records",
                            team: None,
                            success: true,
                            summary: format!(
                                "Audit entries are kept {}, backups {}",
                                say(&input.policy.audit),
                                say(&input.policy.backups)
                            ),
                        },
                    )?;
                    txn.commit()?;
                    io::Result::Ok(true)
                })
                .await?
                .map_err(|_| unavailable("The policy could not be written."))?
                .then_some(())
                .ok_or_else(|| {
                    Refused::new(
                        StatusCode::CONFLICT,
                        "STALE",
                        "Somebody changed the policy meanwhile. Look at it again.",
                    )
                })?;
                self.retention().await
            }
            "archive" => {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Cutoff {
                    before_seconds: u64,
                }
                let cutoff: Cutoff = parsed(input)?;
                let key = self.key.clone();
                let count = apart(move || key.retain_since(&store, cutoff.before_seconds))
                    .await?
                    .map_err(|_| unavailable("Archive retention failed."))?;
                self.note(
                    &asker.id,
                    "retention_applied",
                    "retention",
                    "archive",
                    true,
                    format!("Removed {count} retired segments"),
                );
                Ok(json!({"deleted":count}))
            }
            "run" => {
                let swept = apart(move || sweep(&store, &directory, &actor))
                    .await?
                    .map_err(|_| unavailable("Not everything that is due could be deleted."))?;
                let mut answer = self.retention().await?;
                answer["swept"] =
                    json!({"audit": swept.events, "backups": swept.backups, "left": swept.left});
                Ok(answer)
            }
            _ => Err(Refused::invalid("Invalid request.")),
        }
    }

    /// The daily round.
    pub(crate) async fn tidy(&self) {
        let (store, directory) = (self.store.clone(), backups_dir(&self.state_dir));
        clear_leftovers(&store, &self.state_dir);
        match apart(move || sweep(&store, &directory, ITSELF)).await {
            Ok(Ok(swept)) if swept == Swept::default() => (),
            Ok(Ok(swept)) => crate::observe::event(
                "retention_applied",
                &[
                    ("audit", &swept.events),
                    ("backups", &swept.backups),
                    ("left", &swept.left),
                ],
            ),
            _ => crate::observe::event("retention_failed", &[]),
        }
    }
}

// ---- health

pub(crate) fn free(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: the path is a terminated string and `stat` is plain data the call fills.
    unsafe {
        let mut stat: libc::statvfs = std::mem::zeroed();
        (libc::statvfs(path.as_ptr(), &mut stat) == 0).then(|| {
            (
                stat.f_bavail as u64 * stat.f_frsize as u64,
                stat.f_blocks as u64 * stat.f_frsize as u64,
            )
        })
    }
}

fn gigabytes(bytes: u64) -> String {
    format!("{:.1} GB", bytes as f64 / 1e9)
}

/// What `disk` is measured by, in the numbers of this server. Rounded up, so that what is named is enough.
fn room_needed(stays: u64, files: u64) -> String {
    let up = |bytes: u64| bytes.div_ceil(100_000_000) * 100_000_000;
    let (stays, files) = (up(stays), up(files));
    format!(
        "Reach needs {} free here: {} that always stay free (2 GB, or 5% of a larger disk), and {} that working and kept files may still take. Make room, or lower the file limits on the page Operation.",
        gigabytes(stays + files),
        gigabytes(stays),
        gigabytes(files)
    )
}

#[test]
fn the_room_a_server_needs_is_named_in_its_own_numbers() {
    // The server on which a new installation was "bad" at once, with 17.5 GB free and a note that asked for 5% (15.7 GB).
    let note = room_needed(15_690_416_128, 5_905_580_032);
    assert!(note.starts_with("Reach needs 21.7 GB free here: 15.7 GB that always stay free"));
    assert!(note.contains("and 6.0 GB that working and kept files may still take."));
}

fn metric(id: &str, label: &str, value: Option<String>, status: &str, notes: &str) -> Value {
    let mut row = json!({"id": id, "label": label, "available": value.is_some(), "value": value,
        "status": if value.is_some() { status } else { "unknown" }});
    if !notes.is_empty() {
        row["notes"] = json!(notes);
    }
    row
}

fn grade(bad: bool, medium: bool) -> &'static str {
    match (bad, medium) {
        (true, _) => "bad",
        (_, true) => "medium",
        _ => "good",
    }
}

impl Server {
    pub(crate) async fn health(&self) -> Answer {
        let mut metrics = Vec::new();
        let counts = self.workers.session_counts().await;
        metrics.push(metric(
            "browsers",
            "Open browsers",
            Some(counts.open.to_string()),
            "good",
            &format!(
                "{} of registered applications ({} signed in, {} with a person at a sign-in or in control, {} waiting for a sign-in to begin) and {} of the open web.",
                counts.managed, counts.signed_in, counts.with_person, counts.login_wait, counts.public
            ),
        ));
        if let Some(desktops) = &self.desktops {
            metrics.push(metric(
                "desktops",
                "Open desktops",
                Some(desktops.live_count().to_string()),
                "good",
                "",
            ));
        }
        // Said only when there is something: a copy of the state that a change left behind and that nobody may delete unasked.
        let kept = self.store.leftovers().unwrap_or_default().kept;
        if kept > 0 {
            metrics.push(metric(
                "state_copies",
                "Copies of the state after an uncertain change",
                Some(kept.to_string()),
                "medium",
                "The disk did not confirm a change. The copies are next to the state (.reach-kept-…) until somebody compares them.",
            ));
        }
        if self.workers.access().unreadable() {
            metrics.push(metric(
                "application_access",
                "Which applications may be opened",
                Some("Not readable".into()),
                "bad",
                "The state it is kept in cannot be read. What was allowed last stays in force, and nothing can be changed. Restore a backup, or look at the disk.",
            ));
        }
        if self.workers.settings.operating.unreadable() {
            metrics.push(metric(
                "operating",
                "Operation",
                Some("Not readable".into()),
                "bad",
                "What was decided on the page Operation cannot be read. Remote Desktop is off, everything else goes on as installed. Decide again there, or restore a backup.",
            ));
        }
        if self.auth.sign_ins_unsaved_since().is_some() {
            metrics.push(metric(
                "sign_ins",
                "Sign-ins to Reach",
                Some("Not saved".into()),
                "bad",
                "The state cannot be written. Everybody goes on working, and has to sign in again after a restart. It is tried again all the time.",
            ));
        }
        let space = free(&self.state_dir);
        let evidence = self.workers.evidence();
        let held = || crate::file_limits::Held {
            working: self.workers.artifact_usage().held_bytes(),
            kept: evidence.usage().sealed_bytes(),
        };
        let quotas = space.map(|(free, total)| {
            evidence
                .limits
                .get()
                .check(crate::file_limits::Disk { free, total }, held())
        });
        let room = space.map_or_else(String::new, |(free, total)| {
            let (stays, files) = evidence
                .limits
                .get()
                .room(&crate::file_limits::Disk { free, total }, &held());
            room_needed(stays, files)
        });
        metrics.push(metric(
            "disk",
            "Free space for the state",
            space.map(|(free, all)| format!("{} of {}", gigabytes(free), gigabytes(all))),
            space.map_or("unknown", |(free, all)| {
                grade(
                    free < 1_000_000_000 || free * 50 < all || matches!(quotas, Some(Err(_))),
                    free * 10 < all || matches!(quotas,Some(Ok(ref risks)) if !risks.is_empty()),
                )
            }),
            &room,
        ));
        let lock = reach_state::lock_stats::snapshot();
        let uses = lock.exclusive + lock.shared;
        let wait = lock.wait_us.checked_div(uses).unwrap_or(0) / 1000;
        metrics.push(metric(
            "state",
            "Wait for the state",
            Some(format!("{wait} ms on average")),
            grade(wait > 500, wait > 100),
            "How long a call waits to read or write what this server keeps.",
        ));
        let (store, directory) = (self.store.clone(), backups_dir(&self.state_dir));
        let key = self.key.clone();
        let (native, newest) = apart(move || {
            let native = store
                .begin_read()
                .and_then(|txn| {
                    Ok((
                        reach_state::native_intent::history_percent(&txn)?,
                        key.health(&txn)?,
                    ))
                })
                .ok();
            (native, list(&directory).into_iter().next())
        })
        .await?;
        if let Some((percent, _)) = &native {
            let percent = *percent;
            metrics.push(metric(
                "native",
                "Record of product changes",
                Some(format!("{percent} % full")),
                grade(percent >= 90, percent >= 50),
                "When it is full no further change can be sent to a product.",
            ));
        }
        if native.is_none() && self.mode == crate::config::StateStartup::ExistingNative {
            metrics.push(metric(
                "native",
                "Record of product changes",
                None,
                "bad",
                "Native history could not be authenticated. New changes are refused.",
            ));
        }
        let age = newest
            .as_ref()
            .map(|b| crate::now().saturating_sub(b.created) / DAY);
        metrics.push(metric(
            "backup",
            "Newest backup",
            Some(age.map_or("none".into(), |days| format!("{days} days old"))),
            grade(false, age.is_none_or(|days| days > 30)),
            "",
        ));
        if let Ok(events) = journal::events(&self.store) {
            let failed = events
                .iter()
                .rev()
                .find(|e| e.action == "backup_created")
                .is_some_and(|e| !e.success);
            let pending = newest.is_some_and(|b| {
                !events
                    .iter()
                    .any(|e| e.action == "backup_exported" && e.success && e.target == b.id)
            });
            metrics.push(metric(
                "backup_failure",
                "Last backup attempt",
                Some(
                    if failed {
                        "failed"
                    } else {
                        "no failure recorded"
                    }
                    .into(),
                ),
                grade(failed, false),
                "Check free space and retry a failed backup.",
            ));
            metrics.push(metric(
                "backup_export",
                "Newest backup export",
                Some(
                    if pending {
                        "not exported"
                    } else {
                        "no export pending"
                    }
                    .into(),
                ),
                grade(false, pending),
                "Keep a sealed copy away from this machine.",
            ));
        }
        let mut network = Value::Null;
        if self.edge.is_some() {
            match self.edge("state", json!({})).await {
                Ok(state) => {
                    let working = state["working"] == true;
                    metrics.push(metric(
                        "address",
                        "Public address",
                        Some(format!(
                            "{} {}",
                            state["origin"].as_str().unwrap_or("?"),
                            if working {
                                "answers"
                            } else {
                                "does not answer"
                            }
                        )),
                        grade(!working, state["trial"].is_object()),
                        "Asked from this server itself.",
                    ));
                    let days = state["certificate"]["daysLeft"].as_i64();
                    metrics.push(metric(
                        "certificate",
                        "Certificate",
                        days.map(|days| format!("{days} days left")),
                        days.map_or("unknown", |days| grade(days < 7, days < 21)),
                        "",
                    ));
                    network = state["origin"].clone();
                }
                Err(_) => metrics.push(metric(
                    "address",
                    "Public address",
                    None,
                    "unknown",
                    "The reach-edge service does not answer.",
                )),
            }
        }
        let up = self.started.elapsed().as_secs();
        let engines = self
            .engines
            .iter()
            .map(|(name, on)| {
                format!(
                    "{name} {}",
                    if *on && (*name != "RDP" || self.workers.settings.operating.get().enabled()) {
                        "on"
                    } else {
                        "off"
                    }
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        let mut facts = vec![
            // A release says its own version (release/build-bundle.sh).
            json!({"id": "version", "label": "Reach Core",
                "value": option_env!("REACH_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))}),
            json!({"id": "uptime", "label": "Running for", "value": format!("{} h {} min", up / 3600, up / 60 % 60)}),
            json!({"id": "engines", "label": "Engines", "value": engines}),
        ];
        if let Some(build) = option_env!("REACH_BUILD_SHA").filter(|sha| !sha.is_empty()) {
            facts.push(json!({"id": "build", "label": "Build", "value": build}));
        }
        if let Some(origin) = network.as_str() {
            facts.push(json!({"id": "origin", "label": "Address", "value": origin}));
        }
        Ok(
            json!({"summary": {"windowSeconds": up.max(1), "metrics": metrics}, "info": {"facts": facts,"native":native.map(|(_,v)|v)}}),
        )
    }
}

impl Platform for Server {
    fn offers(&self) -> Vec<&'static str> {
        let mut areas = vec![
            "retention",
            "backup",
            "health",
            "capacity",
            "support",
            "operating",
        ];
        if self.curl.is_some() {
            areas.push("alerts");
        }
        if self.edge.is_some() {
            areas.insert(0, "network");
        }
        areas
    }

    fn read<'a>(&'a self, area: &'a str) -> BoxFuture<'a, Answer> {
        Box::pin(async move {
            match area {
                "operating" => Ok(crate::operating::read(self)),
                "capacity" => Ok(self.workers.settings.supervisor.scheduler().report()),
                "network" => self.network().await,
                "retention" => self.retention().await,
                "backup" => self.backups().await,
                "alerts" => self.alerts().await,
                "support" => Err(Refused::invalid("Invalid request.")),
                _ => self.health().await,
            }
        })
    }

    fn write<'a>(
        &'a self,
        asker: &'a Asker,
        area: &'a str,
        action: &'a str,
        input: Value,
    ) -> BoxFuture<'a, Answer> {
        Box::pin(async move {
            match area {
                "operating" => crate::operating::change(self, asker, action, input).await,
                "capacity" if action == "preview" => {
                    crate::admission::change(self, asker, action, input).await
                }
                "capacity" if action == "save" => {
                    crate::admission::change(self, asker, action, input).await
                }
                "network" => self.change_network(asker, action, input).await,
                "retention" => self.change_retention(asker, action, input).await,
                "backup" => self.change_backups(asker, action, input).await,
                "alerts" => self.change_alerts(asker, action, input).await,
                "support" if action == "make" => self.support_bundle(asker).await,
                _ => Err(Refused::invalid("Invalid request.")),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn store(root: &Path) -> StateStore {
        StateStore::open(root.join("metadata")).unwrap()
    }

    fn event(store: &StateStore, time: u64, target: &str) {
        let entry = Entry {
            actor: "rick",
            action: "account_created",
            kind: "account",
            target,
            team: None,
            success: true,
            summary: String::new(),
        };
        journal::record(store, time, entry).unwrap();
    }

    #[test]
    fn nothing_is_deleted_for_its_age_until_somebody_says_so_and_never_the_newest_backup() {
        let root = tempfile::tempdir().unwrap();
        let store = store(root.path());
        let directory = backups_dir(root.path());
        event(&store, 1, "old");
        event(&store, crate::now(), "new");
        for _ in 0..3 {
            let made = take(&store, &directory, "rick", "manual", |_| Ok(())).unwrap();
            // As if it had been made long ago.
            let mut old = made.clone();
            old.created = 1000 + made.created % 1000;
            fs::write(
                directory.join(format!("{}.json", made.id)),
                serde_json::to_vec(&old).unwrap(),
            )
            .unwrap();
            std::thread::sleep(Duration::from_millis(3));
        }
        assert_eq!(
            sweep(&store, &directory, "reach").unwrap(),
            Swept::default()
        );
        let chosen = Policy {
            audit: Kept {
                enabled: true,
                days: 30,
            },
            backups: Kept {
                enabled: true,
                days: 7,
            },
        };
        let mut txn = store.begin().unwrap();
        txn.put(
            journal::NAMESPACE,
            RETENTION,
            serde_json::to_vec(&chosen).unwrap(),
        )
        .unwrap();
        txn.commit().unwrap();
        let swept = sweep(&store, &directory, "reach").unwrap();
        assert_eq!((swept.events, swept.backups, swept.left), (1, 2, 0));
        assert_eq!(list(&directory).len(), 1);
        let left: Vec<_> = journal::events(&store)
            .unwrap()
            .into_iter()
            .map(|e| (e.action, e.target))
            .collect();
        assert_eq!(
            left,
            [
                ("account_created".to_owned(), "new".to_owned()),
                ("retention_applied".to_owned(), "records".to_owned())
            ]
        );
    }

    #[test]
    fn a_wished_restore_happens_once_and_keeps_the_state_it_replaces() {
        let root = tempfile::tempdir().unwrap();
        let store = store(root.path());
        let directory = backups_dir(root.path());
        let put = |value: &str| {
            let mut txn = store.begin().unwrap();
            txn.put("fixture", "value.json", format!("\"{value}\"").into_bytes())
                .unwrap();
            txn.commit().unwrap();
        };
        let get = || {
            let txn = store.begin_read().unwrap();
            String::from_utf8(txn.get("fixture", "value.json").unwrap().unwrap().to_vec()).unwrap()
        };
        put("before");
        let kept = take(&store, &directory, "rick", "manual", |_| Ok(())).unwrap();
        put("after");
        let restore = |from: &Path| store.restore_backup(from);
        // Nobody asked: nothing happens.
        restore_if_asked(&store, root.path(), restore, |_| Ok(()));
        assert_eq!(get(), "\"after\"");
        let job = |backup: &str| Restore {
            id: format!("job-{backup}"),
            backup: backup.into(),
            actor: "rick".into(),
            asked: 1,
            state: RestoreState::Waiting,
            tries: 0,
            before: None,
            ended: 0,
            text: String::new(),
        };
        let last = || Restore::last(root.path()).unwrap().unwrap();
        let wish = |id: &str| ask_restore(root.path(), &job(id)).unwrap();
        std::thread::sleep(Duration::from_millis(3));
        wish(&kept.id);
        // Nobody takes it over, and what it needs is not deleted for its age.
        assert!(ask_restore(root.path(), &job("b7")).is_err());
        assert_eq!(last().id, job(&kept.id).id);
        assert_eq!(Restore::wanted(root.path()).unwrap(), Some(kept.id.clone()));
        restore_if_asked(&store, root.path(), restore, |_| Ok(()));
        assert_eq!(get(), "\"before\"");
        assert_eq!((last().state, last().tries), (RestoreState::Done, 1));
        assert_eq!(Restore::wanted(root.path()).unwrap(), None);
        let replaced = list(&directory).remove(0);
        assert_eq!(replaced.kind, "before_restore");
        store.restore_backup(directory.join(&replaced.id)).unwrap();
        assert_eq!(get(), "\"after\"");
        // A backup that is not there, or not one, changes nothing and is told.
        for id in ["b1", "../metadata"] {
            wish(id);
            restore_if_asked(&store, root.path(), restore, |_| Ok(()));
            assert_eq!(get(), "\"after\"");
            let told = journal::events(&store).unwrap().pop().unwrap();
            assert_eq!(
                (told.action.as_str(), told.success),
                ("backup_restored", false)
            );
            assert_eq!(last().state, RestoreState::Failed);
        }
        // Reach ended in the middle, before or after the backup was back: the next start does the same once more, and the state of
        // before stays the one of the first try.
        put("later");
        std::thread::sleep(Duration::from_millis(3));
        let mut cut = job(&kept.id);
        cut.before = Some(
            take(&store, &directory, "rick", "before_restore", |_| Ok(()))
                .unwrap()
                .id,
        );
        (cut.state, cut.tries) = (RestoreState::Running, 1);
        cut.keep(root.path()).unwrap();
        let held = list(&directory).len();
        restore_if_asked(&store, root.path(), restore, |_| Ok(()));
        assert_eq!(get(), "\"before\"");
        assert_eq!(
            (last().state, last().before),
            (RestoreState::Done, cut.before.clone())
        );
        assert_eq!(list(&directory).len(), held);
        // It is not repeated for ever, and it says that it does not know.
        put("since");
        cut.tries = RESTORE_TRIES;
        cut.keep(root.path()).unwrap();
        restore_if_asked(&store, root.path(), restore, |_| Ok(()));
        assert_eq!(get(), "\"since\"");
        assert!(last().text.starts_with("Not finished"));
        // What was asked for and cannot be read is not taken for nothing.
        fs::write(root.path().join(RESTORE), "{").unwrap();
        assert!(ask_restore(root.path(), &job(&kept.id)).is_err());
        restore_if_asked(&store, root.path(), restore, |_| Ok(()));
        assert_eq!(get(), "\"since\"");
    }

    #[test]
    fn a_deleted_backup_is_gone_at_once_and_its_files_are_tried_again() {
        let root = tempfile::tempdir().unwrap();
        let store = store(root.path());
        let directory = backups_dir(root.path());
        let made = |kind: &str| {
            std::thread::sleep(Duration::from_millis(3));
            take(&store, &directory, "rick", kind, |_| Ok(()))
                .unwrap()
                .id
        };
        let (first, second) = (made("manual"), made("manual"));
        // Something in it cannot be removed.
        let stuck = directory.join(&first).join("data");
        fs::create_dir_all(stuck.join("held/inside")).unwrap();
        let rights = |mode| {
            fs::set_permissions(
                directory.join(format!("{first}{GONE}")).join("data/held"),
                std::os::unix::fs::PermissionsExt::from_mode(mode),
            )
        };
        fs::set_permissions(
            stuck.join("held"),
            std::os::unix::fs::PermissionsExt::from_mode(0o500),
        )
        .unwrap();
        // The superuser removes it all the same.
        let root_user = reach_supervisor::current_uid() == 0;
        assert_eq!(remove(&directory, &first).is_err(), !root_user);
        assert_eq!(list(&directory).len(), 1, "it is no backup any more");
        assert_eq!(clear_gone(&directory), usize::from(!root_user));
        if !root_user {
            rights(0o700).unwrap();
        }
        assert_eq!(clear_gone(&directory), 0);
        assert!(!directory.join(format!("{first}{GONE}")).exists());
        // A whole copy whose description was never written is a backup all the same.
        fs::remove_file(directory.join(format!("{second}.json"))).unwrap();
        assert!(list(&directory).is_empty());
        clear_gone(&directory);
        assert_eq!(list(&directory)[0].kind, "interrupted");
        assert_eq!(list(&directory)[0].id, second);
    }

    #[test]
    fn a_file_that_comes_in_is_a_backup_or_leaves_nothing() {
        let root = tempfile::tempdir().unwrap();
        let store = store(root.path());
        let directory = backups_dir(root.path());
        event(&store, 1, "old");
        let made = take(&store, &directory, "rick", "manual", |_| Ok(())).unwrap();
        let pass = "a passphrase of mine";
        let mut file = vec![];
        parcel::pack(
            &directory.join(&made.id),
            made.created,
            "rick",
            pass,
            &[2; 32],
            &mut file,
        )
        .unwrap();
        remove(&directory, &made.id).unwrap();
        std::thread::sleep(Duration::from_millis(3));
        assert!(bring_in(
            &store,
            &directory,
            &file[..],
            "not the passphrase",
            &[2; 32]
        )
        .is_err());
        assert!(bring_in(&store, &directory, &b"something else"[..], pass, &[2; 32]).is_err());
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);
        assert!(import_checked(
            &store,
            &directory,
            &file[..],
            pass,
            &[2; 32],
            BACKUPS,
            || false
        )
        .is_err());
        assert!(list(&directory).is_empty());
        let (backup, fits) = bring_in(&store, &directory, &file[..], pass, &[2; 32]).unwrap();
        assert!(fits);
        assert_eq!(
            (backup.created, backup.kind.as_str(), list(&directory).len()),
            (made.created, "imported", 1)
        );
        store.restore_backup(directory.join(&backup.id)).unwrap();
        // A newer live record no longer disqualifies an older snapshot at import.
        let mut txn = store.begin().unwrap();
        txn.put("native-intents", "fixture.json", b"{}".to_vec())
            .unwrap();
        txn.commit().unwrap();
        std::thread::sleep(Duration::from_millis(3));
        assert!(
            bring_in(&store, &directory, &file[..], pass, &[2; 32])
                .unwrap()
                .1
        );
    }

    #[test]
    fn a_backup_name_never_leaves_its_directory() {
        assert!(valid_backup("b1700000000000"));
        for bad in ["", "b", "b1/..", "../b1", "c1", "b1.json", "b-1"] {
            assert!(!valid_backup(bad), "{bad}");
        }
    }
}
