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
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

pub(crate) type Answer = Result<Value, Refused>;

const DAY: u64 = 86_400_000;
/// How many backups are kept on the server at most.
const BACKUPS: usize = 50;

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
    /// A backup file that is on its way in, in parts.
    pub upload: Arc<reach_sync::Mutex<Option<Upload>>>,
    pub started: Instant,
    pub engines: Vec<(&'static str, bool)>,
}

pub(crate) struct Upload {
    id: String,
    owner: String,
    file: fs::File,
    offset: u64,
    download: bool,
    backup: String,
    at: Instant,
}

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
    store.snapshot_backup_checked(&place, check)?;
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
    fs::write(
        directory.join(format!("{id}.json")),
        serde_json::to_vec(&backup)?,
    )?;
    Ok(backup)
}

fn remove(directory: &Path, id: &str) -> io::Result<()> {
    fs::remove_file(directory.join(format!("{id}.json")))?;
    fs::remove_dir_all(directory.join(id))
}

#[derive(Serialize, Deserialize)]
struct Wish {
    id: String,
    actor: String,
}

const WISH: &str = "restore-at-start.json";
const RESULT: &str = "restore-result.json";

/// Puts a backup back that an administrator chose before this start. The state of now is backed up first, and a backup
/// that cannot be taken back leaves it as it is. The wish is gone before it is carried out, so a start never repeats it.
pub(crate) fn restore_if_asked(
    store: &StateStore,
    state_dir: &Path,
    restore: impl FnOnce(&Path) -> io::Result<()>,
    check: impl FnOnce(&reach_state::Txn) -> io::Result<()>,
) {
    let wish = state_dir.join(WISH);
    let Ok(bytes) = fs::read(&wish) else {
        return;
    };
    let _ = fs::remove_file(&wish);
    let directory = backups_dir(state_dir);
    let done = (|| {
        let wish: Wish = serde_json::from_slice(&bytes)?;
        if !valid_backup(&wish.id) || !directory.join(&wish.id).is_dir() {
            return Err(io::Error::other("the backup is not there any more"));
        }
        let before = take(store, &directory, &wish.actor, "before_restore", check)?;
        restore(&directory.join(&wish.id))?;
        Ok((wish, before))
    })();
    let (good, id, actor, text) = match &done {
        Ok((wish, before)) => (
            true,
            wish.id.clone(),
            wish.actor.clone(),
            format!("Restored. The state of before is backup {}", before.id),
        ),
        Err(error) => {
            crate::observe::event("restore_failed", &[("error", &error)]);
            (
                false,
                "backup".into(),
                ITSELF.into(),
                format!("Nothing was changed: {error}"),
            )
        }
    };
    let result = json!({"good": good, "id": id, "time": crate::now(), "text": text});
    let _ = fs::write(state_dir.join(RESULT), result.to_string());
    let entry = Entry {
        actor: &actor,
        action: "backup_restored",
        kind: "backup",
        target: &id,
        team: None,
        success: good,
        summary: text,
    };
    let _ = journal::record(store, crate::now(), entry);
}

impl Server {
    fn check(&self) -> impl FnOnce(&reach_state::Txn) -> io::Result<()> + Send + 'static {
        let (key, mode) = (self.key.clone(), self.mode.clone());
        move |txn| migrate::verify_startup_history(&mode, &key, txn)
    }

    pub(crate) async fn backups(&self) -> Answer {
        let review = self.auth.recovery_review();
        let events =
            journal::events(&self.store).map_err(|_| unavailable("Cannot read backup history."))?;
        let desktops = crate::desktop::recovery_desktops(&self.store)
            .map_err(|_| unavailable("Cannot inspect desktop access."))?;
        let (directory, state) = (backups_dir(&self.state_dir), self.state_dir.clone());
        apart(move || {
            let rows: Vec<_> = list(&directory)
                .into_iter()
                .map(|b| {
                    let fact=|action:&str|events.iter().filter(|e|e.action==action && e.target==b.id && e.success).map(|e|e.time).max();
                    json!({"made":b.created,"checked":b.checked,"exported":fact("backup_exported"),"trial_restored":fact("backup_trial"),"id": b.id, "created": iso(b.created), "actor": b.actor, "kind": b.kind,
                        "bytes": b.bytes, "files": b.files})
                })
                .collect();
            let last = fs::read(state.join(RESULT))
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                .map(|mut last| {
                    last["time"] = json!(iso(last["time"].as_u64().unwrap_or(0)));
                    last
                });
            json!({"contents":crate::parcel::contents(),"recovery_desktops":desktops,"recovery_review":review,"backups": rows, "limit": BACKUPS, "lastRestore": last,
                "waiting": state.join(WISH).exists(), "directory": directory.display().to_string()})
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
                let made = apart(move || {
                    if list(&directory).len() >= BACKUPS {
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
                let wish = serde_json::to_vec(&Wish {
                    id: chosen.id.clone(),
                    actor: asker.id.clone(),
                })
                .unwrap_or_default();
                fs::write(self.state_dir.join(WISH), wish)
                    .map_err(|_| unavailable("The restore could not be prepared."))?;
                self.note(
                    &asker.id,
                    "restore_requested",
                    "backup",
                    &chosen.id,
                    true,
                    "Reach restarts and puts the backup back".into(),
                );
                let restart = self.restart.clone();
                tokio::spawn(async move {
                    // The answer goes out first.
                    tokio::time::sleep(Duration::from_millis(800)).await;
                    restart.cancel();
                });
                Ok(json!({"restarting": true}))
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
        let backup_id = backup.id.clone();
        let name = format!(
            "reach-backup-{}-{}.reachbackup",
            &iso(backup.created)[..10],
            backup.id
        );
        let state_key = self.workers.settings.state_key.clone();
        let exporter = asker.id.clone();
        let file = apart(move || -> Result<_, Unfit> {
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
            Ok(file)
        })
        .await?
        .map_err(|_| unavailable("The backup could not be sealed."))?;
        let id = uuid::Uuid::new_v4().to_string();
        {
            let mut slot = self.upload.lock().unwrap();
            if slot
                .as_ref()
                .is_some_and(|u| u.owner != asker.id && u.at.elapsed() <= UPLOAD_TIME)
            {
                return Err(Refused::conflict(
                    "Another administrator is transferring a backup.",
                ));
            }
            *slot = Some(Upload {
                id: id.clone(),
                owner: asker.id.clone(),
                file,
                offset: 0,
                download: true,
                backup: backup_id,
                at: Instant::now(),
            });
        }
        let mut answer = self.download(asker, &id, 0)?;
        answer["name"] = json!(name);
        Ok(answer)
    }

    fn download(&self, asker: &Asker, id: &str, at: u64) -> Answer {
        let mut slot = self.upload.lock().unwrap();
        let transfer = slot
            .as_mut()
            .filter(|u| {
                u.download
                    && u.owner == asker.id
                    && u.id == id
                    && u.offset == at
                    && u.at.elapsed() <= UPLOAD_TIME
            })
            .ok_or_else(|| Refused::conflict("Start the download again."))?;
        let bytes = transfer
            .file
            .metadata()
            .map_err(|_| unavailable("Backup unavailable."))?
            .len();
        let mut part = vec![0; (bytes - at).min(120_000) as usize];
        transfer
            .file
            .read_exact(&mut part)
            .map_err(|_| unavailable("Backup unavailable."))?;
        transfer.offset += part.len() as u64;
        transfer.at = Instant::now();
        let next = transfer.offset;
        if next == bytes {
            let backup = transfer.backup.clone();
            *slot = None;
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
        Ok(json!({"download":id,"at":next,"bytes":bytes,"data":STANDARD.encode(part)}))
    }

    /// One part of a file. They come in their order, and what somebody began nobody else goes on with.
    fn receive(&self, asker: &Asker, input: Part) -> Answer {
        let part = STANDARD
            .decode(&input.data)
            .map_err(|_| Refused::invalid("Invalid request."))?;
        let mut slot = self.upload.lock().unwrap();
        if slot
            .as_ref()
            .is_some_and(|up| up.at.elapsed() > UPLOAD_TIME)
        {
            *slot = None;
        }
        match &input.upload {
            None => {
                if slot.as_ref().is_some_and(|up| up.owner != asker.id) {
                    return Err(Refused::conflict(
                        "Another administrator is bringing a file in. Try again in a few minutes.",
                    ));
                }
                *slot = Some(Upload {
                    id: uuid::Uuid::new_v4().to_string(),
                    owner: asker.id.clone(),
                    file: tempfile::tempfile_in(&self.state_dir)
                        .map_err(|_| unavailable("Cannot stage the upload."))?,
                    offset: 0,
                    download: false,
                    backup: String::new(),
                    at: Instant::now(),
                });
            }
            Some(id) => {
                if !slot
                    .as_ref()
                    .is_some_and(|up| !up.download && up.id == *id && up.owner == asker.id)
                {
                    return Err(Refused::conflict("Choose the file again."));
                }
            }
        }
        let Some(upload) = slot.as_mut() else {
            return Err(Refused::conflict("Choose the file again."));
        };
        if upload.offset != input.at as u64 {
            *slot = None;
            return Err(Refused::conflict(
                "A part of the file is missing. Choose it again.",
            ));
        }
        if upload.file.write_all(&part).is_err() {
            *slot = None;
            return Err(unavailable("Cannot write the upload."));
        }
        upload.offset += part.len() as u64;
        upload.at = Instant::now();
        Ok(json!({"upload": upload.id, "received": upload.offset}))
    }

    /// Makes the file that came in a backup of this server. Nothing of the state changes: putting it back is the next step.
    async fn import(&self, asker: &Asker, input: Import) -> Answer {
        let mut bytes = {
            let mut slot = self.upload.lock().unwrap();
            if !slot.as_ref().is_some_and(|up| {
                !up.download
                    && up.id == input.upload
                    && up.owner == asker.id
                    && up.at.elapsed() <= UPLOAD_TIME
            }) {
                return Err(Refused::conflict("Choose the file again."));
            }
            slot.take().unwrap().file
        };
        bytes
            .rewind()
            .map_err(|_| unavailable("Cannot read the upload."))?;
        let (directory, store) = (backups_dir(&self.state_dir), self.store.clone());
        let key = self.workers.settings.state_key.clone();
        let made =
            apart(move || bring_in(&store, &directory, &bytes, &input.passphrase, &key)).await?;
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

fn bring_in(
    store: &StateStore,
    directory: &Path,
    bytes: impl Read,
    passphrase: &str,
    key: &[u8; 32],
) -> Result<(Backup, bool), &'static str> {
    const IO: &str = "The file could not be written. Look at the free space of the server.";
    if list(directory).len() >= BACKUPS {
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
    match store.begin_read()?.get(journal::NAMESPACE, RETENTION)? {
        None => Ok(Policy::default()),
        Some(bytes) => {
            serde_json::from_slice(bytes).map_err(|_| io::Error::other("invalid retention policy"))
        }
    }
}

/// What the policy deletes at this moment. The newest backup always stays.
fn due(store: &StateStore, directory: &Path, policy: &Policy) -> io::Result<(usize, Vec<String>)> {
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
            .filter(|b| b.created < before(&policy.backups))
            .map(|b| b.id)
            .collect()
    } else {
        vec![]
    };
    Ok((events, backups))
}

fn sweep(store: &StateStore, directory: &Path, actor: &str) -> io::Result<(usize, usize)> {
    let policy = policy(store)?;
    let (events, backups) = due(store, directory, &policy)?;
    let mut gone = 0;
    for id in &backups {
        gone += usize::from(remove(directory, id).is_ok());
    }
    if events + gone > 0 {
        let now = crate::now();
        let mut txn = store.begin()?;
        if events > 0 {
            journal::forget(
                &mut txn,
                now.saturating_sub(u64::from(policy.audit.days) * DAY),
            )?;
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
                success: true,
                summary: format!("Deleted {events} audit entries and {gone} backups"),
            },
        )?;
        txn.commit()?;
    }
    Ok((events, gone))
}

impl Server {
    pub(crate) async fn retention(&self) -> Answer {
        let (store, directory) = (self.store.clone(), backups_dir(&self.state_dir));
        apart(move || {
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
                "least": {"audit": LEAST[0].1, "backups": LEAST[1].1}, "last": last}),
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
                    let now: Policy = match txn.get(journal::NAMESPACE, RETENTION)? {
                        None => Policy::default(),
                        Some(bytes) => serde_json::from_slice(bytes)?,
                    };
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
                apart(move || sweep(&store, &directory, &actor))
                    .await?
                    .map_err(|_| unavailable("Not everything that is due could be deleted."))?;
                self.retention().await
            }
            _ => Err(Refused::invalid("Invalid request.")),
        }
    }

    /// The daily round.
    pub(crate) async fn tidy(&self) {
        let (store, directory) = (self.store.clone(), backups_dir(&self.state_dir));
        match apart(move || sweep(&store, &directory, ITSELF)).await {
            Ok(Ok((0, 0))) => (),
            Ok(Ok((events, backups))) => crate::observe::event(
                "retention_applied",
                &[("audit", &events), ("backups", &backups)],
            ),
            _ => crate::observe::event("retention_failed", &[]),
        }
    }
}

// ---- health

fn free(path: &Path) -> Option<(u64, u64)> {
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
        let counts = json!(self.workers.session_counts().await);
        let browsers: u64 = counts
            .as_object()
            .map(|all| all.values().filter_map(Value::as_u64).sum())
            .unwrap_or(0);
        metrics.push(metric(
            "browsers",
            "Open browsers",
            Some(browsers.to_string()),
            "good",
            "Browsers that work for people or AI clients now.",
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
        let space = free(&self.state_dir);
        metrics.push(metric(
            "disk",
            "Free space for the state",
            space.map(|(free, all)| format!("{} of {}", gigabytes(free), gigabytes(all))),
            space.map_or("unknown", |(free, all)| {
                grade(free < 1_000_000_000 || free * 50 < all, free * 10 < all)
            }),
            "Below 10 % is worth a look, below 2 % or 1 GB nothing may be saved any more.",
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
            .map(|(name, on)| format!("{name} {}", if *on { "on" } else { "off" }))
            .collect::<Vec<_>>()
            .join(", ");
        let mut facts = vec![
            json!({"id": "version", "label": "Reach Core", "value": env!("CARGO_PKG_VERSION")}),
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
        let mut areas = vec!["retention", "backup", "health", "capacity", "support"];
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

    fn store(root: &Path) -> StateStore {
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
        assert_eq!(sweep(&store, &directory, "reach").unwrap(), (0, 0));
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
        assert_eq!(sweep(&store, &directory, "reach").unwrap(), (1, 2));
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
        // No wish: nothing happens.
        restore_if_asked(&store, root.path(), restore, |_| Ok(()));
        assert_eq!(get(), "\"after\"");
        let wish = |id: &str| {
            let wish = Wish {
                id: id.into(),
                actor: "rick".into(),
            };
            fs::write(root.path().join(WISH), serde_json::to_vec(&wish).unwrap()).unwrap();
        };
        std::thread::sleep(Duration::from_millis(3));
        wish(&kept.id);
        restore_if_asked(&store, root.path(), restore, |_| Ok(()));
        assert_eq!(get(), "\"before\"");
        assert!(!root.path().join(WISH).exists());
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
        }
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
