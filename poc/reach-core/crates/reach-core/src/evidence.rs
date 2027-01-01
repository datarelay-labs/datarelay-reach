//! Evidence a member asked to keep, held apart from the session it was taken in.
//!
//! A browser's captures belong to its site session and go with it: when the site closes (to make room for another, idle,
//! or its worker exits) the session's store is closed. What the member asked to keep (`artifact_retain`) is taken over by
//! this vault when the request is answered, so that it no longer depends on any session. The vault holds one ordinary
//! artifact store per member: the same lifetimes, reads and counters as every other store, and nobody else's evidence is
//! reachable through a member's store.
//!
//! What is kept outlives the process too, when the vault is given a place on disk (`Durable`): every kept artifact (a
//! picture as much as the file of a large frame) is written there sealed, never plain, under a directory of the member and
//! one of its own, and is committed by a sealed record that is written last. A start of the Core takes back what is
//! complete and intact (`restore`), and removes what is not: a file without its record (a save that did not end), a
//! record without its file, bytes that no longer open or no longer have the SHA-256 they were kept with, what is not under
//! its own member, and what has outlived its lifetime. Full cleanup removes evidence. Ending a browser sign-in does not.
use crate::{
    now, observe,
    tools::{ArtifactAnswer, ArtifactOp},
};
use reach_artifact::{
    seal_aad, storage_status, ArtifactStore, Env, Evidence, Reply, Sealer, SharedUsage, Spool,
    StoreConfig, StoreUsage,
};
use reach_seal::ChunkSealer;
use reach_sync::Mutex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};
use uuid::Uuid;

/// How much sealed evidence the Core keeps on disk for all members together.
pub(crate) const VAULT_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Why an artifact is kept that nobody asked to keep: the browser downloaded it.
const DOWNLOAD: &str = "download";
/// The reason of what cannot be read at the moment, which is no reason to throw it away.
const UNREAD: &str = "unread";
/// Beside a member's directory: the member signed out, and what is still in it is to go.
const FORGOTTEN: &str = ".forgotten";
const TRY_AGAIN: std::time::Duration = std::time::Duration::from_secs(5 * 60);
/// The sealed record that commits a kept artifact: it is the last thing written for it.
const RECORD: &str = reach_artifact::EVIDENCE_RECORD;

pub(crate) struct VaultEnv;

impl Env for VaultEnv {
    fn now_ms(&self) -> i64 {
        now() as i64
    }

    fn new_id(&self) -> String {
        Uuid::new_v4().to_string()
    }

    /// A member's evidence is reached only through the member's own authenticated binding; the vault is dropped with the
    /// member's sign-out (`forget`).
    fn authenticated(&self) -> bool {
        true
    }
}

pub(crate) type MemberEvidence = Arc<Mutex<ArtifactStore<VaultEnv>>>;

/// Does `work`, which may take long, without keeping a thread from the requests of everybody else.
pub(crate) fn aside<T>(work: impl FnOnce() -> T) -> T {
    use tokio::runtime::{Handle, RuntimeFlavor::MultiThread};
    match Handle::try_current() {
        Ok(runtime) if runtime.runtime_flavor() == MultiThread => tokio::task::block_in_place(work),
        _ => work(),
    }
}

/// A store is held for as long as a file is put into it, which for a large one takes a while. Whoever asks for something in
/// it meanwhile waits, and nobody else with them: the thread that waits serves no other request.
pub(crate) fn when_free<T>(store: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    match store.try_lock() {
        Ok(held) => held,
        Err(_) => aside(|| store.lock().unwrap()),
    }
}

/// Where kept evidence is put on disk, and what seals it.
pub(crate) struct Durable {
    root: PathBuf,
    sealer: Arc<ChunkSealer>,
    /// What writes the records; the same.
    records: Arc<dyn Sealer>,
    cap: Option<u64>,
    pub(crate) state: Option<reach_state::StateStore>,
}

impl Durable {
    pub(crate) fn new(root: PathBuf, state_key: &[u8; 32]) -> Durable {
        let sealer = Arc::new(ChunkSealer::new(state_key));
        Durable {
            root,
            records: sealer.clone(),
            sealer,
            cap: None,
            state: None,
        }
    }

    /// Another way to write (for a test of a disk that fails in its own way).
    #[cfg(test)]
    pub(crate) fn through(mut self, sealer: Arc<dyn Sealer>) -> Durable {
        self.records = sealer;
        self
    }

    /// Less room than the default (for a test of what happens when it is full).
    #[cfg(test)]
    pub(crate) fn with_cap(mut self, cap: u64) -> Durable {
        self.cap = Some(cap);
        self
    }
}

/// What a start found on disk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Restored {
    pub kept: usize,
    pub discarded: usize,
    /// It is there and could not be read now.
    pub unread: usize,
}

pub(crate) struct EvidenceVault {
    usage: Arc<SharedUsage>,
    /// Where kept evidence is put on disk; without it only what fits in memory can be kept, and nothing outlives the process.
    durable: Option<Durable>,
    members: Mutex<HashMap<String, MemberEvidence>>,
    pub limits: Arc<crate::file_limits::Files>,
    /// One save at a time looks for room and takes it.
    admission: Mutex<()>,
    /// What a person is deleting now, by member and ID: until the last copy is gone nothing keeps it again.
    deleting: Mutex<Vec<(String, String)>>,
    gate: Mutex<()>,
    /// What a start found and could not read: whose directory it is in, and where it is.
    unread: Mutex<Vec<(String, PathBuf)>>,
    tried: Mutex<Option<std::time::Instant>>,
}

impl EvidenceVault {
    pub(crate) fn new(usage: Arc<SharedUsage>, durable: Option<Durable>) -> Arc<EvidenceVault> {
        let limits = Arc::<crate::file_limits::Files>::default();
        if let Some(cap) = durable.as_ref().and_then(|d| d.cap) {
            limits.apply(crate::file_limits::FileLimits {
                vault_bytes: cap,
                ..Default::default()
            });
        }
        usage.set_policy(limits.clone());
        Arc::new(EvidenceVault {
            limits,
            admission: Default::default(),
            deleting: Default::default(),
            usage,
            durable,
            members: Default::default(),
            gate: Default::default(),
            unread: Default::default(),
            tried: Default::default(),
        })
    }

    pub(crate) fn usage(&self) -> &SharedUsage {
        &self.usage
    }

    /// The directory that holds a member's kept artifacts.
    fn directory(&self, member: &str) -> Option<PathBuf> {
        self.durable
            .as_ref()
            .map(|durable| durable.root.join(member_dir(member)))
    }

    /// The member's evidence store, made on first use.
    pub(crate) fn store(&self, member: &str) -> MemberEvidence {
        self.members
            .lock()
            .unwrap()
            .entry(member.to_owned())
            .or_insert_with(|| {
                let spool = self.directory(member).and_then(|directory| {
                    crate::config::private_dir(directory.parent()?).ok()?;
                    crate::config::private_dir(&directory).ok()?;
                    Some(Spool::new(directory, self.usage.clone()))
                });
                let mut store = ArtifactStore::new(
                    VaultEnv,
                    StoreConfig {
                        origin: "evidence".to_owned(),
                        evict_delivered: false,
                        spool,
                        limits: Default::default(),
                        shared: self.usage.clone(),
                    },
                )
                .with_owner(member);
                if let Some(durable) = &self.durable {
                    store = store.with_sealer(durable.sealer.clone());
                }
                Arc::new(Mutex::new(store))
            })
            .clone()
    }

    /// The member's evidence store when the member has kept anything.
    pub(crate) fn peek(&self, member: &str) -> Option<MemberEvidence> {
        self.members.lock().unwrap().get(member).cloned()
    }

    /// What the member kept at `site` (everything when `site` is empty), as the store lists it.
    pub(crate) fn items(&self, member: &str, site: &str) -> Vec<Value> {
        let Some(store) = self.peek(member) else {
            return Vec::new();
        };
        let listed = when_free(&store).list();
        listed
            .data
            .and_then(|data| data["artifacts"].as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .filter(|item| site.is_empty() || item["site_id"] == site)
            .collect()
    }

    pub(crate) fn remember_name(
        &self,
        member: &str,
        connection: &str,
        name: &str,
    ) -> Result<(), &'static str> {
        let Some(store) = self.peek(member) else {
            return Ok(());
        };
        let mut vault = when_free(&store);
        let listed = vault.list().data.ok_or("UNAVAILABLE")?;
        let key = digest(connection);
        for row in listed["artifacts"].as_array().ok_or("UNAVAILABLE")? {
            if row["connection_ref"] != key || row["ai_client"] == name {
                continue;
            }
            let id = row["id"].as_str().ok_or("UNAVAILABLE")?;
            let mut update = serde_json::Map::from_iter([("ai_client".into(), json!(name))]);
            vault.describe_collection(id, &mut update);
            self.commit(&vault, member, id)
                .map_err(|_| "OUTCOME_UNKNOWN")?;
        }
        Ok(())
    }

    /// Writes the sealed record that commits a kept artifact. Until it is there the artifact is not kept: a start of the Core
    /// does not take it back.
    fn commit(
        &self,
        vault: &ArtifactStore<VaultEnv>,
        member: &str,
        id: &str,
    ) -> Result<(), &'static str> {
        let Some(durable) = &self.durable else {
            return Ok(());
        };
        let record = vault.evidence_record(id).ok_or("NOT_OBSERVED")?;
        let bytes = serde_json::to_vec(&record).map_err(|_| "DOWNLOAD_FAILED")?;
        let directory = member_dir(member);
        durable
            .records
            .seal_bytes(
                &bytes,
                &durable.root.join(&directory).join(id).join(RECORD),
                &record_aad(&directory, id),
            )
            .map_err(|error| storage_status(&error, "DOWNLOAD_FAILED"))
    }

    /// Keeps an artifact of a session's store (a picture, or the file of a large frame) for the member beyond that session.
    /// The session's own copy is given up only once the vault holds it (on disk, sealed and committed, when the vault is
    /// durable), so a refusal loses nothing and is answered as a refusal: a kept artifact is never reported kept unless it
    /// outlives the session.
    #[cfg(test)]
    pub(crate) fn keep<E: Env>(
        &self,
        live: &mut ArtifactStore<E>,
        member: &str,
        site: &str,
        id: &str,
    ) -> Reply {
        self.keep_for(live, member, site, "", id)
    }

    pub(crate) fn keep_for<E: Env>(
        &self,
        live: &mut ArtifactStore<E>,
        member: &str,
        site: &str,
        work: &str,
        id: &str,
    ) -> Reply {
        if let Some(kept) = self.peek(member) {
            let mut stored = when_free(&kept);
            let listed = stored.list().data.unwrap_or_default();
            if let Some(item) = listed["artifacts"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|v| {
                    v["id"] == id
                        && v["site_id"] == site
                        && v["work_session"].as_str().unwrap_or_default() == work
                })
            {
                let mut data = item.clone();
                if data["kept"] == DOWNLOAD {
                    let mut facts =
                        serde_json::Map::from_iter([("kept".into(), json!("requested"))]);
                    stored.describe_collection(id, &mut facts);
                    if let Err(status) = self.commit(&stored, member, id) {
                        facts.insert("kept".into(), json!(DOWNLOAD));
                        stored.describe_collection(id, &mut facts);
                        return Reply::refused(status);
                    }
                    data["kept"] = json!("requested");
                }
                data["preserved"] = json!("member");
                return Reply {
                    status: "OK",
                    data: Some(data),
                };
            }
        }
        let kept = match live.preserve(id) {
            Err(status) => return Reply::refused(status),
            Ok(picture) => self.take_in(picture, member, site, work, id),
        };
        if kept.status == "OK" {
            live.release_preserved(id);
        }
        kept
    }

    /// A file the browser downloaded is what somebody asked for: it is kept for the member as soon as the Core has it, so that
    /// it can still be fetched when the Work that asked for it has ended. The session keeps its own copy for the browser (an
    /// upload of it elsewhere). It is the first to go when the member asks to keep something and there is no room.
    pub(crate) fn keep_download<E: Env>(
        &self,
        live: &mut ArtifactStore<E>,
        member: &str,
        site: &str,
        work: &str,
        id: &str,
    ) -> Reply {
        match live.preserve(id) {
            Err(status) => Reply::refused(status),
            Ok(file) => self.take_in(file.noted("kept", json!(DOWNLOAD)), member, site, work, id),
        }
    }

    fn take_in(&self, evidence: Evidence, member: &str, site: &str, work: &str, id: &str) -> Reply {
        if let Some(durable) = &self.durable {
            // What is left of an earlier sign-out goes first: nothing new is put where everything is to be deleted.
            let directory = member_dir(member);
            self.forgotten(durable, &directory);
            if durable
                .root
                .join(format!("{directory}{FORGOTTEN}"))
                .exists()
            {
                return Reply::refused("DOWNLOAD_FAILED");
            }
        }
        let store = self.store(member);
        let mut vault = when_free(&store);
        if self.is_deleting(member, id) {
            return Reply::refused("ARTIFACT_UNAVAILABLE");
        }
        let size = vault.additional_bytes(&evidence);
        if vault.shares_original(&evidence) && !vault.has(id) {
            if let Some(state) = self.durable.as_ref().and_then(|d| d.state.as_ref()) {
                let marked = state.begin().and_then(|mut txn| {
                    reach_state::guard::mark(&mut txn, "evidence-collections")?;
                    txn.commit()
                });
                if marked.is_err() {
                    return Reply::refused("DOWNLOAD_FAILED");
                }
            }
        }
        let limits = self.limits.get();
        let admission = self.admission.lock().unwrap();
        // With what other saves have taken and not written yet.
        let held = if self.durable.is_some() {
            self.usage.sealed_bytes()
        } else {
            self.usage.pinned_bytes()
        };
        let cap = limits.vault_bytes;
        let over = (held + size).saturating_sub(cap);
        let usage = vault.capture_usage();
        let personal = usage.bytes + usage.file_bytes;
        let items = usage.items + usage.file_items;
        let reduced =
            personal > limits.kept_bytes || items > limits.kept_files as u64 || held > cap;
        // The oldest downloads kept without being asked for make room. They go only when the new one is safe: when it cannot be
        // kept, nothing was lost for it.
        let spared = vault.room_for_evidence(id, size, over, |item| {
            !reduced && item.get("kept").is_some_and(|kept| kept == DOWNLOAD)
        });
        let Some(spared) = spared else {
            let (status, quota, used, limit) = if over > 0 {
                ("FILE_QUOTA", "server", held, cap)
            } else {
                ("ARTIFACT_LIMIT", "member", personal, limits.kept_bytes)
            };
            return Reply {
                status,
                data: Some(
                    json!({"quota":quota,"held_bytes":used,"limit_bytes":limit,"held_files":items,"limit_files":limits.kept_files,"action":"Delete kept files or wait for them to expire."}),
                ),
            };
        };
        let new = !vault.has(id);
        let _writing = if let Some(d) = self.durable.as_ref().filter(|_| new) {
            let Some(guard) = crate::file_limits::reserve(&d.root, size + size / 100 + 65536)
            else {
                return Reply::refused("DISK_FULL");
            };
            Some(guard)
        } else {
            None
        };
        let counted = new && self.durable.is_some();
        if counted {
            self.usage.reserve_sealed(size);
        }
        // Without a disk the bytes count when they are taken, which is at once.
        let admission = self.durable.is_none().then_some(admission);
        let mut reply = vault.accept_reserved(evidence, site, work, &spared, counted);
        drop(admission);
        if reply.status != "OK" {
            if counted {
                self.usage.release_sealed(size);
            }
            return reply;
        }
        // What makes room steps aside first, then the new one is committed, then the old ones go. Wherever this stops, a start of
        // the Core finds either the new one or all of the old ones, and never both.
        let aside = self.step_aside(member, &spared, id);
        if let Err(status) = aside.and_then(|()| self.commit(&vault, member, id)) {
            // A record can be there although it was reported as failed. The old ones are back only when it is certainly gone;
            // else a start of the Core decides by what it finds.
            if !new || self.withdraw(member, id).is_ok() {
                self.step_back(member, &spared, id);
            }
            if new {
                vault.discard(id);
            }
            return Reply::refused(status);
        }
        // From here on they do not come back, also when the new one is deleted one day and their files are still there by then.
        if !spared.is_empty() {
            let _ = self.settle(member, id);
        }
        let mut removed = Vec::new();
        for oldest in &spared {
            if let Some(record) = vault.evidence_record(oldest) {
                removed.push(json!({"id":oldest,"name":record["metadata"]["name"]}));
            }
            vault.discard(oldest);
        }
        if let Some(Value::Object(data)) = reply.data.as_mut() {
            if !removed.is_empty() {
                data.insert("removed".into(), json!(removed));
            }
            data.insert("preserved".into(), json!("member"));
            data.insert("evidence".into(),json!({"id":id,"state":"kept","until":data.get("expires_at"),"removed_when":"Expiry, deletion or clearing all evidence","keep_with":"artifact_retain","in_portal":true}));
        }
        reply
    }

    /// Where the member kept an artifact, when the Work it was made in has ended: its file belongs to the member and is
    /// there for the member's next Work. What a Work that is still open made stays that Work's own.
    pub(crate) fn left_by_an_ended_work(
        &self,
        member: &str,
        site: &str,
        id: &str,
        ended: impl Fn(&str) -> bool,
    ) -> Option<(String, String)> {
        self.items(member, site).iter().find_map(|item| {
            let work = item["work_session"].as_str().unwrap_or_default();
            (item["id"] == id && ended(work)).then(|| {
                let site = item["site_id"].as_str().unwrap_or_default();
                (work.to_owned(), site.to_owned())
            })
        })
    }

    /// Takes back what a previous run of the Core kept (see the top of this file), and removes the rest. Nothing is served
    /// before it has run.
    pub(crate) fn restore(&self) -> Restored {
        self.restore_at(now() as i64)
    }

    pub(crate) fn restore_at(&self, now_ms: i64) -> Restored {
        let mut restored = Restored::default();
        let Some(durable) = &self.durable else {
            return restored;
        };
        let Ok(members) = fs::read_dir(&durable.root) else {
            return restored;
        };
        for member in members.flatten() {
            let path = member.path();
            let name = member.file_name().to_string_lossy().into_owned();
            let short: String = name.chars().take(8).collect();
            // The member signed out and their directory could not be deleted: it still goes, and nothing of it is taken back.
            if let Some(owner) = name.strip_suffix(FORGOTTEN) {
                self.forgotten(durable, owner);
                continue;
            }
            if durable.root.join(format!("{name}{FORGOTTEN}")).exists() {
                continue;
            }
            if !is_member_dir(&name) || !path.is_dir() {
                remove_any(&path);
                restored.discarded += 1;
                observe::event(
                    "evidence_discarded",
                    &[("reason", &"not a member"), ("member", &short)],
                );
                continue;
            }
            for item in fs::read_dir(&path).into_iter().flatten().flatten() {
                match self.restore_item(durable, &name, &item.path(), now_ms) {
                    Ok(()) => restored.kept += 1,
                    // It is there and cannot be read at the moment: that says nothing about what it holds. It is not served, and
                    // it is tried again (`tick`).
                    Err(UNREAD) => {
                        restored.unread += 1;
                        observe::event("evidence_unread", &[("member", &short)]);
                        self.unread
                            .lock()
                            .unwrap()
                            .push((name.clone(), item.path()));
                    }
                    Err("unsupported version") => {
                        observe::event("evidence_unsupported", &[("member", &short)]);
                    }
                    Err(reason) => {
                        remove_any(&item.path());
                        restored.discarded += 1;
                        observe::event(
                            "evidence_discarded",
                            &[("reason", &reason), ("member", &short)],
                        );
                    }
                }
            }
            // Only when nothing is left in it.
            let _ = fs::remove_dir(&path);
        }
        if restored.kept + restored.discarded > 0 {
            observe::event(
                "evidence_restored",
                &[("kept", &restored.kept), ("discarded", &restored.discarded)],
            );
        }
        restored
    }

    fn restore_item(
        &self,
        durable: &Durable,
        member_hex: &str,
        item: &Path,
        now_ms: i64,
    ) -> Result<(), &'static str> {
        let id = item
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("not an item")?;
        if !item.is_dir() {
            return Err("not an item");
        }
        // It had stepped aside for another one when the Core stopped. Where that one is there, this one goes; else it is back.
        if let Some((aside, newer)) = stepped_aside(item) {
            let instead = item
                .parent()
                .is_some_and(|all| all.join(&newer).join(RECORD).exists());
            if instead {
                return Err("replaced");
            }
            fs::rename(&aside, item.join(RECORD)).map_err(|_| UNREAD)?;
        }
        // No record: the save did not end (or the record was lost); a record that does not open was not sealed for this.
        let bytes = durable
            .sealer
            .open_record(&item.join(RECORD), &record_aad(member_hex, id))
            .map_err(|error| broken(&error, "no record"))?;
        let record: Value = serde_json::from_slice(&bytes).map_err(|_| "record unreadable")?;
        if record
            .get("evidence_version")
            .is_some_and(|v| v != 2 && v != 3)
        {
            return Err("unsupported version");
        }
        let member = record["member"].as_str().ok_or("record unreadable")?;
        let expires_at = record["expires_at"].as_i64().ok_or("record unreadable")?;
        if member_dir(member) != member_hex || record["id"] != id {
            return Err("not its own");
        }
        if expires_at <= now_ms {
            return Err("expired");
        }
        let store = self.store(member);
        let mut store = store.lock().unwrap();
        let site = record["site"].as_str().unwrap_or_default();
        let (site, id) = if record["evidence_version"] == 3 {
            (
                record["original"][0].as_str().ok_or("record unreadable")?,
                record["original"][1].as_str().ok_or("record unreadable")?,
            )
        } else {
            (site, id)
        };
        let leaf = record["leaf"].as_str().ok_or("record unreadable")?;
        // It is looked at before the store takes it: a store that lets go of an item deletes its file.
        let (size, sha) = durable
            .sealer
            .verify(&item.join(leaf), &seal_aad(Some(member), site, id))
            .map_err(|error| broken(&error, "file missing"))?;
        if record["size"].as_u64() != Some(size)
            || record["metadata"]["sha256"].as_str() != Some(sha.as_str())
        {
            return Err("does not open");
        }
        store
            .adopt_sealed(&record, item)
            .map_err(|_| "file missing")
    }

    /// One artifact operation for a member with the evidence they kept in mind. `live` is the store of the site's open session,
    /// `None` when the site is not open (or none was named): then only what the member kept can be asked for, and a site
    /// that is not open answers for what was kept of it. `Err` gives back an operation that is not about evidence (a transfer
    /// into or out of a browser) for the session to carry out; `Ok(None)` is nothing there.
    #[cfg(test)]
    pub(crate) fn serve<E: Env>(
        &self,
        live: Option<&mut ArtifactStore<E>>,
        member: &str,
        site: &str,
        operation: ArtifactOp,
    ) -> Result<Option<ArtifactAnswer>, ArtifactOp> {
        self.serve_work(live, member, site, "", operation)
    }

    pub(crate) fn owner_items(&self, member: &str, site: &str, work: &str) -> Vec<Value> {
        self.items(member, site)
            .into_iter()
            .filter(|item| item["work_session"].as_str().unwrap_or_default() == work)
            .collect()
    }

    pub(crate) fn delete_owned(
        &self,
        member: &str,
        work: &str,
        site: &str,
        id: &str,
    ) -> std::io::Result<bool> {
        let _guard = when_free(&self.gate);
        if !self
            .owner_items(member, site, work)
            .iter()
            .any(|item| item["id"] == id)
        {
            return Ok(false);
        }
        let Some(store) = self.peek(member) else {
            return Ok(false);
        };
        let mut store = when_free(&store);
        self.invalidate(member, id)?;
        store.discard(id);
        Ok(true)
    }

    pub(crate) fn serve_work<E: Env>(
        &self,
        live: Option<&mut ArtifactStore<E>>,
        member: &str,
        site: &str,
        work: &str,
        operation: ArtifactOp,
    ) -> Result<Option<ArtifactAnswer>, ArtifactOp> {
        if let ArtifactOp::Read { id, .. } | ArtifactOp::Retain { id } = &operation {
            if !live.as_ref().is_some_and(|s| s.holds(id))
                && !self
                    .owner_items(member, site, work)
                    .iter()
                    .any(|item| item["id"] == *id)
            {
                return Ok(match operation {
                    ArtifactOp::Read { .. } => Some(ArtifactAnswer::Read(
                        reach_artifact::ReadOutcome::Status("NOT_OBSERVED"),
                    )),
                    _ => None,
                });
            }
        }
        match (operation, live) {
            (ArtifactOp::List, Some(live)) => {
                let mut reply = live.list();
                let kept = self.owner_items(member, site, work);
                if let Some(Value::Array(items)) = reply
                    .data
                    .as_mut()
                    .and_then(|data| data.get_mut("artifacts"))
                {
                    // A download is in both: what is kept of it says how long it can be fetched.
                    items.retain(|item| !kept.iter().any(|own| own["id"] == item["id"]));
                    items.extend(kept);
                }
                Ok(Some(ArtifactAnswer::Reply(reply)))
            }
            (ArtifactOp::List, None) => Ok(self.peek(member).map(|_| {
                ArtifactAnswer::Reply(Reply {
                    status: "OK",
                    data: Some(json!({"artifacts": self.owner_items(member,site,work)})),
                })
            })),
            (ArtifactOp::Read { id, options }, live) => {
                // What was kept in an earlier session is read from the member's evidence, when the session does not hold it.
                let mut live = live;
                if let Some(live) = live.as_mut().filter(|live| live.holds(&id)) {
                    return Ok(Some(ArtifactAnswer::Read(live.read(&id, &options))));
                }
                Ok(match self.peek(member) {
                    Some(kept) => Some(ArtifactAnswer::Read(when_free(&kept).read(&id, &options))),
                    None => live.map(|live| ArtifactAnswer::Read(live.read(&id, &options))),
                })
            }
            (
                ArtifactOp::Acknowledge {
                    ticket,
                    start,
                    length,
                },
                live,
            ) => {
                if let Some(live) = live {
                    live.acknowledge(&ticket, start, length);
                }
                if let Some(kept) = self.peek(member) {
                    when_free(&kept).acknowledge(&ticket, start, length);
                }
                Ok(Some(ArtifactAnswer::Done))
            }
            (ArtifactOp::Retain { id }, Some(live)) => Ok(Some(ArtifactAnswer::Reply(
                self.keep_for(live, member, site, work, &id),
            ))),
            (ArtifactOp::Retain { id }, None) => Ok(self.peek(member).map(|kept| {
                // Already kept (or nothing): the answer says where it is.
                let mut reply = when_free(&kept).retain(&id);
                if let Some(Value::Object(data)) = reply.data.as_mut() {
                    data.insert("preserved".into(), json!("member"));
                }
                ArtifactAnswer::Reply(reply)
            })),
            (other, _) => Err(other),
        }
    }

    /// Removes a member's evidence directory once it is empty.
    fn remove_directory(&self, member: &str) {
        if let Some(directory) = self.directory(member) {
            let _ = fs::remove_dir(directory);
        }
    }

    /// Ends what has outlived its lifetime, and forgets members who hold nothing.
    pub(crate) fn tick(&self) {
        self.try_again();
        let mut members = self.members.lock().unwrap();
        let mut gone = Vec::new();
        members.retain(|member, store| {
            if Arc::strong_count(store) > 1 {
                return true;
            }
            let mut store = store.lock().unwrap();
            store.tick();
            // A member holds something while a picture is in memory or a file is on disk.
            let held = store.capture_usage();
            let keep = held.items > 0 || held.file_items > 0;
            if !keep {
                gone.push(member.clone());
            }
            keep
        });
        for member in gone {
            self.remove_directory(&member);
        }
    }

    /// The member signed out: nothing of theirs is kept.
    pub(crate) fn forget(&self, member: &str) {
        let removed = self.members.lock().unwrap().remove(member);
        if let Some(store) = removed {
            when_free(&store).close();
        }
        let Some(durable) = &self.durable else {
            return;
        };
        let name = member_dir(member);
        self.unread
            .lock()
            .unwrap()
            .retain(|(owner, _)| *owner != name);
        if remove_any(&durable.root.join(&name)) {
            return;
        }
        // It is noted beside the directory, so that no later start takes back what is still there.
        let noted = fs::write(durable.root.join(format!("{name}{FORGOTTEN}")), b"").is_ok();
        observe::event(
            "evidence_undeleted",
            &[("member", &digest(member)), ("noted", &noted)],
        );
    }

    /// Deletes what a member left when they signed out, and the note about it once it is gone.
    fn forgotten(&self, durable: &Durable, name: &str) {
        let note = durable.root.join(format!("{name}{FORGOTTEN}"));
        if note.exists() && is_member_dir(name) && remove_any(&durable.root.join(name)) {
            remove_any(&note);
        }
    }

    /// What could not be deleted, or not be read, at the time: it is tried again every few minutes.
    fn try_again(&self) {
        {
            let mut last = self.tried.lock().unwrap();
            if last.is_some_and(|last| last.elapsed() < TRY_AGAIN) {
                return;
            }
            *last = Some(std::time::Instant::now());
        }
        let (files, bytes) = self.usage.delete_again();
        if files > 0 {
            observe::event("files_undeleted", &[("files", &files), ("bytes", &bytes)]);
        }
        let Some(durable) = &self.durable else {
            return;
        };
        let _one_at_a_time = self.gate.lock().unwrap();
        for entry in fs::read_dir(&durable.root).into_iter().flatten().flatten() {
            if let Some(owner) = entry.file_name().to_string_lossy().strip_suffix(FORGOTTEN) {
                self.forgotten(durable, owner);
            }
        }
        let unread = std::mem::take(&mut *self.unread.lock().unwrap());
        for (owner, item) in unread {
            match self.restore_item(durable, &owner, &item, now() as i64) {
                Ok(()) => observe::event("evidence_read_at_last", &[]),
                Err(UNREAD) => self.unread.lock().unwrap().push((owner, item)),
                Err(reason) => {
                    remove_any(&item);
                    observe::event("evidence_discarded", &[("reason", &reason)]);
                }
            }
        }
    }

    /// Every member's evidence: for an operator, with the member only as a short digest.
    pub(crate) fn report(&self) -> Vec<(String, StoreUsage)> {
        let members = self.members.lock().unwrap().clone();
        members
            .iter()
            .map(|(member, store)| (digest(member), when_free(store).capture_usage()))
            .collect()
    }
}

/// Where a member's kept artifacts are: the whole SHA-256 of who they are, so that no two members share a directory.
fn member_dir(member: &str) -> String {
    format!("{:x}", Sha256::digest(member.as_bytes()))
}

fn is_member_dir(name: &str) -> bool {
    name.len() == 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// What a sealed record is bound to: the directory it is in and the artifact it is for.
fn record_aad(member_hex: &str, id: &str) -> Vec<u8> {
    format!("reach-evidence-record-v1\0{member_hex}\0{id}").into_bytes()
}

/// Why something kept could not be taken back: it is damaged or gone (`why`), or it cannot be read now.
fn broken(error: &std::io::Error, why: &'static str) -> &'static str {
    use std::io::ErrorKind::{InvalidData, NotFound, UnexpectedEof};
    match error.kind() {
        NotFound => why,
        InvalidData | UnexpectedEof => "does not open",
        _ => UNREAD,
    }
}

fn remove_any(path: &Path) -> bool {
    let removed = if fs::symlink_metadata(path).is_ok_and(|found| found.is_dir()) {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    };
    removed.map_or_else(
        |error| error.kind() == std::io::ErrorKind::NotFound,
        |()| true,
    )
}

/// A member as an operator may see them: enough to tell members apart, not to tell who they are.
pub(crate) fn digest(member: &str) -> String {
    Sha256::digest(member.as_bytes())
        .iter()
        .take(4)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The record of an item that makes room for `newer`: it commits nothing under this name.
fn aside_record(item: &Path, newer: &str) -> PathBuf {
    item.join(format!("{RECORD}.for.{newer}"))
}

/// What was to go and is not there is gone.
fn absent(done: std::io::Result<()>) -> std::io::Result<()> {
    match done {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// Such a record, when the item has no other one.
fn stepped_aside(item: &Path) -> Option<(PathBuf, String)> {
    if item.join(RECORD).exists() {
        return None;
    }
    let prefix = format!("{RECORD}.for.");
    fs::read_dir(item).ok()?.flatten().find_map(|entry| {
        let name = entry.file_name().into_string().ok()?;
        let newer = name.strip_prefix(&prefix)?;
        reach_artifact::text::is_file_id(newer).then(|| (entry.path(), newer.to_owned()))
    })
}

/// A deletion that goes on; dropped when the last copy is gone.
pub(crate) struct Deleting<'a>(&'a EvidenceVault, (String, String));

impl Drop for Deleting<'_> {
    fn drop(&mut self) {
        let mut all = self.0.deleting.lock().unwrap();
        if let Some(at) = all.iter().position(|one| *one == self.1) {
            all.swap_remove(at);
        }
    }
}

impl EvidenceVault {
    /// Said before a kept item is deleted and held until the browser's own copy is gone too: a call of an AI that asks to keep it
    /// meanwhile is refused, and does not bring back what the person has just deleted.
    pub(crate) fn deleting(&self, member: &str, id: &str) -> Deleting<'_> {
        let one = (member.to_owned(), id.to_owned());
        self.deleting.lock().unwrap().push(one.clone());
        Deleting(self, one)
    }

    fn is_deleting(&self, member: &str, id: &str) -> bool {
        self.deleting
            .lock()
            .unwrap()
            .iter()
            .any(|(whose, which)| whose == member && which == id)
    }

    fn step_aside(&self, member: &str, spared: &[String], newer: &str) -> Result<(), &'static str> {
        let Some(directory) = self.directory(member) else {
            return Ok(());
        };
        spared.iter().try_for_each(|id| {
            let item = directory.join(id);
            let record = stepped_aside(&item).map_or_else(|| item.join(RECORD), |(aside, _)| aside);
            fs::rename(record, aside_record(&item, newer))
                .and_then(|()| fs::File::open(&item)?.sync_all())
                .map_err(|_| "DOWNLOAD_FAILED")
        })
    }

    /// Undoes `step_aside`. One that cannot be put back now is put back by the next start, because `newer` is not there.
    fn step_back(&self, member: &str, spared: &[String], newer: &str) {
        let Some(directory) = self.directory(member) else {
            return;
        };
        for id in spared {
            let item = directory.join(id);
            let _ = fs::rename(aside_record(&item, newer), item.join(RECORD))
                .and_then(|()| fs::File::open(&item)?.sync_all());
        }
    }

    /// Takes back the record of a save that failed, and is sure of it.
    fn withdraw(&self, member: &str, id: &str) -> std::io::Result<()> {
        let Some(directory) = self.directory(member) else {
            return Ok(());
        };
        let item = directory.join(id);
        absent(fs::remove_file(item.join(RECORD)))?;
        absent(fs::File::open(&item).and_then(|at| at.sync_all()))
    }

    /// What stepped aside for `newer`, which is kept now, is given up for good: nothing is left that could bring it back.
    fn settle(&self, member: &str, newer: &str) -> std::io::Result<()> {
        let Some(directory) = self.directory(member) else {
            return Ok(());
        };
        for item in fs::read_dir(directory)? {
            let item = item?.path();
            // An item with a record of its own did not step aside: what has such a name there is somebody's file.
            if item.join(RECORD).exists() {
                continue;
            }
            absent(fs::remove_file(aside_record(&item, newer)))?;
            // Also when it was gone already: it may not have been written out then.
            absent(fs::File::open(&item).and_then(|at| at.sync_all()))?;
        }
        Ok(())
    }

    /// A kept item has no record any more, and neither has what it replaced.
    fn invalidate(&self, member: &str, id: &str) -> std::io::Result<()> {
        let Some(directory) = self.directory(member) else {
            return Ok(());
        };
        self.settle(member, id)?;
        let item = directory.join(id);
        fs::remove_file(stepped_aside(&item).map_or_else(|| item.join(RECORD), |(aside, _)| aside))
    }

    /// Invalidate the durable commit record before releasing a listed member item.
    pub(crate) fn uncommit(&self, member: &str, id: &str) -> Result<(), &'static str> {
        if !reach_artifact::text::is_file_id(id) {
            return Err("DENIED");
        }
        self.invalidate(member, id).map_err(|_| "OUTCOME_UNKNOWN")
    }
}

#[cfg(test)]
mod durable_tests;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::tools::ArtifactAnswer;
    use reach_artifact::{Capture, ReadOptions, ReadOutcome};

    fn picture(mark: u8) -> Capture {
        let mut bytes = vec![mark; 20_000];
        bytes[..8].copy_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
        bytes[8..12].copy_from_slice(&13u32.to_be_bytes());
        bytes[12..16].copy_from_slice(b"IHDR");
        bytes[16..20].copy_from_slice(&800u32.to_be_bytes());
        bytes[20..24].copy_from_slice(&600u32.to_be_bytes());
        Capture {
            bytes,
            expected: Some((800, 600)),
            tile: None,
        }
    }

    pub(crate) fn session(usage: &Arc<SharedUsage>, member: &str) -> ArtifactStore<VaultEnv> {
        ArtifactStore::new(
            VaultEnv,
            StoreConfig {
                origin: "https://app.example".to_owned(),
                evict_delivered: true,
                spool: None,
                limits: Default::default(),
                shared: usage.clone(),
            },
        )
        .with_owner(member)
    }

    pub(crate) fn take(store: &mut ArtifactStore<VaultEnv>, mark: u8) -> String {
        take_of(store, mark, None)
    }

    pub(crate) fn take_of(
        store: &mut ArtifactStore<VaultEnv>,
        mark: u8,
        source: Option<&Value>,
    ) -> String {
        let reply = store.store_captures(&[picture(mark)], "page", None, source, None);
        reply.data.unwrap()["id"].as_str().unwrap().to_owned()
    }

    #[test]
    fn retained_evidence_cannot_cross_work_or_site() {
        let usage = Arc::new(SharedUsage::default());
        let vault = EvidenceVault::new(usage.clone(), None);
        let mut live = session(&usage, "alice");
        let id = take(&mut live, 1);
        assert_eq!(
            vault
                .keep_for(&mut live, "alice", "site", "first", &id)
                .status,
            "OK"
        );
        for (member, site, work) in [
            ("bob", "site", "first"),
            ("alice", "other", "first"),
            ("alice", "site", "second"),
            ("alice", "site", ""),
        ] {
            assert!(vault.owner_items(member, site, work).is_empty());
            assert!(matches!(
                vault.serve_work::<VaultEnv>(
                    None,
                    member,
                    site,
                    work,
                    ArtifactOp::Read {
                        id: id.clone(),
                        options: ReadOptions::default()
                    }
                ),
                Ok(Some(ArtifactAnswer::Read(ReadOutcome::Status(
                    "NOT_OBSERVED"
                ))))
            ));
            assert!(!vault.delete_owned(member, work, site, &id).unwrap());
        }
        assert!(vault.delete_owned("alice", "first", "site", &id).unwrap());
    }

    #[test]
    fn what_a_member_kept_is_theirs_alone_and_outlives_the_session() {
        let usage = Arc::new(SharedUsage::default());
        let vault = EvidenceVault::new(usage.clone(), None);
        let mut mine = session(&usage, "alice");
        let kept = take(&mut mine, 1);
        let looked_at = take(&mut mine, 2);
        assert_eq!(vault.keep(&mut mine, "alice", "site-a", &kept).status, "OK");
        mine.close();

        let items = vault.items("alice", "site-a");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["id"], kept.as_str());
        assert!(vault.items("alice", "site-b").is_empty());
        assert_eq!(vault.items("alice", "").len(), 1);
        assert!(!items.iter().any(|item| item["id"] == looked_at.as_str()));
        // Nobody else sees it, and it is readable after the session is gone.
        assert!(vault.items("bob", "").is_empty());
        assert!(vault.peek("bob").is_none());
        let store = vault.store("alice");
        let read = store.lock().unwrap().read(&kept, &ReadOptions::default());
        assert!(matches!(read, ReadOutcome::Data { .. }));
        // Signing out forgets it, and gives its bytes back.
        assert_eq!(usage.pinned_bytes(), 20_000);
        vault.forget("alice");
        assert!(vault.items("alice", "").is_empty());
        assert_eq!(usage.capture_bytes(), 0);
        assert_eq!(usage.pinned_bytes(), 0);
    }

    fn listed(answer: Result<Option<ArtifactAnswer>, ArtifactOp>) -> Vec<String> {
        let Ok(Some(ArtifactAnswer::Reply(reply))) = answer else {
            panic!("a list answer");
        };
        assert_eq!(reply.status, "OK");
        reply.data.unwrap()["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn a_closed_site_still_answers_for_what_was_kept_of_it() {
        let usage = Arc::new(SharedUsage::default());
        let vault = EvidenceVault::new(usage.clone(), None);
        let mut open = session(&usage, "alice");
        let kept = take(&mut open, 1);
        let other = take(&mut open, 2);
        // The site is open: keeping moves the picture out of the session, and the list still shows it with the site's own.
        let answer = vault.serve(
            Some(&mut open),
            "alice",
            "docs",
            ArtifactOp::Retain { id: kept.clone() },
        );
        assert!(
            matches!(answer, Ok(Some(ArtifactAnswer::Reply(ref reply))) if reply.status == "OK"
            && reply.data.as_ref().unwrap()["preserved"] == "member")
        );
        let both = listed(vault.serve(Some(&mut open), "alice", "docs", ArtifactOp::List));
        assert!(both.contains(&kept) && both.contains(&other));
        // The site closes: its session goes, and what was kept is still listed and readable for that site and for none named.
        open.close();
        assert_eq!(
            listed(vault.serve::<VaultEnv>(None, "alice", "docs", ArtifactOp::List)),
            vec![kept.clone()]
        );
        assert_eq!(
            listed(vault.serve::<VaultEnv>(None, "alice", "", ArtifactOp::List)),
            vec![kept.clone()]
        );
        assert!(
            listed(vault.serve::<VaultEnv>(None, "alice", "mail", ArtifactOp::List)).is_empty()
        );
        let read = vault.serve::<VaultEnv>(
            None,
            "alice",
            "docs",
            ArtifactOp::Read {
                id: kept.clone(),
                options: Default::default(),
            },
        );
        assert!(matches!(
            read,
            Ok(Some(ArtifactAnswer::Read(ReadOutcome::Data { .. })))
        ));
        // What was only looked at is gone, and another member gets nothing at all.
        let gone = vault.serve::<VaultEnv>(
            None,
            "alice",
            "docs",
            ArtifactOp::Read {
                id: other,
                options: Default::default(),
            },
        );
        assert!(matches!(
            gone,
            Ok(Some(ArtifactAnswer::Read(ReadOutcome::Status(_))))
        ));
        assert!(matches!(
            vault.serve::<VaultEnv>(None, "bob", "docs", ArtifactOp::List),
            Ok(None)
        ));
        assert!(matches!(
            vault.serve::<VaultEnv>(None, "bob", "", ArtifactOp::Retain { id: kept }),
            Ok(None)
        ));
    }

    #[test]
    fn a_transfer_is_not_about_evidence_and_goes_back_to_the_session() {
        let usage = Arc::new(SharedUsage::default());
        let vault = EvidenceVault::new(usage, None);
        let put =
            vault.serve::<VaultEnv>(None, "alice", "docs", ArtifactOp::Put { input: json!({}) });
        assert!(matches!(put, Err(ArtifactOp::Put { .. })));
    }

    #[test]
    fn a_member_who_holds_nothing_is_forgotten_at_the_next_tick() {
        let usage = Arc::new(SharedUsage::default());
        let vault = EvidenceVault::new(usage, None);
        let _ = vault.store("carol");
        assert!(vault.peek("carol").is_some());
        vault.tick();
        assert!(vault.peek("carol").is_none());
    }

    #[test]
    fn two_members_keep_their_own_and_are_counted_apart() {
        let usage = Arc::new(SharedUsage::default());
        let vault = EvidenceVault::new(usage.clone(), None);
        let mut a = session(&usage, "alice");
        let mut b = session(&usage, "bob");
        let (ia, ib) = (take(&mut a, 3), take(&mut b, 4));
        assert_eq!(vault.keep(&mut a, "alice", "s", &ia).status, "OK");
        assert_eq!(vault.keep(&mut b, "bob", "s", &ib).status, "OK");
        a.close();
        b.close();
        assert_eq!(vault.items("alice", "")[0]["id"], ia.as_str());
        assert_eq!(vault.items("bob", "")[0]["id"], ib.as_str());
        assert_eq!(usage.owner_capture_bytes("alice"), 20_000);
        assert_eq!(usage.owner_capture_bytes("bob"), 20_000);
        assert_eq!(vault.report().len(), 2);
        // A member cannot reach the other's picture through their own store.
        let store = vault.store("alice");
        let read = store.lock().unwrap().read(&ib, &ReadOptions::default());
        assert!(matches!(read, ReadOutcome::Status(_)));
    }

    pub(crate) fn download(store: &mut ArtifactStore<VaultEnv>, mark: u8, size: usize) -> String {
        let bytes = vec![mark; size];
        let worker = Uuid::new_v4().to_string();
        let described = json!({"id": worker, "uri": format!("isoc-artifact://download/{worker}"), "kind": "download",
            "name": "report.csv", "mime_type": "text/csv", "scope": {"origin": "https://site.example", "surface": "page"}});
        let sha: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let reply = store.adopt(&described, &mut bytes.as_slice(), size as u64, &sha);
        assert_eq!(reply.status, "OK");
        reply.data.unwrap()["id"].as_str().unwrap().to_owned()
    }

    pub(crate) fn spooled(
        root: &std::path::Path,
        usage: &Arc<SharedUsage>,
    ) -> ArtifactStore<VaultEnv> {
        fs::create_dir_all(root).unwrap();
        ArtifactStore::new(
            VaultEnv,
            StoreConfig {
                origin: "https://site.example".to_owned(),
                evict_delivered: true,
                spool: Some(Spool::new(root.to_owned(), usage.clone())),
                limits: Default::default(),
                shared: usage.clone(),
            },
        )
        .with_owner("alice")
    }

    #[test]
    fn a_download_is_the_members_after_its_work_has_ended_and_nobody_elses_before() {
        let root = tempfile::tempdir().unwrap();
        let usage = Arc::new(SharedUsage::default());
        let vault = EvidenceVault::new(
            usage.clone(),
            Some(Durable::new(root.path().join("evidence"), &[7; 32])),
        );
        let mut live = spooled(&root.path().join("session"), &usage);
        let id = download(&mut live, 5, 300_000);
        let kept = vault.keep_download(&mut live, "alice", "site-a", "ws_one", &id);
        assert_eq!(kept.status, "OK");
        assert_eq!(kept.data.unwrap()["preserved"], "member");
        // The browser still has its own copy, and a list names the file once.
        assert!(live.holds(&id));
        let listed = vault.serve_work(
            Some(&mut live),
            "alice",
            "site-a",
            "ws_one",
            ArtifactOp::List,
        );
        let Ok(Some(ArtifactAnswer::Reply(list))) = listed else {
            panic!("a list")
        };
        assert_eq!(list.data.unwrap()["artifacts"].as_array().unwrap().len(), 1);
        live.close();
        let ended = |work: &str| work == "ws_one";
        let open = |_: &str| false;
        let found = Some(("ws_one".to_owned(), "site-a".to_owned()));
        assert_eq!(
            vault.left_by_an_ended_work("alice", "site-a", &id, ended),
            found
        );
        assert_eq!(vault.left_by_an_ended_work("alice", "", &id, ended), found);
        // Not while the Work is open, not under another site, and never for another member.
        assert_eq!(
            vault.left_by_an_ended_work("alice", "site-a", &id, open),
            None
        );
        assert_eq!(
            vault.left_by_an_ended_work("alice", "site-b", &id, ended),
            None
        );
        assert_eq!(
            vault.left_by_an_ended_work("bob", "site-a", &id, ended),
            None
        );
        let read = vault.serve_work::<VaultEnv>(
            None,
            "alice",
            "site-a",
            "ws_one",
            ArtifactOp::Read {
                id: id.clone(),
                options: ReadOptions {
                    offset: Some(299_990),
                    limit: Some(4096),
                    ..Default::default()
                },
            },
        );
        let Ok(Some(ArtifactAnswer::Read(ReadOutcome::Data { bytes, .. }))) = read else {
            panic!("the file")
        };
        assert_eq!(&bytes[..], [5; 10]);
    }

    #[test]
    fn asking_to_keep_an_automatic_download_protects_the_same_record() {
        let dir = tempfile::tempdir().unwrap();
        let vault = EvidenceVault::new(
            Default::default(),
            Some(Durable::new(dir.path().join("vault"), &[7; 32])),
        );
        let mut live = spooled(&dir.path().join("live"), &Default::default());
        let id = download(&mut live, 5, 50);
        assert_eq!(
            vault
                .keep_download(&mut live, "alice", "site", "work", &id)
                .status,
            "OK"
        );
        assert_eq!(
            vault
                .keep_for(&mut live, "alice", "site", "work", &id)
                .status,
            "OK"
        );
        assert_eq!(vault.items("alice", "site")[0]["kept"], "requested");
        assert!(live.holds(&id));
    }

    /// The directory gives what was kept in no order after a restart, so it is asked there as well.
    #[test]
    fn what_was_asked_to_be_kept_takes_the_place_of_the_oldest_download() {
        for restarted in [false, true] {
            takes_the_place_of_the_oldest(restarted);
        }
    }

    fn takes_the_place_of_the_oldest(restarted: bool) {
        let root = tempfile::tempdir().unwrap();
        let usage = Arc::new(SharedUsage::default());
        let vault = EvidenceVault::new(
            usage.clone(),
            Some(Durable::new(root.path().join("evidence"), &[7; 32])),
        );
        let mut first = String::new();
        for n in 0..reach_artifact::MAX_EVIDENCE_ITEMS {
            let mut live = spooled(&root.path().join(format!("session-{n}")), &usage);
            let id = download(&mut live, n as u8, 1000);
            assert_eq!(
                vault
                    .keep_download(&mut live, "alice", "s", "w", &id)
                    .status,
                "OK"
            );
            if n == 0 {
                first = id;
            }
            live.close();
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let (usage, vault) = if restarted {
            drop(vault);
            let usage = Arc::new(SharedUsage::default());
            let vault = EvidenceVault::new(
                usage.clone(),
                Some(Durable::new(root.path().join("evidence"), &[7; 32])),
            );
            assert_eq!(vault.restore().kept, reach_artifact::MAX_EVIDENCE_ITEMS);
            (usage, vault)
        } else {
            (usage, vault)
        };
        let mut live = session(&usage, "alice");
        let wanted = take(&mut live, 9);
        let answer = vault.keep(&mut live, "alice", "s", &wanted);
        assert_eq!(answer.status, "OK");
        assert_eq!(
            answer.data.unwrap()["removed"],
            json!([{"id":first,"name":"report.csv"}])
        );
        let held = vault.items("alice", "");
        assert_eq!(held.len(), reach_artifact::MAX_EVIDENCE_ITEMS);
        assert!(held.iter().any(|item| item["id"] == wanted.as_str()));
        assert!(!held.iter().any(|item| item["id"] == first.as_str()));
    }
}

#[cfg(test)]
mod overflow {
    use super::*;
    #[test]
    fn ninth_capture_survives_until_fetched() {
        let root = tempfile::tempdir().unwrap();
        let usage = Arc::new(SharedUsage::default());
        let mut live =
            tests::spooled(root.path(), &usage).with_sealer(Arc::new(ChunkSealer::new(&[5; 32])));
        let ids: Vec<_> = (0..9).map(|n| tests::take(&mut live, n)).collect();
        assert!(ids.iter().all(|id| live.has(id)));
        assert_eq!(live.capture_usage().items, 8);
        assert_eq!(live.capture_usage().file_items, 1);
        let snapshot = live.preserve(&ids[8]).unwrap();
        assert!(snapshot.size() > 0);
        assert_eq!(usage.sealed_bytes(), 0);
        live.close();
        assert_eq!(usage.held_bytes(), 0);
    }
}
