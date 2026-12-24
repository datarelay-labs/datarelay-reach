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
//! its own member, and what has outlived its lifetime. What is kept goes when its lifetime ends, or when the member signs
//! out (`forget`); a restart, a reboot or an upgrade of the Core is none of these.
use crate::{
    now, observe,
    tools::{ArtifactAnswer, ArtifactOp},
};
use reach_artifact::{
    seal_aad, storage_status, ArtifactStore, Env, Reply, Sealer, SharedUsage, Spool, StoreConfig,
    StoreUsage,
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

/// Where kept evidence is put on disk, and what seals it.
pub(crate) struct Durable {
    root: PathBuf,
    sealer: Arc<ChunkSealer>,
    cap: u64,
}

impl Durable {
    pub(crate) fn new(root: PathBuf, state_key: &[u8; 32]) -> Durable {
        Durable {
            root,
            sealer: Arc::new(ChunkSealer::new(state_key)),
            cap: VAULT_BYTES,
        }
    }

    /// Less room than the default (for a test of what happens when it is full).
    #[cfg(test)]
    pub(crate) fn with_cap(mut self, cap: u64) -> Durable {
        self.cap = cap;
        self
    }
}

/// What a start found on disk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Restored {
    pub kept: usize,
    pub discarded: usize,
}

pub(crate) struct EvidenceVault {
    usage: Arc<SharedUsage>,
    /// Where kept evidence is put on disk; without it only what fits in memory can be kept, and nothing outlives the process.
    durable: Option<Durable>,
    members: Mutex<HashMap<String, MemberEvidence>>,
    /// One artifact at a time is taken in, so that the room left on disk is judged against what is really there.
    gate: Mutex<()>,
}

impl EvidenceVault {
    pub(crate) fn new(usage: Arc<SharedUsage>, durable: Option<Durable>) -> Arc<EvidenceVault> {
        Arc::new(EvidenceVault {
            usage,
            durable,
            members: Default::default(),
            gate: Default::default(),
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
        let listed = store.lock().unwrap().list();
        listed
            .data
            .and_then(|data| data["artifacts"].as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .filter(|item| site.is_empty() || item["site_id"] == site)
            .collect()
    }

    /// How much sealed evidence is on disk for all members.
    fn held_bytes(&self) -> u64 {
        let stores: Vec<MemberEvidence> = self.members.lock().unwrap().values().cloned().collect();
        stores
            .iter()
            .map(|store| store.lock().unwrap().capture_usage().file_bytes)
            .sum()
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
            .sealer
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
        match live.preserve(id) {
            Err(status) => Reply::refused(status),
            Ok(picture) => {
                let _one_at_a_time = self.gate.lock().unwrap();
                if let Some(durable) = &self.durable {
                    if self.held_bytes() + picture.size() > durable.cap {
                        return Reply::refused("FILE_QUOTA");
                    }
                }
                let store = self.store(member);
                let mut vault = store.lock().unwrap();
                let mut reply = vault.accept_work_evidence(picture, site, work);
                if reply.status == "OK" {
                    if let Err(status) = self.commit(&vault, member, id) {
                        vault.discard(id);
                        return Reply::refused(status);
                    }
                    live.release_preserved(id);
                    if let Some(Value::Object(data)) = reply.data.as_mut() {
                        data.insert("preserved".into(), json!("member"));
                    }
                }
                reply
            }
        }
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
        // No record: the save did not end (or the record was lost); a record that does not open was not sealed for this.
        let bytes = durable
            .sealer
            .open_record(&item.join(RECORD), &record_aad(member_hex, id))
            .map_err(|_| "no record")?;
        let record: Value = serde_json::from_slice(&bytes).map_err(|_| "record unreadable")?;
        if record.get("evidence_version").is_some_and(|v| v != 2) {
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
        store
            .adopt_sealed(&record, item)
            .map_err(|_| "file missing")?;
        let site = record["site"].as_str().unwrap_or_default();
        let intact = record["leaf"].as_str().is_some_and(|leaf| {
            durable
                .sealer
                .verify(&item.join(leaf), &seal_aad(Some(member), site, id))
                .is_ok_and(|(size, sha)| {
                    record["size"].as_u64() == Some(size)
                        && record["metadata"]["sha256"].as_str() == Some(sha.as_str())
                })
        });
        if !intact {
            store.discard(id);
            return Err("does not open");
        }
        Ok(())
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
        let _guard = self.gate.lock().unwrap();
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
        let mut store = store.lock().unwrap();
        if let Some(directory) = self.directory(member) {
            std::fs::remove_file(directory.join(id).join(RECORD))?;
        }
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
                    Some(kept) => Some(ArtifactAnswer::Read(
                        kept.lock().unwrap().read(&id, &options),
                    )),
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
                    kept.lock().unwrap().acknowledge(&ticket, start, length);
                }
                Ok(Some(ArtifactAnswer::Done))
            }
            (ArtifactOp::Retain { id }, Some(live)) => Ok(Some(ArtifactAnswer::Reply(
                self.keep_for(live, member, site, work, &id),
            ))),
            (ArtifactOp::Retain { id }, None) => Ok(self.peek(member).map(|kept| {
                // Already kept (or nothing): the answer says where it is.
                let mut reply = kept.lock().unwrap().retain(&id);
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
        let mut members = self.members.lock().unwrap();
        let mut gone = Vec::new();
        members.retain(|member, store| {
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
        if let Some(store) = self.members.lock().unwrap().remove(member) {
            store.lock().unwrap().close();
        }
        if let Some(directory) = self.directory(member) {
            remove_any(&directory);
        }
    }

    /// Every member's evidence: for an operator, with the member only as a short digest.
    pub(crate) fn report(&self) -> Vec<(String, StoreUsage)> {
        self.members
            .lock()
            .unwrap()
            .iter()
            .map(|(member, store)| (digest(member), store.lock().unwrap().capture_usage()))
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

fn remove_any(path: &Path) {
    if fs::symlink_metadata(path).is_ok_and(|found| found.is_dir()) {
        let _ = fs::remove_dir_all(path);
    } else {
        let _ = fs::remove_file(path);
    }
}

/// A member as an operator may see them: enough to tell members apart, not to tell who they are.
pub(crate) fn digest(member: &str) -> String {
    Sha256::digest(member.as_bytes())
        .iter()
        .take(4)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

impl EvidenceVault {
    /// Invalidate the durable commit record before releasing a listed member item.
    pub(crate) fn uncommit(&self, member: &str, id: &str) -> Result<(), &'static str> {
        if !reach_artifact::text::is_file_id(id) {
            return Err("DENIED");
        }
        if let Some(dir) = self.directory(member) {
            fs::remove_file(dir.join(id).join(RECORD)).map_err(|_| "OUTCOME_UNKNOWN")?;
        }
        Ok(())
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
        let reply = store.store_captures(&[picture(mark)], "page", None, None, None);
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
}
