//! Evidence a member asked to keep, held apart from the session it was taken in.
//!
//! A browser's captures belong to its site session and go with it: when the site closes (to make room for another, idle,
//! or its worker exits) the session's store is closed. What the member asked to keep (`artifact_retain`) is taken over by
//! this vault when the request is answered, so that it no longer depends on any session. The vault holds one ordinary
//! artifact store per member: the same lifetimes, reads and counters as every other store, and nobody else's evidence is
//! reachable through a member's store.
use crate::{
    now,
    tools::{ArtifactAnswer, ArtifactOp},
};
use reach_artifact::{ArtifactStore, Env, Reply, SharedUsage, Spool, StoreConfig, StoreUsage};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
};
use uuid::Uuid;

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

pub(crate) struct EvidenceVault {
    usage: Arc<SharedUsage>,
    /// Where a member's evidence that is a file is kept (one directory per member); without it only pictures that fit in
    /// memory can be kept.
    root: Option<PathBuf>,
    members: Mutex<HashMap<String, MemberEvidence>>,
}

impl EvidenceVault {
    pub(crate) fn new(usage: Arc<SharedUsage>, root: Option<PathBuf>) -> Arc<EvidenceVault> {
        Arc::new(EvidenceVault {
            usage,
            root,
            members: Default::default(),
        })
    }

    /// The directory that holds a member's evidence files.
    fn directory(&self, member: &str) -> Option<PathBuf> {
        self.root.as_ref().map(|root| root.join(digest(member)))
    }

    /// The member's evidence store, made on first use.
    pub(crate) fn store(&self, member: &str) -> MemberEvidence {
        self.members
            .lock()
            .unwrap()
            .entry(member.to_owned())
            .or_insert_with(|| {
                Arc::new(Mutex::new(
                    ArtifactStore::new(
                        VaultEnv,
                        StoreConfig {
                            origin: "evidence".to_owned(),
                            evict_delivered: false,
                            spool: self.directory(member).and_then(|directory| {
                                crate::config::private_dir(directory.parent()?).ok()?;
                                crate::config::private_dir(&directory).ok()?;
                                Some(Spool::new(directory, self.usage.clone()))
                            }),
                            limits: Default::default(),
                            shared: self.usage.clone(),
                        },
                    )
                    .with_owner(member),
                ))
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

    /// Keeps an artifact of a session's store (a picture, or the file of a large frame) for the member beyond that session.
    /// The session's own copy is given up only once the vault holds it, so a refusal loses nothing and is answered as a
    /// refusal: a kept artifact is never reported kept unless it outlives the session.
    pub(crate) fn keep<E: Env>(
        &self,
        live: &mut ArtifactStore<E>,
        member: &str,
        site: &str,
        id: &str,
    ) -> Reply {
        match live.preserve(id) {
            Err(status) => Reply::refused(status),
            Ok(picture) => {
                let store = self.store(member);
                let mut vault = store.lock().unwrap();
                let mut reply = vault.accept_evidence(picture, site);
                if reply.status == "OK" {
                    live.release_preserved(id);
                    if let Some(Value::Object(data)) = reply.data.as_mut() {
                        data.insert("preserved".into(), json!("member"));
                    }
                }
                reply
            }
        }
    }

    /// One artifact operation for a member with the evidence they kept in mind. `live` is the store of the site's open session,
    /// `None` when the site is not open (or none was named): then only what the member kept can be asked for, and a site
    /// that is not open answers for what was kept of it. `Err` gives back an operation that is not about evidence (a transfer
    /// into or out of a browser) for the session to carry out; `Ok(None)` is nothing there.
    pub(crate) fn serve<E: Env>(
        &self,
        live: Option<&mut ArtifactStore<E>>,
        member: &str,
        site: &str,
        operation: ArtifactOp,
    ) -> Result<Option<ArtifactAnswer>, ArtifactOp> {
        match (operation, live) {
            (ArtifactOp::List, Some(live)) => {
                let mut reply = live.list();
                let kept = self.items(member, site);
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
                    data: Some(json!({"artifacts": self.items(member, site)})),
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
                self.keep(live, member, site, &id),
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
        self.remove_directory(member);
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

/// A member as an operator may see them: enough to tell members apart, not to tell who they are.
pub(crate) fn digest(member: &str) -> String {
    Sha256::digest(member.as_bytes())
        .iter()
        .take(4)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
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

    fn session(usage: &Arc<SharedUsage>, member: &str) -> ArtifactStore<VaultEnv> {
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

    fn take(store: &mut ArtifactStore<VaultEnv>, mark: u8) -> String {
        let reply = store.store_captures(&[picture(mark)], "page", None, None, None);
        reply.data.unwrap()["id"].as_str().unwrap().to_owned()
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
