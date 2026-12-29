use reach_lease::{Error, Lease, LeaseManager, SessionState, Work};
use reach_state::StateStore;
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, path::PathBuf};
use uuid::Uuid;

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        let parent = std::env::temp_dir().join(format!("reach-lease-test-{}", Uuid::new_v4()));
        fs::create_dir(&parent).unwrap();
        Self(parent)
    }

    fn manager(&self, limit: usize) -> LeaseManager {
        LeaseManager::with_clock(
            StateStore::open(self.0.join("state")).unwrap(),
            4,
            limit,
            Some(10),
            || 0,
        )
        .unwrap()
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn replays_node_admission() {
    let vectors: Value =
        serde_json::from_str(include_str!("../../../contract/admission.vectors.json")).unwrap();
    let dir = Directory::new();
    let engine = dir.manager(vectors["limit"].as_u64().unwrap() as usize);
    let mut sessions = BTreeMap::new();
    for (step, outcome) in vectors["steps"]
        .as_array()
        .unwrap()
        .iter()
        .zip(vectors["outcomes"].as_array().unwrap())
    {
        let name = step[1].as_str().unwrap();
        let work = match step[2].as_str() {
            Some("running") => Work::Running,
            _ => Work::Pending,
        };
        let actual = match step[0].as_str().unwrap() {
            "open" => match engine.open_session_with_diagnostic("member", "connection") {
                Ok(opened) => {
                    let mut response = json!({"status":200});
                    if let Some(diagnostic) = opened.diagnostic() {
                        response["diagnostic"] = json!(diagnostic);
                    }
                    sessions.insert(name, opened.id);
                    response
                }
                Err(Error::Refused(refusal)) => {
                    json!({"status":429,"reason":refusal.reason,"retry":refusal.retry_after_seconds})
                }
                Err(error) => panic!("{error}"),
            },
            "touch" | "probe" => {
                json!({"status":if engine.touch(&sessions[name]).is_ok() {200} else {404}})
            }
            "begin" => {
                engine.begin_work(&sessions[name], work).unwrap();
                Value::Null
            }
            "finish" => {
                engine.finish_work(&sessions[name], work).unwrap();
                Value::Null
            }
            action => panic!("unknown action {action}"),
        };
        assert_eq!(&actual, outcome, "{step}");
    }
}

#[test]
fn randomized_transitions_survive_every_restart() {
    let dir = Directory::new();
    let mut engine = dir.manager(2);
    let mut random = 0x000c_5055_u64;
    let mut released: Vec<Lease> = Vec::new();
    for _ in 0..300 {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        let before = engine.snapshot().unwrap();
        let member = format!("member-{}", random % 3);
        let site = format!("site-{}", (random >> 5) % 4);
        let sessions: Vec<_> = before.session_ids().cloned().collect();
        let session = sessions.get((random >> 17) as usize % sessions.len().max(1));
        match (random >> 10) % 8 {
            0 => {
                let _ = engine.open_session(&member, &member);
            }
            1 => {
                if let Some(session) = session {
                    let _ = engine.acquire_site(session, &site);
                }
            }
            2 => {
                if let Some(lease) = before.leases().next() {
                    engine.release(lease).unwrap();
                    released.push(lease.clone());
                }
            }
            3 => {
                if let Some(lease) = released.last() {
                    engine.release(lease).unwrap();
                    assert_eq!(before, engine.snapshot().unwrap());
                }
            }
            4 => {
                engine.revoke(&member).unwrap();
                assert!(engine
                    .snapshot()
                    .unwrap()
                    .leases()
                    .all(|lease| lease.member != member));
            }
            5 => {
                engine.expire(10).unwrap();
                let after = engine.snapshot().unwrap();
                for id in &sessions {
                    assert_eq!(
                        after.session_state(id),
                        before
                            .session_state(id)
                            .filter(|state| *state == SessionState::Busy)
                    );
                }
            }
            6 => {
                if let Some(session) = session {
                    engine.begin_work(session, Work::Pending).unwrap();
                }
            }
            _ => {
                if let Some(session) = session {
                    let _ = engine.finish_work(session, Work::Pending);
                }
            }
        }
        let after = engine.snapshot().unwrap();
        let mut owners = BTreeMap::new();
        for lease in after.leases() {
            assert_eq!(
                owners.entry(&lease.site).or_insert(&lease.member),
                &&lease.member
            );
        }
        // Sessions and what they hold survive a restart. What they were doing ended with the process that did it.
        if (random >> 25).is_multiple_of(3) {
            engine = dir.manager(2);
            let restarted = engine.snapshot().unwrap();
            assert!(restarted.session_ids().eq(after.session_ids()));
            assert!(restarted.leases().eq(after.leases()));
            for id in restarted.session_ids() {
                assert_eq!(restarted.session_state(id), Some(SessionState::Idle));
            }
        }
    }
}

#[test]
fn member_binding_and_stale_release_are_isolated() {
    let dir = Directory::new();
    let engine = dir.manager(2);
    let a = engine.open_session("a", "a").unwrap();
    assert!(engine.open_session("b", "a").is_err());
    let peer = engine.open_session("a", "peer").unwrap();
    let b = engine.open_session("b", "b").unwrap();
    let old = engine.acquire_site(&a, "site").unwrap();
    assert_ne!(engine.acquire_site(&peer, "site").unwrap().id, old.id);
    assert!(engine.acquire_site(&b, "site").is_err());
    assert_eq!(engine.revoke("a").unwrap(), 2);
    assert_eq!(engine.snapshot().unwrap().session_state(&peer), None);
    let new = engine.acquire_site(&b, "site").unwrap();
    engine.release(&old).unwrap();
    assert_eq!(engine.snapshot().unwrap().leases().next(), Some(&new));
    assert!(engine.finish_work(&b, Work::Running).is_err());
}
