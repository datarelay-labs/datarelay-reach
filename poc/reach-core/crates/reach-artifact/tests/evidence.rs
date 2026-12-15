//! Evidence that was kept on request outlives the session it was taken in: it moves into the member's own evidence store,
//! which is an ordinary store, and what was only observed goes with its session. The byte counters tell Browser captures,
//! desktop pictures, kept evidence and temporary observations apart.

use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;

use reach_artifact::{
    ArtifactStore, Capture, Env, Limits, RdpEvidence, ReadOptions, ReadOutcome, SharedUsage,
    StoreConfig, MAX_EVIDENCE_ITEMS,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

const START: i64 = 1_700_000_000_000;
const HOUR: i64 = 3_600_000;

struct Clock {
    now: Cell<i64>,
    next: Cell<u64>,
    open: Cell<bool>,
}

struct TestEnv(Rc<Clock>);

impl Env for TestEnv {
    fn now_ms(&self) -> i64 {
        self.0.now.get()
    }

    fn new_id(&self) -> String {
        let n = self.0.next.get() + 1;
        self.0.next.set(n);
        format!("cccccccc-5555-4555-8555-{n:012x}")
    }

    fn authenticated(&self) -> bool {
        self.0.open.get()
    }
}

fn clock() -> Rc<Clock> {
    Rc::new(Clock {
        now: Cell::new(START),
        next: Cell::new(0),
        open: Cell::new(true),
    })
}

fn store(clock: &Rc<Clock>, shared: &Arc<SharedUsage>, owner: &str) -> ArtifactStore<TestEnv> {
    ArtifactStore::new(
        TestEnv(clock.clone()),
        StoreConfig {
            origin: "https://app.example".to_owned(),
            evict_delivered: true,
            spool: None,
            limits: Limits::default(),
            shared: shared.clone(),
        },
    )
    .with_owner(owner)
}

fn png(size: usize, mark: u8) -> Vec<u8> {
    let mut out = vec![mark; size.max(33)];
    out[..8].copy_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    out[8..12].copy_from_slice(&13u32.to_be_bytes());
    out[12..16].copy_from_slice(b"IHDR");
    out[16..20].copy_from_slice(&1280u32.to_be_bytes());
    out[20..24].copy_from_slice(&720u32.to_be_bytes());
    out
}

fn capture(store: &mut ArtifactStore<TestEnv>, size: usize, mark: u8) -> String {
    let reply = store.store_captures(
        &[Capture {
            bytes: png(size, mark),
            expected: Some((1280, 720)),
            tile: None,
        }],
        "page",
        None,
        None,
        None,
    );
    assert_eq!(reply.status, "OK");
    reply.data.unwrap()["id"].as_str().unwrap().to_owned()
}

fn listed(store: &mut ArtifactStore<TestEnv>) -> Vec<String> {
    store.list().data.unwrap()["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap().to_owned())
        .collect()
}

fn keep(
    live: &mut ArtifactStore<TestEnv>,
    evidence: &mut ArtifactStore<TestEnv>,
    id: &str,
) -> &'static str {
    match live.preserve(id) {
        Err(status) => status,
        Ok(None) => "SESSION_ONLY",
        Ok(Some(item)) => {
            let reply = evidence.accept_evidence(item, "site-a");
            if reply.status == "OK" {
                live.release_preserved(id);
            }
            reply.status
        }
    }
}

#[test]
fn kept_evidence_outlives_the_session_it_was_taken_in() {
    let shared = Arc::new(SharedUsage::default());
    let (session, member) = (clock(), clock());
    let mut live = store(&session, &shared, "member-1");
    let mut evidence = store(&member, &shared, "member-1");
    let kept = capture(&mut live, 40_000, 1);
    let looked_at = capture(&mut live, 30_000, 2);
    assert_eq!(keep(&mut live, &mut evidence, &kept), "OK");

    // The session ends: what was only looked at goes with it, what was kept does not.
    live.close();
    assert!(listed(&mut evidence).contains(&kept));
    assert!(!listed(&mut evidence).contains(&looked_at));
    let item = evidence.list().data.unwrap()["artifacts"][0].clone();
    assert_eq!(item["site_id"], "site-a");
    assert_eq!(item["retained"], Value::Bool(true));
    let ReadOutcome::Data {
        bytes, metadata, ..
    } = evidence.read(&kept, &ReadOptions::default())
    else {
        panic!("kept evidence is readable after its session ended");
    };
    assert_eq!(bytes, png(40_000, 1));
    assert_eq!(metadata["sha256"].as_str().unwrap().len(), 64);
}

#[test]
fn a_capture_that_is_not_kept_ends_with_its_session() {
    let shared = Arc::new(SharedUsage::default());
    let session = clock();
    let mut live = store(&session, &shared, "member-1");
    let id = capture(&mut live, 20_000, 3);
    live.close();
    assert!(matches!(
        live.read(&id, &ReadOptions::default()),
        ReadOutcome::Status(_)
    ));
    assert_eq!(shared.capture_bytes(), 0);
}

#[test]
fn kept_evidence_ends_with_its_own_lifetime_and_is_then_given_back() {
    let shared = Arc::new(SharedUsage::default());
    let (session, member) = (clock(), clock());
    let mut live = store(&session, &shared, "member-1");
    let mut evidence = store(&member, &shared, "member-1");
    let kept = capture(&mut live, 25_000, 4);
    assert_eq!(keep(&mut live, &mut evidence, &kept), "OK");
    live.close();
    // Past the hour an observation lives, kept evidence stays.
    member.now.set(START + 2 * HOUR);
    evidence.tick();
    assert_eq!(listed(&mut evidence), vec![kept.clone()]);
    assert_eq!(shared.pinned_bytes(), 25_000);
    member.now.set(START + 25 * HOUR);
    evidence.tick();
    assert!(listed(&mut evidence).is_empty());
    assert_eq!(shared.capture_bytes(), 0);
    assert_eq!(shared.pinned_bytes(), 0);
}

#[test]
fn the_evidence_store_has_a_limit_and_a_refused_item_stays_in_its_session() {
    let shared = Arc::new(SharedUsage::default());
    let (session, member) = (clock(), clock());
    let mut evidence = store(&member, &shared, "member-1");
    let mut refused = None;
    for round in 0..(MAX_EVIDENCE_ITEMS + 1) {
        // A fresh session each time: one session keeps at most a few.
        let mut live = store(&session, &shared, "member-1");
        let id = capture(&mut live, 10_000, round as u8);
        let status = keep(&mut live, &mut evidence, &id);
        if round < MAX_EVIDENCE_ITEMS {
            assert_eq!(status, "OK");
        } else {
            assert_eq!(status, "ARTIFACT_LIMIT");
            assert!(listed(&mut live).contains(&id), "a refusal loses nothing");
            refused = Some(id);
        }
        live.close();
    }
    assert!(refused.is_some());
    assert_eq!(listed(&mut evidence).len(), MAX_EVIDENCE_ITEMS);
}

#[test]
fn keeping_the_same_evidence_twice_holds_it_once() {
    let shared = Arc::new(SharedUsage::default());
    let (session, member) = (clock(), clock());
    let mut live = store(&session, &shared, "member-1");
    let mut evidence = store(&member, &shared, "member-1");
    let id = capture(&mut live, 12_000, 5);
    let item = live.preserve(&id).unwrap().unwrap();
    assert_eq!(evidence.accept_evidence(item, "site-a").status, "OK");
    // The session still holds its own copy until it was released; a second keep of it changes nothing.
    let again = live.preserve(&id).unwrap().unwrap();
    assert_eq!(evidence.accept_evidence(again, "site-a").status, "OK");
    assert_eq!(listed(&mut evidence).len(), 1);
    assert_eq!(shared.pinned_bytes(), 12_000);
}

#[test]
fn counters_tell_browser_and_desktop_pictures_and_kept_evidence_apart() {
    let shared = Arc::new(SharedUsage::default());
    let (session, member) = (clock(), clock());
    let mut live = store(&session, &shared, "member-1");
    let mut evidence = store(&member, &shared, "member-1");
    let a = capture(&mut live, 50_000, 6);
    capture(&mut live, 30_000, 7);
    let frame = png(20_000, 8);
    let rdp = live.store_rdp_evidence(
        &frame,
        "rdp",
        &RdpEvidence {
            width: 1280,
            height: 720,
            sha256: format!("{:x}", Sha256::digest(&frame)),
            captured_at: "2026-12-16T01:02:03.004Z".to_owned(),
            region: None,
            desktop_width: 1280,
            desktop_height: 720,
        },
    );
    assert_eq!(rdp.status, "OK");
    assert_eq!(shared.capture_bytes(), 100_000);
    assert_eq!(shared.rdp_capture_bytes(), 20_000);
    assert_eq!(shared.pinned_bytes(), 0);
    assert_eq!(shared.owner_capture_bytes("member-1"), 100_000);
    assert_eq!(keep(&mut live, &mut evidence, &a), "OK");
    // Moving the evidence neither adds nor loses a byte; it is now kept.
    assert_eq!(shared.capture_bytes(), 100_000);
    assert_eq!(shared.pinned_bytes(), 50_000);
    let usage = live.capture_usage();
    assert_eq!((usage.items, usage.bytes), (2, 50_000));
    let usage = evidence.capture_usage();
    assert_eq!(
        (usage.items, usage.bytes, usage.pinned_bytes),
        (1, 50_000, 50_000)
    );
    live.close();
    assert_eq!(shared.capture_bytes(), 50_000);
    assert_eq!(shared.rdp_capture_bytes(), 0);
    assert_eq!(shared.owner_capture_bytes("member-1"), 50_000);
}

#[test]
fn a_store_that_is_no_longer_signed_in_gives_nothing_to_keep() {
    let shared = Arc::new(SharedUsage::default());
    let session = clock();
    let mut live = store(&session, &shared, "member-1");
    let id = capture(&mut live, 12_000, 9);
    session.open.set(false);
    assert_eq!(live.preserve(&id).err(), Some("AUTH_REQUIRED"));
    session.open.set(true);
    assert_eq!(live.preserve("not-an-id").err(), Some("INVALID_INPUT"));
    assert_eq!(
        live.preserve("cccccccc-5555-4555-8555-0000000000ff").err(),
        Some("NOT_OBSERVED")
    );
}
