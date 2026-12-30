//! What the store keeps over a long job. A picture taken to look at is replaced by a newer one when room is needed,
//! whether or not anybody read it; a picture that is being read, a file that was asked for and has not been delivered, and
//! what was kept on request are never replaced for room. A member's files are limited across all of their sessions.

use std::cell::Cell;
use std::fs;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use reach_artifact::{
    ArtifactStore, Env, Limits, OriginalDownload, RdpEvidence, ReadOptions, ReadOutcome,
    SharedUsage, Spool, StoreConfig, FILE_CHUNK, MAX_PINNED_ITEMS,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

const START: i64 = 1_700_000_000_000;
const MIB: usize = 1024 * 1024;
const HOUR: i64 = 3_600_000;

struct Clock {
    now: Cell<i64>,
    next: Cell<u64>,
}

struct TestEnv(Rc<Clock>);

impl Env for TestEnv {
    fn now_ms(&self) -> i64 {
        self.0.now.get()
    }

    fn new_id(&self) -> String {
        let n = self.0.next.get() + 1;
        self.0.next.set(n);
        format!("eeeeeeee-4444-4444-8444-{n:012x}")
    }

    fn authenticated(&self) -> bool {
        true
    }
}

struct Fixture {
    clock: Rc<Clock>,
    store: ArtifactStore<TestEnv>,
    directory: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn fixture(tag: &str, limits: Limits, shared: Arc<SharedUsage>, owner: Option<&str>) -> Fixture {
    let directory = std::env::temp_dir().join(format!("reach-life-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).unwrap();
    let clock = Rc::new(Clock {
        now: Cell::new(START),
        next: Cell::new(0),
    });
    let mut store = ArtifactStore::new(
        TestEnv(clock.clone()),
        StoreConfig {
            origin: "rdp:desk".to_owned(),
            evict_delivered: true,
            spool: Some(Spool::new(directory.clone(), shared.clone())),
            limits,
            shared,
        },
    );
    if let Some(owner) = owner {
        store = store.with_owner(owner);
    }
    Fixture {
        clock,
        store,
        directory,
    }
}

fn plain(tag: &str, limits: Limits) -> Fixture {
    fixture(tag, limits, Arc::new(SharedUsage::default()), None)
}

fn png(size: usize) -> Vec<u8> {
    let mut out = vec![9u8; size.max(33)];
    out[..8].copy_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    out[8..12].copy_from_slice(&13u32.to_be_bytes());
    out[12..16].copy_from_slice(b"IHDR");
    out[16..20].copy_from_slice(&1920u32.to_be_bytes());
    out[20..24].copy_from_slice(&1080u32.to_be_bytes());
    out
}

fn evidence(bytes: &[u8]) -> RdpEvidence {
    RdpEvidence {
        width: 1920,
        height: 1080,
        sha256: format!("{:x}", Sha256::digest(bytes)),
        captured_at: "2026-12-15T01:02:03.004Z".to_owned(),
        region: None,
        desktop_width: 1920,
        desktop_height: 1080,
    }
}

/// Takes a picture of `size` bytes; the id when it was kept, the status when it was not.
fn frame(f: &mut Fixture, size: usize) -> Result<String, &'static str> {
    let bytes = png(size);
    let reply = f.store.store_rdp_evidence(&bytes, "rdp", &evidence(&bytes));
    match (reply.status, reply.data) {
        ("OK", Some(data)) => Ok(data["id"].as_str().unwrap().to_owned()),
        (status, _) => Err(status),
    }
}

fn ids(f: &mut Fixture) -> Vec<String> {
    f.store.list().data.unwrap()["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap().to_owned())
        .collect()
}

fn gone(f: &mut Fixture, id: &str) -> bool {
    matches!(
        f.store.read(id, &ReadOptions::default()),
        ReadOutcome::Expired(_)
    )
}

fn readable(f: &mut Fixture, id: &str) -> bool {
    // A file larger than one chunk is read by offset.
    let options = ReadOptions {
        offset: Some(0),
        ..Default::default()
    };
    matches!(f.store.read(id, &options), ReadOutcome::Data { .. })
}

#[test]
fn looking_again_and_again_never_fills_the_store() {
    let mut f = plain("memory", Limits::default());
    let mut taken = Vec::new();
    for _ in 0..60 {
        taken.push(frame(&mut f, 3 * MIB).expect("an unread picture must not stop the next one"));
    }
    let kept = ids(&mut f);
    assert!(
        (2..=8).contains(&kept.len()),
        "{} kept pictures",
        kept.len()
    );
    // The newest pictures are the ones that remain, and a replaced one says so.
    assert!(kept.contains(taken.last().unwrap()));
    assert!(kept.contains(&taken[taken.len() - 2]));
    assert!(gone(&mut f, &taken[0]));
    assert!(!kept.contains(&taken[0]));
}

#[test]
fn large_frames_in_the_spool_are_replaced_the_same_way() {
    let shared = Arc::new(SharedUsage::default());
    let mut f = fixture("spool", Limits::default(), shared.clone(), None);
    let mut taken = Vec::new();
    // More than one connection may hold in bytes, and fewer than it may hold in number.
    for _ in 0..50 {
        taken.push(frame(&mut f, 9 * MIB).expect("an unread frame must not stop the next one"));
    }
    let (held, global) = f.store.file_usage();
    assert!(held <= Limits::default().binding && global <= Limits::default().global);
    assert!(ids(&mut f).len() <= Limits::default().items as usize);
    assert!(gone(&mut f, &taken[0]));
    assert!(readable(&mut f, taken.last().unwrap()));
    assert!(shared.reclaimed().0 > 0);
}

#[test]
fn a_picture_that_is_being_read_is_not_taken_away() {
    let limits = Limits {
        items: 2,
        ..Limits::default()
    };
    let mut f = plain("reading", limits);
    let first = frame(&mut f, 9 * MIB).unwrap();
    // The first chunk has been read; the rest has not.
    let options = ReadOptions {
        offset: Some(0),
        limit: Some(FILE_CHUNK),
        ..Default::default()
    };
    assert!(matches!(
        f.store.read(&first, &options),
        ReadOutcome::Data { .. }
    ));
    let second = frame(&mut f, 9 * MIB).unwrap();
    let third = frame(&mut f, 9 * MIB).unwrap();
    let fourth = frame(&mut f, 9 * MIB).unwrap();
    assert!(gone(&mut f, &second) && gone(&mut f, &third));
    let rest = ReadOptions {
        offset: Some(FILE_CHUNK as i64),
        limit: Some(FILE_CHUNK),
        ..Default::default()
    };
    assert!(matches!(
        f.store.read(&first, &rest),
        ReadOutcome::Data { .. }
    ));
    assert!(readable(&mut f, &fourth));
}

#[test]
fn what_was_kept_on_request_is_never_replaced_and_lives_longer() {
    let mut f = plain("pinned", Limits::default());
    let evidence_id = frame(&mut f, 2 * MIB).unwrap();
    let reply = f.store.retain(&evidence_id);
    assert_eq!(reply.status, "OK");
    assert_eq!(reply.data.as_ref().unwrap()["retained"], Value::Bool(true));
    for _ in 0..30 {
        frame(&mut f, 3 * MIB).expect("room for observations remains next to what was kept");
    }
    assert!(ids(&mut f).contains(&evidence_id));
    // Past the hour an observation lives, what was kept stays; after its own lifetime it goes.
    f.clock.now.set(START + 2 * HOUR);
    f.store.tick();
    assert_eq!(ids(&mut f), vec![evidence_id.clone()]);
    f.clock.now.set(START + 25 * HOUR);
    f.store.tick();
    assert!(ids(&mut f).is_empty());
}

#[test]
fn only_a_few_artifacts_can_be_kept_so_that_room_remains() {
    let mut f = plain("pin-limit", Limits::default());
    let mut kept = Vec::new();
    for _ in 0..MAX_PINNED_ITEMS {
        let id = frame(&mut f, MIB).unwrap();
        assert_eq!(f.store.retain(&id).status, "OK");
        kept.push(id);
    }
    let extra = frame(&mut f, MIB).unwrap();
    assert_eq!(f.store.retain(&extra).status, "ARTIFACT_LIMIT");
    // Keeping what is already kept again changes nothing, and what is not there cannot be kept.
    assert_eq!(f.store.retain(&kept[0]).status, "OK");
    assert_eq!(
        f.store
            .retain("eeeeeeee-4444-4444-8444-0000000000ff")
            .status,
        "NOT_OBSERVED"
    );
    assert_eq!(f.store.retain("not-an-id").status, "INVALID_INPUT");
    // The room that remains is room for observations.
    for _ in 0..10 {
        frame(&mut f, MIB).unwrap();
    }
    for id in &kept {
        assert!(ids(&mut f).contains(id));
    }
}

#[test]
fn a_file_that_was_asked_for_is_kept_until_it_was_delivered() {
    let limits = Limits {
        items: 2,
        ..Limits::default()
    };
    let mut f = plain("deliverable", limits);
    let content = vec![5u8; 3 * MIB];
    let contract = OriginalDownload {
        url: "https://site.example/report.png".to_owned(),
        kind: "image".to_owned(),
        mime_type: "image/png".to_owned(),
        bytes: content.len() as u64,
        sha256: format!("{:x}", Sha256::digest(&content)),
    };
    let stored = f
        .store
        .store_original_download(&[content], &contract, "page");
    assert_eq!(stored.status, "OK");
    let file = stored.data.unwrap()["id"].as_str().unwrap().to_owned();
    // Nobody has read it: the pictures give way, the file does not.
    let first = frame(&mut f, 9 * MIB).unwrap();
    let second = frame(&mut f, 9 * MIB).unwrap();
    assert!(gone(&mut f, &first));
    assert!(ids(&mut f).contains(&file) && ids(&mut f).contains(&second));
    // With only files that were asked for and not delivered left, a new picture finds no room, and says so.
    let limits = Limits {
        items: 1,
        ..Limits::default()
    };
    let mut full = plain("deliverable-full", limits);
    let content = vec![6u8; MIB];
    let contract = OriginalDownload {
        sha256: format!("{:x}", Sha256::digest(&content)),
        bytes: content.len() as u64,
        ..contract
    };
    assert_eq!(
        full.store
            .store_original_download(&[content], &contract, "page")
            .status,
        "OK"
    );
    assert_eq!(frame(&mut full, 9 * MIB), Err("ARTIFACT_LIMIT"));
    // Once it was delivered in full, it may make room.
    let id = ids(&mut f).into_iter().find(|id| *id == file).unwrap();
    let mut offset = 0i64;
    while offset < 3 * MIB as i64 {
        let options = ReadOptions {
            offset: Some(offset),
            ..Default::default()
        };
        match f.store.read(&id, &options) {
            ReadOutcome::Data { bytes, .. } => offset += bytes.len() as i64,
            other => panic!("unexpected read {other:?}"),
        }
    }
    let third = frame(&mut f, 9 * MIB).unwrap();
    assert!(gone(&mut f, &file));
    assert!(readable(&mut f, &third));
}

#[test]
fn a_member_cannot_take_more_than_their_share_over_all_their_sessions() {
    let shared = Arc::new(SharedUsage::default());
    let limits = Limits {
        member: 20 * MIB as u64,
        ..Limits::default()
    };
    let mut one = fixture("member-1", limits.clone(), shared.clone(), Some("ann"));
    let mut two = fixture("member-2", limits.clone(), shared.clone(), Some("ann"));
    let mut other = fixture("member-3", limits, shared.clone(), Some("bob"));
    frame(&mut one, 9 * MIB).unwrap();
    frame(&mut one, 9 * MIB).unwrap();
    assert_eq!(shared.owner_bytes("ann"), 18 * MIB as u64);
    // A second session of the same member has nothing of its own to give back.
    assert_eq!(frame(&mut two, 9 * MIB), Err("FILE_QUOTA"));
    // Another member is not affected.
    frame(&mut other, 9 * MIB).unwrap();
    assert_eq!(shared.owner_bytes("bob"), 9 * MIB as u64);
    // The share comes back when the session ends.
    one.store.close();
    assert_eq!(shared.owner_bytes("ann"), 0);
    frame(&mut two, 9 * MIB).unwrap();
    two.store.close();
    other.store.close();
    assert_eq!(shared.owner_bytes("ann") + shared.owner_bytes("bob"), 0);
    assert_eq!(one.store.file_usage().1, 0);
}

#[test]
fn pictures_end_with_their_lifetime_and_leave_nothing_in_the_spool() {
    let shared = Arc::new(SharedUsage::default());
    let mut f = fixture("lifetime", Limits::default(), shared, Some("ann"));
    let small = frame(&mut f, MIB).unwrap();
    let large = frame(&mut f, 9 * MIB).unwrap();
    f.clock.now.set(START + HOUR + 1);
    f.store.tick();
    assert!(ids(&mut f).is_empty());
    assert!(gone(&mut f, &small) && gone(&mut f, &large));
    assert_eq!(f.store.file_usage().0, 0);
    let leftover = fs::read_dir(&f.directory).unwrap().count();
    assert_eq!(leftover, 0, "files left in the spool");
    // A closed store keeps nothing and takes nothing.
    f.store.close();
    assert_eq!(frame(&mut f, MIB), Err("AUTH_REQUIRED"));
}

/// A desktop session is ended when its frames and artifacts together pass its budget, so the store of a desktop is given
/// less than the budget; a long job that never reads what it captured then stays inside it without a capture refused.
#[test]
fn a_store_given_less_than_the_session_budget_stays_inside_it_without_refusing_a_capture() {
    let budget = 32 * MIB as u64;
    let limits = Limits {
        binding: budget,
        file: budget,
        ..Limits::default()
    };
    let mut f = plain("budget", limits);
    for _ in 0..80 {
        frame(&mut f, 9 * MIB).expect("an unread frame must not stop the next one");
        assert!(f.store.file_usage().0 <= budget);
        let on_disk: u64 = fs::read_dir(&f.directory)
            .unwrap()
            .flatten()
            .flat_map(|dir| fs::read_dir(dir.path()).unwrap().flatten())
            .map(|file| file.metadata().unwrap().len())
            .sum();
        assert!(on_disk <= budget, "{on_disk} bytes on disk");
    }
}
