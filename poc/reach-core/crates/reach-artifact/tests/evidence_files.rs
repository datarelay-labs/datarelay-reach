//! A frame too large to be held in memory is a file in its session's spool. Keeping it on request moves that file into the
//! member's own evidence spool, so that it outlives the session like any other kept evidence: the bytes are checked
//! against their digest on the way, the counters change hands once, and a move that cannot be done says so and leaves the
//! frame where it was.

use std::cell::Cell;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use reach_artifact::{
    ArtifactStore, Env, Limits, RdpEvidence, ReadOptions, ReadOutcome, SharedUsage, Spool,
    StoreConfig, FILE_CHUNK, MAX_EVIDENCE_BYTES,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

const START: i64 = 1_700_000_000_000;
const MIB: usize = 1024 * 1024;

struct TestEnv(Rc<Cell<u64>>);

impl Env for TestEnv {
    fn now_ms(&self) -> i64 {
        START
    }

    fn new_id(&self) -> String {
        let n = self.0.get() + 1;
        self.0.set(n);
        format!("eeeeeeee-4444-4444-8444-{n:012x}")
    }

    fn authenticated(&self) -> bool {
        true
    }
}

struct World {
    root: PathBuf,
    shared: Arc<SharedUsage>,
    ids: Rc<Cell<u64>>,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn world(tag: &str) -> World {
    let root = std::env::temp_dir().join(format!("reach-evidence-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    World {
        root,
        shared: Arc::new(SharedUsage::default()),
        ids: Rc::default(),
    }
}

impl World {
    fn store(&self, name: &str, spooled: bool, evidence: bool) -> ArtifactStore<TestEnv> {
        self.store_of("member-1", name, spooled, evidence)
    }

    fn store_of(
        &self,
        member: &str,
        name: &str,
        spooled: bool,
        evidence: bool,
    ) -> ArtifactStore<TestEnv> {
        let directory = self.root.join(name);
        fs::create_dir_all(&directory).unwrap();
        ArtifactStore::new(
            TestEnv(self.ids.clone()),
            StoreConfig {
                origin: if evidence { "evidence" } else { "rdp:desk" }.to_owned(),
                evict_delivered: !evidence,
                spool: spooled.then(|| Spool::new(directory, self.shared.clone())),
                limits: Limits::default(),
                shared: self.shared.clone(),
            },
        )
        .with_owner(member)
    }

    fn files_under(&self, name: &str) -> usize {
        count_files(&self.root.join(name))
    }
}

fn count_files(directory: &Path) -> usize {
    fs::read_dir(directory).map_or(0, |entries| {
        entries
            .flatten()
            .map(|entry| {
                let path = entry.path();
                if path.is_dir() {
                    count_files(&path)
                } else {
                    1
                }
            })
            .sum()
    })
}

fn png(size: usize, mark: u8) -> Vec<u8> {
    let mut out = vec![mark; size.max(33)];
    out[..8].copy_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    out[8..12].copy_from_slice(&13u32.to_be_bytes());
    out[12..16].copy_from_slice(b"IHDR");
    out[16..20].copy_from_slice(&3840u32.to_be_bytes());
    out[20..24].copy_from_slice(&2160u32.to_be_bytes());
    out
}

fn facts(bytes: &[u8]) -> RdpEvidence {
    RdpEvidence {
        width: 3840,
        height: 2160,
        sha256: format!("{:x}", Sha256::digest(bytes)),
        captured_at: "2026-12-16T01:02:03.004Z".to_owned(),
        region: None,
        desktop_width: 3840,
        desktop_height: 2160,
    }
}

fn frame(live: &mut ArtifactStore<TestEnv>, size: usize, mark: u8) -> (String, Vec<u8>) {
    let bytes = png(size, mark);
    let reply = live.store_rdp_evidence(&bytes, "rdp", &facts(&bytes));
    assert_eq!(reply.status, "OK");
    (
        reply.data.unwrap()["id"].as_str().unwrap().to_owned(),
        bytes,
    )
}

fn read_all(store: &mut ArtifactStore<TestEnv>, id: &str, size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while out.len() < size {
        let options = ReadOptions {
            offset: Some(out.len() as i64),
            ..Default::default()
        };
        match store.read(id, &options) {
            ReadOutcome::Data { bytes, .. } => {
                assert!(bytes.len() as u64 <= FILE_CHUNK && !bytes.is_empty());
                out.extend_from_slice(&bytes);
            }
            other => panic!("unexpected read {other:?}"),
        }
    }
    out
}

fn keep(
    live: &mut ArtifactStore<TestEnv>,
    evidence: &mut ArtifactStore<TestEnv>,
    id: &str,
) -> &'static str {
    match live.preserve(id) {
        Err(status) => status,
        Ok(item) => {
            let reply = evidence.accept_evidence(item, "site-a");
            if reply.status == "OK" {
                live.release_preserved(id);
            }
            reply.status
        }
    }
}

fn listed(store: &mut ArtifactStore<TestEnv>) -> Vec<Value> {
    store.list().data.unwrap()["artifacts"]
        .as_array()
        .unwrap()
        .clone()
}

#[test]
fn a_large_frame_kept_on_request_outlives_its_session_and_is_counted_once() {
    let w = world("moves");
    let mut live = w.store("session", true, false);
    let mut member = w.store("member", true, true);
    let (id, bytes) = frame(&mut live, 14 * MIB, 3);
    let (held_before, _) = live.file_usage();
    assert_eq!(held_before, bytes.len() as u64);
    assert_eq!(keep(&mut live, &mut member, &id), "OK");

    // The file went to the member's spool: the session holds nothing of it and the bytes are counted once.
    assert_eq!(w.files_under("session"), 0);
    assert_eq!(w.files_under("member"), 1);
    assert_eq!(live.file_usage().0, 0);
    assert_eq!(member.file_usage().0, bytes.len() as u64);
    assert_eq!(w.shared.owner_bytes("member-1"), bytes.len() as u64);

    // The session ends; the member still lists and reads the frame, whole and unchanged.
    live.close();
    let items = listed(&mut member);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], id);
    assert_eq!(items[0]["retained"], Value::Bool(true));
    assert_eq!(items[0]["site_id"], "site-a");
    assert_eq!(items[0]["bytes"].as_u64(), Some(bytes.len() as u64));
    assert_eq!(items[0]["sha256"], format!("{:x}", Sha256::digest(&bytes)));
    assert_eq!(read_all(&mut member, &id, bytes.len()), bytes);

    // Ending the member's evidence removes the file and the charge.
    member.close();
    assert_eq!(w.files_under("member"), 0);
    assert_eq!(w.shared.owner_bytes("member-1"), 0);
}

#[test]
fn a_move_that_cannot_be_done_leaves_the_frame_with_its_session() {
    let w = world("refused");
    let mut live = w.store("session", true, false);
    // An evidence store with no spool cannot hold a file.
    let mut member = w.store("member", false, true);
    let (id, bytes) = frame(&mut live, 12 * MIB, 4);
    assert_ne!(keep(&mut live, &mut member, &id), "OK");
    assert!(listed(&mut member).is_empty());
    assert_eq!(read_all(&mut live, &id, bytes.len()), bytes);
    assert_eq!(w.files_under("session"), 1);
}

#[test]
fn a_file_that_changed_on_disk_is_not_taken_as_evidence() {
    let w = world("changed");
    let mut live = w.store("session", true, false);
    let mut member = w.store("member", true, true);
    let (id, _) = frame(&mut live, 10 * MIB, 5);
    // One byte more than the frame was.
    let file = find_file(&w.root.join("session"));
    fs::OpenOptions::new()
        .append(true)
        .open(file)
        .unwrap()
        .write_all(&[0])
        .unwrap();
    assert_ne!(keep(&mut live, &mut member, &id), "OK");
    assert!(listed(&mut member).is_empty());
    assert_eq!(
        w.files_under("member"),
        0,
        "nothing is left in the evidence spool"
    );
    assert!(live.holds(&id));
}

fn find_file(directory: &Path) -> PathBuf {
    let entry = fs::read_dir(directory)
        .unwrap()
        .flatten()
        .next()
        .unwrap_or_else(|| panic!("no file under {directory:?}"));
    let path = entry.path();
    if path.is_dir() {
        find_file(&path)
    } else {
        path
    }
}

#[test]
fn the_members_evidence_has_a_byte_limit_and_a_refusal_leaves_no_file() {
    let w = world("limit");
    let mut live = w.store("session", true, false);
    let mut member = w.store("member", true, true);
    // Large enough that the bytes run out before the number of items does.
    let each = 60 * MIB;
    let fits = (MAX_EVIDENCE_BYTES as usize) / each;
    let mut kept = Vec::new();
    for n in 0..fits {
        let (id, _) = frame(&mut live, each, 10 + n as u8);
        assert_eq!(keep(&mut live, &mut member, &id), "OK", "frame {n}");
        kept.push(id);
    }
    let (extra, bytes) = frame(&mut live, each, 99);
    assert_eq!(keep(&mut live, &mut member, &extra), "ARTIFACT_LIMIT");
    assert_eq!(w.files_under("member"), fits);
    assert_eq!(listed(&mut member).len(), fits);
    // The one refused stays with its session, whole.
    assert_eq!(read_all(&mut live, &extra, bytes.len()), bytes);
}

#[test]
fn what_is_kept_by_one_member_is_not_reachable_through_another_members_store() {
    let w = world("members");
    let mut live = w.store("session", true, false);
    let mut mine = w.store("mine", true, true);
    let mut theirs = w.store_of("member-2", "theirs", true, true);
    let (id, bytes) = frame(&mut live, 9 * MIB, 6);
    assert_eq!(keep(&mut live, &mut mine, &id), "OK");
    assert!(matches!(
        theirs.read(&id, &ReadOptions::default()),
        ReadOutcome::Status(_)
    ));
    assert!(listed(&mut theirs).is_empty());
    assert_eq!(read_all(&mut mine, &id, bytes.len()), bytes);
    // Each is charged for what is theirs, and nobody for the other's.
    assert_eq!(w.shared.owner_bytes("member-1"), bytes.len() as u64);
    assert_eq!(w.shared.owner_bytes("member-2"), 0);
    let mut session = w.store_of("member-2", "session-2", true, false);
    let (other, other_bytes) = frame(&mut session, 9 * MIB + 7, 7);
    assert_eq!(keep(&mut session, &mut theirs, &other), "OK");
    assert_eq!(w.shared.owner_bytes("member-2"), other_bytes.len() as u64);
    assert!(matches!(
        mine.read(&other, &ReadOptions::default()),
        ReadOutcome::Status(_)
    ));
    theirs.discard(&other);
    assert_eq!(w.shared.owner_bytes("member-2"), 0);
    assert_eq!(read_all(&mut mine, &id, bytes.len()), bytes);
}
