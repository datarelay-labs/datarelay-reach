//! What a member keeps with `artifact_retain` can be put on disk sealed, so that it outlives the process: the store takes a
//! sealer, writes only sealed bytes to its spool (a picture that was held in memory as well as the file of a large frame),
//! reads through the sealer, hands out a record that is enough to take the artifact back after a restart, and takes such a
//! record back without any plain bytes. The sealing itself (the cipher, the key) is the caller's; here a stand-in that
//! marks its bytes shows that the store never writes or reads them any other way.

use std::cell::Cell;
use std::fs;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use reach_artifact::{
    ArtifactStore, Capture, Env, Limits, RdpEvidence, ReadOptions, ReadOutcome, Sealer,
    SharedUsage, Spool, StoreConfig, FILE_CHUNK, MAX_EVIDENCE_ITEMS,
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
        format!("dddddddd-4444-4444-8444-{n:012x}")
    }

    fn authenticated(&self) -> bool {
        true
    }
}

/// Every byte is flipped and the binding (`aad`) is written in front: a read with another binding or a file that was not
/// written by it is an error, and no plain byte is ever on disk.
struct Marking;

const MAGIC: &[u8; 4] = b"FAKE";

impl Sealer for Marking {
    fn seal_file(&self, from: &Path, to: &Path, aad: &[u8]) -> io::Result<(u64, String)> {
        let bytes = fs::read(from)?;
        self.seal_bytes(&bytes, to, aad)?;
        Ok((bytes.len() as u64, format!("{:x}", Sha256::digest(&bytes))))
    }

    fn seal_bytes(&self, bytes: &[u8], to: &Path, aad: &[u8]) -> io::Result<()> {
        let mut out = MAGIC.to_vec();
        out.extend((aad.len() as u32).to_be_bytes());
        out.extend(aad);
        out.extend(bytes.iter().map(|byte| byte ^ 0x5a));
        fs::write(to, out)
    }

    fn read_at(&self, path: &Path, aad: &[u8], buf: &mut [u8], start: u64) -> io::Result<()> {
        let file = fs::File::open(path)?;
        let mut head = [0u8; 8];
        file.read_exact_at(&mut head, 0)?;
        let length = u32::from_be_bytes(head[4..8].try_into().unwrap()) as usize;
        let mut bound = vec![0u8; length];
        file.read_exact_at(&mut bound, 8)?;
        if &head[..4] != MAGIC || bound != aad {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "not sealed for this",
            ));
        }
        file.read_exact_at(buf, 8 + length as u64 + start)?;
        buf.iter_mut().for_each(|byte| *byte ^= 0x5a);
        Ok(())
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
    let root = std::env::temp_dir().join(format!("reach-sealed-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    World {
        root,
        shared: Arc::new(SharedUsage::default()),
        ids: Rc::default(),
    }
}

impl World {
    fn session(&self) -> ArtifactStore<TestEnv> {
        let directory = self.root.join("session");
        fs::create_dir_all(&directory).unwrap();
        ArtifactStore::new(
            TestEnv(self.ids.clone()),
            StoreConfig {
                origin: "rdp:desk".to_owned(),
                evict_delivered: true,
                spool: Some(Spool::new(directory, self.shared.clone())),
                limits: Limits::default(),
                shared: self.shared.clone(),
            },
        )
        .with_owner("member-1")
    }

    fn evidence(&self) -> ArtifactStore<TestEnv> {
        let directory = self.root.join("evidence");
        fs::create_dir_all(&directory).unwrap();
        ArtifactStore::new(
            TestEnv(self.ids.clone()),
            StoreConfig {
                origin: "evidence".to_owned(),
                evict_delivered: false,
                spool: Some(Spool::new(directory, self.shared.clone())),
                limits: Limits::default(),
                shared: self.shared.clone(),
            },
        )
        .with_owner("member-1")
        .with_sealer(Arc::new(Marking))
    }

    fn files(&self, name: &str) -> Vec<PathBuf> {
        let mut found = Vec::new();
        collect(&self.root.join(name), &mut found);
        found
    }
}

fn collect(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, found);
        } else {
            found.push(path);
        }
    }
}

fn png(size: usize, mark: u8) -> Vec<u8> {
    let mut out = vec![mark; size.max(33)];
    out[..8].copy_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    out[8..12].copy_from_slice(&13u32.to_be_bytes());
    out[12..16].copy_from_slice(b"IHDR");
    out[16..20].copy_from_slice(&800u32.to_be_bytes());
    out[20..24].copy_from_slice(&600u32.to_be_bytes());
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

fn capture(live: &mut ArtifactStore<TestEnv>, mark: u8) -> (String, Vec<u8>) {
    let bytes = png(20_000, mark);
    let reply = live.store_captures(
        &[Capture {
            bytes: bytes.clone(),
            expected: Some((800, 600)),
            tile: None,
        }],
        "page",
        None,
        None,
        None,
    );
    assert_eq!(reply.status, "OK");
    (
        reply.data.unwrap()["id"].as_str().unwrap().to_owned(),
        bytes,
    )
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

fn plain_anywhere(w: &World, bytes: &[u8]) -> bool {
    let needle = &bytes[40..200];
    w.files("evidence").iter().any(|path| {
        fs::read(path)
            .is_ok_and(|content| content.windows(needle.len()).any(|slice| slice == needle))
    })
}

#[test]
fn a_kept_picture_that_was_in_memory_is_on_disk_only_sealed_and_reads_back_whole() {
    let w = world("picture");
    let mut live = w.session();
    let mut member = w.evidence();
    let (id, bytes) = capture(&mut live, 7);
    assert_eq!(keep(&mut live, &mut member, &id), "OK");
    live.close();

    let files = w.files("evidence");
    assert_eq!(files.len(), 1, "{files:?}");
    assert!(!plain_anywhere(&w, &bytes), "plain bytes reached the disk");
    assert_eq!(read_all(&mut member, &id, bytes.len()), bytes);
    let usage = member.capture_usage();
    assert_eq!(
        (usage.file_items, usage.file_bytes),
        (1, bytes.len() as u64)
    );
    assert_eq!(w.shared.owner_bytes("member-1"), bytes.len() as u64);
}

#[test]
fn the_file_of_a_large_frame_is_sealed_from_the_session_file_and_the_plain_one_goes_with_the_session(
) {
    let w = world("large");
    let mut live = w.session();
    let mut member = w.evidence();
    let (id, bytes) = frame(&mut live, 14 * MIB, 3);
    assert_eq!(keep(&mut live, &mut member, &id), "OK");
    assert!(w.files("session").is_empty(), "{:?}", w.files("session"));
    assert!(!plain_anywhere(&w, &bytes));
    assert_eq!(read_all(&mut member, &id, bytes.len()), bytes);
    assert_eq!(w.shared.owner_bytes("member-1"), bytes.len() as u64);
}

#[test]
fn a_frame_that_changed_on_disk_after_it_was_taken_is_not_sealed_as_evidence() {
    let w = world("changed");
    let mut live = w.session();
    let mut member = w.evidence();
    let (id, bytes) = frame(&mut live, 9 * MIB, 3);
    let file = w.files("session").pop().unwrap();
    let mut changed = bytes.clone();
    changed[5000] ^= 1;
    fs::write(&file, changed).unwrap();
    assert_eq!(keep(&mut live, &mut member, &id), "FILE_HASH_MISMATCH");
    assert!(w.files("evidence").is_empty(), "{:?}", w.files("evidence"));
    assert_eq!(w.files("session").len(), 1);
}

#[test]
fn a_record_is_enough_to_take_a_kept_artifact_back_after_a_restart() {
    let w = world("restart");
    let mut live = w.session();
    let mut member = w.evidence();
    let (id, bytes) = frame(&mut live, 10 * MIB, 9);
    assert_eq!(keep(&mut live, &mut member, &id), "OK");
    let record = member
        .evidence_record(&id)
        .expect("a record of what was kept");
    assert_eq!(record["id"], id);
    assert_eq!(record["member"], "member-1");
    assert_eq!(record["site"], "site-a");
    let directory = w
        .files("evidence")
        .pop()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();

    // The process ends: nothing is told to the files, and a new store (a new shared counter too) is given the record.
    drop(member);
    let again = Arc::new(SharedUsage::default());
    let fresh = World {
        root: w.root.clone(),
        shared: again.clone(),
        ids: w.ids.clone(),
    };
    let mut restored = fresh.evidence();
    assert_eq!(restored.adopt_sealed(&record, &directory), Ok(()));
    assert_eq!(
        restored.adopt_sealed(&record, &directory),
        Ok(()),
        "adopting twice changes nothing"
    );
    assert_eq!(read_all(&mut restored, &id, bytes.len()), bytes);
    assert_eq!(again.owner_bytes("member-1"), bytes.len() as u64);
    let listed = restored.list().data.unwrap()["artifacts"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["sha256"], record["metadata"]["sha256"]);
    assert_eq!(listed[0]["retained"], Value::Bool(true));
    std::mem::forget(fresh);
}

#[test]
fn a_record_whose_file_is_not_there_or_not_its_own_is_not_taken() {
    let w = world("lost");
    let mut live = w.session();
    let mut member = w.evidence();
    let (id, _) = frame(&mut live, 9 * MIB, 4);
    assert_eq!(keep(&mut live, &mut member, &id), "OK");
    let record = member.evidence_record(&id).unwrap();
    let directory = w
        .files("evidence")
        .pop()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let mut other = w.evidence();
    assert_eq!(
        other.adopt_sealed(&record, &w.root.join("evidence").join("nowhere")),
        Err("ARTIFACT_UNAVAILABLE")
    );
    let mut forged = record.clone();
    forged["id"] = Value::String("dddddddd-4444-4444-8444-00000000ffff".to_owned());
    assert_eq!(
        other.adopt_sealed(&forged, &directory),
        Err("ARTIFACT_UNAVAILABLE")
    );
    assert_eq!(other.capture_usage().file_items, 0);
}

#[test]
fn a_sealed_file_that_cannot_be_opened_is_unavailable_and_never_wrong_bytes() {
    let w = world("damaged");
    let mut live = w.session();
    let mut member = w.evidence();
    let (id, _) = capture(&mut live, 2);
    assert_eq!(keep(&mut live, &mut member, &id), "OK");
    let file = w.files("evidence").pop().unwrap();
    fs::write(&file, b"not what was written").unwrap();
    match member.read(&id, &ReadOptions::default()) {
        ReadOutcome::Status(status) => assert_eq!(status, "ARTIFACT_UNAVAILABLE"),
        other => panic!("unexpected read {other:?}"),
    }
}

#[test]
fn what_was_kept_is_taken_away_with_its_directory_and_its_count_when_it_is_discarded() {
    let w = world("discard");
    let mut live = w.session();
    let mut member = w.evidence();
    let (id, bytes) = frame(&mut live, 9 * MIB, 6);
    assert_eq!(keep(&mut live, &mut member, &id), "OK");
    assert_eq!(w.shared.owner_bytes("member-1"), bytes.len() as u64);
    member.discard(&id);
    assert!(w.files("evidence").is_empty());
    assert_eq!(w.shared.owner_bytes("member-1"), 0);
    assert_eq!(member.capture_usage().file_items, 0);
    assert!(!member.holds(&id));
}

#[test]
fn sealed_files_count_against_the_same_item_limit_as_every_kept_artifact() {
    let w = world("limit");
    let mut live = w.session();
    let mut member = w.evidence();
    for n in 0..MAX_EVIDENCE_ITEMS {
        let (id, _) = capture(&mut live, n as u8);
        assert_eq!(keep(&mut live, &mut member, &id), "OK", "item {n}");
    }
    let (id, _) = capture(&mut live, 99);
    assert_eq!(keep(&mut live, &mut member, &id), "ARTIFACT_LIMIT");
    assert_eq!(w.files("evidence").len(), MAX_EVIDENCE_ITEMS);
}

#[test]
fn a_kept_picture_is_read_whole_like_every_picture_whatever_range_is_asked_and_a_frame_file_is_read_by_range(
) {
    let w = world("whole");
    let mut live = w.session();
    let mut member = w.evidence();
    let (picture, picture_bytes) = capture(&mut live, 5);
    let (big, big_bytes) = frame(&mut live, 9 * MIB, 6);
    assert_eq!(keep(&mut live, &mut member, &picture), "OK");
    assert_eq!(keep(&mut live, &mut member, &big), "OK");
    // A picture is served whole, as the artifact tools expect of one, even when a small range was asked for ...
    let options = ReadOptions {
        offset: Some(0),
        limit: Some(1024),
        defer_delivery: true,
    };
    match member.read(&picture, &options) {
        ReadOutcome::Data {
            bytes, range_start, ..
        } => assert_eq!((bytes, range_start), (picture_bytes, None)),
        other => panic!("unexpected read {other:?}"),
    }
    // ... and the file of a frame still by range.
    match member.read(&big, &options) {
        ReadOutcome::Data {
            bytes, range_start, ..
        } => assert_eq!((bytes.len(), range_start), (1024, Some(0))),
        other => panic!("unexpected read {other:?}"),
    }
    assert_eq!(read_all(&mut member, &big, big_bytes.len()), big_bytes);
}

#[test]
fn full_session_refuses_another_capture_until_delivery() {
    let w = world("full");
    let mut session = w.session().with_sealer(Arc::new(Marking));
    let count = 8 + Limits::default().items as usize;
    let ids: Vec<_> = (0..count)
        .map(|n| capture(&mut session, n as u8).0)
        .collect();
    let next = |s: &mut ArtifactStore<TestEnv>| {
        s.store_captures(
            &[Capture {
                bytes: png(20000, 190),
                expected: None,
                tile: None,
            }],
            "page",
            None,
            None,
            None,
        )
    };
    let refused = next(&mut session);
    assert_eq!(refused.status, "CAPTURE_STORE_FULL");
    let data = refused.data.unwrap();
    assert_eq!(data["room"]["items_left"], 0);
    assert_eq!(data["will_remove_next"], serde_json::json!([]));
    assert!(ids.iter().all(|id| session.has(id)));
    assert!(matches!(
        session.read(&ids[0], &ReadOptions::default()),
        ReadOutcome::Data { .. }
    ));
    assert_eq!(next(&mut session).status, "OK");
    assert!(!session.has(&ids[0]));
    assert!(ids[1..].iter().all(|id| session.has(id)));
}

#[test]
fn two_kept_collections_charge_one_original() {
    let w = world("two-collections");
    let mut live = w.session();
    let mut member = w.evidence();
    let (a, bytes) = capture(&mut live, 9);
    let (b, _) = capture(&mut live, 9);
    assert_ne!(a, b);
    for id in [&a, &b] {
        assert_eq!(keep(&mut live, &mut member, id), "OK");
    }
    assert_eq!(w.shared.owner_bytes("member-1"), bytes.len() as u64);
    member.discard(&a);
    assert_eq!(read_all(&mut member, &b, bytes.len()), bytes);
    assert_eq!(w.shared.owner_bytes("member-1"), bytes.len() as u64);
    member.discard(&b);
    assert_eq!(w.shared.owner_bytes("member-1"), 0);
}

/// The limit of a member counts what is on the disk: an item that goes gives back nothing while another one names its original.
#[test]
fn making_room_counts_an_original_that_somebody_still_names() {
    struct Room;
    impl reach_artifact::store::FilePolicy for Room {
        fn limits(&self) -> Limits {
            Limits::default()
        }
        fn kept(&self) -> (usize, u64) {
            (10, 39_999)
        }
        fn reserve(&self, _: &Path, _: u64) -> Option<reach_artifact::store::DiskReservation> {
            Some(Arc::new(()))
        }
    }
    let w = world("room");
    w.shared.set_policy(Arc::new(Room));
    let mut live = w.session();
    let mut member = w.evidence();
    let (a, bytes) = capture(&mut live, 1);
    let (b, _) = capture(&mut live, 1);
    let (c, other) = capture(&mut live, 2);
    assert_eq!((bytes.len(), other.len()), (20_000, 20_000));
    assert_eq!(keep(&mut live, &mut member, &a), "OK");
    assert_eq!(keep(&mut live, &mut member, &b), "OK");
    let mut take = |gone: &[String]| {
        let item = live.preserve(&c).unwrap();
        member.accept_work_evidence(item, "site-a", "", gone).status
    };
    assert_eq!(take(&[]), "ARTIFACT_LIMIT");
    assert_eq!(take(std::slice::from_ref(&b)), "ARTIFACT_LIMIT");
    assert_eq!(take(&[a, b]), "OK");
}
