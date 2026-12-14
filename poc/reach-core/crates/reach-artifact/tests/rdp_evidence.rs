//! A frame the RDP worker captured is kept like a browser capture: in memory when it is small, as a file when it is
//! large, always with the facts the worker reported and never when it is not the picture it was said to be.

use std::cell::Cell;
use std::fs;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use reach_artifact::{
    ArtifactStore, Env, Limits, RdpEvidence, ReadOptions, ReadOutcome, SharedUsage, Spool,
    StoreConfig, FILE_CHUNK,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const START: i64 = 1_700_000_000_000;

struct TestEnv(Rc<Cell<u64>>);

impl Env for TestEnv {
    fn now_ms(&self) -> i64 {
        START
    }

    fn new_id(&self) -> String {
        let n = self.0.get() + 1;
        self.0.set(n);
        format!("dddddddd-3333-4333-8333-{n:012x}")
    }

    fn authenticated(&self) -> bool {
        true
    }
}

struct Fixture {
    store: ArtifactStore<TestEnv>,
    directory: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn fixture(tag: &str, limits: Limits, with_spool: bool) -> Fixture {
    let directory = std::env::temp_dir().join(format!("reach-rdp-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).unwrap();
    let shared = Arc::new(SharedUsage::default());
    let store = ArtifactStore::new(
        TestEnv(Rc::default()),
        StoreConfig {
            origin: "rdp:desk".to_owned(),
            evict_delivered: true,
            spool: with_spool.then(|| Spool::new(directory.clone(), shared.clone())),
            limits,
            shared,
        },
    );
    Fixture { store, directory }
}

fn png(width: u32, height: u32, size: usize) -> Vec<u8> {
    let mut out = vec![9u8; size.max(33)];
    out[..8].copy_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    out[8..12].copy_from_slice(&13u32.to_be_bytes());
    out[12..16].copy_from_slice(b"IHDR");
    out[16..20].copy_from_slice(&width.to_be_bytes());
    out[20..24].copy_from_slice(&height.to_be_bytes());
    out
}

fn evidence(bytes: &[u8], width: u32, height: u32) -> RdpEvidence {
    RdpEvidence {
        width,
        height,
        sha256: format!("{:x}", Sha256::digest(bytes)),
        captured_at: "2026-12-15T01:02:03.004Z".to_owned(),
        region: None,
        desktop_width: width,
        desktop_height: height,
    }
}

fn listed(store: &mut ArtifactStore<TestEnv>) -> Vec<Value> {
    store.list().data.unwrap()["artifacts"]
        .as_array()
        .unwrap()
        .clone()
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

#[test]
fn a_small_frame_is_kept_in_memory_with_what_the_worker_reported() {
    let mut f = fixture("small", Limits::default(), true);
    let bytes = png(1920, 1080, 4096);
    let reply = f
        .store
        .store_rdp_evidence(&bytes, "rdp", &evidence(&bytes, 1920, 1080));
    assert_eq!(reply.status, "OK");
    let items = listed(&mut f.store);
    assert_eq!(items.len(), 1);
    let item = &items[0];
    assert_eq!(item["source"], "rdp");
    assert_eq!(item["mime_type"], "image/png");
    assert_eq!(
        (item["width"].as_u64(), item["height"].as_u64()),
        (Some(1920), Some(1080))
    );
    assert_eq!(item["captured_at"], "2026-12-15T01:02:03.004Z");
    assert_eq!(
        item["scope"],
        json!({"origin": "rdp:desk", "surface": "rdp"})
    );
    assert!(item["uri"]
        .as_str()
        .unwrap()
        .starts_with("isoc-artifact://capture/"));
    assert!(item.get("region").is_none());
    let id = item["id"].as_str().unwrap().to_owned();
    assert_eq!(read_all(&mut f.store, &id, bytes.len()), bytes);
}

#[test]
fn a_cropped_frame_says_which_part_of_which_desktop_it_is() {
    let mut f = fixture("cropped", Limits::default(), true);
    let bytes = png(64, 32, 4096);
    let mut facts = evidence(&bytes, 64, 32);
    facts.region = Some(json!({"x": 10, "y": 20, "width": 64, "height": 32}));
    facts.desktop_width = 1920;
    facts.desktop_height = 1080;
    assert_eq!(
        f.store.store_rdp_evidence(&bytes, "rdp", &facts).status,
        "OK"
    );
    let item = listed(&mut f.store).remove(0);
    assert_eq!(
        (item["width"].as_u64(), item["height"].as_u64()),
        (Some(64), Some(32))
    );
    assert_eq!(
        item["region"],
        json!({"x": 10, "y": 20, "width": 64, "height": 32})
    );
    assert_eq!(
        (
            item["desktop_width"].as_u64(),
            item["desktop_height"].as_u64()
        ),
        (Some(1920), Some(1080))
    );
}

#[test]
fn a_picture_that_is_not_the_size_the_worker_said_is_not_kept() {
    let mut f = fixture("size", Limits::default(), true);
    let bytes = png(800, 600, 4096);
    for facts in [evidence(&bytes, 1920, 1080), evidence(&bytes, 800, 601)] {
        assert_eq!(
            f.store.store_rdp_evidence(&bytes, "rdp", &facts).status,
            "INVALID_CAPTURE"
        );
    }
    // Bytes that are not a PNG at all, and a surface that is not named.
    let junk = vec![1u8; 4096];
    assert_eq!(
        f.store
            .store_rdp_evidence(&junk, "rdp", &evidence(&junk, 800, 600))
            .status,
        "INVALID_CAPTURE"
    );
    let good = png(800, 600, 4096);
    assert_eq!(
        f.store
            .store_rdp_evidence(&good, "", &evidence(&good, 800, 600))
            .status,
        "INVALID_CAPTURE"
    );
    assert!(listed(&mut f.store).is_empty());
}

#[test]
fn a_frame_over_the_capture_limit_is_kept_as_a_complete_file_whose_digest_is_checked() {
    let mut f = fixture("large", Limits::default(), true);
    let bytes = png(1920, 1080, 9 * 1024 * 1024);
    let reply = f
        .store
        .store_rdp_evidence(&bytes, "rdp", &evidence(&bytes, 1920, 1080));
    assert_eq!(reply.status, "OK");
    let items = listed(&mut f.store);
    assert_eq!(items.len(), 1);
    let item = &items[0];
    assert_eq!(item["source"], "rdp");
    assert_eq!(item["complete"], true);
    assert_eq!(item["bytes"].as_u64(), Some(bytes.len() as u64));
    assert_eq!(item["sha256"], format!("{:x}", Sha256::digest(&bytes)));
    let id = item["id"].as_str().unwrap().to_owned();
    assert_eq!(read_all(&mut f.store, &id, bytes.len()), bytes);
    // A digest the bytes do not have is refused, and nothing is left behind.
    let mut other = fixture("large-bad", Limits::default(), true);
    let mut facts = evidence(&bytes, 1920, 1080);
    facts.sha256 = "0".repeat(64);
    assert_ne!(
        other.store.store_rdp_evidence(&bytes, "rdp", &facts).status,
        "OK"
    );
    assert!(listed(&mut other.store).is_empty());
}

#[test]
fn limits_and_a_missing_spool_refuse_a_large_frame_and_a_closed_store_refuses_all() {
    let bytes = png(1920, 1080, 9 * 1024 * 1024);
    // No spool to hold a file.
    let mut f = fixture("no-spool", Limits::default(), false);
    assert_eq!(
        f.store
            .store_rdp_evidence(&bytes, "rdp", &evidence(&bytes, 1920, 1080))
            .status,
        "INVALID_DOWNLOAD"
    );
    // Over the file limit.
    let mut f = fixture(
        "limit",
        Limits {
            file: 8 * 1024 * 1024 + 1,
            ..Limits::default()
        },
        true,
    );
    assert_eq!(
        f.store
            .store_rdp_evidence(&bytes, "rdp", &evidence(&bytes, 1920, 1080))
            .status,
        "ARTIFACT_LIMIT"
    );
    assert!(listed(&mut f.store).is_empty());
    // A closed store keeps nothing.
    let mut f = fixture("closed", Limits::default(), true);
    f.store.close();
    let small = png(100, 100, 4096);
    assert_eq!(
        f.store
            .store_rdp_evidence(&small, "rdp", &evidence(&small, 100, 100))
            .status,
        "AUTH_REQUIRED"
    );
}
