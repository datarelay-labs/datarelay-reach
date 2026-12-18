//! A worker hands an artifact to the Core: the store takes the bytes from a reader, checks size and digest while it
//! copies, and issues its own identity, size, hash and expiry. The worker's descriptive fields are carried.

use std::cell::Cell;
use std::fs;
use std::io::{Cursor, Read};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use reach_artifact::{
    ArtifactStore, Env, Limits, ReadOptions, ReadOutcome, SharedUsage, Spool, StoreConfig,
    FILE_CHUNK,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const ORIGIN: &str = "https://site.example";
const START: i64 = 1_700_000_000_000;

struct Clock {
    now: Cell<i64>,
    authenticated: Cell<bool>,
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
        format!("cccccccc-2222-4222-8222-{n:012x}")
    }

    fn authenticated(&self) -> bool {
        self.0.authenticated.get()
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

fn fixture(tag: &str, limits: Limits) -> Fixture {
    let directory = std::env::temp_dir().join(format!("reach-adopt-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).unwrap();
    let clock = Rc::new(Clock {
        now: Cell::new(START),
        authenticated: Cell::new(true),
        next: Cell::new(0),
    });
    let shared = Arc::new(SharedUsage::default());
    let store = ArtifactStore::new(
        TestEnv(clock.clone()),
        StoreConfig {
            origin: ORIGIN.to_owned(),
            evict_delivered: false,
            spool: Some(Spool::new(directory.clone(), shared.clone())),
            limits,
            shared,
        },
    );
    Fixture {
        clock,
        store,
        directory,
    }
}

fn hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn png(width: u32, height: u32) -> Vec<u8> {
    let mut out = vec![7u8; 4096];
    out[..8].copy_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    out[8..12].copy_from_slice(&13u32.to_be_bytes());
    out[12..16].copy_from_slice(b"IHDR");
    out[16..20].copy_from_slice(&width.to_be_bytes());
    out[20..24].copy_from_slice(&height.to_be_bytes());
    out
}

/// What the worker's store reports for one of its own artifacts (its identity, size, hash and expiry are its own).
fn worker_metadata(kind: &str, name: Option<&str>, bytes: &[u8], extra: Value) -> Value {
    let mut metadata = json!({
        "id": "11111111-1111-4111-8111-111111111111",
        "uri": format!("isoc-artifact://{kind}/11111111-1111-4111-8111-111111111111"),
        "bytes": bytes.len(),
        "sha256": hex(bytes),
        "scope": {"origin": ORIGIN, "surface": "dashboard"},
        "captured_at": "2023-11-14T22:13:20.000Z",
        "expires_at": "2099-01-01T00:00:00.000Z",
    });
    // The worker's files say what they are; its captures say it only in their URI.
    if kind != "capture" {
        metadata["kind"] = json!(kind);
    }
    if let Some(name) = name {
        metadata["name"] = json!(name);
    }
    for (key, value) in extra.as_object().unwrap() {
        metadata[key] = value.clone();
    }
    metadata
}

fn read_all(store: &mut ArtifactStore<TestEnv>, id: &str) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let options = ReadOptions {
            offset: Some(out.len() as i64),
            ..Default::default()
        };
        match store.read(id, &options) {
            ReadOutcome::Data { bytes, .. } => {
                out.extend_from_slice(&bytes);
                assert!(bytes.len() as u64 <= FILE_CHUNK);
                if bytes.is_empty() || bytes.len() < FILE_CHUNK as usize {
                    return out;
                }
            }
            other => panic!("read failed: {other:?}"),
        }
    }
}

#[test]
fn a_capture_is_taken_over_under_the_stores_own_identity_and_read_back_exactly() {
    let mut f = fixture("capture", Limits::default());
    let bytes = png(640, 480);
    let metadata = worker_metadata(
        "capture",
        None,
        &bytes,
        json!({"mime_type": "image/png", "width": 1, "height": 1, "source_url": "https://site.example/home"}),
    );
    let reply = f.store.adopt(
        &metadata,
        &mut Cursor::new(&bytes),
        bytes.len() as u64,
        &hex(&bytes),
    );
    assert_eq!(reply.status, "OK", "{reply:?}");
    let data = reply.data.unwrap();
    let id = data["id"].as_str().unwrap().to_owned();
    assert_ne!(id, "11111111-1111-4111-8111-111111111111");
    assert!(id.starts_with("cccccccc-2222-4222-8222-"));
    assert_eq!(data["uri"], format!("isoc-artifact://capture/{id}"));
    assert_eq!(data["bytes"], bytes.len());
    assert_eq!(data["sha256"], hex(&bytes));
    // The picture is what says how large it is, not the worker's claim.
    assert_eq!(
        (data["width"].clone(), data["height"].clone()),
        (json!(640), json!(480))
    );
    assert_eq!(data["source_url"], "https://site.example/home");
    assert_eq!(data["scope"]["origin"], ORIGIN);
    assert_ne!(data["expires_at"], "2099-01-01T00:00:00.000Z");
    assert_eq!(read_all(&mut f.store, &id), bytes);
}

#[test]
fn a_file_is_copied_in_chunks_hashed_and_served_by_range() {
    let mut f = fixture("file", Limits::default());
    let bytes: Vec<u8> = (0..(FILE_CHUNK * 2 + 123))
        .map(|n| (n % 251) as u8)
        .collect();
    let metadata = worker_metadata(
        "download",
        Some("report.csv"),
        &bytes,
        json!({"mime_type": "text/csv", "mime_source": "response", "complete": true}),
    );
    let reply = f.store.adopt(
        &metadata,
        &mut Cursor::new(&bytes),
        bytes.len() as u64,
        &hex(&bytes),
    );
    assert_eq!(reply.status, "OK", "{reply:?}");
    let data = reply.data.unwrap();
    let id = data["id"].as_str().unwrap().to_owned();
    assert_eq!(
        (
            data["name"].clone(),
            data["mime_type"].clone(),
            data["kind"].clone()
        ),
        (json!("report.csv"), json!("text/csv"), json!("download"))
    );
    assert_eq!(data["bytes"], bytes.len());
    assert_eq!(data["sha256"], hex(&bytes));
    assert_eq!(read_all(&mut f.store, &id), bytes);
    let listed = f.store.list();
    assert_eq!(
        listed.data.unwrap()["artifacts"].as_array().unwrap().len(),
        1
    );
}

#[test]
fn nothing_is_kept_when_the_bytes_are_not_what_the_worker_stated() {
    let mut f = fixture("tamper", Limits::default());
    let bytes: Vec<u8> = (0..70_000u32).map(|n| (n % 241) as u8).collect();
    let metadata = worker_metadata(
        "download",
        Some("a.bin"),
        &bytes,
        json!({"mime_type": "application/octet-stream"}),
    );
    let size = bytes.len() as u64;
    // A wrong digest.
    let reply = f
        .store
        .adopt(&metadata, &mut Cursor::new(&bytes), size, &hex(b"other"));
    assert_eq!(reply.status, "FILE_HASH_MISMATCH");
    // Fewer bytes than stated, then more.
    let reply = f.store.adopt(
        &metadata,
        &mut Cursor::new(&bytes[..1000]),
        size,
        &hex(&bytes),
    );
    assert_eq!(reply.status, "DOWNLOAD_FAILED");
    let mut longer = bytes.clone();
    longer.extend_from_slice(b"extra");
    let reply = f
        .store
        .adopt(&metadata, &mut Cursor::new(&longer), size, &hex(&bytes));
    assert_eq!(reply.status, "DOWNLOAD_FAILED");
    // A reader that fails half way.
    struct Broken(u64);
    impl Read for Broken {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if self.0 > 20_000 {
                return Err(std::io::Error::other("worker went away"));
            }
            self.0 += buffer.len() as u64;
            Ok(buffer.len())
        }
    }
    let reply = f.store.adopt(&metadata, &mut Broken(0), size, &hex(&bytes));
    assert_eq!(reply.status, "DOWNLOAD_FAILED");
    // Nothing is listed and the spool holds no leftover entry directory.
    assert_eq!(
        f.store.list().data.unwrap()["artifacts"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    assert_eq!(fs::read_dir(&f.directory).unwrap().count(), 0);
    assert_eq!(f.store.file_usage().0, 0);
    // A capture that is not a picture, or is larger than the capture limit.
    let junk = vec![1u8; 100];
    let capture = worker_metadata("capture", None, &junk, json!({"mime_type": "image/png"}));
    let reply = f
        .store
        .adopt(&capture, &mut Cursor::new(&junk), 100, &hex(&junk));
    assert_eq!(reply.status, "INVALID_CAPTURE");
}

#[test]
fn descriptions_that_do_not_belong_to_this_store_are_refused() {
    let mut f = fixture("scope", Limits::default());
    let bytes = png(10, 10);
    let size = bytes.len() as u64;
    let good = worker_metadata("capture", None, &bytes, json!({"mime_type": "image/png"}));
    for (what, metadata) in [
        ("another origin", {
            let mut m = good.clone();
            m["scope"]["origin"] = json!("https://other.example");
            m
        }),
        ("no scope", {
            let mut m = good.clone();
            m.as_object_mut().unwrap().remove("scope");
            m
        }),
        ("an unknown kind", {
            let mut m = good.clone();
            m["uri"] = json!("isoc-artifact://secret/11111111-1111-4111-8111-111111111111");
            m
        }),
        ("a kind that disagrees with the URI", {
            let mut m = good.clone();
            m["kind"] = json!("download");
            m
        }),
        ("no URI", {
            let mut m = good.clone();
            m.as_object_mut().unwrap().remove("uri");
            m
        }),
        ("a description that is not an object", json!("capture")),
        ("an oversized description", {
            let mut m = good.clone();
            m["source_url"] = json!("x".repeat(40_000));
            m
        }),
    ] {
        let reply = f
            .store
            .adopt(&metadata, &mut Cursor::new(&bytes), size, &hex(&bytes));
        assert_eq!(reply.status, "INVALID_INPUT", "{what}");
    }
    let reply = f
        .store
        .adopt(&good, &mut Cursor::new(&bytes), size, "not-a-digest");
    assert_eq!(reply.status, "INVALID_INPUT");
    assert_eq!(
        f.store.list().data.unwrap()["artifacts"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
}

#[test]
fn quota_expiry_authentication_and_close_apply_to_what_was_taken_over() {
    let limits = Limits {
        file: 100_000,
        binding: 150_000,
        items: 2,
        ..Limits::default()
    };
    let mut f = fixture("quota", limits);
    let big = vec![9u8; 120_000];
    let metadata = worker_metadata(
        "download",
        Some("big.bin"),
        &big,
        json!({"mime_type": "application/octet-stream"}),
    );
    // Over the per-file limit.
    let reply = f.store.adopt(
        &metadata,
        &mut Cursor::new(&big),
        big.len() as u64,
        &hex(&big),
    );
    assert_eq!(reply.status, "FILE_TOO_LARGE");
    // Two fit the item limit; a third does not.
    let small = vec![3u8; 40_000];
    let small_metadata = worker_metadata(
        "download",
        Some("s.bin"),
        &small,
        json!({"mime_type": "application/octet-stream"}),
    );
    let mut ids = Vec::new();
    for _ in 0..2 {
        let reply = f.store.adopt(
            &small_metadata,
            &mut Cursor::new(&small),
            40_000,
            &hex(&small),
        );
        assert_eq!(reply.status, "OK", "{reply:?}");
        ids.push(reply.data.unwrap()["id"].as_str().unwrap().to_owned());
    }
    let reply = f.store.adopt(
        &small_metadata,
        &mut Cursor::new(&small),
        40_000,
        &hex(&small),
    );
    assert_eq!(reply.status, "ARTIFACT_LIMIT");
    // Authentication is checked on the way in and on every read.
    f.clock.authenticated.set(false);
    let reply = f.store.adopt(
        &small_metadata,
        &mut Cursor::new(&small),
        40_000,
        &hex(&small),
    );
    assert_eq!(reply.status, "AUTH_REQUIRED");
    assert!(matches!(
        f.store.read(&ids[0], &ReadOptions::default()),
        ReadOutcome::Status("AUTH_REQUIRED")
    ));
    f.clock.authenticated.set(true);
    // Idle artifacts expire under the store's clock, and then say so.
    f.clock.now.set(START + Limits::default().ttl + 1);
    f.store.tick();
    assert!(matches!(
        f.store.read(&ids[0], &ReadOptions::default()),
        ReadOutcome::Expired(_)
    ));
    assert_eq!(f.store.file_usage().0, 0);
    // A closed store takes nothing and leaves nothing on disk.
    let again = f.store.adopt(
        &small_metadata,
        &mut Cursor::new(&small),
        40_000,
        &hex(&small),
    );
    assert_eq!(again.status, "OK");
    f.store.close();
    let after = f.store.adopt(
        &small_metadata,
        &mut Cursor::new(&small),
        40_000,
        &hex(&small),
    );
    assert_eq!(after.status, "AUTH_REQUIRED");
    assert_eq!(fs::read_dir(&f.directory).unwrap().count(), 0);
}

#[test]
fn generated_json_uses_existing_file_quota_digest_ranges_and_final_authority() {
    let mut f = fixture("generated-json", Limits::default());
    let value = json!({"format":"test","data":"증거".repeat(100000)});
    let expected = serde_json::to_vec(&value).unwrap();
    let reply = f.store.store_generated_json(&value, || Ok(()));
    assert_eq!(reply.status, "OK");
    let meta = reply.data.unwrap();
    let id = meta["id"].as_str().unwrap();
    assert_eq!(meta["sha256"], hex(&expected));
    assert_eq!(meta["bytes"], expected.len());
    assert_eq!(meta["mime_type"], "application/json");
    assert_eq!(meta["source"], "native_api");
    assert_eq!(read_all(&mut f.store, id), expected);
    assert_eq!(
        f.store.file_usage(),
        (expected.len() as u64, expected.len() as u64)
    );
    let denied = f
        .store
        .store_generated_json(&value, || Err("DEADLINE_REACHED"));
    assert_eq!(denied.status, "DEADLINE_REACHED");
    assert_eq!(
        f.store.file_usage(),
        (expected.len() as u64, expected.len() as u64)
    );
    assert_eq!(
        f.store.list().data.unwrap()["artifacts"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    f.clock.authenticated.set(false);
    assert_eq!(
        f.store.store_generated_json(&value, || Ok(())).status,
        "AUTH_REQUIRED"
    );
    f.clock.authenticated.set(true);
    f.store.close();
    assert_eq!(f.store.file_usage(), (0, 0));
    let mut small = fixture(
        "generated-quota",
        Limits {
            file: 128,
            ..Limits::default()
        },
    );
    assert_eq!(
        small.store.store_generated_json(&value, || Ok(())).status,
        "FILE_TOO_LARGE"
    );
    assert_eq!(small.store.file_usage(), (0, 0));
}
