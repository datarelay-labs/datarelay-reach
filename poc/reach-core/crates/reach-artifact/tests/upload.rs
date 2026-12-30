//! An upload in parts whose answers can get lost: the same part may come twice, a part that does not fit says where the upload
//! stands, and nothing of what was taken is given up for it. And room that is not free before it really is.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

use base64::{engine::general_purpose::STANDARD, Engine};
use reach_artifact::{ArtifactStore, Env, SharedUsage, Spool, StoreConfig};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

struct TestEnv;

impl Env for TestEnv {
    fn now_ms(&self) -> i64 {
        1_700_000_000_000
    }

    fn new_id(&self) -> String {
        {
            static NEXT: AtomicU64 = AtomicU64::new(1);
            format!(
                "eeeeeeee-5555-4555-8555-{:012x}",
                NEXT.fetch_add(1, Ordering::Relaxed)
            )
        }
    }

    fn authenticated(&self) -> bool {
        true
    }
}

struct Fixture {
    store: ArtifactStore<TestEnv>,
    usage: Arc<SharedUsage>,
    directory: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        writable(&self.directory, true);
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn writable(directory: &Path, yes: bool) {
    let mode = if yes { 0o700 } else { 0o500 };
    let _ = fs::set_permissions(directory, fs::Permissions::from_mode(mode));
}

fn fixture(tag: &str) -> Fixture {
    let directory = std::env::temp_dir().join(format!("reach-upload-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&directory);
    fs::create_dir_all(&directory).unwrap();
    let usage = Arc::new(SharedUsage::default());
    let store = ArtifactStore::new(
        TestEnv,
        StoreConfig {
            origin: "https://files.example".to_owned(),
            evict_delivered: true,
            spool: Some(Spool::new(directory.clone(), usage.clone())),
            limits: Default::default(),
            shared: usage.clone(),
        },
    )
    .with_owner("alice");
    Fixture {
        store,
        usage,
        directory,
    }
}

const UPLOAD: &str = "aaaaaaaa-0000-4000-8000-000000000001";

fn part(whole: &[u8], offset: usize, bytes: &[u8]) -> Value {
    json!({"upload_id": UPLOAD, "name": "report.txt", "mime_type": "text/plain", "total_bytes": whole.len(),
        "sha256": format!("{:x}", Sha256::digest(whole)), "offset": offset, "data_base64": STANDARD.encode(bytes)})
}

#[test]
fn an_upload_holds_disk_space_between_parts_and_releases_it_on_completion_or_removal() {
    use reach_artifact::{
        store::{DiskReservation, FilePolicy},
        Limits,
    };

    struct Policy(Arc<()>);
    impl FilePolicy for Policy {
        fn limits(&self) -> Limits {
            Limits::default()
        }
        fn kept(&self) -> (usize, u64) {
            (1, 10)
        }
        fn reserve(&self, _: &Path, bytes: u64) -> Option<DiskReservation> {
            assert_eq!(bytes, 6);
            Some(self.0.clone())
        }
    }

    for finish in [true, false] {
        let mut f = fixture("writing");
        let policy = Arc::new(Policy(Arc::new(())));
        f.usage.set_policy(policy.clone());
        let whole = b"abcdef";
        assert_eq!(f.store.put(&part(whole, 0, b"abc")).status, "OK");
        assert_eq!(Arc::strong_count(&policy.0), 2);
        if finish {
            assert_eq!(f.store.put(&part(whole, 3, b"def")).status, "OK");
        } else {
            f.store.close();
        }
        assert_eq!(Arc::strong_count(&policy.0), 1);
    }
}

#[test]
fn a_part_whose_answer_was_lost_is_sent_again_and_the_file_is_the_same() {
    let mut f = fixture("twice");
    let whole = b"abcdef";
    let first = f.store.put(&part(whole, 0, b"abc"));
    assert_eq!(first.status, "OK");
    assert_eq!(first.data.as_ref().unwrap()["next_offset"], 3);
    let again = f.store.put(&part(whole, 0, b"abc"));
    assert_eq!((again.status, &again.data), ("OK", &first.data));
    let last = f.store.put(&part(whole, 3, b"def"));
    assert_eq!(last.status, "OK");
    let id = last.data.as_ref().unwrap()["id"].clone();
    assert!(id.is_string(), "{:?}", last.data);
    // The end of the file again: the same file, and not a second one.
    let again = f.store.put(&part(whole, 3, b"def"));
    assert_eq!(again.status, "OK");
    assert_eq!(again.data.unwrap()["id"], id);
    let listed = f.store.list().data.unwrap();
    assert_eq!(listed["artifacts"].as_array().unwrap().len(), 1);
    assert_eq!(f.usage.owner_bytes("alice"), 6);
}

#[test]
fn a_part_that_does_not_fit_says_where_the_upload_stands_and_the_right_one_goes_on() {
    let mut f = fixture("offset");
    let whole = b"abcdef";
    assert_eq!(f.store.put(&part(whole, 0, b"abc")).status, "OK");
    for (input, status) in [
        (part(whole, 4, b"ef"), "INVALID_OFFSET"),
        // Other bytes where there are some already, and another file under the same upload.
        (part(whole, 0, b"abX"), "INVALID_INPUT"),
        (part(b"abcdeX", 3, b"deX"), "INVALID_INPUT"),
        (part(whole, 3, b"defg"), "FILE_TOO_LARGE"),
    ] {
        let refused = f.store.put(&input);
        assert_eq!(refused.status, status);
        assert_eq!(refused.data.unwrap()["next_offset"], 3, "{status}");
    }
    let done = f.store.put(&part(whole, 3, b"def"));
    assert_eq!(done.status, "OK");
    assert!(done.data.unwrap()["id"].is_string());
}

#[test]
fn what_cannot_be_deleted_goes_on_counting_until_it_is_gone() {
    let mut f = fixture("undeleted");
    let whole = b"abcdef";
    assert_eq!(f.store.put(&part(whole, 0, whole)).status, "OK");
    assert_eq!(f.usage.owner_bytes("alice"), 6);
    writable(&f.directory, false);
    f.store.close();
    if fs::read_dir(&f.directory).unwrap().next().is_none() {
        return; // This account may delete anything, so there is nothing to see here.
    }
    assert_eq!(f.usage.owner_bytes("alice"), 6);
    assert_eq!(f.usage.delete_again(), (1, 6));
    assert_eq!(f.usage.owner_bytes("alice"), 6);
    writable(&f.directory, true);
    assert_eq!(f.usage.delete_again(), (0, 0));
    assert_eq!((f.usage.owner_bytes("alice"), f.usage.held_bytes()), (0, 0));
    assert!(fs::read_dir(&f.directory).unwrap().next().is_none());
}
