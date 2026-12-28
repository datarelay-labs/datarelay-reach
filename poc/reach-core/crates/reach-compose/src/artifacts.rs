//! A worker's artifact becomes the Core's: the worker exports it as a file, the Core's artifact store takes it over
//! (size and digest checked while it copies, identity and expiry issued by the store), and only then does the worker
//! release its own copy. A take-over that fails leaves the worker's artifact exactly where it was.

use reach_artifact::{ArtifactStore, AttachOutcome, Env, Payload, Reply};
use reach_supervisor::{RequestOptions, Taken, WorkerHandle};
use serde_json::Value;
use std::{
    fs::File,
    io::{Cursor, Read},
};

/// Where artifacts come from: a registered Browser Worker, or a stand-in in tests.
pub trait ArtifactSource {
    fn take(&self, id: &str) -> Result<Taken, String>;
    fn release(&self, id: &str) -> Result<(), String>;
}

const TAKE_DEADLINE_MS: u64 = 60_000;
const RELEASE_DEADLINE_MS: u64 = 10_000;

impl ArtifactSource for WorkerHandle {
    fn take(&self, id: &str) -> Result<Taken, String> {
        self.take_artifact(
            id,
            RequestOptions {
                deadline_ms: TAKE_DEADLINE_MS,
                cancel: None,
            },
        )
    }

    fn release(&self, id: &str) -> Result<(), String> {
        self.drop_artifact(
            id,
            RequestOptions {
                deadline_ms: RELEASE_DEADLINE_MS,
                cancel: None,
            },
        )
    }
}

/// The store's answer, and whether the worker's copy has been released. A copy that could not be released is not an
/// error of the take-over: the Core holds the artifact, and the worker's copy goes with its own expiry or its close.
#[derive(Debug)]
pub struct Adopted {
    pub reply: Reply,
    pub released: bool,
}

/// Statuses a worker may answer with, as the store's own vocabulary; anything else is `ARTIFACT_UNAVAILABLE`.
fn status_of(worker: &str) -> &'static str {
    match worker {
        "NOT_OBSERVED" => "NOT_OBSERVED",
        "AUTH_REQUIRED" => "AUTH_REQUIRED",
        "INVALID_INPUT" => "INVALID_INPUT",
        "BROWSER_BUSY" => "BROWSER_BUSY",
        "ARTIFACT_EXPIRED" => "ARTIFACT_EXPIRED",
        _ => "ARTIFACT_UNAVAILABLE",
    }
}

pub fn adopt_artifact<E: Env>(
    source: &impl ArtifactSource,
    store: &mut ArtifactStore<E>,
    id: &str,
) -> Adopted {
    // The browser announces a finished file, and the call that waited for it names it too: it is taken over once.
    if let Some(reply) = store.taken_over(id) {
        return Adopted {
            reply,
            released: true,
        };
    }
    let mut taken = match source.take(id) {
        Ok(taken) => taken,
        Err(status) => {
            return Adopted {
                reply: Reply::refused(status_of(&status)),
                released: false,
            }
        }
    };
    let (size, sha256) = (taken.export.size(), taken.export.sha256().to_owned());
    let reply = store.adopt(&taken.metadata, &mut taken.export, size, &sha256);
    // The exported file is deleted with `taken`, whatever the outcome.
    drop(taken);
    if let Some(own) = reply
        .data
        .as_ref()
        .filter(|_| reply.status == "OK")
        .and_then(|data| data["id"].as_str())
    {
        store.note_taken(id, own);
    }
    let released = reply.status == "OK" && source.release(id).is_ok();
    Adopted { reply, released }
}

/// Where the Core's files go when the browser needs them (an upload): a registered Browser Worker, or a stand-in in tests.
pub trait ArtifactSink {
    /// Give the sink `size` bytes (digest `sha256`) as a file named `name`; the answer is the sink's own record of it,
    /// which names the artifact the browser will attach.
    fn put(
        &self,
        name: &str,
        mime_type: &str,
        source: &mut dyn Read,
        size: u64,
        sha256: &str,
    ) -> Result<Value, String>;
    /// Let go of an artifact `put` created.
    fn drop_lent(&self, id: &str) -> Result<(), String>;
}

const PUT_DEADLINE_MS: u64 = 120_000;

impl ArtifactSink for WorkerHandle {
    fn put(
        &self,
        name: &str,
        mime_type: &str,
        source: &mut dyn Read,
        size: u64,
        sha256: &str,
    ) -> Result<Value, String> {
        self.put_artifact(
            name,
            mime_type,
            source,
            size,
            sha256,
            RequestOptions {
                deadline_ms: PUT_DEADLINE_MS,
                cancel: None,
            },
        )
    }

    fn drop_lent(&self, id: &str) -> Result<(), String> {
        self.drop_artifact(
            id,
            RequestOptions {
                deadline_ms: RELEASE_DEADLINE_MS,
                cancel: None,
            },
        )
    }
}

/// Files the Core has lent to a worker: the worker's own record of each, in the order they were asked for. The worker's
/// `id` in each record is what its upload action names; [`return_lent`] lets them go.
#[derive(Debug)]
pub struct Lent {
    pub files: Vec<Value>,
}

#[derive(Debug)]
pub enum Lending {
    Status(&'static str),
    Lent(Lent),
}

/// Statuses a worker may answer an import with, as the store's vocabulary; anything else is `UPLOAD_FAILED`.
fn upload_status_of(worker: &str) -> &'static str {
    match worker {
        "AUTH_REQUIRED" => "AUTH_REQUIRED",
        "INVALID_INPUT" => "INVALID_INPUT",
        "BROWSER_BUSY" => "BROWSER_BUSY",
        "FILE_HASH_MISMATCH" => "FILE_HASH_MISMATCH",
        _ => "UPLOAD_FAILED",
    }
}

/// Lend the Core's artifacts `ids` to a worker, each as a verified file the worker holds as its own upload (the store's size
/// and digest are checked while the bytes are staged, and again by the worker). All or nothing: when any file cannot be
/// lent, those already lent are let go and the store's hold is released. The store's hold is released as soon as the
/// worker has its copies, since the worker's copies are what the browser reads from then on.
pub fn lend_artifacts<E: Env>(
    sink: &impl ArtifactSink,
    store: &mut ArtifactStore<E>,
    ids: &[String],
) -> Lending {
    let (files, release) = match store.attachments(ids) {
        AttachOutcome::Status(status) => return Lending::Status(status),
        AttachOutcome::Files { files, release } => (files, release),
    };
    let mut lent: Vec<Value> = Vec::new();
    let mut failed: Option<&'static str> = None;
    for file in files {
        let text = |key: &str| file.metadata[key].as_str().map(str::to_owned);
        let (Some(name), Some(sha256), Some(size)) = (
            text("name"),
            text("sha256"),
            file.metadata["bytes"].as_u64(),
        ) else {
            failed = Some("UPLOAD_FAILED");
            break;
        };
        let mime_type = text("mime_type")
            .filter(|mime| !mime.is_empty())
            .unwrap_or_else(|| "application/octet-stream".to_owned());
        let mut source: Box<dyn Read> = match &file.payload {
            Payload::Path(path) => match File::open(path) {
                Ok(open) => Box::new(open),
                Err(_) => {
                    failed = Some("UPLOAD_FAILED");
                    break;
                }
            },
            Payload::Buffer { bytes, .. } => Box::new(Cursor::new(bytes.as_slice())),
        };
        match sink.put(&name, &mime_type, &mut *source, size, &sha256) {
            Ok(record) => lent.push(record),
            Err(status) => {
                failed = Some(upload_status_of(&status));
                break;
            }
        }
    }
    store.release(release);
    if let Some(status) = failed {
        return_lent(sink, &Lent { files: lent });
        return Lending::Status(status);
    }
    Lending::Lent(Lent { files: lent })
}

/// Let go of what was lent. A copy the worker cannot release goes with its own expiry or its close; the count of those that
/// could not be released is returned.
pub fn return_lent(sink: &impl ArtifactSink, lent: &Lent) -> usize {
    lent.files
        .iter()
        .filter_map(|record| record["id"].as_str())
        .filter(|id| sink.drop_lent(id).is_err())
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use reach_artifact::{Limits, ReadOptions, ReadOutcome, SharedUsage, Spool, StoreConfig};
    use reach_supervisor::{digest_hex, open_export, EXPORT_MEDIA_TYPE};
    use serde_json::{json, Value};
    use std::{
        cell::{Cell, RefCell},
        fs,
        path::PathBuf,
        sync::Arc,
    };

    const ORIGIN: &str = "https://site.example";
    const WORKER_ID: &str = "11111111-1111-4111-8111-111111111111";
    const FILE_ID: &str = "0b9f3a1e-2c44-4d7a-9a51-6f0f5c2d8e11";

    struct Open;

    impl Env for Open {
        fn now_ms(&self) -> i64 {
            1_700_000_000_000
        }

        fn new_id(&self) -> String {
            "dddddddd-3333-4333-8333-000000000001".to_owned()
        }

        fn authenticated(&self) -> bool {
            true
        }
    }

    /// A worker that exports one file and records what it was asked.
    struct Worker {
        directory: PathBuf,
        bytes: Vec<u8>,
        /// The digest the worker states for the bytes (a wrong one models a corrupted export).
        states: String,
        refuse: Option<&'static str>,
        release_fails: bool,
        released: RefCell<Vec<String>>,
        taken: Cell<u32>,
    }

    impl ArtifactSource for Worker {
        fn take(&self, id: &str) -> Result<Taken, String> {
            self.taken.set(self.taken.get() + 1);
            if let Some(status) = self.refuse {
                return Err(status.to_owned());
            }
            assert_eq!(id, WORKER_ID);
            fs::write(self.directory.join(FILE_ID), &self.bytes).unwrap();
            let handle = json!({
                "id": FILE_ID, "sha256": self.states, "byteLength": self.bytes.len().to_string(),
                "mediaType": EXPORT_MEDIA_TYPE, "ownerGeneration": "5",
            });
            Ok(Taken {
                metadata: json!({
                    "id": WORKER_ID, "uri": format!("isoc-artifact://download/{WORKER_ID}"), "kind": "download",
                    "name": "report.csv", "mime_type": "text/csv", "bytes": self.bytes.len(), "sha256": self.states,
                    "scope": {"origin": ORIGIN, "surface": "page"},
                }),
                export: open_export(&self.directory, &handle, 5).unwrap(),
            })
        }

        fn release(&self, id: &str) -> Result<(), String> {
            self.released.borrow_mut().push(id.to_owned());
            if self.release_fails {
                Err("TIMEOUT".to_owned())
            } else {
                Ok(())
            }
        }
    }

    struct Fixture {
        worker: Worker,
        store: ArtifactStore<Open>,
        spool: PathBuf,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(self.worker.directory.parent().unwrap());
        }
    }

    fn fixture(tag: &str, mutate: impl FnOnce(&mut Worker)) -> Fixture {
        let root =
            std::env::temp_dir().join(format!("reach-adopt-glue-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let (directory, spool) = (root.join("worker"), root.join("spool"));
        fs::create_dir_all(&directory).unwrap();
        fs::create_dir_all(&spool).unwrap();
        let bytes: Vec<u8> = (0..300_000u32).map(|n| (n % 253) as u8).collect();
        let mut worker = Worker {
            directory,
            states: digest_hex(&bytes),
            bytes,
            refuse: None,
            release_fails: false,
            released: RefCell::new(Vec::new()),
            taken: Cell::new(0),
        };
        mutate(&mut worker);
        let shared = Arc::new(SharedUsage::default());
        let store = ArtifactStore::new(
            Open,
            StoreConfig {
                origin: ORIGIN.to_owned(),
                evict_delivered: false,
                spool: Some(Spool::new(spool.clone(), shared.clone())),
                limits: Limits::default(),
                shared,
            },
        );
        Fixture {
            worker,
            store,
            spool,
        }
    }

    fn listed(store: &mut ArtifactStore<Open>) -> usize {
        store.list().data.unwrap()["artifacts"]
            .as_array()
            .unwrap()
            .len()
    }

    #[test]
    fn the_worker_releases_its_copy_only_after_the_store_holds_the_artifact() {
        let mut f = fixture("ok", |_| {});
        let adopted = adopt_artifact(&f.worker, &mut f.store, WORKER_ID);
        assert_eq!(adopted.reply.status, "OK", "{adopted:?}");
        assert!(adopted.released);
        assert_eq!(f.worker.released.borrow().as_slice(), [WORKER_ID]);
        let data = adopted.reply.data.unwrap();
        assert_eq!(data["id"], "dddddddd-3333-4333-8333-000000000001");
        assert_eq!(data["sha256"], digest_hex(&f.worker.bytes));
        assert_eq!(data["name"], "report.csv");
        match f
            .store
            .read(data["id"].as_str().unwrap(), &ReadOptions::default())
        {
            ReadOutcome::Data { bytes, .. } => assert_eq!(bytes, f.worker.bytes),
            other => panic!("{other:?}"),
        }
        assert!(
            !f.worker.directory.join(FILE_ID).exists(),
            "the export file is gone"
        );
    }

    #[test]
    fn a_failed_take_over_leaves_the_workers_artifact_where_it_was() {
        // The bytes are not what the worker said they were.
        let mut f = fixture("corrupt", |w| {
            w.bytes[1000] ^= 1;
        });
        let adopted = adopt_artifact(&f.worker, &mut f.store, WORKER_ID);
        assert_eq!(adopted.reply.status, "FILE_HASH_MISMATCH", "{adopted:?}");
        assert!(!adopted.released);
        assert!(
            f.worker.released.borrow().is_empty(),
            "nothing is released after a failure"
        );
        assert_eq!(listed(&mut f.store), 0);
        assert_eq!(fs::read_dir(&f.spool).unwrap().count(), 0);
        assert!(!f.worker.directory.join(FILE_ID).exists());
        // The worker refuses to export.
        for (said, expected) in [
            ("NOT_OBSERVED", "NOT_OBSERVED"),
            ("AUTH_REQUIRED", "AUTH_REQUIRED"),
            ("ARTIFACT_UNAVAILABLE", "ARTIFACT_UNAVAILABLE"),
            ("something unexpected", "ARTIFACT_UNAVAILABLE"),
        ] {
            let mut g = fixture("refused", |w| w.refuse = Some(said));
            let adopted = adopt_artifact(&g.worker, &mut g.store, WORKER_ID);
            assert_eq!(adopted.reply.status, expected);
            assert!(!adopted.released);
            assert_eq!(listed(&mut g.store), 0);
        }
    }

    #[test]
    fn a_copy_the_worker_cannot_release_does_not_undo_the_take_over() {
        let mut f = fixture("release", |w| w.release_fails = true);
        let adopted = adopt_artifact(&f.worker, &mut f.store, WORKER_ID);
        assert_eq!(adopted.reply.status, "OK");
        assert!(!adopted.released);
        assert_eq!(listed(&mut f.store), 1);
        let _: Value = adopted.reply.data.unwrap();
    }

    /// A worker that is lent files: records what it was given and can be made to fail on one of them.
    struct Borrower {
        given: RefCell<Vec<(String, String, Vec<u8>)>>,
        dropped: RefCell<Vec<String>>,
        fail_on: Option<(usize, &'static str)>,
        drop_fails: bool,
    }

    impl Borrower {
        fn new(fail_on: Option<(usize, &'static str)>, drop_fails: bool) -> Self {
            Borrower {
                given: RefCell::new(Vec::new()),
                dropped: RefCell::new(Vec::new()),
                fail_on,
                drop_fails,
            }
        }
    }

    impl ArtifactSink for Borrower {
        fn put(
            &self,
            name: &str,
            mime_type: &str,
            source: &mut dyn Read,
            size: u64,
            sha256: &str,
        ) -> Result<Value, String> {
            let at = self.given.borrow().len();
            let mut bytes = Vec::new();
            source.read_to_end(&mut bytes).unwrap();
            assert_eq!(bytes.len() as u64, size);
            assert_eq!(digest_hex(&bytes), sha256);
            if let Some((n, status)) = self.fail_on {
                if n == at {
                    return Err(status.to_owned());
                }
            }
            self.given
                .borrow_mut()
                .push((name.to_owned(), mime_type.to_owned(), bytes));
            Ok(json!({"id": format!("worker-upload-{at}"), "kind": "upload", "name": name}))
        }

        fn drop_lent(&self, id: &str) -> Result<(), String> {
            self.dropped.borrow_mut().push(id.to_owned());
            if self.drop_fails {
                Err("TIMEOUT".to_owned())
            } else {
                Ok(())
            }
        }
    }

    fn core_artifact(f: &mut Fixture) -> String {
        let adopted = adopt_artifact(&f.worker, &mut f.store, WORKER_ID);
        assert_eq!(adopted.reply.status, "OK", "{adopted:?}");
        adopted.reply.data.unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    #[test]
    fn a_core_file_is_lent_to_the_worker_byte_for_byte_and_let_go_on_return() {
        let mut f = fixture("lend", |_| {});
        let id = core_artifact(&mut f);
        let borrower = Borrower::new(None, false);
        let lent = match lend_artifacts(&borrower, &mut f.store, std::slice::from_ref(&id)) {
            Lending::Lent(lent) => lent,
            other => panic!("{other:?}"),
        };
        assert_eq!(lent.files.len(), 1);
        {
            let given = borrower.given.borrow();
            assert_eq!(given.len(), 1);
            assert_eq!(given[0].0, "report.csv");
            assert_eq!(given[0].1, "text/csv");
            assert_eq!(given[0].2, f.worker.bytes);
        }
        // The Core's own copy is untouched and the store holds nothing for the lending any more.
        match f.store.read(&id, &ReadOptions::default()) {
            ReadOutcome::Data { bytes, .. } => assert_eq!(bytes, f.worker.bytes),
            other => panic!("{other:?}"),
        }
        assert_eq!(return_lent(&borrower, &lent), 0);
        assert_eq!(borrower.dropped.borrow().as_slice(), ["worker-upload-0"]);
        // The same file can be lent again.
        assert!(matches!(
            lend_artifacts(&borrower, &mut f.store, &[id]),
            Lending::Lent(_)
        ));
    }

    #[test]
    fn lending_is_all_or_nothing_and_names_what_went_wrong() {
        let mut f = fixture("lend-fail", |_| {});
        let id = core_artifact(&mut f);
        // An artifact the store does not hold is refused before the worker is asked anything.
        let borrower = Borrower::new(None, false);
        match lend_artifacts(&borrower, &mut f.store, &["no-such-artifact".to_owned()]) {
            Lending::Status(status) => assert_ne!(status, "OK"),
            other => panic!("{other:?}"),
        }
        assert!(borrower.given.borrow().is_empty());
        // The second of two files fails: the first is let go again, and the worker's statuses are the store's vocabulary.
        for (said, expected) in [
            ("FILE_HASH_MISMATCH", "FILE_HASH_MISMATCH"),
            ("AUTH_REQUIRED", "AUTH_REQUIRED"),
            ("BROWSER_BUSY", "BROWSER_BUSY"),
            ("TIMEOUT", "UPLOAD_FAILED"),
            ("something unexpected", "UPLOAD_FAILED"),
        ] {
            let borrower = Borrower::new(Some((1, said)), false);
            match lend_artifacts(&borrower, &mut f.store, &[id.clone(), id.clone()]) {
                Lending::Status(status) => assert_eq!(status, expected, "{said}"),
                other => panic!("{other:?}"),
            }
            assert_eq!(
                borrower.dropped.borrow().as_slice(),
                ["worker-upload-0"],
                "{said}: what was lent is let go"
            );
        }
        // After the failures the store is as it was: the file can still be lent.
        assert!(matches!(
            lend_artifacts(&Borrower::new(None, false), &mut f.store, &[id]),
            Lending::Lent(_)
        ));
    }

    #[test]
    fn a_copy_the_worker_cannot_let_go_is_counted_not_hidden() {
        let mut f = fixture("lend-drop", |_| {});
        let id = core_artifact(&mut f);
        let borrower = Borrower::new(None, true);
        let Lending::Lent(lent) = lend_artifacts(&borrower, &mut f.store, &[id.clone(), id]) else {
            panic!("not lent");
        };
        assert_eq!(return_lent(&borrower, &lent), 2);
    }
}
