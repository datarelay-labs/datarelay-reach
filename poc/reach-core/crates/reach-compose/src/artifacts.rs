//! A worker's artifact becomes the Core's: the worker exports it as a file, the Core's artifact store takes it over
//! (size and digest checked while it copies, identity and expiry issued by the store), and only then does the worker
//! release its own copy. A take-over that fails leaves the worker's artifact exactly where it was.

use reach_artifact::{ArtifactStore, Env, Reply};
use reach_supervisor::{RequestOptions, Taken, WorkerHandle};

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
    let released = reply.status == "OK" && source.release(id).is_ok();
    Adopted { reply, released }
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
}
