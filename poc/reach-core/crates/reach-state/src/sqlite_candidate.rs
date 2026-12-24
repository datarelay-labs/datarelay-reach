//! Test-only SQLite WAL candidate. Never reachable through production open().
//! All access uses the existing StateStore admission lock and logical Tree;
//! only the persistence primitive changes. No live format conversion.
use super::*;
use rusqlite::{params, Connection, OpenFlags, TransactionBehavior};
use std::os::unix::ffi::OsStringExt;
use std::time::Duration;

const APP_ID: i64 = 0x5245_4143;
const VERSION: i64 = 1;
const SCHEMA: &str = "CREATE TABLE entries(path BLOB PRIMARY KEY NOT NULL, mode INTEGER NOT NULL CHECK(mode BETWEEN 0 AND 511), contents BLOB) WITHOUT ROWID, STRICT";

fn db_error(e: rusqlite::Error) -> io::Error {
    // Do not expose SQL, filenames or state content.
    let kind = match e.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DiskFull) => io::ErrorKind::StorageFull,
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
            io::ErrorKind::WouldBlock
        }
        _ => io::ErrorKind::InvalidData,
    };
    io::Error::new(kind, "candidate database operation failed")
}

fn private_file(path: &Path) -> io::Result<()> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() || m.permissions().mode() & 0o777 != 0o600 {
        return Err(invalid("candidate database file is not private"));
    }
    Ok(())
}

fn sidecars(path: &Path) -> io::Result<()> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        match private_file(Path::new(&name)) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn connect(path: &Path) -> io::Result<Connection> {
    private_file(path)?;
    sidecars(path)?;
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(db_error)?;
    db.busy_timeout(Duration::from_secs(5)).map_err(db_error)?;
    db.pragma_update(None, "trusted_schema", false)
        .map_err(db_error)?;
    db.pragma_update(None, "synchronous", "FULL")
        .map_err(db_error)?;
    // Keep checkpoint bounded; unlike the initial PoC, do not disable it.
    db.pragma_update(None, "wal_autocheckpoint", 1000)
        .map_err(db_error)?;
    sidecars(path)?;
    Ok(db)
}

fn verify_schema(db: &Connection) -> io::Result<()> {
    let id: i64 = db
        .query_row("PRAGMA application_id", [], |r| r.get(0))
        .map_err(db_error)?;
    let version: i64 = db
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(db_error)?;
    let mode: String = db
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .map_err(db_error)?;
    let count: i64 = db
        .query_row("SELECT count(*) FROM sqlite_schema", [], |r| r.get(0))
        .map_err(db_error)?;
    let sql: String = db
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE type='table' AND name='entries'",
            [],
            |r| r.get(0),
        )
        .map_err(db_error)?;
    if id != APP_ID || version != VERSION || mode != "wal" || count != 1 || sql != SCHEMA {
        return Err(invalid("unknown candidate database format"));
    }
    Ok(())
}

impl StateStore {
    /// Only tests may create/open this candidate. The logical state root is a
    /// regular file, so an old StateStore::open fails instead of reprovisioning.
    pub(super) fn open_sqlite_candidate(root: impl AsRef<Path>, create: bool) -> io::Result<Self> {
        let root = root.as_ref();
        let name = root
            .file_name()
            .ok_or_else(|| invalid("candidate needs a filename"))?;
        let parent = root
            .parent()
            .ok_or_else(|| invalid("candidate needs a private parent"))?
            .canonicalize()?;
        if fs::symlink_metadata(&parent)?.permissions().mode() & 0o077 != 0 {
            return Err(invalid("candidate parent is not private"));
        }
        let mut lock_name = name.to_os_string();
        lock_name.push(".reach-lock");
        let store = Self {
            root: parent.join(name),
            lock: parent.join(lock_name),
            _instance: None,
            head_witness: None,
            known: Default::default(),
            sqlite_candidate: true,
        };
        let _lock = store.lock()?;
        if create {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&store.root)?
                .sync_all()?;
            let mut db = connect(&store.root)?;
            let mode: String = db
                .query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))
                .map_err(db_error)?;
            if mode != "wal" {
                return Err(invalid("candidate WAL unavailable"));
            }
            let txn = db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(db_error)?;
            txn.execute_batch(SCHEMA).map_err(db_error)?;
            txn.pragma_update(None, "application_id", APP_ID)
                .map_err(db_error)?;
            txn.pragma_update(None, "user_version", VERSION)
                .map_err(db_error)?;
            txn.execute(
                "INSERT INTO entries VALUES (?1,448,NULL)",
                params![b"".as_slice()],
            )
            .map_err(db_error)?;
            txn.commit().map_err(db_error)?;
            verify_schema(&db)?;
            File::open(&parent)?.sync_all()?;
        }
        let tree = read(&store.root)?;
        validate(&tree)?;
        Ok(store)
    }
}

fn validate_layout(tree: &Tree) -> io::Result<()> {
    if tree.get(Path::new("")).is_none_or(|e| e.bytes.is_some()) {
        return Err(invalid("candidate root entry missing"));
    }
    for (path, entry) in tree {
        if entry.mode > 0o777 {
            return Err(invalid("invalid candidate entry mode"));
        }
        if path.as_os_str().is_empty() {
            continue;
        }
        if !path.components().all(|c| matches!(c, Component::Normal(_)))
            || path.as_os_str().as_bytes().contains(&0)
            || path
                .as_os_str()
                .as_bytes()
                .split(|b| *b == b'/')
                .any(|c| c.is_empty() || c == b"." || c == b"..")
            || path
                .parent()
                .and_then(|p| tree.get(p))
                .is_none_or(|p| p.bytes.is_some())
        {
            return Err(invalid("invalid candidate tree layout"));
        }
    }
    Ok(())
}

pub(super) fn read(path: &Path) -> io::Result<Tree> {
    let mut db = connect(path)?;
    let txn = db.transaction().map_err(db_error)?;
    verify_schema(&txn)?;
    let mut tree = Tree::new();
    {
        let mut stmt = txn
            .prepare("SELECT path, mode, contents FROM entries ORDER BY path")
            .map_err(db_error)?;
        let mut rows = stmt.query([]).map_err(db_error)?;
        while let Some(row) = rows.next().map_err(db_error)? {
            let bytes: Vec<u8> = row.get(0).map_err(db_error)?;
            let mode: u32 = row.get(1).map_err(db_error)?;
            let contents: Option<Vec<u8>> = row.get(2).map_err(db_error)?;
            let key = PathBuf::from(std::ffi::OsString::from_vec(bytes));
            if tree
                .insert(
                    key,
                    Entry {
                        mode,
                        bytes: contents,
                    },
                )
                .is_some()
            {
                return Err(invalid("duplicate candidate entry"));
            }
        }
    }
    txn.commit().map_err(db_error)?;
    validate_layout(&tree)?;
    Ok(tree)
}

pub(super) fn publish(
    path: &Path,
    tree: &Tree,
    changed: Option<&BTreeSet<PathBuf>>,
    before_commit: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    publish_configured(path, tree, changed, |_| Ok(()), before_commit)
}

// Exercise actual SQLite error handling using a per-connection page limit,
// without exhausting the development host's real filesystem.
fn publish_configured(
    path: &Path,
    tree: &Tree,
    changed: Option<&BTreeSet<PathBuf>>,
    configure: impl FnOnce(&Connection) -> io::Result<()>,
    before_commit: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    validate_layout(tree)?;
    let mut db = connect(path)?;
    configure(&db)?;
    let txn = db
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(db_error)?;
    verify_schema(&txn)?;
    {
        let mut upsert = txn.prepare("INSERT INTO entries(path,mode,contents) VALUES (?1,?2,?3) ON CONFLICT(path) DO UPDATE SET mode=excluded.mode,contents=excluded.contents").map_err(db_error)?;
        let mut delete = txn
            .prepare("DELETE FROM entries WHERE path=?1")
            .map_err(db_error)?;
        if let Some(changed) = changed {
            // Includes directories created by Txn::put. No unchanged BLOB is
            // rebound; the existing outer exclusive lock guards this delta.
            for key in changed {
                if let Some(e) = tree.get(key) {
                    upsert
                        .execute(params![
                            key.as_os_str().as_bytes(),
                            e.mode,
                            e.bytes.as_deref()
                        ])
                        .map_err(db_error)?;
                } else {
                    delete
                        .execute(params![key.as_os_str().as_bytes()])
                        .map_err(db_error)?;
                }
            }
        } else {
            // Restore is deliberately a complete verified replacement. It is
            // rare and must never inherit stale rows from the current store.
            txn.execute("DELETE FROM entries", []).map_err(db_error)?;
            for (key, e) in tree {
                upsert
                    .execute(params![
                        key.as_os_str().as_bytes(),
                        e.mode,
                        e.bytes.as_deref()
                    ])
                    .map_err(db_error)?;
            }
        }
    }
    before_commit()?;
    // Failure is never interpreted as success; caller cannot issue a permit.
    // Commit error can be indeterminate and must be reconciled from durable state.
    txn.commit().map_err(db_error)
}

// Format transitions are deliberately test-only. The canonical root name and
// its lock never move independently. A private sibling contains the staged
// target; after exchange it contains the retired source, never an authority.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CutoverPoint {
    Prepared,
    Exchanged,
    Durable,
}

fn no_sidecars(path: &Path) -> io::Result<()> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        match fs::symlink_metadata(Path::new(&name)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Ok(_) => return Err(invalid("candidate sidecar remains before cutover")),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn checkpoint_for_move(path: &Path) -> io::Result<()> {
    let db = connect(path)?;
    verify_schema(&db)?;
    let (busy, _, _): (i64, i64, i64) = db
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(db_error)?;
    if busy != 0 {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "candidate checkpoint busy",
        ));
    }
    db.close().map_err(|(_, e)| db_error(e))?;
    no_sidecars(path)?;
    File::open(path)?.sync_all()
}

fn verify_locked_tree(
    store: &StateStore,
    lock: &File,
    tree: Tree,
    key: &native_intent::NativeIntentKey,
) -> io::Result<Tree> {
    validate_layout(&tree)?;
    validate(&tree)?;
    let snapshot = Txn {
        store: store.clone(),
        _held: crate::lock_stats::Held::within(),
        _lock: lock.try_clone()?,
        tree: std::sync::Arc::new(tree),
        changed: BTreeSet::new(),
        native_json: std::sync::Mutex::new(BTreeMap::new()),
    };
    key.verify(&snapshot)?;
    // Moving the tree out retains exact bytes; the duplicated file descriptor
    // drops without releasing the original lock held by the caller.
    Ok(std::sync::Arc::unwrap_or_clone(snapshot.tree))
}

impl StateInstance {
    // Only the isolated candidate tests use format selection. The same
    // Core instance admission covers canonical reopen and every store clone.
    fn open_candidate(self, key: &native_intent::NativeIntentKey) -> io::Result<StateStore> {
        let mut store = StateStore::reopen_after_cutover(&self.root.join("metadata"), key)?;
        store._instance = Some(std::sync::Arc::new(self));
        Ok(store)
    }

    // Offline conversion consumes admission and returns only the retired
    // evidence path. No source handle survives the transition.
    fn convert_candidate(
        self,
        key: &native_intent::NativeIntentKey,
        backup: &Path,
        hook: impl FnMut(CutoverPoint) -> io::Result<()>,
    ) -> io::Result<PathBuf> {
        let store = StateStore::reopen_after_cutover(&self.root.join("metadata"), key)?;
        let result = store.convert_sqlite_candidate(key, backup, hook);
        drop(self);
        result
    }
}

impl StateStore {
    // Reopen only the canonical authority. An interrupted conversion may
    // leave private retired/staged artifacts; none is a recovery source.
    // Unlike StateStore::open, missing root must never provision an empty tree.
    fn reopen_after_cutover(root: &Path, key: &native_intent::NativeIntentKey) -> io::Result<Self> {
        let parent = root
            .parent()
            .ok_or_else(|| invalid("candidate parent missing"))?
            .canonicalize()?;
        if fs::symlink_metadata(&parent)?.permissions().mode() & 0o077 != 0 {
            return Err(invalid("candidate parent is not private"));
        }
        let name = root
            .file_name()
            .ok_or_else(|| invalid("candidate name missing"))?;
        let mut lock_name = name.to_os_string();
        lock_name.push(".reach-lock");
        let mut store = Self {
            root: parent.join(name),
            lock: parent.join(lock_name),
            _instance: None,
            head_witness: None,
            known: Default::default(),
            sqlite_candidate: false,
        };
        let lock = store.lock()?;
        let metadata = fs::symlink_metadata(&store.root)?;
        if metadata.is_file() {
            store.sqlite_candidate = true;
        } else if !metadata.is_dir() {
            return Err(invalid("unknown canonical state format"));
        }
        if !store.sqlite_candidate {
            no_sidecars(&store.root)?;
        }
        verify_locked_tree(&store, &lock, store.read_snapshot()?, key)?;
        Ok(store)
    }

    // The caller must already have stopped the Core. The fixture holds the
    // same admission lock for the source read, backup, staging, and exchange.
    // The target is always rebuilt from CURRENT authenticated state; never
    // re-activate an older retired tree or database during rollback.
    fn convert_sqlite_candidate(
        &self,
        key: &native_intent::NativeIntentKey,
        backup: &Path,
        mut hook: impl FnMut(CutoverPoint) -> io::Result<()>,
    ) -> io::Result<PathBuf> {
        let _lock = self.lock()?;
        let parent = self
            .root
            .parent()
            .ok_or_else(|| invalid("candidate root parent missing"))?;
        if fs::symlink_metadata(parent)?.permissions().mode() & 0o077 != 0 {
            return Err(invalid("candidate parent is not private"));
        }
        let source = verify_locked_tree(self, &_lock, self.read_snapshot()?, key)?;
        if self.head_witness.is_some() || crate::head_witness_candidate::has_marker(&source) {
            return Err(invalid("witness candidate format conversion not qualified"));
        }
        // Persist and independently re-read the exact current logical backup.
        self.backup(backup, &source)?;
        let verified = verified_backup(backup)?;
        if verified != source {
            return Err(invalid("candidate backup differs from source"));
        }
        // Never overwrite or reuse an earlier attempt, including one interrupted
        // by process death. Retain the private staging directory as evidence.
        let stage = parent.join(format!(".reach-format-{}", Uuid::new_v4()));
        private_dir(&stage)?;
        let target = stage.join("payload");
        if self.sqlite_candidate {
            private_dir(&target)?;
            write_tree(&target, &verified)?;
            if read_tree(&target)? != verified {
                return Err(invalid("candidate rollback export differs from source"));
            }
            checkpoint_for_move(&self.root)?;
        } else {
            no_sidecars(&self.root)?;
            let candidate = Self::open_sqlite_candidate(&target, true)?;
            publish(&candidate.root, &verified, None, || Ok(()))?;
            if read(&candidate.root)? != verified {
                return Err(invalid("candidate import differs from source"));
            }
            checkpoint_for_move(&candidate.root)?;
        }
        no_sidecars(&self.root)?;
        no_sidecars(&target)?;
        File::open(&stage)?.sync_all()?;
        File::open(parent)?.sync_all()?;
        hook(CutoverPoint::Prepared)?;
        // One atomic name exchange; canonical path is never missing. No
        // fallback to the old source on ambiguous completion or sync failure.
        exchange(&target, &self.root)?;
        hook(CutoverPoint::Exchanged)?;
        File::open(&stage)?.sync_all()?;
        File::open(parent)?.sync_all()?;
        hook(CutoverPoint::Durable)?;
        // Verify the canonical result without re-entering the same lock.
        let current = if self.sqlite_candidate {
            read_tree(&self.root)?
        } else {
            read(&self.root)?
        };
        if verify_locked_tree(self, &_lock, current, key)? != source {
            return Err(invalid("candidate cutover readback differs from source"));
        }
        Ok(stage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        process::{Command, Stdio},
        thread,
        time::Instant,
    };

    struct Lab(PathBuf);
    impl Lab {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!("reach-sqlite-test-{}", Uuid::new_v4()));
            private_dir(&root).unwrap();
            Self(root)
        }
        fn create(&self) -> StateStore {
            StateStore::open_sqlite_candidate(self.0.join("state"), true).unwrap()
        }
        fn reopen(&self) -> StateStore {
            StateStore::open_sqlite_candidate(self.0.join("state"), false).unwrap()
        }
    }
    impl Drop for Lab {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn pair(store: &StateStore, n: &[u8], hook: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        let mut txn = store.begin()?;
        txn.put("lease", "state.json", n.to_vec())?;
        txn.put("native-intents", "ledger.json", n.to_vec())?;
        txn.commit_with(hook)
    }
    fn assert_pair(store: &StateStore, n: &[u8]) {
        let t = store.begin_read().unwrap();
        assert_eq!(t.get("lease", "state.json").unwrap(), Some(n));
        assert_eq!(t.get("native-intents", "ledger.json").unwrap(), Some(n));
    }

    fn fixture_key() -> native_intent::NativeIntentKey {
        native_intent::NativeIntentKey::from_state_key(&[42; 32])
    }

    fn initialized_directory(lab: &Lab) -> StateStore {
        let store = StateStore::open(lab.0.join("state")).unwrap();
        fixture_key().provision_new(&store).unwrap();
        let mut t = store.begin().unwrap();
        t.put("lease", "fixture.json", b"1".to_vec()).unwrap();
        t.put("nested", "path/fixture.bin", vec![0, 255, 128])
            .unwrap();
        t.commit().unwrap();
        store
    }

    #[test]
    fn sqlite_candidate_instance_child() {
        let Some(root) = std::env::var_os("REACH_SQLITE_INSTANCE_ROOT") else {
            return;
        };
        let root = PathBuf::from(root);
        let store = StateInstance::acquire(&root)
            .unwrap()
            .open_candidate(&fixture_key())
            .unwrap();
        let held = store.clone();
        drop(store);
        let txn = held.begin_read().unwrap();
        drop(held);
        File::create(root.join("instance-ready"))
            .unwrap()
            .sync_all()
            .unwrap();
        loop {
            std::hint::black_box(&txn);
            thread::park();
        }
    }

    #[test]
    fn sqlite_candidate_instance_fence_survives_clones_process_death_and_reverse() {
        let lab = Lab::new();
        let root = &lab.0;
        let key = fixture_key();
        let instance = StateInstance::acquire(root).unwrap();
        let store = instance.open_metadata(true).unwrap();
        key.provision_new(&store).unwrap();
        let owner = ("member-a", "site-a");
        let request = Uuid::new_v4();
        let input = serde_json::json!({"name":"before cutover"});
        let expected = key
            .bind_workflow(&store, request, owner, &input, |_| Ok(()))
            .unwrap();
        let original = store.read_snapshot().unwrap();
        let clone = store.clone();
        drop(store);
        assert!(StateInstance::acquire(root).is_err());
        drop(clone);
        let first_backup = root.join("first-backup");
        StateInstance::acquire(root)
            .unwrap()
            .convert_candidate(&key, &first_backup, |_| Ok(()))
            .unwrap();
        let db = StateInstance::acquire(root)
            .unwrap()
            .open_candidate(&key)
            .unwrap();
        assert!(db.sqlite_candidate);
        assert!(db.read_snapshot().unwrap() == original);
        assert!(StateInstance::acquire(root).is_err());
        assert!(StateStore::open_existing(root.join("metadata")).is_err());
        let later = Uuid::new_v4();
        let later_input = serde_json::json!({"name":"after cutover"});
        let later_expected = key
            .bind_workflow(&db, later, owner, &later_input, |_| Ok(()))
            .unwrap();
        let latest = db.read_snapshot().unwrap();
        drop(db);
        let ready = root.join("instance-ready");
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "sqlite_candidate::tests::sqlite_candidate_instance_child",
            ])
            .env("REACH_SQLITE_INSTANCE_ROOT", root)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let begin = Instant::now();
        while !ready.exists() && begin.elapsed() < Duration::from_secs(10) {
            thread::sleep(Duration::from_millis(5));
        }
        let witnessed = ready.exists();
        let denied = StateInstance::acquire(root).is_err();
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
        assert!(witnessed && denied);
        let reverse_backup = root.join("reverse-backup");
        StateInstance::acquire(root)
            .unwrap()
            .convert_candidate(&key, &reverse_backup, |_| Ok(()))
            .unwrap();
        let current = StateInstance::acquire(root)
            .unwrap()
            .open_candidate(&key)
            .unwrap();
        assert!(!current.sqlite_candidate);
        assert!(current.read_snapshot().unwrap() == latest);
        assert!(verified_backup(&reverse_backup).unwrap() == latest);
        assert_eq!(
            key.bind_workflow(&current, request, owner, &input, |_| Ok(()))
                .unwrap(),
            expected
        );
        assert_eq!(
            key.bind_workflow(&current, later, owner, &later_input, |_| Ok(()))
                .unwrap(),
            later_expected
        );
        assert!(current.restore_backup(&first_backup).is_err());
        assert!(StateInstance::acquire(root).is_err());
        drop(current);
        // Missing canonical authority does not activate retired payloads.
        let canonical = root.join("metadata");
        fs::rename(&canonical, root.join("displaced")).unwrap();
        assert!(StateInstance::acquire(root)
            .unwrap()
            .open_candidate(&key)
            .is_err());
        assert!(!canonical.exists());
    }

    #[test]
    fn sqlite_candidate_cutover_and_latest_state_rollback() {
        use native_intent::{Admission, IntentMaterial};
        let lab = Lab::new();
        let directory = initialized_directory(&lab);
        let key = fixture_key();
        let owner = ("member-a", "site-a");
        let first = Uuid::new_v4();
        let before = key
            .bind_workflow(
                &directory,
                first,
                owner,
                &serde_json::json!({"name":"before"}),
                |_| Ok(()),
            )
            .unwrap();
        let original = directory.read_snapshot().unwrap();
        let initial_backup = lab.0.join("initial-backup");
        let wrong_key = native_intent::NativeIntentKey::from_state_key(&[43; 32]);
        assert!(directory
            .convert_sqlite_candidate(&wrong_key, &initial_backup, |_| Ok(()))
            .is_err());
        assert!(!initial_backup.exists());
        let retired = directory
            .convert_sqlite_candidate(&key, &initial_backup, |_| Ok(()))
            .unwrap();
        assert!(read_tree(&retired.join("payload")).unwrap() == original);
        assert!(StateStore::open(&directory.root).is_err());
        assert!(directory.begin().is_err());
        let db = lab.reopen();
        assert!(db.read_snapshot().unwrap() == original);
        assert_eq!(
            key.bind_workflow(
                &db,
                first,
                owner,
                &serde_json::json!({"name":"before"}),
                |_| Ok(())
            )
            .unwrap(),
            before
        );
        let request = Uuid::new_v4();
        let material = IntentMaterial {
            origin: "https://dp.example",
            actor: "synthetic",
            partition: &["tenant-1"],
            resource_kind: "ath-definition",
            resource_id: "fixture-1",
            operation: "ath.definition.schedule",
            revisions: &["build-1"],
            canonical_input: b"fixture",
        };
        let intent = key.derive_from_store(&db, request, &material).unwrap();
        let permit = match key
            .reserve(&db, &intent, owner, "lease-a", |_| Ok(()))
            .unwrap()
        {
            Admission::Reserved(p) => p,
            other => panic!("unexpected admission {other:?}"),
        };
        assert!(key
            .begin_dispatch(&db, permit, "lease-a", |_| Ok(()))
            .unwrap());
        let mut t = db.begin().unwrap();
        t.put("lease", "fixture.json", b"2".to_vec()).unwrap();
        t.commit().unwrap();
        assert!(db.restore_backup(&initial_backup).is_err());
        let latest = db.read_snapshot().unwrap();
        let rollback_backup = lab.0.join("latest-backup");
        let retired_db = db
            .convert_sqlite_candidate(&key, &rollback_backup, |_| Ok(()))
            .unwrap();
        assert!(db.begin().is_err());
        let directory = StateStore::open(&db.root).unwrap();
        assert!(directory.read_snapshot().unwrap() == latest);
        assert!(verified_backup(&rollback_backup).unwrap() == latest);
        assert!(read(&retired_db.join("payload")).unwrap() == latest);
        assert!(directory.restore_backup(&initial_backup).is_err());
        let recovered = key
            .recover(&directory, request, owner, |_| Ok(()))
            .unwrap()
            .unwrap();
        assert!(recovered.dispatched);
        assert_eq!(
            key.reserve(&directory, &intent, owner, "lease-a", |_| Ok(()))
                .unwrap(),
            Admission::Pending
        );
        assert!(key
            .recover(&directory, request, ("member-b", "site-a"), |_| Ok(()))
            .is_err());
        assert!(key
            .recover(&directory, request, owner, |_| Err(invalid("revoked")))
            .is_err());
    }

    #[test]
    fn sqlite_candidate_cutover_crash_child() {
        let Some(root) = std::env::var_os("REACH_SQLITE_CUTOVER_ROOT") else {
            return;
        };
        let root = PathBuf::from(root);
        let instance = StateInstance::acquire(&root).unwrap();
        let phase = std::env::var("REACH_SQLITE_CUTOVER_PHASE").unwrap();
        let stop = match phase.as_str() {
            "prepared" => CutoverPoint::Prepared,
            "exchanged" => CutoverPoint::Exchanged,
            "durable" => CutoverPoint::Durable,
            _ => panic!("unknown fixture phase"),
        };
        let backup = root.join("crash-backup");
        instance
            .convert_candidate(&fixture_key(), &backup, |point| {
                if point == stop {
                    File::create(root.join("ready"))?.sync_all()?;
                    loop {
                        thread::park();
                    }
                }
                Ok(())
            })
            .unwrap();
        panic!("fixture did not stop");
    }

    #[test]
    fn sqlite_candidate_cutover_process_death_both_directions() {
        for reverse in [false, true] {
            for phase in ["prepared", "exchanged", "durable"] {
                let lab = Lab::new();
                let key = fixture_key();
                let root = &lab.0;
                let directory = StateInstance::acquire(root)
                    .unwrap()
                    .open_metadata(true)
                    .unwrap();
                key.provision_new(&directory).unwrap();
                let mut tx = directory.begin().unwrap();
                tx.put("lease", "fixture.json", b"1".to_vec()).unwrap();
                tx.put("nested", "path/fixture.bin", vec![0, 255, 128])
                    .unwrap();
                tx.commit().unwrap();
                let source = if reverse {
                    drop(directory);
                    StateInstance::acquire(root)
                        .unwrap()
                        .convert_candidate(&key, &root.join("initial-backup"), |_| Ok(()))
                        .unwrap();
                    StateInstance::acquire(root)
                        .unwrap()
                        .open_candidate(&key)
                        .unwrap()
                } else {
                    directory
                };
                // A source-side write after any prior cutover must be preserved.
                let request = Uuid::new_v4();
                let owner = ("member-a", "site-a");
                let input = serde_json::json!({"name":"crash-fixture"});
                let expected = key
                    .bind_workflow(&source, request, owner, &input, |_| Ok(()))
                    .unwrap();
                let tree = source.read_snapshot().unwrap();
                drop(source);
                let ready = root.join("ready");
                let mut child = Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "sqlite_candidate::tests::sqlite_candidate_cutover_crash_child",
                    ])
                    .env("REACH_SQLITE_CUTOVER_ROOT", root)
                    .env("REACH_SQLITE_CUTOVER_PHASE", phase)
                    .stdout(Stdio::null())
                    .spawn()
                    .unwrap();
                let start = Instant::now();
                while !ready.exists() && start.elapsed() < Duration::from_secs(10) {
                    thread::sleep(Duration::from_millis(5));
                }
                let witnessed = ready.exists();
                let denied = StateInstance::acquire(root).is_err();
                child.kill().unwrap();
                assert!(!child.wait().unwrap().success());
                assert!(witnessed, "cutover did not reach {phase}");
                assert!(denied, "instance admitted during cutover at {phase}");
                // Canonical name is the authority. No automatic rollback to
                // retained stage or stale backup, even after process death.
                let sqlite = if phase == "prepared" {
                    reverse
                } else {
                    !reverse
                };
                let reopened = StateInstance::acquire(root)
                    .unwrap()
                    .open_candidate(&key)
                    .unwrap();
                assert_eq!(reopened.sqlite_candidate, sqlite);
                let canonical = root.join("metadata");
                if sqlite {
                    assert!(StateStore::open(&canonical).is_err());
                } else {
                    assert!(StateStore::open_sqlite_candidate(&canonical, false).is_err());
                }
                assert!(reopened.read_snapshot().unwrap() == tree);
                assert!(verified_backup(&root.join("crash-backup")).unwrap() == tree);
                assert_eq!(
                    key.bind_workflow(&reopened, request, owner, &input, |_| Ok(()))
                        .unwrap(),
                    expected
                );
            }
        }
    }

    #[test]
    fn sqlite_candidate_recovery_refuses_missing_or_tampered_authority() {
        let lab = Lab::new();
        let key = fixture_key();
        let directory = initialized_directory(&lab);
        let retired = directory
            .convert_sqlite_candidate(&key, &lab.0.join("backup"), |_| Ok(()))
            .unwrap();
        let db = StateStore::reopen_after_cutover(&directory.root, &key).unwrap();
        let mut t = db.begin().unwrap();
        t.put("native-intents", "ledger.json", b"{}".to_vec())
            .unwrap();
        t.commit().unwrap();
        assert!(StateStore::reopen_after_cutover(&db.root, &key).is_err());
        // Only mutate the synthetic fixture: emulate loss of canonical root.
        fs::rename(&db.root, lab.0.join("lost-authority")).unwrap();
        assert!(StateStore::reopen_after_cutover(&db.root, &key).is_err());
        assert!(!db.root.exists());
        assert!(retired.join("payload").is_dir());
    }

    #[test]
    fn sqlite_candidate_contracts_and_legacy_refusal() {
        let lab = Lab::new();
        let s = lab.create();
        pair(&s, b"1", || Ok(())).unwrap();
        assert!(StateStore::open(&s.root).is_err());
        assert!(StateStore::open_sqlite_candidate(&s.root, true).is_err());
        let backup = lab.0.join("backup");
        s.snapshot_backup(&backup).unwrap();
        assert_eq!(
            fs::read(backup.join("data/lease/state.json")).unwrap(),
            b"1"
        );
        assert!(pair(&s, b"2", || Err(io::Error::other("fixture abort"))).is_err());
        assert_pair(&lab.reopen(), b"1");
        let mut t = s.begin().unwrap();
        t.put("nested", "new/path.json", b"3".to_vec()).unwrap();
        t.put("lease", "state.json", b"4".to_vec()).unwrap();
        t.commit().unwrap();
        let t = lab.reopen().begin_read().unwrap();
        assert_eq!(
            t.get("nested", "new/path.json").unwrap(),
            Some(b"3".as_slice())
        );
        drop(t);
        s.restore_backup(&backup).unwrap();
        assert_pair(&lab.reopen(), b"1");
        assert!(s
            .begin()
            .unwrap()
            .get("nested", "new/path.json")
            .unwrap()
            .is_none());
        pair(&s, b"2", || Ok(())).unwrap();
        assert!(s.restore_backup(&backup).is_err()); // native anti-rewind
        assert_pair(&lab.reopen(), b"2");
        let mut t = s.begin().unwrap();
        t.put("lease", "state.json", b"{".to_vec()).unwrap();
        assert!(t.commit().is_err());
        assert_pair(&lab.reopen(), b"2");
        let mut t = s.begin().unwrap();
        t.put("lease", "drop.json", b"0".to_vec()).unwrap();
        t.commit().unwrap();
        let mut t = s.begin().unwrap();
        t.delete("lease", "drop.json").unwrap();
        t.commit().unwrap();
        assert!(lab
            .reopen()
            .begin()
            .unwrap()
            .get("lease", "drop.json")
            .unwrap()
            .is_none());
    }

    #[test]
    fn sqlite_candidate_delta_preserves_unchanged_bytes_and_modes() {
        let lab = Lab::new();
        let store = lab.create();
        let mut t = store.begin().unwrap();
        let payload = vec![0xa5; 64 * 1024];
        for i in 0..128 {
            t.put("retained", &format!("bucket-{i:02x}.bin"), payload.clone())
                .unwrap();
        }
        t.put("lease", "state.json", b"1".to_vec()).unwrap();
        t.put("native-intents", "ledger.json", b"1".to_vec())
            .unwrap();
        t.commit().unwrap();
        let before = store.read_snapshot().unwrap();

        // A passive connection prevents last-close checkpoint from removing
        // the WAL before measurement. No external writer or read transaction.
        let keeper = connect(&store.root).unwrap();
        keeper
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
            .unwrap();
        pair(&store, b"2", || Ok(())).unwrap();
        let mut wal = store.root.as_os_str().to_os_string();
        wal.push("-wal");
        let wal_bytes = fs::metadata(Path::new(&wal)).unwrap().len();
        assert!(
            wal_bytes > 0 && wal_bytes < 128 * 1024,
            "unexpected delta WAL size: {wal_bytes}"
        );
        let after = store.read_snapshot().unwrap();
        let changed = before
            .iter()
            .filter(|(k, v)| after.get(*k) != Some(*v))
            .map(|(k, _)| k.as_path())
            .collect::<Vec<_>>();
        assert_eq!(
            changed,
            vec![
                Path::new("lease/state.json"),
                Path::new("native-intents/ledger.json")
            ]
        );
        assert_eq!(after.len(), before.len());
        drop(keeper);
        let backup = lab.0.join("verified");
        store.snapshot_backup(&backup).unwrap();
        assert!(verified_backup(&backup).unwrap() == after);
        assert!(store.migrate(1).is_err());
        eprintln!(
            "SQLITE_CANDIDATE_DELTA logical_bytes={} wal_bytes={wal_bytes}",
            128 * payload.len()
        );
    }

    #[test]
    fn sqlite_candidate_sqlite_full_does_not_publish_partial_state() {
        let lab = Lab::new();
        let store = lab.create();
        pair(&store, b"1", || Ok(())).unwrap();
        let original = store.read_snapshot().unwrap();
        let mut t = store.begin().unwrap();
        t.put("lease", "state.json", b"2".to_vec()).unwrap();
        t.put("native-intents", "ledger.json", b"2".to_vec())
            .unwrap();
        t.put("zz", "large.bin", vec![0x5a; 4 * 1024 * 1024])
            .unwrap();
        validate_contents(&t.tree, Some(&t.changed), None).unwrap();
        let mut reached_commit = false;
        let result = publish_configured(
            &store.root,
            &t.tree,
            Some(&t.changed),
            |db| {
                let pages: i64 = db
                    .query_row("PRAGMA page_count", [], |r| r.get(0))
                    .map_err(db_error)?;
                db.pragma_update(None, "max_page_count", pages)
                    .map_err(db_error)
            },
            || {
                reached_commit = true;
                Ok(())
            },
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::StorageFull);
        assert!(!reached_commit);
        drop(t);
        assert!(lab.reopen().read_snapshot().unwrap() == original);
        pair(&store, b"3", || Ok(())).unwrap();
        assert_pair(&lab.reopen(), b"3");
    }

    #[test]
    fn sqlite_candidate_checkpoint_recycles_and_truncates_wal() {
        let lab = Lab::new();
        let store = lab.create();
        let mut t = store.begin().unwrap();
        t.put("fixture", "blob.bin", vec![0; 512 * 1024]).unwrap();
        t.commit().unwrap();
        let keeper = connect(&store.root).unwrap();
        keeper
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
            .unwrap();
        let mut wal = store.root.as_os_str().to_os_string();
        wal.push("-wal");
        let mut max_bytes = 0;
        for i in 1..=24u8 {
            let mut t = store.begin().unwrap();
            t.put("fixture", "blob.bin", vec![i; 512 * 1024]).unwrap();
            t.commit().unwrap();
            max_bytes = max_bytes.max(fs::metadata(Path::new(&wal)).unwrap().len());
        }
        // 12MiB of updates with no long-lived read transaction, a 1000-page
        // autocheckpoint and default page size. This is a workload bound,
        // not a universal cap on WAL size.
        assert!(
            max_bytes < 8 * 1024 * 1024,
            "unexpected WAL growth {max_bytes}"
        );
        drop(keeper);
        checkpoint_for_move(&store.root).unwrap();
        no_sidecars(&store.root).unwrap();
        assert_eq!(
            lab.reopen()
                .begin()
                .unwrap()
                .get("fixture", "blob.bin")
                .unwrap(),
            Some(vec![24; 512 * 1024].as_slice())
        );
        eprintln!("SQLITE_CHECKPOINT max_wal_bytes={max_bytes}");
    }

    #[test]
    fn sqlite_candidate_rejects_unknown_format_and_corrupt_tree() {
        let lab = Lab::new();
        let s = lab.create();
        let db = connect(&s.root).unwrap();
        db.pragma_update(None, "user_version", 99).unwrap();
        drop(db);
        assert!(s.begin().is_err());
        assert!(StateStore::open_sqlite_candidate(&s.root, false).is_err());
        let db = connect(&s.root).unwrap();
        db.pragma_update(None, "user_version", VERSION).unwrap();
        db.execute(
            "INSERT INTO entries VALUES (?1,384,?2)",
            params![b"missing/child.json".as_slice(), b"1".as_slice()],
        )
        .unwrap();
        drop(db);
        assert!(s.begin().is_err());
    }

    #[test]
    fn sqlite_candidate_crash_child() {
        let Some(root) = std::env::var_os("REACH_SQLITE_TEST_ROOT") else {
            return;
        };
        let mode = std::env::var("REACH_SQLITE_TEST_PHASE").unwrap();
        let s = StateStore::open_sqlite_candidate(PathBuf::from(root), false).unwrap();
        let park = || -> io::Result<()> {
            File::create(s.root.with_extension("ready"))?.sync_all()?;
            loop {
                thread::park();
            }
        };
        if mode == "pre" {
            pair(&s, b"2", park).unwrap();
        } else {
            pair(&s, b"3", || Ok(())).unwrap();
            park().unwrap();
        }
    }

    #[test]
    fn sqlite_candidate_pre_and_post_commit_process_death() {
        let lab = Lab::new();
        let s = lab.create();
        pair(&s, b"1", || Ok(())).unwrap();
        for (phase, expected) in [("pre", b"1".as_slice()), ("post", b"3".as_slice())] {
            let ready = s.root.with_extension("ready");
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "sqlite_candidate::tests::sqlite_candidate_crash_child",
                ])
                .env("REACH_SQLITE_TEST_ROOT", &s.root)
                .env("REACH_SQLITE_TEST_PHASE", phase)
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let start = Instant::now();
            while !ready.exists() && start.elapsed() < Duration::from_secs(10) {
                thread::sleep(Duration::from_millis(5));
            }
            let witnessed = ready.exists();
            child.kill().unwrap();
            assert!(!child.wait().unwrap().success());
            assert!(witnessed, "child did not reach injected point");
            fs::remove_file(&ready).unwrap();
            assert_pair(&lab.reopen(), expected);
        }
    }
}
