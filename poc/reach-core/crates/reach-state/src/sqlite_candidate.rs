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
    validate_layout(tree)?;
    let mut db = connect(path)?;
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
