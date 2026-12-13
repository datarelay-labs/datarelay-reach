//! Byte-preserving transactional storage for a dedicated Linux state directory.
//! All writers must use this store. The directory and its staging sibling must
//! be on a filesystem supporting atomic directory exchange.
pub mod legacy;

use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::CString,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Write},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Component, Path, PathBuf},
};
use uuid::Uuid;

const MANIFEST: &str = ".reach-backup.json";
type Tree = BTreeMap<PathBuf, Entry>;

#[derive(Clone, PartialEq, Eq)]
struct Entry {
    mode: u32,
    bytes: Option<Vec<u8>>,
}

#[derive(Clone)]
pub struct StateStore {
    root: PathBuf,
    lock: PathBuf,
}

pub struct Txn {
    store: StateStore,
    _lock: File,
    tree: Tree,
    dirty: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct MigrationReport {
    pub from_format: u32,
    pub to_format: u32,
    pub files_changed: usize,
    pub backup: PathBuf,
}

pub(crate) fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn private_dir(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)
}

fn read_tree(root: &Path) -> io::Result<Tree> {
    fn visit(root: &Path, relative: &Path, tree: &mut Tree) -> io::Result<()> {
        let path = root.join(relative);
        let metadata = fs::symlink_metadata(&path)?;
        let mode = metadata.permissions().mode() & 0o777;
        let bytes = if metadata.is_dir() {
            None
        } else if metadata.is_file() {
            Some(fs::read(&path)?)
        } else {
            return Err(invalid("state contains a non-regular entry"));
        };
        tree.insert(relative.to_owned(), Entry { mode, bytes });
        if metadata.is_dir() {
            for child in fs::read_dir(path)? {
                visit(root, &relative.join(child?.file_name()), tree)?;
            }
        }
        Ok(())
    }
    let mut tree = Tree::new();
    visit(root, Path::new(""), &mut tree)?;
    if tree
        .get(Path::new(""))
        .is_none_or(|entry| entry.bytes.is_some())
    {
        return Err(invalid("state root must be a directory"));
    }
    Ok(tree)
}

fn write_file(path: &Path, mode: u32, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(mode))?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn write_tree(root: &Path, tree: &Tree) -> io::Result<()> {
    for (path, entry) in tree {
        let target = root.join(path);
        if let Some(bytes) = &entry.bytes {
            write_file(&target, entry.mode, bytes)?;
        } else if !path.as_os_str().is_empty() {
            private_dir(&target)?;
        }
    }
    for (path, entry) in tree.iter().rev().filter(|(_, entry)| entry.bytes.is_none()) {
        let dir = File::open(root.join(path))?;
        dir.set_permissions(fs::Permissions::from_mode(entry.mode))?;
        dir.sync_all()?;
    }
    Ok(())
}

fn exchange(left: &Path, right: &Path) -> io::Result<()> {
    let left = CString::new(left.as_os_str().as_bytes())?;
    let right = CString::new(right.as_os_str().as_bytes())?;
    // SAFETY: Both path arguments are live, NUL-terminated strings.
    if unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            left.as_ptr(),
            libc::AT_FDCWD,
            right.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    } == 0
    {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

struct Stage(PathBuf);
impl Drop for Stage {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn manifest(tree: &Tree) -> io::Result<serde_json::Value> {
    let mut entries = serde_json::Map::new();
    for (path, entry) in tree {
        let key = path
            .to_str()
            .ok_or_else(|| invalid("non-UTF-8 state path"))?;
        let hash = entry
            .bytes
            .as_ref()
            .map(|bytes| format!("{:x}", Sha256::digest(bytes)));
        entries.insert(key.to_owned(), serde_json::json!([entry.mode, hash]));
    }
    Ok(entries.into())
}

fn verified_backup(path: &Path) -> io::Result<Tree> {
    let entries = fs::read_dir(path)?.collect::<io::Result<Vec<_>>>()?;
    if entries.len() != 2 || !fs::symlink_metadata(path.join(MANIFEST))?.is_file() {
        return Err(invalid("invalid backup layout"));
    }
    let proof = fs::read(path.join(MANIFEST))?;
    let expected: serde_json::Value = serde_json::from_slice(&proof)?;
    let restored = read_tree(&path.join("data"))?;
    if manifest(&restored)? != expected {
        return Err(invalid("backup manifest mismatch"));
    }
    Ok(restored)
}

impl StateStore {
    pub fn open(root: impl AsRef<Path>) -> io::Result<Self> {
        let root = root.as_ref();
        let name = root
            .file_name()
            .ok_or_else(|| invalid("state root needs a name"))?;
        let parent = root
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()?;
        let mut lock_name = name.to_os_string();
        lock_name.push(".reach-lock");
        let store = Self {
            root: parent.join(name),
            lock: parent.join(lock_name),
        };
        let _lock = store.lock()?;
        match private_dir(&store.root) {
            Ok(()) => File::open(parent)?.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error),
        }
        if !fs::symlink_metadata(&store.root)?.is_dir() {
            return Err(invalid("state root must be a directory"));
        }
        Ok(store)
    }

    fn lock(&self) -> io::Result<File> {
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&self.lock)?;
        loop {
            // SAFETY: The descriptor is open and owned by this File until the lock is dropped.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
                return Ok(file);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }

    pub fn begin(&self) -> io::Result<Txn> {
        let lock = self.lock()?;
        let tree = read_tree(&self.root)?;
        validate(&tree)?;
        Ok(Txn {
            store: self.clone(),
            _lock: lock,
            tree,
            dirty: false,
        })
    }

    fn publish(
        &self,
        tree: &Tree,
        before_rename: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        validate(tree)?;
        let parent = self.root.parent().expect("open resolves a parent");
        let dir = File::open(parent)?;
        let stage = Stage(parent.join(format!(".reach-stage-{}", Uuid::new_v4())));
        private_dir(&stage.0)?;
        write_tree(&stage.0, tree)?;
        dir.sync_all()?;
        before_rename()?;
        exchange(&stage.0, &self.root)?;
        if let Err(error) = dir.sync_all() {
            if exchange(&stage.0, &self.root)
                .and_then(|()| dir.sync_all())
                .is_err()
            {
                // The filesystem cannot confirm rollback. Preserve the staged tree for recovery.
                std::mem::forget(stage);
                return Err(io::Error::other(
                    "state commit outcome unknown after directory sync and rollback failure",
                ));
            }
            return Err(error);
        }
        Ok(())
    }

    fn backup(&self, target: &Path, tree: &Tree) -> io::Result<()> {
        let name = target
            .file_name()
            .ok_or_else(|| invalid("backup needs a name"))?;
        let parent = target
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()?;
        if parent.starts_with(&self.root) {
            return Err(invalid("backup must be outside the state root"));
        }
        let target = parent.join(name);
        if target.exists() {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        let stage = Stage(parent.join(format!(".reach-backup-{}", Uuid::new_v4())));
        private_dir(&stage.0)?;
        private_dir(&stage.0.join("data"))?;
        write_tree(&stage.0.join("data"), tree)?;
        write_file(
            &stage.0.join(MANIFEST),
            0o600,
            &serde_json::to_vec(&manifest(tree)?)?,
        )?;
        File::open(&stage.0)?.sync_all()?;
        let old = CString::new(stage.0.as_os_str().as_bytes())?;
        let new = CString::new(target.as_os_str().as_bytes())?;
        // SAFETY: Both paths are live, terminated C strings. NOREPLACE prevents clobbering a backup.
        if unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                old.as_ptr(),
                libc::AT_FDCWD,
                new.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        File::open(parent)?.sync_all()?;
        verified_backup(&target)?;
        Ok(())
    }

    pub fn snapshot_backup(&self, dir: impl AsRef<Path>) -> io::Result<()> {
        let txn = self.begin()?;
        self.backup(dir.as_ref(), &txn.tree)
    }

    pub fn restore_backup(&self, dir: impl AsRef<Path>) -> io::Result<()> {
        let _lock = self.lock()?;
        if !fs::symlink_metadata(dir.as_ref())?.is_dir() {
            return Err(invalid("backup root must be a directory"));
        }
        let backup = dir.as_ref().canonicalize()?;
        if backup.starts_with(&self.root) {
            return Err(invalid("backup must be outside the state root"));
        }
        self.publish(&verified_backup(&backup)?, || Ok(()))
    }

    /// Version 1 is the shipped format. Adoption verifies a backup and retains
    /// the existing representation byte for byte. Unknown versions fail closed.
    pub fn migrate(&self, from_format: u32) -> io::Result<MigrationReport> {
        if from_format != 1 {
            return Err(invalid("unsupported state format version"));
        }
        let backup = self
            .root
            .with_extension(format!("reach-backup-{}", Uuid::new_v4()));
        self.snapshot_backup(&backup)?;
        Ok(MigrationReport {
            from_format,
            to_format: 1,
            files_changed: 0,
            backup,
        })
    }
}

fn relative(namespace: &str, key: &str) -> io::Result<PathBuf> {
    if key.is_empty()
        || namespace
            .split('/')
            .chain(key.split('/'))
            .any(|part| part == "." || part == ".." || part.contains('\0'))
        || (!namespace.is_empty() && namespace.split('/').any(str::is_empty))
        || key.split('/').any(str::is_empty)
    {
        return Err(invalid("invalid state path"));
    }
    let path = Path::new(namespace).join(key);
    if !path
        .components()
        .all(|component| matches!(component, Component::Normal(_)))
    {
        return Err(invalid("invalid state path"));
    }
    Ok(path)
}

impl Txn {
    pub fn get(&self, namespace: &str, key: &str) -> io::Result<Option<&[u8]>> {
        match self.tree.get(&relative(namespace, key)?) {
            Some(Entry {
                bytes: Some(bytes), ..
            }) => Ok(Some(bytes)),
            Some(_) => Err(invalid("state key is a directory")),
            None => Ok(None),
        }
    }

    pub fn put(&mut self, namespace: &str, key: &str, bytes: Vec<u8>) -> io::Result<()> {
        let path = relative(namespace, key)?;
        if self
            .tree
            .get(&path)
            .is_some_and(|entry| entry.bytes.is_none())
            || path.ancestors().skip(1).any(|parent| {
                self.tree
                    .get(parent)
                    .is_some_and(|entry| entry.bytes.is_some())
            })
        {
            return Err(invalid("state file conflicts with directory"));
        }
        for parent in path.ancestors().skip(1) {
            self.tree.entry(parent.to_owned()).or_insert(Entry {
                mode: 0o700,
                bytes: None,
            });
        }
        self.tree.insert(
            path,
            Entry {
                mode: 0o600,
                bytes: Some(bytes),
            },
        );
        self.dirty = true;
        Ok(())
    }

    pub fn delete(&mut self, namespace: &str, key: &str) -> io::Result<()> {
        let path = relative(namespace, key)?;
        if self
            .tree
            .get(&path)
            .is_some_and(|entry| entry.bytes.is_none())
        {
            return Err(invalid("state key is a directory"));
        }
        self.dirty |= self.tree.remove(&path).is_some();
        Ok(())
    }

    pub fn commit(self) -> io::Result<()> {
        self.commit_with(|| Ok(()))
    }

    fn commit_with(self, before_rename: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        if self.dirty {
            self.store.publish(&self.tree, before_rename)?;
        }
        Ok(())
    }
}

fn validate(tree: &Tree) -> io::Result<()> {
    for (path, entry) in tree {
        if let Some(bytes) = &entry.bytes {
            legacy::validate_file(path, bytes)?;
            if legacy::private_file(path)
                && (entry.mode != 0o600
                    || path
                        .parent()
                        .and_then(|parent| tree.get(parent))
                        .is_some_and(|parent| parent.mode & 0o077 != 0))
            {
                return Err(invalid("legacy state file is not private"));
            }
            if path
                .file_name()
                .is_some_and(|name| name == "oauth-grants.enc")
            {
                if let Some(key_entry) = tree.get(&path.with_file_name("oauth-grants.key")) {
                    let key = key_entry
                        .bytes
                        .as_deref()
                        .and_then(|key| key.try_into().ok())
                        .ok_or_else(|| invalid("invalid OAuth grant key"))?;
                    legacy::open_envelope(key, legacy::OAUTH_AAD, bytes)?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        process::{Command, Stdio},
        sync::Barrier,
        thread,
        time::{Duration, Instant},
    };

    struct Directory(PathBuf);

    impl Directory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("reach-state-test-{}", Uuid::new_v4()));
            private_dir(&path).unwrap();
            Self(path)
        }

        fn store(&self) -> StateStore {
            StateStore::open(self.0.join("state")).unwrap()
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn put(store: &StateStore, value: &[u8]) {
        let mut txn = store.begin().unwrap();
        txn.put("", "one.json", value.to_vec()).unwrap();
        txn.put("", "two.json", value.to_vec()).unwrap();
        txn.commit().unwrap();
    }

    #[test]
    fn backup_verifies_and_rolls_back_and_rejects_tampering() {
        let dir = Directory::new();
        let store = dir.store();
        put(&store, b"1");
        let backup = dir.0.join("backup");
        store.snapshot_backup(&backup).unwrap();
        let report = store.migrate(1).unwrap();
        assert_eq!(report.files_changed, 0);
        assert_eq!(report.to_format, 1);
        assert!(store.migrate(0).is_err());
        let mut txn = store.begin().unwrap();
        txn.delete("", "one.json").unwrap();
        txn.put("", "three.json", b"3".to_vec()).unwrap();
        txn.commit().unwrap();
        store.restore_backup(&backup).unwrap();
        assert_eq!(fs::read(store.root.join("one.json")).unwrap(), b"1");
        assert!(!store.root.join("three.json").exists());
        fs::write(backup.join("data/one.json"), b"2").unwrap();
        assert!(store.restore_backup(&backup).is_err());
        assert_eq!(fs::read(store.root.join("one.json")).unwrap(), b"1");
        fs::write(store.root.join("one.json"), b"{").unwrap();
        assert!(store.begin().is_err());
        let reopened = StateStore::open(&store.root).unwrap();
        assert!(reopened.begin().is_err());
        assert_eq!(fs::read(store.root.join("one.json")).unwrap(), b"{");
        reopened.restore_backup(report.backup).unwrap();
        assert_eq!(fs::read(store.root.join("one.json")).unwrap(), b"1");
    }

    #[test]
    fn failed_commit_preserves_both_files() {
        let dir = Directory::new();
        let store = dir.store();
        put(&store, b"1");
        let mut txn = store.begin().unwrap();
        txn.put("", "one.json", b"2".to_vec()).unwrap();
        txn.delete("", "two.json").unwrap();
        assert!(txn
            .commit_with(|| Err(io::Error::other("injected before rename")))
            .is_err());
        assert_eq!(fs::read(store.root.join("one.json")).unwrap(), b"1");
        assert_eq!(fs::read(store.root.join("two.json")).unwrap(), b"1");
    }

    #[test]
    fn crash_child() {
        let Some(root) = std::env::var_os("REACH_TEST_CRASH_ROOT") else {
            return;
        };
        let store = StateStore::open(PathBuf::from(root)).unwrap();
        let mut txn = store.begin().unwrap();
        txn.put("", "one.json", b"9".to_vec()).unwrap();
        txn.delete("", "two.json").unwrap();
        txn.commit_with(|| {
            File::create(store.root.with_extension("ready"))?.sync_all()?;
            loop {
                thread::park();
            }
        })
        .unwrap();
    }

    #[test]
    fn killed_between_synced_write_and_rename() {
        let dir = Directory::new();
        let store = dir.store();
        put(&store, b"1");
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tests::crash_child"])
            .env("REACH_TEST_CRASH_ROOT", &store.root)
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while !store.root.with_extension("ready").exists()
            && start.elapsed() < Duration::from_secs(5)
        {
            thread::sleep(Duration::from_millis(5));
        }
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
        assert!(
            store.root.with_extension("ready").exists(),
            "child never reached injected fault point"
        );
        let txn = dir.store().begin().unwrap();
        assert_eq!(txn.get("", "one.json").unwrap(), Some(b"1".as_slice()));
        assert_eq!(txn.get("", "two.json").unwrap(), Some(b"1".as_slice()));
    }

    #[test]
    fn concurrent_transactions_on_independently_opened_stores() {
        let dir = Directory::new();
        let store = dir.store();
        put(&store, b"0");
        let barrier = Barrier::new(4);
        thread::scope(|scope| {
            for _ in 0..4 {
                let store = dir.store();
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    for _ in 0..12 {
                        let mut txn = store.begin().unwrap();
                        let previous: u32 =
                            serde_json::from_slice(txn.get("", "one.json").unwrap().unwrap())
                                .unwrap();
                        assert_eq!(
                            txn.get("", "one.json").unwrap(),
                            txn.get("", "two.json").unwrap()
                        );
                        let next = (previous + 1).to_string().into_bytes();
                        txn.put("", "one.json", next.clone()).unwrap();
                        txn.put("", "two.json", next).unwrap();
                        txn.commit().unwrap();
                    }
                });
            }
        });
        assert_eq!(fs::read(store.root.join("one.json")).unwrap(), b"48");
    }

    #[test]
    fn round_trips_node_files_and_authenticates_envelopes() {
        const MEMBER_HASH: &str =
            "49268fb2628ef218a24534c9ce02cf9c893e0a01cfccf997190205c370e8a264";
        const OAUTH: &[u8] = include_bytes!("../../../contract/state/oauth/oauth-grants.enc");
        const SITE: &[u8] = include_bytes!("../../../contract/state/registered-sites/49268fb2628ef218a24534c9ce02cf9c893e0a01cfccf997190205c370e8a264.json");
        const SIGN_IN: &[u8] = include_bytes!("../../../contract/state/session-state/49268fb2628ef218a24534c9ce02cf9c893e0a01cfccf997190205c370e8a264/synthetic-site.enc");
        const MEMBERS: &[u8] = include_bytes!("../../../contract/state/members.json");
        let dir = Directory::new();
        let store = dir.store();
        let registry_key = format!("{MEMBER_HASH}.json");
        let sign_in_key = format!("{MEMBER_HASH}/synthetic-site.enc");
        let files = [
            ("oauth", "oauth-grants.enc", OAUTH),
            ("registered-sites", registry_key.as_str(), SITE),
            ("session-state", sign_in_key.as_str(), SIGN_IN),
            ("", "members.json", MEMBERS),
        ];
        let mut txn = store.begin().unwrap();
        for (namespace, key, bytes) in files {
            txn.put(namespace, key, bytes.to_vec()).unwrap();
        }
        txn.commit().unwrap();
        let txn = store.begin().unwrap();
        for (namespace, key, bytes) in files {
            assert_eq!(txn.get(namespace, key).unwrap(), Some(bytes));
        }
        assert_eq!(legacy::member_hash("synthetic-member"), MEMBER_HASH);
        let saved_aad = legacy::saved_sign_in_aad(
            "synthetic-member",
            "synthetic-site",
            "https://synthetic.invalid",
        )
        .unwrap();
        let key = [42; 32];
        for (aad, ciphertext) in [(legacy::OAUTH_AAD, OAUTH), (&saved_aad, SIGN_IN)] {
            let opened = legacy::open_envelope(&key, aad, ciphertext).unwrap();
            assert_eq!(opened["savedAt"], 1700000000000u64);
            legacy::assert_node_ciphertext(&key, aad, ciphertext);
            let sealed = legacy::seal_envelope(&key, aad, &opened).unwrap();
            assert_eq!(legacy::open_envelope(&key, aad, &sealed).unwrap(), opened);
            assert!(legacy::open_envelope(&[43; 32], aad, ciphertext).is_err());
            assert!(legacy::open_envelope(&key, b"other owner", ciphertext).is_err());
            let mut corrupt = ciphertext.to_vec();
            let tag_byte = corrupt.last_mut().unwrap();
            *tag_byte ^= 1;
            assert!(legacy::open_envelope(&key, aad, &corrupt).is_err());
        }
    }
}
