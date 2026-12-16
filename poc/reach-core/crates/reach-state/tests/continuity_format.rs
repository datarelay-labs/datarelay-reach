//! The library here is built without cfg(test). Unsupported continuity
//! metadata must not be readable, mutable or restored by the legacy path.
use reach_state::StateStore;
use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};
use uuid::Uuid;

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
#[test]
fn production_library_refuses_unsupported_continuity_state_and_restore() {
    let root = std::env::temp_dir().join(format!("reach-continuity-format-{}", Uuid::new_v4()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let fixture = Fixture(root);
    let store = StateStore::open(fixture.0.join("metadata")).unwrap();
    let mut txn = store.begin().unwrap();
    txn.put("lease", "fixture.json", b"1".to_vec()).unwrap();
    txn.commit().unwrap();
    let backup = fixture.0.join("backup");
    store.snapshot_backup(&backup).unwrap();
    let mut txn = store.begin().unwrap();
    txn.put("continuity-candidate", "head.json", b"{}".to_vec())
        .unwrap();
    assert!(txn.commit().is_err());
    let marker = fixture.0.join("metadata/continuity-candidate");
    fs::DirBuilder::new().mode(0o700).create(&marker).unwrap();
    assert!(store.begin_read().is_err());
    assert!(store.begin().is_err());
    assert!(store.snapshot_backup(fixture.0.join("forbidden")).is_err());
    assert!(store.restore_backup(&backup).is_err());
    assert!(marker.is_dir());
    assert_eq!(
        fs::read(fixture.0.join("metadata/lease/fixture.json")).unwrap(),
        b"1"
    );
}
