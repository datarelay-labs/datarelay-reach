//! Live limits shared by working stores, the evidence vault and backup transfers.
use reach_artifact::{Limits, MAX_EVIDENCE_BYTES, MAX_EVIDENCE_ITEMS};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, os::unix::fs::MetadataExt, path::Path, sync::Arc};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileLimits {
    pub file_bytes: u64,
    pub browser_bytes: u64,
    pub browser_files: u64,
    pub member_bytes: u64,
    pub working_bytes: u64,
    pub kept_files: usize,
    pub kept_bytes: u64,
    pub kept_hours: u64,
    pub vault_bytes: u64,
    pub backups: usize,
}

impl Default for FileLimits {
    fn default() -> Self {
        let l = Limits::default();
        Self {
            file_bytes: l.file,
            browser_bytes: l.binding,
            browser_files: l.items,
            member_bytes: l.member,
            working_bytes: l.global,
            kept_files: MAX_EVIDENCE_ITEMS,
            kept_bytes: MAX_EVIDENCE_BYTES,
            kept_hours: l.pinned_lifetime as u64 / 3600000,
            vault_bytes: crate::evidence::VAULT_BYTES,
            backups: crate::platform::BACKUPS,
        }
    }
}

pub(crate) struct Disk {
    pub free: u64,
    pub total: u64,
}
pub(crate) struct Held {
    pub working: u64,
    pub kept: u64,
}
#[derive(Debug, PartialEq, Eq, Serialize)]
pub(crate) enum Risk {
    DiskSpace,
}

impl Disk {
    fn reserve(&self) -> u64 {
        2_000_000_000.max(self.total.div_ceil(20))
    }
    pub fn fits(&self, bytes: u64) -> bool {
        self.free
            .checked_sub(self.reserve())
            .is_some_and(|room| bytes <= room)
    }
}

static WRITING: reach_sync::Mutex<BTreeMap<u64, u64>> = reach_sync::Mutex::new(BTreeMap::new());

pub(crate) struct Reservation {
    device: u64,
    bytes: u64,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.bytes == 0 {
            return;
        }
        let mut writing = WRITING.lock().unwrap();
        let held = writing.get_mut(&self.device).unwrap();
        *held -= self.bytes;
        if *held == 0 {
            writing.remove(&self.device);
        }
    }
}

fn claim(device: u64, bytes: u64, space: impl FnOnce() -> Option<Disk>) -> Option<Reservation> {
    let mut writing = WRITING.lock().unwrap();
    let total = writing
        .get(&device)
        .copied()
        .unwrap_or_default()
        .checked_add(bytes)?;
    if !space()?.fits(total) {
        return None;
    }
    if bytes > 0 {
        writing.insert(device, total);
    }
    Some(Reservation { device, bytes })
}

pub(crate) fn reserve(path: &Path, bytes: u64) -> Option<Reservation> {
    let device = path.metadata().ok()?.dev();
    claim(device, bytes, || {
        crate::platform::free(path).map(|(free, total)| Disk { free, total })
    })
}

#[test]
fn concurrent_writes_share_the_disk_reserve_until_their_guards_drop() {
    let space = || {
        Some(Disk {
            free: 2_000_000_010,
            total: 4_000_000_000,
        })
    };
    let first = claim(u64::MAX, 6, space).unwrap();
    assert!(claim(u64::MAX, 5, space).is_none());
    let second = claim(u64::MAX, 4, space).unwrap();
    assert!(claim(u64::MAX - 1, 10, space).is_some());
    drop(first);
    assert!(claim(u64::MAX, 7, space).is_none());
    drop(second);
    assert!(claim(u64::MAX, 10, space).is_some());
}

impl FileLimits {
    /// Whether these limits make sense together. The range of each one is looked at before.
    pub fn agree(&self) -> Result<(), String> {
        if self.browser_bytes < self.file_bytes || self.member_bytes < self.browser_bytes {
            return Err("The largest file has to fit in what one browser may hold, and that in the working files of one person.".into());
        }
        if self.member_bytes > self.working_bytes / 2 || self.kept_bytes > self.vault_bytes / 2 {
            return Err("One person may have at most half of what everybody has together, for working files and for kept files.".into());
        }
        Ok(())
    }

    /// What has to be free for `check` to accept them: what always stays free, and what the files may still take.
    pub fn room(&self, disk: &Disk, held: &Held) -> (u64, u64) {
        let files = self.working_bytes.saturating_add(self.vault_bytes);
        (
            disk.reserve(),
            files.saturating_sub(held.working.saturating_add(held.kept)),
        )
    }

    /// Whether the disk has room for them.
    pub fn check(&self, disk: Disk, held: Held) -> Result<Vec<Risk>, String> {
        self.agree()?;
        let available = (u128::from(disk.free) + u128::from(held.working) + u128::from(held.kept))
            .min(disk.total.into())
            .saturating_sub(disk.reserve().into());
        let wanted = u128::from(self.working_bytes) + u128::from(self.vault_bytes);
        if wanted > available {
            return Err(format!(
                "There is not enough disk space: {} GiB for working and kept files together, and {} GiB can be used (a reserve stays free for Reach itself).",
                wanted.div_ceil(1 << 30),
                available >> 30
            ));
        }
        Ok(if wanted * 10 > available * 7 {
            vec![Risk::DiskSpace]
        } else {
            vec![]
        })
    }
}

#[derive(Default)]
pub(crate) struct Files(reach_sync::Mutex<FileLimits>);
impl Files {
    pub fn worker(&self) -> serde_json::Value {
        let l = reach_artifact::store::FilePolicy::limits(self);
        serde_json::json!({"file":l.file,"binding":l.binding,"global":l.global,"items":l.items,"relay":l.relay})
    }

    pub fn get(&self) -> FileLimits {
        *self.0.lock().unwrap()
    }
    pub fn apply(&self, limits: FileLimits) {
        *self.0.lock().unwrap() = limits;
    }
}
impl reach_artifact::store::FilePolicy for Files {
    fn limits(&self) -> Limits {
        let f = self.get();
        Limits {
            file: f.file_bytes,
            binding: f.browser_bytes,
            items: f.browser_files,
            member: f.member_bytes,
            global: f.working_bytes,
            pinned_lifetime: (f.kept_hours * 3600000) as i64,
            relay: Limits::default().relay.max(f.file_bytes),
            ..Default::default()
        }
    }
    fn kept(&self) -> (usize, u64) {
        let f = self.get();
        (f.kept_files, f.kept_bytes)
    }
    fn reserve(&self, path: &Path, bytes: u64) -> Option<reach_artifact::store::DiskReservation> {
        Some(Arc::new(reserve(path, bytes)?))
    }
}

#[test]
fn quotas_leave_a_reserve_and_one_person_cannot_take_more_than_half() {
    let mut l = FileLimits::default();
    let held = || Held {
        working: 0,
        kept: 0,
    };
    let disk = |free| Disk {
        free,
        total: 60_000_000_000,
    };
    let need = l.working_bytes + l.vault_bytes + 3_000_000_000;
    assert!(l.check(disk(need - 1), held()).is_err());
    assert_eq!(
        l.check(
            disk(need - 1),
            Held {
                working: 1,
                kept: 0
            }
        )
        .unwrap(),
        [Risk::DiskSpace]
    );
    assert!(l.check(disk(need * 2), held()).unwrap().is_empty());
    assert!(!disk(3_000_000_000).fits(1));
    assert!(disk(3_000_000_001).fits(1));
    l.kept_bytes = l.vault_bytes / 2 + 1;
    assert!(l.check(disk(need * 2), held()).is_err());
    l.kept_bytes -= 1;
    l.member_bytes = l.working_bytes / 2 + 1;
    assert!(l.check(disk(need * 2), held()).is_err());
    let mut value = serde_json::to_value(l).unwrap();
    value["typo"] = serde_json::json!(1);
    assert!(serde_json::from_value::<FileLimits>(value).is_err());
}

#[test]
fn the_room_that_is_named_is_the_room_that_is_enough() {
    let l = FileLimits::default();
    for total in [
        20_000_000_000u64,
        40_000_000_000,
        313_808_322_560,
        4_000_000_000_000,
    ] {
        for (working, kept) in [(0, 0), (1 << 30, 3 << 30)] {
            let held = || Held { working, kept };
            let (stays, files) = l.room(&Disk { free: 0, total }, &held());
            let need = stays + files;
            assert!(l.check(Disk { free: need, total }, held()).is_ok());
            assert!(l
                .check(
                    Disk {
                        free: need - 1,
                        total
                    },
                    held()
                )
                .is_err());
        }
    }
}

/// The installer says the same before there is a Core to ask.
#[test]
fn the_installer_asks_for_the_room_the_core_asks_for() {
    let installer = include_str!("../../../release/reach-install");
    let l = FileLimits::default();
    let files = (l.working_bytes + l.vault_bytes) >> 20;
    assert!(installer.contains(&format!("FILES_MB={files} ")));
    // MiB that are 2 GB, and a twentieth of a larger disk, both rounded up.
    assert_eq!(2_000_000_000u64.div_ceil(1 << 20), 1908);
    assert!(installer.contains("stays=$(((total + 19) / 20))"));
    assert!(installer.contains("((stays >= 1908)) || stays=1908"));
}
