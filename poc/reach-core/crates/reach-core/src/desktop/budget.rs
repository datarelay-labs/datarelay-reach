//! What one desktop session may use (the Node `rdpWorkerBudget()`): memory, open files and spool bytes.
//!
//! The worker is one process in its own directory, so its use is read straight from `/proc/<pid>` and from the
//! files under the session's directory. A use that cannot be read counts as within the budget: a monitor that cannot
//! see must not end a healthy session. A session over its budget is ended.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

/// The resident memory a session's worker may hold.
pub(crate) const MEMORY_BYTES: u64 = 512 * 1024 * 1024;
/// The open files a session's worker may hold.
pub(crate) const FILES: u64 = 64;
/// The frame and artifact bytes a session may hold on disk.
pub(crate) const SPOOL_BYTES: u64 = 80 * 1024 * 1024;
/// What the session's artifact store may hold of that. The rest is room for the frame the worker has written and the Core
/// has not yet read (at most `MAX_FRAME_BYTES`, counted in the same budget): a store allowed to fill the whole budget would
/// have the session ended for what it only kept to look at. Observations are given back for room (see the artifact
/// store), so staying within this never stops a capture.
pub(crate) const ARTIFACT_BYTES: u64 = 32 * 1024 * 1024;
const _: () = assert!(ARTIFACT_BYTES + super::frame::MAX_FRAME_BYTES < SPOOL_BYTES);

/// What a session uses now. A field is `None` when it could not be read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Usage {
    pub(crate) memory: Option<u64>,
    pub(crate) files: Option<u64>,
    pub(crate) spool: u64,
}

impl Usage {
    pub(crate) fn exceeded(&self) -> bool {
        self.memory.is_some_and(|bytes| bytes > MEMORY_BYTES)
            || self.files.is_some_and(|count| count > FILES)
            || self.spool > SPOOL_BYTES
    }
}

/// Reads a session's use.
pub(crate) trait Meter: Send + Sync {
    fn measure(&self, pid: Option<u32>, spool: &[PathBuf]) -> Usage;
}

/// The real meter: `/proc` and the directories.
pub(crate) struct ProcMeter;

fn resident_bytes(status: &str) -> Option<u64> {
    let line = status.lines().find(|line| line.starts_with("VmRSS:"))?;
    let mut parts = line.split_whitespace().skip(1);
    let kilobytes: u64 = parts.next()?.parse().ok()?;
    (parts.next()? == "kB").then(|| kilobytes.saturating_mul(1024))
}

/// The bytes of the regular files under `directory`, not following links.
pub(crate) fn tree_bytes(directory: &Path) -> io::Result<u64> {
    let mut total = 0u64;
    let mut pending = vec![directory.to_owned()];
    while let Some(next) = pending.pop() {
        let entries = match fs::read_dir(&next) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        for entry in entries {
            let entry = entry?;
            let meta = match fs::symlink_metadata(entry.path()) {
                Ok(meta) => meta,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            if meta.is_dir() {
                pending.push(entry.path());
            } else if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    Ok(total)
}

impl Meter for ProcMeter {
    fn measure(&self, pid: Option<u32>, spool: &[PathBuf]) -> Usage {
        let memory = pid.and_then(|pid| {
            resident_bytes(&fs::read_to_string(format!("/proc/{pid}/status")).ok()?)
        });
        let files = pid.and_then(|pid| {
            fs::read_dir(format!("/proc/{pid}/fd"))
                .ok()
                .map(|entries| entries.count() as u64)
        });
        Usage {
            memory,
            files,
            spool: spool
                .iter()
                .map(|directory| tree_bytes(directory).unwrap_or(0))
                .fold(0, u64::saturating_add),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_is_over_budget_when_any_one_limit_is_passed() {
        let within = Usage {
            memory: Some(MEMORY_BYTES),
            files: Some(FILES),
            spool: SPOOL_BYTES,
        };
        assert!(!within.exceeded());
        assert!(Usage {
            memory: Some(MEMORY_BYTES + 1),
            ..within
        }
        .exceeded());
        assert!(Usage {
            files: Some(FILES + 1),
            ..within
        }
        .exceeded());
        assert!(Usage {
            spool: SPOOL_BYTES + 1,
            ..within
        }
        .exceeded());
        // What cannot be read does not end a session.
        assert!(!Usage::default().exceeded());
        assert!(!Usage {
            memory: None,
            files: None,
            spool: 0
        }
        .exceeded());
    }

    #[test]
    fn resident_memory_is_read_in_kilobytes_from_the_status_file() {
        let status = "Name:\tx\nVmPeak:\t 9999 kB\nVmRSS:\t   2048 kB\nThreads:\t1\n";
        assert_eq!(resident_bytes(status), Some(2 * 1024 * 1024));
        assert_eq!(resident_bytes("Name:\tx\n"), None);
        assert_eq!(resident_bytes("VmRSS:\tmany kB\n"), None);
        assert_eq!(resident_bytes("VmRSS:\t12 MB\n"), None);
        assert_eq!(resident_bytes("VmRSS:\t12\n"), None);
    }

    #[test]
    fn spool_bytes_count_files_in_nested_directories_and_not_links() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("a"), [0; 100]).unwrap();
        fs::create_dir(root.path().join("nested")).unwrap();
        fs::write(root.path().join("nested/b"), [0; 50]).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", root.path().join("link")).unwrap();
        assert_eq!(tree_bytes(root.path()).unwrap(), 150);
        assert_eq!(tree_bytes(&root.path().join("missing")).unwrap(), 0);
        let usage = ProcMeter.measure(None, &[root.path().to_owned(), root.path().join("nested")]);
        assert_eq!(usage.spool, 200);
        assert_eq!((usage.memory, usage.files), (None, None));
    }

    #[test]
    fn the_real_meter_reads_this_process() {
        let usage = ProcMeter.measure(Some(std::process::id()), &[]);
        assert!(usage.memory.is_some_and(|bytes| bytes > 0));
        assert!(usage.files.is_some_and(|count| count > 0));
        assert_eq!(usage.spool, 0);
        // A process that does not exist is simply not measured.
        let gone = ProcMeter.measure(Some(u32::MAX - 1), &[]);
        assert_eq!((gone.memory, gone.files), (None, None));
    }
}
