//! Cleanup of a dead worker: reap its browser process tree, then delete its tmpfs
//! profile. Rules follow `poc/browser/browser_runtime_cleanup.mjs`:
//!
//! * a directory is touched only when it is a real directory (never a link) owned by
//!   this UID and is a worker profile (`isoc-playwright-XXXXXX` with the worker marker);
//! * liveness is decided from the recorded PID plus kernel start time, so a reused PID
//!   is not mistaken for the owner;
//! * a dead owner marker never deletes a directory whose Chromium still lives: the
//!   browser tree is killed and confirmed gone first.

use std::{
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

pub const OWNER_MARKER: &str = ".isoc-owner";
pub const WORKER_MARKER: &str = ".isoc-worker";
const SETTLE: Duration = Duration::from_secs(2 * 60);

pub fn is_worker_profile_name(name: &str) -> bool {
    name.strip_prefix("isoc-playwright-")
        .is_some_and(|tail| tail.len() == 6 && tail.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn valid_pid(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 10
        && !text.starts_with('0')
        && text.bytes().all(|b| b.is_ascii_digit())
}

/// Fields of /proc/PID/stat after the command name (which may hold spaces or
/// parentheses): the part after the last ')'.
fn stat_fields(stat: &str) -> Option<Vec<&str>> {
    let tail = stat.get(stat.rfind(')')? + 2..)?;
    Some(tail.split(' ').collect())
}

/// Whether `error` says that a process is gone. Anything else says only that it could not be looked at.
fn gone(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ESRCH)
}

/// Kernel start time (clock ticks since boot) of `pid`, or `None` when it is gone. An error is neither: nobody may act as if
/// the process had ended.
pub fn process_start(pid: u32) -> io::Result<Option<String>> {
    if !valid_pid(&pid.to_string()) {
        return Ok(None);
    }
    let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat,
        Err(error) if gone(&error) => return Ok(None),
        Err(error) => return Err(error),
    };
    stat_fields(&stat)
        .and_then(|fields| fields.get(19).map(|start| Some((*start).to_owned())))
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessRow {
    pub pid: u32,
    pub session: i64,
    pub start: String,
    /// `--user-data-dir=...` arguments of the process.
    pub user_data_dirs: Vec<String>,
    /// A browser binary whose working directory lies inside the profile directory.
    pub owned: bool,
}

/// A helper of the browser writes its whole command line into one argument, so the program is what comes before the first
/// option. One that is paused (`frame_rest.mjs`) does not end with the browser either and has to be found here.
fn is_browser_binary(arg0: &str) -> bool {
    let program = arg0.split(" --").next().unwrap_or(arg0);
    let base = program.rsplit('/').next().unwrap_or(program);
    matches!(
        base,
        "chrome"
            | "chromium"
            | "headless_shell"
            | "chrome-headless-shell"
            | "chrome_crashpad_handler"
    )
}

/// Every process there is, as far as it concerns the browser of `directory`. An error when that cannot be said: a table with a
/// gap would read as a browser that has ended.
pub fn browser_process_table(directory: &Path) -> io::Result<Vec<ProcessRow>> {
    // A process that ends while it is looked at is not in the table; one that belongs to somebody else and does not show itself
    // is not the browser's.
    let seen = |error: &io::Error| !gone(error) && error.kind() != io::ErrorKind::PermissionDenied;
    let mut rows = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !valid_pid(name) {
            continue;
        }
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat,
            Err(error) if seen(&error) => return Err(error),
            Err(_) => continue,
        };
        let Some(fields) = stat_fields(&stat) else {
            continue;
        };
        if fields.len() < 20 || matches!(fields[0], "Z" | "X") {
            continue;
        }
        let Ok(session) = fields[3].parse::<i64>() else {
            continue;
        };
        let cmdline = match fs::read(format!("/proc/{pid}/cmdline")) {
            Ok(line) => line,
            Err(error) if seen(&error) => return Err(error),
            Err(_) => Vec::new(),
        };
        let args: Vec<String> = cmdline
            .split(|b| *b == 0)
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        let user_data_dirs = args
            .iter()
            .filter(|a| a.starts_with("--user-data-dir="))
            .cloned()
            .collect();
        let cwd = match fs::read_link(format!("/proc/{pid}/cwd")) {
            Ok(cwd) => Some(cwd),
            Err(error) if seen(&error) => return Err(error),
            Err(_) => None,
        };
        let owned = cwd.is_some_and(|c| c.starts_with(directory))
            && args.first().is_some_and(|a| is_browser_binary(a));
        rows.push(ProcessRow {
            pid,
            session,
            start: fields[19].to_owned(),
            user_data_dirs,
            owned,
        });
    }
    Ok(rows)
}

#[derive(Debug)]
pub enum ReapError {
    /// Browser processes were still alive after the bounded kill attempts.
    Alive,
    Io(io::Error),
}

pub struct ReapOps<'a> {
    pub table: &'a dyn Fn(&Path) -> io::Result<Vec<ProcessRow>>,
    pub start: &'a dyn Fn(u32) -> io::Result<Option<String>>,
    pub kill: &'a dyn Fn(u32) -> io::Result<()>,
    pub pause: &'a dyn Fn(),
}

pub fn system_kill(pid: u32) -> io::Result<()> {
    // SAFETY: plain signal delivery to a process id.
    if unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) } == 0 {
        Ok(())
    } else {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            Ok(())
        } else {
            Err(error)
        }
    }
}

/// Kill every process of the browser sessions that belong to `directory`, repeating
/// until none is left (a killed parent may have spawned helpers in the same session).
pub fn reap_browser_processes(directory: &Path, ops: &ReapOps) -> Result<(), ReapError> {
    let mut known: Vec<(u32, String)> = Vec::new();
    let prefix = format!("--user-data-dir={}/", directory.display());
    for _ in 0..40 {
        let rows = (ops.table)(directory).map_err(ReapError::Io)?;
        let sessions: Vec<i64> = rows
            .iter()
            .filter(|row| {
                row.owned
                    || known
                        .iter()
                        .any(|(pid, s)| *pid == row.pid && *s == row.start)
                    || row.user_data_dirs.iter().any(|a| a.starts_with(&prefix))
            })
            .map(|row| row.session)
            .collect();
        let live: Vec<&ProcessRow> = rows
            .iter()
            .filter(|row| sessions.contains(&row.session))
            .collect();
        if live.is_empty() {
            return Ok(());
        }
        known = live.iter().map(|r| (r.pid, r.start.clone())).collect();
        for row in live {
            // A pid whose start time changed is a different process now.
            let start = (ops.start)(row.pid).map_err(ReapError::Io)?;
            if start.as_deref() != Some(row.start.as_str()) {
                continue;
            }
            (ops.kill)(row.pid).map_err(ReapError::Io)?;
        }
        (ops.pause)();
    }
    Err(ReapError::Alive)
}

pub fn system_reap(directory: &Path) -> Result<(), ReapError> {
    reap_browser_processes(
        directory,
        &ReapOps {
            table: &browser_process_table,
            start: &process_start,
            kill: &system_kill,
            pause: &|| std::thread::sleep(Duration::from_millis(25)),
        },
    )
}

#[derive(Clone)]
pub struct OwnerIdentity {
    pub pid: u32,
    pub start: String,
}

pub struct Sweep<'a> {
    pub root: &'a Path,
    pub owner: Option<&'a OwnerIdentity>,
    pub uid: u32,
    pub now: SystemTime,
    pub reap: &'a dyn Fn(&Path) -> Result<(), ReapError>,
    /// Report errors instead of skipping the directory.
    pub strict: bool,
}

/// Who the directory says it belongs to. `None` when it does not say; an error when that cannot be read now.
fn parse_owner(directory: &Path) -> io::Result<Option<(u32, String)>> {
    let text = match fs::read_to_string(directory.join(OWNER_MARKER)) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => return Ok(None),
        Err(error) => return Err(error),
    };
    let parts: Vec<&str> = text.trim().split(' ').collect();
    Ok(match parts.as_slice() {
        [pid, start] if valid_pid(pid) && start.bytes().all(|b| b.is_ascii_digit()) => {
            pid.parse().ok().map(|pid| (pid, (*start).to_owned()))
        }
        _ => None,
    })
}

/// Remove dead worker-owned profile directories under `root`; returns their names.
pub fn sweep_worker_profiles(sweep: &Sweep) -> io::Result<Vec<String>> {
    let mut removed = Vec::new();
    let entries = match fs::read_dir(sweep.root) {
        Ok(entries) => entries,
        Err(e) if sweep.strict => return Err(e),
        Err(_) => return Ok(removed),
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) if sweep.strict => return Err(e),
            Err(_) => continue,
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !is_worker_profile_name(name) {
            continue;
        }
        let directory: PathBuf = sweep.root.join(name);
        let result = (|| -> io::Result<bool> {
            let info = fs::symlink_metadata(&directory)?;
            if !info.is_dir() || info.uid() != sweep.uid {
                return Ok(false);
            }
            let marker = fs::symlink_metadata(directory.join(WORKER_MARKER)).ok();
            if !marker.is_some_and(|m| m.is_file() && m.uid() == sweep.uid) {
                return Ok(false);
            }
            let owner = parse_owner(&directory)?;
            if let Some(identity) = sweep.owner {
                let matches = owner
                    .as_ref()
                    .is_some_and(|(pid, start)| *pid == identity.pid && *start == identity.start);
                if !matches {
                    return Ok(false);
                }
            }
            if let Some((pid, start)) = &owner {
                // An owner that cannot be looked at may be alive: the directory is left for the next time.
                if process_start(*pid)?.as_ref() == Some(start) {
                    return Ok(false);
                }
            } else {
                // The allocation may still be writing its marker.
                let young = info
                    .modified()
                    .ok()
                    .and_then(|m| sweep.now.duration_since(m).ok())
                    .is_none_or(|age| age < SETTLE);
                if young {
                    return Ok(false);
                }
            }
            (sweep.reap)(&directory)
                .map_err(|e| io::Error::other(format!("reap failed: {e:?}")))?;
            match fs::remove_dir_all(&directory) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            Ok(true)
        })();
        match result {
            Ok(true) => removed.push(name.to_owned()),
            Ok(false) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) if sweep.strict => return Err(e),
            Err(_) => {}
        }
    }
    Ok(removed)
}

pub fn current_uid() -> u32 {
    // SAFETY: getuid has no preconditions.
    unsafe { libc::getuid() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, os::unix::fs::PermissionsExt};

    #[test]
    fn profile_names_are_exactly_six_alphanumerics() {
        assert!(is_worker_profile_name("isoc-playwright-Ab12Cd"));
        assert!(!is_worker_profile_name("isoc-playwright-Ab12C"));
        assert!(!is_worker_profile_name("isoc-playwright-Ab12Cd7"));
        assert!(!is_worker_profile_name("isoc-files-Ab12Cd"));
        assert!(!is_worker_profile_name("isoc-playwright-Ab12C/"));
    }

    #[test]
    fn stat_parsing_survives_odd_command_names() {
        let stat = "123 (we ird) name)) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654 rest";
        let fields = stat_fields(stat).unwrap();
        assert_eq!(fields[0], "S");
        assert_eq!(fields[19], "987654");
    }

    #[test]
    fn a_helper_that_writes_its_command_line_into_one_argument_is_still_the_browser() {
        for yes in [
            "/opt/pw/chrome-linux/chrome",
            "/opt/pw/chrome-headless-shell --type=gpu-process --headless --file=/tmp/x",
            "chrome_crashpad_handler",
        ] {
            assert!(is_browser_binary(yes), "{yes}");
        }
        for no in [
            "/usr/bin/node",
            "/bin/sh --chrome",
            "",
            "/x/chrome2 --type=gpu-process",
        ] {
            assert!(!is_browser_binary(no), "{no}");
        }
    }

    #[test]
    fn own_process_has_a_start_time_and_a_missing_one_has_none() {
        assert!(process_start(std::process::id()).unwrap().is_some());
        assert!(process_start(0).unwrap().is_none());
        assert!(process_start(4_000_000_000).unwrap().is_none());
    }

    fn profile(root: &Path, name: &str, owner: Option<&str>) -> PathBuf {
        let dir = root.join(name);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join(WORKER_MARKER), b"").unwrap();
        if let Some(owner) = owner {
            fs::write(dir.join(OWNER_MARKER), owner).unwrap();
        }
        fs::write(dir.join("Cookies"), b"x").unwrap();
        dir
    }

    fn temp(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("reach-sup-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sweep<'a>(
        root: &'a Path,
        owner: Option<&'a OwnerIdentity>,
        reap: &'a dyn Fn(&Path) -> Result<(), ReapError>,
    ) -> Sweep<'a> {
        Sweep {
            root,
            owner,
            uid: current_uid(),
            now: SystemTime::now(),
            reap,
            strict: true,
        }
    }

    #[test]
    fn dead_owner_profile_is_reaped_then_removed_and_live_owner_is_kept() {
        let root = temp("sweep");
        let live = format!(
            "{} {}\n",
            std::process::id(),
            process_start(std::process::id()).unwrap().unwrap()
        );
        let dead = profile(&root, "isoc-playwright-AAAAAA", Some("4000000000 1\n"));
        let kept = profile(&root, "isoc-playwright-BBBBBB", Some(&live));
        let order = RefCell::new(Vec::new());
        let reap = |d: &Path| {
            order.borrow_mut().push((d.to_owned(), d.exists()));
            Ok(())
        };
        let removed = sweep_worker_profiles(&sweep(&root, None, &reap)).unwrap();
        assert_eq!(removed, ["isoc-playwright-AAAAAA"]);
        assert!(!dead.exists());
        assert!(kept.exists());
        // The browser tree is reaped while the directory still exists.
        assert_eq!(order.borrow().as_slice(), [(dead, true)]);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn missing_profile_root_is_not_confirmed_in_strict_sweep() {
        let root = temp("missing-root");
        let absent = root.join("absent");
        let reap = |_: &Path| panic!("no profile root to reap");
        assert!(sweep_worker_profiles(&sweep(&absent, None, &reap)).is_err());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn owner_identity_restricts_the_sweep_to_that_worker() {
        let root = temp("identity");
        let a = profile(&root, "isoc-playwright-AAAAAA", Some("4000000000 1\n"));
        let b = profile(&root, "isoc-playwright-BBBBBB", Some("4000000001 2\n"));
        let identity = OwnerIdentity {
            pid: 4_000_000_001,
            start: "2".into(),
        };
        let reap = |_: &Path| Ok(());
        let removed = sweep_worker_profiles(&sweep(&root, Some(&identity), &reap)).unwrap();
        assert_eq!(removed, ["isoc-playwright-BBBBBB"]);
        assert!(a.exists());
        assert!(!b.exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn unmarked_young_directories_links_and_foreign_names_are_never_touched() {
        let root = temp("untouched");
        let young = profile(&root, "isoc-playwright-CCCCCC", None);
        let no_marker = root.join("isoc-playwright-DDDDDD");
        fs::create_dir(&no_marker).unwrap();
        fs::write(no_marker.join(OWNER_MARKER), "4000000000 1\n").unwrap();
        let outside = temp("outside");
        std::os::unix::fs::symlink(&outside, root.join("isoc-playwright-EEEEEE")).unwrap();
        let other = root.join("isoc-files-FFFFFF");
        fs::create_dir(&other).unwrap();
        fs::write(other.join(WORKER_MARKER), b"").unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o700)).unwrap();
        let reap = |_: &Path| Ok(());
        let removed = sweep_worker_profiles(&sweep(&root, None, &reap)).unwrap();
        assert!(removed.is_empty());
        assert!(young.exists() && no_marker.exists() && outside.exists() && other.exists());
        fs::remove_dir_all(&root).unwrap();
        fs::remove_dir_all(&outside).unwrap();
    }

    #[test]
    fn a_profile_whose_browser_survives_the_reap_is_not_removed() {
        let root = temp("alive");
        let dir = profile(&root, "isoc-playwright-GGGGGG", Some("4000000000 1\n"));
        let reap = |_: &Path| Err(ReapError::Alive);
        assert!(sweep_worker_profiles(&sweep(&root, None, &reap)).is_err());
        assert!(dir.exists());
        fs::remove_dir_all(&root).unwrap();
    }

    fn row(pid: u32, session: i64, start: &str, owned: bool) -> ProcessRow {
        ProcessRow {
            pid,
            session,
            start: start.into(),
            user_data_dirs: Vec::new(),
            owned,
        }
    }

    #[test]
    fn reaper_kills_the_whole_session_and_repeats_until_empty() {
        let killed = RefCell::new(Vec::new());
        let round = RefCell::new(0);
        let table = |_: &Path| {
            let mut round = round.borrow_mut();
            *round += 1;
            Ok(match *round {
                1 => vec![
                    row(10, 7, "a", true),
                    row(11, 7, "b", false),
                    row(99, 8, "z", false),
                ],
                // A helper appeared after the first kill.
                2 => vec![row(12, 7, "c", false), row(10, 7, "a", true)],
                _ => Vec::new(),
            })
        };
        let start = |pid: u32| {
            Ok(match pid {
                10 => Some("a".to_owned()),
                11 => Some("b".to_owned()),
                12 => Some("c".to_owned()),
                _ => None,
            })
        };
        let kill = |pid: u32| {
            killed.borrow_mut().push(pid);
            Ok(())
        };
        let ops = ReapOps {
            table: &table,
            start: &start,
            kill: &kill,
            pause: &|| {},
        };
        reap_browser_processes(Path::new("/dev/shm/isoc-playwright-AAAAAA"), &ops).unwrap();
        let mut killed = killed.into_inner();
        killed.sort_unstable();
        assert_eq!(killed, [10, 10, 11, 12]);
    }

    #[test]
    fn reaper_never_kills_a_reused_pid_and_gives_up_on_immortal_processes() {
        let killed = RefCell::new(Vec::new());
        let table = |_: &Path| Ok(vec![row(10, 7, "old", true)]);
        let start = |_: u32| Ok(Some("new".to_owned()));
        let kill = |pid: u32| {
            killed.borrow_mut().push(pid);
            Ok(())
        };
        let ops = ReapOps {
            table: &table,
            start: &start,
            kill: &kill,
            pause: &|| {},
        };
        assert!(matches!(
            reap_browser_processes(Path::new("/x"), &ops),
            Err(ReapError::Alive)
        ));
        assert!(killed.borrow().is_empty());
    }

    #[test]
    fn what_cannot_be_looked_at_is_not_taken_for_gone() {
        let nothing = |_: u32| Ok(());
        let unread = |_: &Path| Err(io::Error::from_raw_os_error(libc::EMFILE));
        let ops = ReapOps {
            table: &unread,
            start: &process_start,
            kill: &nothing,
            pause: &|| {},
        };
        let directory = Path::new("/dev/shm/isoc-playwright-AAAAAA");
        assert!(matches!(
            reap_browser_processes(directory, &ops),
            Err(ReapError::Io(_))
        ));
        // A browser that is seen and whose process cannot be asked any more is neither killed nor called ended.
        let table = |_: &Path| Ok(vec![row(10, 7, "a", true)]);
        let start = |_: u32| Err(io::ErrorKind::PermissionDenied.into());
        let ops = ReapOps {
            table: &table,
            start: &start,
            kill: &|_| panic!("not on a guess"),
            pause: &|| {},
        };
        assert!(reap_browser_processes(directory, &ops).is_err());
    }
}
