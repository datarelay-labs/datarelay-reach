//! What a cgroup says about its memory, beyond the single number `memory.current`.
//!
//! `memory.current` counts the page cache the kernel gave the group. Clean file cache is returned on demand, so a
//! group that has only read a lot of files is not short of memory, while a group whose anonymous memory, shared
//! memory and unreclaimable kernel memory grow is. Admission therefore asks three different questions:
//!
//! * the *footprint* (`current` without the clean file cache and reclaimable slab, but with shared memory) against
//!   the worker-tree limit;
//! * whether the *working set* (`current` without inactive file cache and reclaimable slab; the hot file cache is
//!   kept) has reached the group's own hard ceiling (`memory.max`, `memory.high`), where reclaim stops being free;
//! * whether the group is *stalling* now: `memory.pressure` and the growth of the `high`/`max`/`oom` counters.
//!
//! The system-wide `MemAvailable` check stays as it was. None of these replaces another.
use std::{fs, io, path::Path};

/// How much of a hard ceiling the working set may use before the group counts as at its ceiling (percent).
const CEILING_PERCENT: u64 = 95;

/// The memory state of one cgroup.
#[derive(Debug, Clone, PartialEq)]
pub struct MemoryView {
    pub current: u64,
    /// `current` less the clean file cache and the reclaimable slab, shared memory kept.
    pub footprint: u64,
    /// `current` less the inactive file cache and the reclaimable slab.
    pub working_set: u64,
    /// The smaller of `memory.max` and `memory.high`, when either is set.
    pub ceiling: Option<u64>,
    /// `some avg10` of `memory.pressure` (percent), when the kernel reports pressure.
    pub pressure_some_avg10: Option<f64>,
    /// `high + max + oom + oom_kill` of `memory.events`, when it is reported.
    pub stress_events: Option<u64>,
}

impl MemoryView {
    /// The working set has reached the group's ceiling.
    pub fn at_ceiling(&self) -> bool {
        self.ceiling.is_some_and(|ceiling| {
            self.working_set >= ceiling - ceiling / 100 * (100 - CEILING_PERCENT)
        })
    }
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("invalid {what}"))
}

fn read_optional(path: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        // The root cgroup has none of these files; a kernel without pressure accounting answers these reads
        // with an error of its own.
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::Unsupported
            ) || error.raw_os_error() == Some(libc::EOPNOTSUPP)
                || error.raw_os_error() == Some(libc::ENOTSUP) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn number(text: &str, what: &str) -> io::Result<u64> {
    text.trim().parse().map_err(|_| invalid(what))
}

/// A limit file: `max` (or no file) means no limit.
fn limit(path: &Path) -> io::Result<Option<u64>> {
    match read_optional(path)? {
        None => Ok(None),
        Some(text) if text.trim() == "max" => Ok(None),
        Some(text) => number(&text, "memory limit").map(Some),
    }
}

/// `key value` lines; the first occurrence of a key wins, malformed lines are an error.
pub(crate) fn stat_value(text: &str, key: &str) -> io::Result<Option<u64>> {
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let mut fields = line.split_ascii_whitespace();
        let (Some(name), Some(value), None) = (fields.next(), fields.next(), fields.next()) else {
            return Err(invalid("memory statistics"));
        };
        if name == key {
            return value
                .parse()
                .map(Some)
                .map_err(|_| invalid("memory statistics"));
        }
    }
    Ok(None)
}

fn pressure_some_avg10(text: &str) -> io::Result<f64> {
    let some = text
        .lines()
        .find_map(|line| line.strip_prefix("some "))
        .ok_or_else(|| invalid("memory pressure"))?;
    some.split_ascii_whitespace()
        .find_map(|field| field.strip_prefix("avg10="))
        .and_then(|value| value.parse::<f64>().ok())
        .filter(|value| value.is_finite() && *value >= 0.0)
        .ok_or_else(|| invalid("memory pressure"))
}

fn stress_events(text: &str) -> io::Result<u64> {
    let mut total = 0u64;
    for key in ["high", "max", "oom", "oom_kill"] {
        let value = stat_value(text, key)?.ok_or_else(|| invalid("memory events"))?;
        total = total.saturating_add(value);
    }
    Ok(total)
}

/// Reads the memory files of the cgroup directory `dir`.
pub fn memory_view(dir: &Path) -> io::Result<MemoryView> {
    let current = number(
        &fs::read_to_string(dir.join("memory.current"))?,
        "memory.current",
    )?;
    // Without statistics the whole of `current` is taken as footprint and working set: the safe reading.
    let (footprint, working_set) = match read_optional(&dir.join("memory.stat"))? {
        None => (current, current),
        Some(stat) => {
            let get = |key| stat_value(&stat, key).map(Option::unwrap_or_default);
            let (file, shmem) = (get("file")?, get("shmem")?);
            let (inactive_file, slab) = (get("inactive_file")?, get("slab_reclaimable")?);
            // Shared memory is file cache by accounting but cannot be dropped like it.
            let clean_cache = file.saturating_sub(shmem).saturating_add(slab);
            (
                current.saturating_sub(clean_cache),
                current.saturating_sub(inactive_file.saturating_add(slab)),
            )
        }
    };
    let ceiling = match (
        limit(&dir.join("memory.max"))?,
        limit(&dir.join("memory.high"))?,
    ) {
        (Some(max), Some(high)) => Some(max.min(high)),
        (max, high) => max.or(high),
    };
    let pressure_some_avg10 = match read_optional(&dir.join("memory.pressure")) {
        Ok(Some(text)) => Some(pressure_some_avg10(&text)?),
        Ok(None) => None,
        // Pressure accounting can be switched off for the kernel; the group is then judged by the other signals.
        Err(error) if error.raw_os_error() == Some(libc::EOPNOTSUPP) => None,
        Err(error) => return Err(error),
    };
    let stress_events = read_optional(&dir.join("memory.events"))?
        .map(|text| stress_events(&text))
        .transpose()?;
    Ok(MemoryView {
        current,
        footprint,
        working_set,
        ceiling,
        pressure_some_avg10,
        stress_events,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    const GIB: u64 = 1 << 30;

    struct Dir(std::path::PathBuf);
    impl Dir {
        fn new(files: &[(&str, String)]) -> Dir {
            static SERIAL: AtomicU32 = AtomicU32::new(0);
            let path = std::env::temp_dir().join(format!(
                "reach-memory-{}-{}",
                std::process::id(),
                SERIAL.fetch_add(1, Ordering::SeqCst)
            ));
            fs::create_dir_all(&path).unwrap();
            for (name, text) in files {
                fs::write(path.join(name), text).unwrap();
            }
            Dir(path)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn stat(file: u64, shmem: u64, inactive_file: u64, slab: u64) -> String {
        format!(
            "anon 1\nfile {file}\nshmem {shmem}\nactive_file {}\ninactive_file {inactive_file}\nslab_reclaimable {slab}\n",
            file - inactive_file
        )
    }

    #[test]
    fn a_group_that_only_read_a_lot_of_files_has_a_small_footprint_but_a_large_working_set() {
        // The defect this replaces: 22 GiB of cache in the group counted as 22 GiB of worker memory.
        let cold = Dir::new(&[
            ("memory.current", (22 * GIB).to_string()),
            ("memory.stat", stat(21 * GIB, 0, 21 * GIB, 0)),
        ]);
        let view = memory_view(&cold.0).unwrap();
        assert_eq!(view.footprint, GIB);
        assert_eq!(view.working_set, GIB, "cold cache is not working set");
        // The same cache, in use: not a footprint, but the working set shows it.
        let hot = Dir::new(&[
            ("memory.current", (22 * GIB).to_string()),
            ("memory.stat", stat(21 * GIB, 0, GIB, 0)),
        ]);
        let view = memory_view(&hot.0).unwrap();
        assert_eq!(view.footprint, GIB);
        assert_eq!(view.working_set, 21 * GIB);
    }

    #[test]
    fn shared_memory_and_unreclaimable_memory_are_footprint_and_reclaimable_slab_is_not() {
        let dir = Dir::new(&[
            ("memory.current", (6 * GIB).to_string()),
            // 4 GiB of file accounting of which 3 GiB is shared memory, 1 GiB of reclaimable slab.
            ("memory.stat", stat(4 * GIB, 3 * GIB, GIB, GIB)),
        ]);
        let view = memory_view(&dir.0).unwrap();
        assert_eq!(view.footprint, 6 * GIB - GIB - GIB);
        assert_eq!(view.working_set, 6 * GIB - GIB - GIB);
        // Statistics larger than the total never wrap.
        let odd = Dir::new(&[
            ("memory.current", "10".to_owned()),
            ("memory.stat", stat(100, 0, 100, 100)),
        ]);
        let view = memory_view(&odd.0).unwrap();
        assert_eq!((view.footprint, view.working_set), (0, 0));
    }

    #[test]
    fn without_statistics_the_whole_current_value_counts() {
        let dir = Dir::new(&[("memory.current", (5 * GIB).to_string())]);
        let view = memory_view(&dir.0).unwrap();
        assert_eq!((view.footprint, view.working_set), (5 * GIB, 5 * GIB));
        assert_eq!(view.ceiling, None);
        assert_eq!(view.pressure_some_avg10, None);
        assert_eq!(view.stress_events, None);
        assert!(!view.at_ceiling());
    }

    #[test]
    fn the_ceiling_is_the_smaller_limit_and_is_reached_by_the_working_set() {
        let files = |max: &str, high: &str, inactive: u64| {
            Dir::new(&[
                ("memory.current", (10 * GIB).to_string()),
                ("memory.stat", stat(9 * GIB, 0, inactive, 0)),
                ("memory.max", max.to_owned()),
                ("memory.high", high.to_owned()),
            ])
        };
        let view = memory_view(&files("max\n", "max\n", 0).0).unwrap();
        assert_eq!(view.ceiling, None);
        assert!(!view.at_ceiling());
        // 10 of 11 GiB is 91%: not yet at the ceiling. 10 of 10.25 GiB is 97%: at it.
        let view = memory_view(&files(&format!("{}\n", 11 * GIB), "max\n", 0).0).unwrap();
        assert_eq!(view.ceiling, Some(11 * GIB));
        assert!(!view.at_ceiling());
        let tight = 10 * GIB + GIB / 4;
        let view = memory_view(&files(&format!("{tight}\n"), "max\n", 0).0).unwrap();
        assert_eq!(view.ceiling, Some(tight));
        assert!(view.at_ceiling());
        let view = memory_view(&files(&format!("{}\n", 11 * GIB), &format!("{}\n", 10 * GIB), 0).0)
            .unwrap();
        assert_eq!(view.ceiling, Some(10 * GIB));
        assert!(view.at_ceiling());
        // Cold cache is given back before the ceiling bites.
        let view = memory_view(&files(&format!("{}\n", 11 * GIB), "max\n", 9 * GIB).0).unwrap();
        assert!(!view.at_ceiling());
        let view = memory_view(&files("max\n", &format!("{}\n", 20 * GIB), 0).0).unwrap();
        assert_eq!(view.ceiling, Some(20 * GIB));
        assert!(!view.at_ceiling());
    }

    #[test]
    fn pressure_and_stress_counters_are_read() {
        let dir = Dir::new(&[
            ("memory.current", "1".to_owned()),
            (
                "memory.pressure",
                "some avg10=12.50 avg60=3.00 avg300=1.00 total=99\nfull avg10=4.00 avg60=0.00 avg300=0.00 total=9\n"
                    .to_owned(),
            ),
            (
                "memory.events",
                "low 7\nhigh 2\nmax 3\noom 1\noom_kill 1\noom_group_kill 0\n".to_owned(),
            ),
        ]);
        let view = memory_view(&dir.0).unwrap();
        assert_eq!(view.pressure_some_avg10, Some(12.5));
        // `low` and `oom_group_kill` are not stress.
        assert_eq!(view.stress_events, Some(2 + 3 + 1 + 1));
    }

    #[test]
    fn malformed_files_are_unavailable_not_zero() {
        for (name, text) in [
            ("memory.current", "many\n"),
            ("memory.stat", "file\n"),
            ("memory.stat", "file x\n"),
            ("memory.max", "lots\n"),
            ("memory.pressure", "full avg10=1.00\n"),
            (
                "memory.pressure",
                "some avg10=NaN avg60=0 avg300=0 total=0\n",
            ),
            (
                "memory.pressure",
                "some avg10=-1.0 avg60=0 avg300=0 total=0\n",
            ),
            ("memory.events", "high 1\nmax 1\n"),
            ("memory.events", "high a\nmax 1\noom 0\noom_kill 0\n"),
        ] {
            let mut files = vec![("memory.current", "1".to_owned())];
            files.retain(|(known, _)| *known != name);
            files.push((name, text.to_owned()));
            let dir = Dir::new(&files);
            assert!(memory_view(&dir.0).is_err(), "{name}: {text:?}");
        }
        assert!(memory_view(Path::new("/nonexistent/cgroup")).is_err());
    }
}
