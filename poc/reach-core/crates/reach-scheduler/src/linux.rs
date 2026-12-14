use crate::{js_whitespace, memory, MemoryStress, Usage, UsageReader};
use std::{fs, io, mem::MaybeUninit};

pub(crate) fn cgroup_directory(contents: &str) -> Option<String> {
    let mut lines = contents.split('\n').filter(|line| !line.is_empty());
    let path = lines.next()?.strip_prefix("0::")?;
    if lines.next().is_some()
        || !path.starts_with('/')
        || !path
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-.@:\\/".contains(&byte))
        || path.split('/').any(|segment| segment == "..")
    {
        return None;
    }
    Some(format!(
        "/sys/fs/cgroup{}",
        if path == "/" { "" } else { path }
    ))
}

pub fn cgroup_memory_current_path(contents: &str) -> Option<String> {
    Some(format!("{}/memory.current", cgroup_directory(contents)?))
}

#[derive(Debug, Default)]
pub struct LinuxUsageReader;

fn unavailable() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "usage unavailable")
}

fn mem_available(meminfo: &str) -> Option<u64> {
    for (index, _) in meminfo.char_indices().filter(|&(index, _)| {
        index == 0 || meminfo[..index].ends_with(['\n', '\r', '\u{2028}', '\u{2029}'])
    }) {
        let Some(rest) = meminfo[index..].strip_prefix("MemAvailable:") else {
            continue;
        };
        if !rest.starts_with(js_whitespace) {
            continue;
        }
        let rest = rest.trim_start_matches(js_whitespace);
        let Some(end) = rest.find(|ch: char| !ch.is_ascii_digit()) else {
            continue;
        };
        if end == 0 || !rest[end..].starts_with(js_whitespace) {
            continue;
        }
        let rest_after = rest[end..]
            .trim_start_matches(js_whitespace)
            .strip_prefix("kB");
        if rest_after.is_some_and(|tail| {
            tail.is_empty() || tail.starts_with(['\n', '\r', '\u{2028}', '\u{2029}'])
        }) {
            return rest[..end].parse::<u64>().ok()?.checked_mul(1024);
        }
    }
    None
}

fn cpu_usage(cpu_stat: &str) -> Option<u64> {
    let mut counters = cpu_stat.lines().filter_map(|line| {
        let mut fields = line.split_ascii_whitespace();
        (fields.next()? == "usage_usec").then_some(fields)
    });
    let mut fields = counters.next()?;
    let value = fields.next()?.parse().ok()?;
    (counters.next().is_none() && fields.next().is_none()).then_some(value)
}

impl UsageReader for LinuxUsageReader {
    fn stress(&self) -> io::Result<Option<MemoryStress>> {
        let cgroup =
            cgroup_directory(&fs::read_to_string("/proc/self/cgroup")?).ok_or_else(unavailable)?;
        let view = memory::memory_view(std::path::Path::new(&cgroup))?;
        Ok(Some(MemoryStress {
            pressure_some_avg10: view.pressure_some_avg10,
            events: view.stress_events,
            at_ceiling: view.at_ceiling(),
        }))
    }

    fn read(&self, cpu_enabled: bool) -> io::Result<Usage> {
        let mem_available_bytes =
            mem_available(&fs::read_to_string("/proc/meminfo")?).ok_or_else(unavailable)?;
        let cgroup =
            cgroup_directory(&fs::read_to_string("/proc/self/cgroup")?).ok_or_else(unavailable)?;
        // The worker tree's memory: what it holds, not the clean file cache the kernel lent the group.
        let tree_rss_bytes = memory::memory_view(std::path::Path::new(&cgroup))?.footprint;
        let open_fds =
            fs::read_dir("/proc/self/fd")?.try_fold(0, |count, entry| entry.map(|_| count + 1))?;
        let mut stat = MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: statfs writes to the supplied buffer on success and the path is NUL terminated.
        if unsafe { libc::statfs(c"/dev/shm".as_ptr(), stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: A successful statfs initialized the result.
        let stat = unsafe { stat.assume_init() };
        let spool_bytes = stat
            .f_blocks
            .checked_sub(stat.f_bfree)
            .and_then(|blocks| blocks.checked_mul(stat.f_bsize.try_into().ok()?))
            .ok_or_else(unavailable)?;
        let cpu_usage_usec = if cpu_enabled {
            Some(
                cpu_usage(&fs::read_to_string(format!("{cgroup}/cpu.stat"))?)
                    .ok_or_else(unavailable)?,
            )
        } else {
            None
        };
        Ok(Usage {
            mem_available_bytes,
            tree_rss_bytes,
            open_fds,
            spool_bytes,
            cpu_usage_usec,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_parsers_cover_zero_missing_and_malformed_sources() {
        assert_eq!(
            mem_available("MemFree: 18 kB\nMemAvailable: 300 kB\n"),
            Some(307200)
        );
        assert_eq!(mem_available("MemAvailable: 0 kB"), Some(0));
        assert_eq!(
            mem_available("MemAvailable: gibberish\nMemAvailable: 12 kB"),
            Some(12288)
        );
        assert_eq!(mem_available("MemAvailable: -4 kB"), None);
        assert_eq!(mem_available("MemFree: 300 kB"), None);
        assert_eq!(mem_available("MemAvailable: 300 kB more"), None);
        assert_eq!(
            cpu_usage("usage_usec 700\nuser_usec 500\nsystem_usec 200\n"),
            Some(700)
        );
        assert_eq!(cpu_usage("usage_usec 0\n"), Some(0));
        assert_eq!(cpu_usage("usage_usec 700\nusage_usec 300\n"), None);
        assert_eq!(cpu_usage("usage_usec -1\n"), None);
        assert_eq!(cpu_usage("user_usec 700\n"), None);
    }
}
