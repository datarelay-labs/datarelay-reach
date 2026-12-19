//! Per-allocation Linux process tree snapshots. Unavailable readings are never zero-filled.
use serde_json::{json, Value};
use std::{collections::HashSet, fs};

#[derive(Default)]
struct Usage {
    cpu_ticks: u64,
    rss_bytes: u64,
    fds: Option<u64>,
    processes: u64,
}

fn process_tree(root: u32) -> Option<Usage> {
    let mut pending = vec![root];
    let mut seen = HashSet::new();
    let mut total = Usage {
        fds: Some(0),
        ..Default::default()
    };
    while let Some(pid) = pending.pop() {
        if !seen.insert(pid) {
            continue;
        }
        let base = format!("/proc/{pid}");
        let stat = fs::read_to_string(format!("{base}/stat")).ok()?;
        let fields: Vec<_> = stat.rsplit_once(')')?.1.split_whitespace().collect();
        let number = |index: usize| fields.get(index)?.parse::<u64>().ok();
        let ticks = number(11)?.checked_add(number(12)?)?;
        let status = fs::read_to_string(format!("{base}/status")).ok()?;
        let rss = status
            .lines()
            .find_map(|l| l.strip_prefix("VmRSS:"))?
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()?;
        total.cpu_ticks = total.cpu_ticks.checked_add(ticks)?;
        total.rss_bytes = total.rss_bytes.checked_add(rss.checked_mul(1024)?)?;
        total.fds = total.fds.and_then(|count| {
            let mut entries = fs::read_dir(format!("{base}/fd")).ok()?;
            entries.try_fold(count, |sum, entry| entry.ok().map(|_| sum + 1))
        });
        total.processes += 1;
        for task in fs::read_dir(format!("{base}/task")).ok()? {
            let children = fs::read_to_string(task.ok()?.path().join("children")).ok()?;
            for child in children.split_whitespace() {
                pending.push(child.parse().ok()?);
            }
        }
    }
    Some(total)
}

pub(crate) fn sample(work: &str, pid: Option<u32>, net: Option<u64>) -> Value {
    let usage = pid.and_then(process_tree);
    let u = usage.as_ref();
    json!({"work":work,"cpu_ticks":u.map(|p|p.cpu_ticks),"rss_bytes":u.map(|p|p.rss_bytes),
        "processes":u.map(|p|p.processes),"fds":u.and_then(|p|p.fds),"payload_bytes":net})
}

pub(crate) fn enabled() -> bool {
    std::env::var("REACH_ARCH10_TELEMETRY").as_deref() == Ok("1")
}

pub(crate) fn rdp_sample(dir: &std::path::Path) -> Option<[u64; 4]> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join("traffic.bytes"))
        .ok()?;
    let info = file.metadata().ok()?;
    if !info.is_file() || info.len() != 32 || info.modified().ok()?.elapsed().ok()?.as_secs() > 2 {
        return None;
    }
    let mut values = [0; 4];
    for value in &mut values {
        let mut n = [0u8; 8];
        file.read_exact(&mut n).ok()?;
        *value = u64::from_be_bytes(n);
    }
    Some(values)
}
