//! Synchronous admission for per-member workers. A grant stays held until
//! explicitly released after cleanup, including when a handle is dropped.
mod linux;
pub use linux::{cgroup_memory_current_path, LinuxUsageReader};

use std::{
    collections::{HashMap, HashSet, VecDeque},
    io,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy)]
pub struct Usage {
    pub mem_available_bytes: u64,
    pub tree_rss_bytes: u64,
    pub open_fds: u64,
    pub spool_bytes: u64,
    pub cpu_usage_usec: Option<u64>,
}

pub trait UsageReader {
    fn read(&self, cpu_enabled: bool) -> io::Result<Usage>;
}

impl<F: Fn(bool) -> io::Result<Usage>> UsageReader for F {
    fn read(&self, cpu_enabled: bool) -> io::Result<Usage> {
        self(cpu_enabled)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CpuBudget {
    pub window: Duration,
    pub cpu_time: Duration,
}

#[derive(Debug, Clone)]
pub struct Limits {
    pub max_workers: usize,
    pub min_free_memory_bytes: u64,
    pub max_tree_rss_bytes: Option<u64>,
    pub max_open_fds: Option<u64>,
    pub max_spool_bytes: Option<u64>,
    pub retry_after_seconds: u64,
    pub cpu: Option<CpuBudget>,
}

#[derive(Debug)]
pub struct BackendConfig {
    pub members: HashSet<String>,
    pub limits: Limits,
}

impl BackendConfig {
    pub fn from_environment(
        env: &HashMap<String, String>,
        cpus: usize,
        total_memory: u64,
    ) -> io::Result<Option<Self>> {
        let members: HashSet<_> = env
            .get("ISOC_BROWSER_WORKER_MEMBERS")
            .into_iter()
            .flat_map(|raw| raw.split(','))
            .map(|name| name.trim_matches(js_whitespace))
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect();
        if members.is_empty() {
            return Ok(None);
        }
        let setting = |suffix: &str, fallback, min, max| -> io::Result<u64> {
            let key = format!("ISOC_BROWSER_WORKER_{suffix}");
            let Some(raw) = env.get(&key).filter(|raw| !raw.is_empty()) else {
                return Ok(fallback);
            };
            raw.bytes()
                .all(|byte| byte.is_ascii_digit())
                .then(|| raw.parse::<u64>().ok())
                .flatten()
                .filter(|value| (min..=max).contains(value))
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, format!("invalid {key}"))
                })
        };
        let min_free = (512 << 20).max((total_memory as f64 * 0.1).floor() as u64);
        Ok(Some(Self {
            members,
            limits: Limits {
                max_workers: setting("MAX", cpus.saturating_mul(2).clamp(1, 64) as u64, 1, 64)?
                    as usize,
                min_free_memory_bytes: min_free,
                max_tree_rss_bytes: Some(
                    (min_free + (1 << 30)).max((total_memory as f64 * 0.6).floor() as u64),
                ),
                max_open_fds: Some(setting("MAX_FDS", 4096, 64, 1048576)?),
                max_spool_bytes: Some(2 << 30),
                retry_after_seconds: setting("RETRY_AFTER_S", 5, 1, 300)?,
                cpu: None,
            },
        }))
    }

    pub fn uses_worker(&self, member: &str) -> bool {
        self.members.contains(member)
    }
}

fn js_whitespace(ch: char) -> bool {
    matches!(ch, '\u{0009}'..='\u{000d}' | ' ' | '\u{00a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}'
        | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    pub reason: &'static str,
    pub retry_after_seconds: u64,
}

/// What the worker owner observed when a start or shutdown attempt completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cleanup {
    ConfirmedGone,
    Incomplete,
}

#[derive(Debug)]
pub struct Grant {
    member: String,
    state: Arc<Mutex<State>>,
    released: bool,
}

impl Grant {
    pub fn observe_cleanup(&mut self, cleanup: Cleanup) {
        if cleanup == Cleanup::ConfirmedGone {
            self.release();
        }
    }

    /// Call only after a clean disconnect, successful disposal, or a failed
    /// start with confirmed cleanup.
    pub fn release(&mut self) {
        if !self.released {
            self.state
                .lock()
                .expect("scheduler lock poisoned")
                .held
                .remove(&self.member);
            self.released = true;
        }
    }
}

#[derive(Debug, Default)]
struct State {
    held: HashSet<String>,
    refused: usize,
    cpu: VecDeque<(Instant, u64)>,
    last_cpu: Option<u64>,
}

pub struct Scheduler<R> {
    limits: Limits,
    reader: R,
    state: Arc<Mutex<State>>,
}

impl<R: UsageReader> Scheduler<R> {
    pub fn new(limits: Limits, reader: R) -> io::Result<Self> {
        if limits.max_workers == 0
            || limits.cpu.is_some_and(|cpu| {
                cpu.window.is_zero()
                    || cpu.cpu_time.as_micros() == 0
                    || cpu.window > Duration::from_secs(3600)
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid scheduler limits",
            ));
        }
        Ok(Self {
            limits,
            reader,
            state: Arc::default(),
        })
    }

    pub fn admit(&self, member: &str) -> Result<Grant, Refusal> {
        let mut state = self.state.lock().expect("scheduler lock poisoned");
        if let Some(reason) = self.refusal(&mut state, member, Instant::now()) {
            state.refused += 1;
            return Err(Refusal {
                reason,
                retry_after_seconds: self.limits.retry_after_seconds,
            });
        }
        state.held.insert(member.to_owned());
        Ok(Grant {
            member: member.to_owned(),
            state: self.state.clone(),
            released: false,
        })
    }

    pub fn status(&self) -> (usize, usize, usize) {
        let state = self.state.lock().expect("scheduler lock poisoned");
        (state.held.len(), self.limits.max_workers, state.refused)
    }

    fn refusal(&self, state: &mut State, member: &str, now: Instant) -> Option<&'static str> {
        if !(1..=128).contains(&member.encode_utf16().count()) {
            return Some("invalid_member");
        }
        if state.held.contains(member) {
            return Some("member_in_use");
        }
        if state.held.len() >= self.limits.max_workers {
            return Some("worker_limit");
        }
        let Ok(usage) = self.reader.read(self.limits.cpu.is_some()) else {
            return Some("usage_unavailable");
        };
        let cpu_exhausted = if let Some(budget) = self.limits.cpu {
            let Some(counter) = usage.cpu_usage_usec else {
                return Some("usage_unavailable");
            };
            let last = state.last_cpu.replace(counter);
            if last.is_some_and(|last| counter < last) {
                state.cpu.clear();
                state.cpu.push_back((now, counter));
                return Some("usage_unavailable");
            }
            // Keep the last baseline at or before the window boundary. Limit
            // storage by sampling at most once per second, rounding usage up.
            while state
                .cpu
                .get(1)
                .is_some_and(|&(time, _)| now.duration_since(time) >= budget.window)
            {
                state.cpu.pop_front();
            }
            if state.cpu.back().is_none_or(|&(time, _)| {
                now.duration_since(time) >= Duration::from_secs(1).min(budget.window)
            }) {
                state.cpu.push_back((now, counter));
            }
            let baseline = state.cpu.front().expect("baseline sampled").1;
            u128::from(counter - baseline) >= budget.cpu_time.as_micros()
        } else {
            false
        };
        if usage.mem_available_bytes < self.limits.min_free_memory_bytes
            || self
                .limits
                .max_tree_rss_bytes
                .is_some_and(|limit| usage.tree_rss_bytes >= limit)
        {
            Some("memory")
        } else if self
            .limits
            .max_open_fds
            .is_some_and(|limit| usage.open_fds >= limit)
        {
            Some("fds")
        } else if self
            .limits
            .max_spool_bytes
            .is_some_and(|limit| usage.spool_bytes >= limit)
        {
            Some("spool")
        } else if cpu_exhausted {
            Some("cpu")
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_budget_recovers_when_old_usage_leaves_the_window() {
        let counter = std::cell::Cell::new(0);
        let scheduler = Scheduler::new(
            Limits {
                max_workers: 1,
                min_free_memory_bytes: 0,
                max_tree_rss_bytes: None,
                max_open_fds: None,
                max_spool_bytes: None,
                retry_after_seconds: 5,
                cpu: Some(CpuBudget {
                    window: Duration::from_secs(2),
                    cpu_time: Duration::from_secs(1),
                }),
            },
            |enabled: bool| {
                assert!(enabled);
                Ok(Usage {
                    mem_available_bytes: 0,
                    tree_rss_bytes: 0,
                    open_fds: 0,
                    spool_bytes: 0,
                    cpu_usage_usec: Some(counter.get()),
                })
            },
        )
        .unwrap();
        let start = Instant::now();
        let mut state = State::default();
        assert_eq!(scheduler.refusal(&mut state, "a", start), None);
        counter.set(1_000_000);
        assert_eq!(
            scheduler.refusal(&mut state, "a", start + Duration::from_secs(1)),
            Some("cpu")
        );
        assert_eq!(
            scheduler.refusal(&mut state, "a", start + Duration::from_secs(2)),
            Some("cpu")
        );
        assert_eq!(
            scheduler.refusal(&mut state, "a", start + Duration::from_secs(3)),
            None
        );
    }
}
