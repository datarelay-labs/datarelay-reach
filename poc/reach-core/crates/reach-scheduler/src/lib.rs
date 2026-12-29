//! Synchronous admission for per-member workers. A grant stays held until
//! explicitly released after cleanup, including when a handle is dropped.
mod line;
pub use line::Policy;
mod linux;
mod memory;
pub use linux::{cgroup_memory_current_path, LinuxUsageReader};
pub use memory::{memory_view, MemoryView};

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

/// Whether the memory of the group is under stress now, apart from how much of it is used.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MemoryStress {
    /// `some avg10` of the group's memory pressure (percent), if the kernel reports it.
    pub pressure_some_avg10: Option<f64>,
    /// The group's `high + max + oom + oom_kill` counters, if reported; they only grow.
    pub events: Option<u64>,
    /// The group's working set has reached its own ceiling.
    pub at_ceiling: bool,
}

/// When memory stress refuses an admission.
#[derive(Debug, Clone, Copy)]
pub struct StressLimits {
    /// Refuse at or above this `some avg10`.
    pub pressure_some_avg10: f64,
    /// Refuse for this long after a stress counter grew.
    pub event_window: Duration,
}

impl Default for StressLimits {
    fn default() -> Self {
        StressLimits {
            pressure_some_avg10: 25.0,
            event_window: Duration::from_secs(30),
        }
    }
}

pub trait UsageReader {
    fn read(&self, cpu_enabled: bool) -> io::Result<Usage>;
    /// The group's memory stress; `None` when the reader has no view of it.
    fn stress(&self) -> io::Result<Option<MemoryStress>> {
        Ok(None)
    }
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
    pub place: usize,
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
    /// Held beside the member's own worker (a desktop's), not in its place.
    additional: bool,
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
            let mut state = self.state.lock().expect("scheduler lock poisoned");
            let people = &mut state.people[usize::from(self.additional)];
            let count = people.get_mut(&self.member).unwrap();
            *count -= 1;
            if *count == 0 {
                people.remove(&self.member);
            }
            state.changed.notify_waiters();
            state.released_slots += 1;
            self.released = true;
        }
    }
}

#[derive(Debug, Default)]
struct State {
    people: [HashMap<String, usize>; 2],
    policy: Policy,
    lines: [line::Line; 2],
    changed: Arc<tokio::sync::Notify>,
    last_reason: Option<&'static str>,
    refused: usize,
    released_slots: u64,
    reused_slots: u64,
    cpu: VecDeque<(Instant, u64)>,
    last_cpu: Option<u64>,
    /// The last stress counter seen and when it last grew.
    stress_events: Option<u64>,
    stress_grew: Option<Instant>,
}

pub struct Scheduler<R> {
    limits: Limits,
    stress: Option<StressLimits>,
    /// How many of its own workers one member may hold at once.
    identity: Arc<dyn Fn(&str) -> String + Send + Sync>,
    reader: R,
    state: Arc<Mutex<State>>,
}

impl State {
    fn total(&self) -> usize {
        self.people.iter().flat_map(|m| m.values()).sum()
    }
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
            state: Arc::new(Mutex::new(State {
                policy: Policy {
                    generation: 1,
                    total: limits.max_workers,
                    personal: 1,
                    personal_desktops: 1,
                    places: 2,
                    ..Policy::default()
                },
                ..State::default()
            })),
            limits,
            stress: None,
            identity: Arc::new(str::to_owned),
            reader,
        })
    }

    /// Also refuses admission while the reader reports memory stress.
    pub fn with_memory_stress(mut self, limits: StressLimits) -> Self {
        self.stress = Some(limits);
        self
    }

    /// How many of its own workers one member may hold at once (default 1). Every one of them counts toward the worker
    /// limit and meets every other limit.
    pub fn with_member_workers(self, workers: usize) -> Self {
        let mut s = self.state.lock().unwrap();
        s.policy.personal = workers.max(1);
        s.policy.personal_desktops = workers.max(1);
        drop(s);
        self
    }

    /// One of the member's own workers: as many at a time as `with_member_workers` allows.
    pub fn admit(&self, member: &str) -> Result<Grant, Refusal> {
        self.admit_as(member, false)
    }

    /// A worker the member holds beside its own (a desktop's): the member may hold several, and each counts toward the
    /// worker limit and meets every other limit exactly as a member's own worker does.
    pub fn admit_additional(&self, member: &str) -> Result<Grant, Refusal> {
        self.admit_as(member, true)
    }

    fn admit_as(&self, member: &str, additional: bool) -> Result<Grant, Refusal> {
        let member = (self.identity)(member);
        let mut state = self.state.lock().unwrap();
        if !(1..=128).contains(&member.encode_utf16().count()) {
            return Err(self.reject(&mut state, "invalid_member", 0));
        }
        if let Some(reason) = state
            .blocked(usize::from(additional), &member, None)
            .or_else(|| self.resources(&mut state, Instant::now()))
        {
            return Err(self.reject(&mut state, reason, 0));
        }
        Ok(self.take(&mut state, &member, additional))
    }
    fn reject(&self, s: &mut State, reason: &'static str, place: usize) -> Refusal {
        s.refused += 1;
        s.last_reason = Some(reason);
        Refusal {
            reason,
            place,
            retry_after_seconds: self.limits.retry_after_seconds,
        }
    }
    fn take(&self, state: &mut State, member: &str, additional: bool) -> Grant {
        if state.released_slots > state.reused_slots {
            state.reused_slots += 1;
        }
        *state.people[usize::from(additional)]
            .entry(member.to_owned())
            .or_default() += 1;
        Grant {
            member: member.to_owned(),
            additional,
            state: self.state.clone(),
            released: false,
        }
    }

    pub fn slot_counters(&self) -> (u64, u64) {
        let state = self.state.lock().expect("scheduler lock poisoned");
        (state.released_slots, state.reused_slots)
    }

    pub fn status(&self) -> (usize, usize, usize) {
        let state = self.state.lock().expect("scheduler lock poisoned");
        (state.total(), state.policy.total, state.refused)
    }

    #[cfg(test)]
    fn refusal(&self, state: &mut State, member: &str, now: Instant) -> Option<&'static str> {
        let _ = member;
        self.resources(state, now)
    }
    fn resources(&self, state: &mut State, now: Instant) -> Option<&'static str> {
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
        let stressed = match self.stress {
            None => false,
            Some(limits) => match self.reader.stress() {
                Ok(None) => false,
                Ok(Some(stress)) => {
                    let grew = stress.events.is_some_and(|events| {
                        let grew = state.stress_events.is_some_and(|last| events > last);
                        state.stress_events = Some(events);
                        grew
                    });
                    if grew {
                        state.stress_grew = Some(now);
                    }
                    stress.at_ceiling
                        || stress
                            .pressure_some_avg10
                            .is_some_and(|pressure| pressure >= limits.pressure_some_avg10)
                        || state.stress_grew.is_some_and(|at| {
                            now.saturating_duration_since(at) < limits.event_window
                        })
                }
                Err(_) => return Some("usage_unavailable"),
            },
        };
        if usage.mem_available_bytes < self.limits.min_free_memory_bytes
            || self
                .limits
                .max_tree_rss_bytes
                .is_some_and(|limit| usage.tree_rss_bytes >= limit)
        {
            Some("memory")
        } else if stressed {
            Some("memory_pressure")
        } else if self
            .limits
            .max_open_fds
            .is_some_and(|limit| usage.open_fds >= limit)
            || self
                .limits
                .max_spool_bytes
                .is_some_and(|limit| usage.spool_bytes >= limit)
        {
            Some("files")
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

    struct Probe {
        stress: std::cell::Cell<Option<MemoryStress>>,
        broken: std::cell::Cell<bool>,
        tree_rss: std::cell::Cell<u64>,
    }

    impl UsageReader for Probe {
        fn read(&self, _: bool) -> io::Result<Usage> {
            Ok(Usage {
                mem_available_bytes: 1 << 30,
                tree_rss_bytes: self.tree_rss.get(),
                open_fds: 0,
                spool_bytes: 0,
                cpu_usage_usec: None,
            })
        }
        fn stress(&self) -> io::Result<Option<MemoryStress>> {
            if self.broken.get() {
                return Err(io::Error::other("unreadable"));
            }
            Ok(self.stress.get())
        }
    }

    fn probe() -> Probe {
        Probe {
            stress: Default::default(),
            broken: Default::default(),
            tree_rss: Default::default(),
        }
    }

    fn stressed_scheduler(probe: Probe, watch: bool) -> Scheduler<Probe> {
        let scheduler = Scheduler::new(
            Limits {
                max_workers: 4,
                min_free_memory_bytes: 0,
                max_tree_rss_bytes: Some(1 << 20),
                max_open_fds: None,
                max_spool_bytes: None,
                retry_after_seconds: 5,
                cpu: None,
            },
            probe,
        )
        .unwrap();
        if watch {
            scheduler.with_memory_stress(StressLimits::default())
        } else {
            scheduler
        }
    }

    fn calm(events: Option<u64>) -> MemoryStress {
        MemoryStress {
            pressure_some_avg10: Some(0.0),
            events,
            at_ceiling: false,
        }
    }

    #[test]
    fn memory_stress_refuses_only_while_it_lasts_and_only_when_watched() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let scheduler = stressed_scheduler(probe(), true);
        let mut state = State::default();
        // Nothing reported, or a calm group: admitted.
        assert_eq!(scheduler.refusal(&mut state, "a", at(0)), None);
        scheduler.reader.stress.set(Some(calm(Some(5))));
        assert_eq!(scheduler.refusal(&mut state, "a", at(1)), None);
        // Pressure at the limit refuses, just under it does not.
        let pressured = |pressure| MemoryStress {
            pressure_some_avg10: Some(pressure),
            ..calm(Some(5))
        };
        scheduler.reader.stress.set(Some(pressured(25.0)));
        assert_eq!(
            scheduler.refusal(&mut state, "a", at(2)),
            Some("memory_pressure")
        );
        scheduler.reader.stress.set(Some(pressured(24.9)));
        assert_eq!(scheduler.refusal(&mut state, "a", at(3)), None);
        // A group at its ceiling refuses.
        scheduler.reader.stress.set(Some(MemoryStress {
            at_ceiling: true,
            ..calm(Some(5))
        }));
        assert_eq!(
            scheduler.refusal(&mut state, "a", at(4)),
            Some("memory_pressure")
        );
        // A counter that grew refuses for the window after the growth, and not after it.
        scheduler.reader.stress.set(Some(calm(Some(6))));
        assert_eq!(
            scheduler.refusal(&mut state, "a", at(10)),
            Some("memory_pressure")
        );
        assert_eq!(
            scheduler.refusal(&mut state, "a", at(39)),
            Some("memory_pressure")
        );
        assert_eq!(scheduler.refusal(&mut state, "a", at(40)), None);
        scheduler.reader.stress.set(Some(calm(Some(7))));
        assert_eq!(
            scheduler.refusal(&mut state, "a", at(41)),
            Some("memory_pressure")
        );
        // The same counter again, or one that restarted lower, is not growth.
        scheduler.reader.stress.set(Some(calm(Some(7))));
        assert_eq!(scheduler.refusal(&mut state, "a", at(80)), None);
        scheduler.reader.stress.set(Some(calm(Some(0))));
        assert_eq!(scheduler.refusal(&mut state, "a", at(81)), None);
        scheduler.reader.stress.set(Some(calm(None)));
        assert_eq!(scheduler.refusal(&mut state, "a", at(82)), None);
        // A reader that cannot tell is not a calm group.
        scheduler.reader.broken.set(true);
        assert_eq!(
            scheduler.refusal(&mut state, "a", at(83)),
            Some("usage_unavailable")
        );
    }

    #[test]
    fn the_stress_of_a_group_is_not_looked_at_unless_asked_for_and_memory_use_still_comes_first() {
        let start = Instant::now();
        let unwatched = stressed_scheduler(probe(), false);
        unwatched.reader.stress.set(Some(MemoryStress {
            pressure_some_avg10: Some(99.0),
            events: Some(1),
            at_ceiling: true,
        }));
        assert_eq!(unwatched.refusal(&mut State::default(), "a", start), None);
        let watched = stressed_scheduler(probe(), true);
        watched.reader.stress.set(Some(MemoryStress {
            at_ceiling: true,
            ..calm(None)
        }));
        watched.reader.tree_rss.set(1 << 20);
        assert_eq!(
            watched.refusal(&mut State::default(), "a", start),
            Some("memory")
        );
        watched.reader.tree_rss.set((1 << 20) - 1);
        assert_eq!(
            watched.refusal(&mut State::default(), "a", start),
            Some("memory_pressure")
        );
    }

    fn idle(
        max_workers: usize,
        tree_rss_limit: Option<u64>,
        tree_rss: u64,
    ) -> Scheduler<impl UsageReader> {
        Scheduler::new(
            Limits {
                max_workers,
                min_free_memory_bytes: 0,
                max_tree_rss_bytes: tree_rss_limit,
                max_open_fds: None,
                max_spool_bytes: None,
                retry_after_seconds: 5,
                cpu: None,
            },
            move |_: bool| {
                Ok(Usage {
                    mem_available_bytes: u64::MAX,
                    tree_rss_bytes: tree_rss,
                    open_fds: 0,
                    spool_bytes: 0,
                    cpu_usage_usec: None,
                })
            },
        )
        .unwrap()
    }

    #[test]
    fn mixed_matrix_reuses_only_a_confirmed_release() {
        for n in [1, 5, 10] {
            let scheduler = idle(n * 2, None, 0).with_member_workers(2);
            let mut grants = Vec::new();
            for i in 0..n {
                let member = format!("member-{i}");
                grants.push(scheduler.admit(&member).unwrap());
                grants.push(scheduler.admit_additional(&member).unwrap());
            }
            assert_eq!(scheduler.status(), (2 * n, 2 * n, 0));
            assert_eq!(
                scheduler.admit("overflow").unwrap_err().reason,
                "class_full"
            );
            let mut last = grants.pop().unwrap();
            last.observe_cleanup(Cleanup::Incomplete);
            assert!(scheduler.admit("overflow").is_err());
            assert_eq!(scheduler.slot_counters(), (0, 0));
            last.observe_cleanup(Cleanup::ConfirmedGone);
            last.release();
            assert_eq!(scheduler.slot_counters(), (1, 0));
            grants.push(scheduler.admit("replacement").unwrap());
            assert_eq!(scheduler.slot_counters(), (1, 1));
            for mut grant in grants {
                grant.release();
            }
            assert_eq!(scheduler.status(), (0, 2 * n, 2));
        }
    }

    #[test]
    fn a_worker_held_beside_the_members_own_counts_toward_the_same_limit() {
        let scheduler = idle(3, None, 0).with_member_workers(3);
        let mut browser = scheduler.admit("rick").unwrap();
        // A member may hold several beside its own worker, and each takes a place.
        let mut first = scheduler.admit_additional("rick").unwrap();
        let mut second = scheduler.admit_additional("rick").unwrap();
        assert_eq!(scheduler.status(), (3, 3, 0));
        for refused in [scheduler.admit("bob"), scheduler.admit_additional("bob")] {
            assert_eq!(refused.unwrap_err().reason, "class_full");
        }
        // A place is given back once, and only the grant that held it gives it back.
        first.release();
        first.release();
        assert_eq!(scheduler.status().0, 2);
        let mut other = scheduler.admit("bob").unwrap();
        assert_eq!(scheduler.status().0, 3);
        assert_eq!(
            scheduler.admit_additional("rick").unwrap_err().reason,
            "class_full"
        );
        // The member's browser leaving does not free what it did not hold.
        browser.release();
        assert_eq!(scheduler.status().0, 2);
        assert!(scheduler.admit("rick").is_ok());
        second.release();
        other.release();
        // Invalid members are refused for a desktop as for a browser.
        for member in ["", &"x".repeat(129)] {
            assert_eq!(
                scheduler.admit_additional(member).unwrap_err().reason,
                "invalid_member"
            );
        }
    }

    #[test]
    fn a_member_may_hold_as_many_workers_of_its_own_as_it_is_allowed_and_no_more() {
        let scheduler = idle(5, None, 0).with_member_workers(3);
        let mut grants: Vec<_> = (0..3).map(|_| scheduler.admit("rick").unwrap()).collect();
        // The fourth is the member's own limit, not the host's.
        assert_eq!(
            scheduler.admit("rick").unwrap_err().reason,
            "personal_limit"
        );
        // Another member is unaffected, and every worker counts toward the host's limit.
        let mut bob = scheduler.admit("bob").unwrap();
        assert_eq!(scheduler.status(), (4, 5, 1));
        assert!(scheduler.admit("bob").is_ok());
        assert_eq!(scheduler.admit("carol").unwrap_err().reason, "class_full");
        // A place goes back once; the member then holds one fewer and may take another.
        grants[0].release();
        grants[0].release();
        assert_eq!(scheduler.status().0, 4);
        assert!(scheduler.admit("rick").is_ok());
        assert_eq!(
            scheduler.admit("rick").unwrap_err().reason,
            "personal_limit"
        );
        // By default a member holds one.
        let single = idle(5, None, 0);
        assert!(single.admit("rick").is_ok());
        assert_eq!(single.admit("rick").unwrap_err().reason, "personal_limit");
        bob.release();
    }

    #[test]
    fn a_worker_held_beside_the_members_own_meets_the_memory_limit_too() {
        let scheduler = idle(4, Some(1 << 20), 2 << 20);
        assert_eq!(scheduler.admit("rick").unwrap_err().reason, "memory");
        assert_eq!(
            scheduler.admit_additional("rick").unwrap_err().reason,
            "memory"
        );
        assert_eq!(scheduler.status(), (0, 4, 2));
    }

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
