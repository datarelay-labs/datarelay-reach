use super::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub generation: u64,
    pub total: usize,
    pub browser_floor: usize,
    pub desktop_floor: usize,
    pub personal: usize,
    pub personal_desktops: usize,
    pub places: usize,
}
impl Policy {
    pub fn valid(self) -> bool {
        self.generation > 0
            && (1..=64).contains(&self.total)
            && self
                .browser_floor
                .checked_add(self.desktop_floor)
                .is_some_and(|n| n <= self.total)
            && (1..=64).contains(&self.personal)
            && (1..=64).contains(&self.personal_desktops)
            && (1..=16).contains(&self.places)
    }
}
#[derive(Debug)]
pub(super) struct Request {
    person: String,
    id: u64,
    since: Instant,
    reason: &'static str,
}
#[derive(Debug, Default)]
pub(super) struct Line {
    requests: VecDeque<Request>,
    next: u64,
}
impl Line {
    fn remove(&mut self, id: u64, served: bool) {
        let Some(i) = self.requests.iter().position(|r| r.id == id) else {
            return;
        };
        let person = self.requests.remove(i).unwrap().person;
        // Move the entire turn behind other people, preserving FIFO within each person.
        if served {
            self.requests
                .make_contiguous()
                .sort_by_key(|r| r.person == person);
        }
    }
}
struct Ticket {
    state: Arc<Mutex<State>>,
    class: usize,
    id: u64,
}
impl Drop for Ticket {
    fn drop(&mut self) {
        let mut s = self.state.lock().unwrap();
        s.lines[self.class].remove(self.id, false);
        s.changed.notify_waiters();
    }
}
impl State {
    fn count(&self, c: usize, p: &str) -> usize {
        self.people[c].get(p).copied().unwrap_or_default()
    }
    fn ceiling(&self, c: usize) -> usize {
        let floor = if c == 0 {
            self.policy.desktop_floor
        } else {
            self.policy.browser_floor
        };
        self.policy
            .total
            .saturating_sub(floor.max(self.people[1 - c].values().sum()))
    }
    fn personal_full(&self, c: usize, p: &str) -> bool {
        self.count(0, p) + self.count(1, p) >= self.policy.personal
            || c == 1 && self.count(1, p) >= self.policy.personal_desktops
    }
    pub(super) fn blocked(&self, c: usize, p: &str, id: Option<u64>) -> Option<&'static str> {
        if self.personal_full(c, p) {
            return Some("personal_limit");
        }
        let ceiling = self.ceiling(c);
        if self.people[c].values().sum::<usize>() >= ceiling {
            return Some("class_full");
        }
        let line = &self.lines[c].requests;
        if line.is_empty() {
            return None;
        }
        let people: HashSet<_> = self.people[c]
            .keys()
            .chain(line.iter().map(|r| &r.person))
            .collect();
        let share = (ceiling / people.len()).max(1);
        let eligible = |r: &&Request| !self.personal_full(c, &r.person);
        let first = line
            .iter()
            .filter(eligible)
            .find(|r| self.count(c, &r.person) < share)
            .or_else(|| line.iter().find(eligible));
        first.filter(|r| Some(r.id) != id).map(|_| "over_share")
    }
}
impl<R: UsageReader> Scheduler<R> {
    pub fn with_identity(
        mut self,
        identity: impl Fn(&str) -> String + Send + Sync + 'static,
    ) -> Self {
        self.identity = Arc::new(identity);
        self
    }
    pub fn apply(&self, policy: Policy) {
        assert!(policy.valid());
        let mut s = self.state.lock().unwrap();
        if policy.generation >= s.policy.generation {
            s.policy = policy;
            s.changed.notify_waiters();
        }
    }
    pub fn policy(&self) -> Policy {
        self.state.lock().unwrap().policy
    }
    pub fn report(&self) -> Value {
        let s = self.state.lock().unwrap();
        let class = |c: usize| json!({"held":s.people[c],"waiting":s.lines[c].requests.iter().enumerate().map(|(i,r)|json!({"person":r.person,"place":i+1,"wait_ms":r.since.elapsed().as_millis(),"reason":r.reason})).collect::<Vec<_>>()});
        let usage=self.reader.read(false).ok().map(|u|json!({"available":u.mem_available_bytes,"rss":u.tree_rss_bytes,"files":u.open_fds,"spool":u.spool_bytes}));
        json!({"policy":s.policy,"browser":class(0),"desktop":class(1),"used":s.total(),"refused":s.refused,"last_reason":s.last_reason,"usage":usage,"minimum_free":self.limits.min_free_memory_bytes,"max_rss":self.limits.max_tree_rss_bytes,"max_files":self.limits.max_open_fds,"max_spool":self.limits.max_spool_bytes})
    }
    pub async fn wait(
        &self,
        key: &str,
        desktop: bool,
        timeout: Duration,
    ) -> Result<Grant, Refusal> {
        let person = (self.identity)(key);
        let c = usize::from(desktop);
        let start = Instant::now();
        let (ticket, changed) = {
            let mut s = self.state.lock().unwrap();
            let places = s
                .lines
                .iter()
                .flat_map(|l| &l.requests)
                .filter(|r| r.person == person)
                .count();
            if places >= s.policy.places || s.lines[c].requests.len() >= 1024 {
                let reason = s.blocked(c, &person, None).unwrap_or("over_share");
                return Err(self.reject(&mut s, reason, 0));
            }
            let line = &mut s.lines[c];
            line.next += 1;
            let id = line.next;
            line.requests.push_back(Request {
                person: person.clone(),
                id,
                since: start,
                reason: "class_full",
            });
            (
                Ticket {
                    state: self.state.clone(),
                    class: c,
                    id,
                },
                s.changed.clone(),
            )
        };
        loop {
            // Register before examining the predicate so release cannot race the sleep.
            let notified = changed.notified();
            let remaining = {
                let mut s = self.state.lock().unwrap();
                let i = s.lines[c]
                    .requests
                    .iter()
                    .position(|r| r.id == ticket.id)
                    .unwrap();
                let left = timeout.saturating_sub(start.elapsed());
                if left.is_zero() {
                    let reason = s.lines[c].requests[i].reason;
                    return Err(self.reject(&mut s, reason, i + 1));
                }
                let reason = s
                    .blocked(c, &person, Some(ticket.id))
                    .or_else(|| self.resources(&mut s, Instant::now()));
                if let Some(reason) = reason {
                    s.lines[c].requests[i].reason = reason;
                } else {
                    s.lines[c].remove(ticket.id, true);
                    return Ok(self.take(&mut s, &person, desktop));
                }
                left
            };
            let _ = tokio::time::timeout(remaining.min(Duration::from_millis(100)), notified).await;
        }
    }
}
