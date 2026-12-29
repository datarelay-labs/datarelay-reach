//! Bounded turns for expensive password work. Leave one of four lanes for a signed-in person.
use std::{
    collections::VecDeque,
    sync::{Condvar, Mutex},
    time::{Duration, Instant},
};

#[derive(Default)]
struct State {
    active: usize,
    next: u64,
    line: VecDeque<(u64, String)>,
}
#[derive(Default)]
struct Slots(Mutex<State>, Condvar);
/// The turns of one sign-in service: three for people at the sign-in page, one that they cannot take away from somebody
/// who is signed in.
#[derive(Default)]
pub(in crate::member) struct Turns {
    public: Slots,
    session: Slots,
}
pub(in crate::member) struct Slot<'a>(&'a Slots);
impl Slots {
    fn take(&self, source: &str, limit: usize, timeout: Duration) -> Option<Slot<'_>> {
        let until = Instant::now() + timeout;
        let mut state = self.0.lock().unwrap();
        if state.line.len() >= 32 || state.line.iter().filter(|(_, key)| key == source).count() >= 4
        {
            return None;
        }
        state.next += 1;
        let ticket = state.next;
        state.line.push_back((ticket, source.to_owned()));
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                state.line.retain(|(id, _)| *id != ticket);
                self.1.notify_all();
                return None;
            }
            if state.active < limit && state.line.front().is_some_and(|(id, _)| *id == ticket) {
                state.active += 1;
                state.line.pop_front();
                state
                    .line
                    .make_contiguous()
                    .sort_by_key(|(_, key)| key == source);
                self.1.notify_all();
                return Some(Slot(self));
            }
            state = self.1.wait_timeout(state, left).unwrap().0;
        }
    }
}
impl Turns {
    pub(in crate::member) fn take(&self, source: &str, session: bool) -> Option<Slot<'_>> {
        let (pool, n) = if session {
            (&self.session, 1)
        } else {
            (&self.public, 3)
        };
        pool.take(source, n, Duration::from_secs(2))
    }
}
impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let Slots(state, changed) = self.0;
        state.lock().unwrap().active -= 1;
        changed.notify_all();
    }
}

#[test]
fn deadline_removes_a_turn() {
    let slots = Slots::default();
    let active = slots.take("a", 1, Duration::from_secs(1)).unwrap();
    assert!(slots.take("b", 1, Duration::from_millis(1)).is_none());
    assert!(slots.0.lock().unwrap().line.is_empty());
    drop(active);
    assert!(slots.take("c", 1, Duration::from_secs(1)).is_some());
}

#[test]
fn a_full_public_line_leaves_room_for_another_source_and_a_password_change() {
    let turns = Turns::default();
    let active: Vec<_> = (0..3)
        .map(|_| turns.take("flood", false).unwrap())
        .collect();
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| drop(turns.take("flood", false).unwrap()));
        }
        let until = Instant::now() + Duration::from_secs(1);
        let queued = || turns.public.0.lock().unwrap().line.len();
        while queued() < 4 {
            assert!(Instant::now() < until);
            std::thread::yield_now();
        }
        assert!(turns.take("flood", false).is_none());
        let _reset = turns.take("member", true).unwrap();
        scope.spawn(|| drop(turns.take("other", false).unwrap()));
        while queued() < 5 {
            assert!(Instant::now() < until);
            std::thread::yield_now();
        }
        drop(active);
    });
}
