//! Pure reservation accounting for future transport integration.
//! Owner keys and lease generations are trusted internal identifiers, not credentials.
//! Callers must serialize access and independently authenticate every request.
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease {
    instance: u64,
    owner: u64,
    generation: u64,
}
impl Lease {
    pub(crate) fn owner(self) -> u64 {
        self.owner
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Pending(Instant),
    Active,
    Bound,
    Draining,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LedgerError {
    InvalidLimit,
    InvalidDeadline,
    Closed,
    Busy,
    Capacity,
    Stale,
    Exhausted,
}

static NEXT_LEDGER: AtomicU64 = AtomicU64::new(1);
pub struct SessionLedger {
    instance: u64,
    limit: usize,
    generation: u64,
    closing: bool,
    entries: BTreeMap<u64, (Lease, State)>,
}
impl SessionLedger {
    pub fn new(limit: usize) -> Result<Self, LedgerError> {
        if !(1..=20).contains(&limit) {
            return Err(LedgerError::InvalidLimit);
        }
        let mut candidate = NEXT_LEDGER.load(Ordering::Relaxed);
        let instance = loop {
            let next = candidate.checked_add(1).ok_or(LedgerError::Exhausted)?;
            match NEXT_LEDGER.compare_exchange_weak(
                candidate,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(v) => break v,
                Err(v) => candidate = v,
            }
        };
        Ok(Self {
            instance,
            limit,
            generation: 0,
            closing: false,
            entries: BTreeMap::new(),
        })
    }
    pub fn reserve(
        &mut self,
        owner: u64,
        now: Instant,
        timeout: Duration,
    ) -> Result<Lease, LedgerError> {
        if self.closing {
            return Err(LedgerError::Closed);
        }
        if self.entries.contains_key(&owner) {
            return Err(LedgerError::Busy);
        }
        if self.entries.len() >= self.limit {
            return Err(LedgerError::Capacity);
        }
        if timeout.is_zero() || timeout > Duration::from_secs(120) {
            return Err(LedgerError::InvalidDeadline);
        }
        let deadline = now
            .checked_add(timeout)
            .ok_or(LedgerError::InvalidDeadline)?;
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(LedgerError::Exhausted)?;
        let lease = Lease {
            instance: self.instance,
            owner,
            generation: self.generation,
        };
        self.entries
            .insert(owner, (lease, State::Pending(deadline)));
        Ok(lease)
    }
    fn state_mut(&mut self, lease: Lease) -> Result<&mut State, LedgerError> {
        match self.entries.get_mut(&lease.owner) {
            Some((stored, state)) if *stored == lease => Ok(state),
            _ => Err(LedgerError::Stale),
        }
    }
    pub fn activate(&mut self, lease: Lease, now: Instant) -> Result<(), LedgerError> {
        if self.closing {
            return Err(LedgerError::Closed);
        }
        let state = self.state_mut(lease)?;
        match *state {
            State::Pending(deadline) if now < deadline => {
                *state = State::Active;
                Ok(())
            }
            State::Pending(_) => {
                *state = State::Draining;
                Err(LedgerError::Stale)
            }
            _ => Err(LedgerError::Stale),
        }
    }
    /// Exactly one Gateway may claim each active reservation. Clones share it.
    pub(crate) fn claim(&mut self, lease: Lease) -> Result<(), LedgerError> {
        if self.closing {
            return Err(LedgerError::Closed);
        }
        let s = self.state_mut(lease)?;
        if *s != State::Active {
            return Err(LedgerError::Busy);
        }
        *s = State::Bound;
        Ok(())
    }
    pub fn active(&self, lease: Lease) -> bool {
        !self.closing
            && matches!(self.entries.get(&lease.owner),Some((stored,State::Active|State::Bound)) if *stored==lease)
    }
    /// Logical invalidation precedes cleanup; no reservation is released here.
    pub fn invalidate(&mut self, lease: Lease) -> Result<(), LedgerError> {
        *self.state_mut(lease)? = State::Draining;
        Ok(())
    }
    pub fn expire_pending(&mut self, now: Instant) -> Vec<Lease> {
        let mut expired = Vec::new();
        for (lease, state) in self.entries.values_mut() {
            if matches!(*state,State::Pending(deadline) if now>=deadline) {
                *state = State::Draining;
                expired.push(*lease);
            }
        }
        expired
    }
    pub fn shutdown(&mut self) -> Vec<Lease> {
        self.closing = true;
        self.entries
            .values_mut()
            .map(|(lease, state)| {
                *state = State::Draining;
                *lease
            })
            .collect()
    }
    /// Only after confirmed cleanup; failed or hung disposal must retain capacity.
    pub fn finish_cleanup(&mut self, lease: Lease) -> Result<(), LedgerError> {
        if *self.state_mut(lease)? != State::Draining {
            return Err(LedgerError::Stale);
        }
        self.entries.remove(&lease.owner);
        Ok(())
    }
    pub fn reserved(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ttl() -> Duration {
        Duration::from_millis(10)
    }
    #[test]
    fn late_allocation_and_stale_completion_cannot_reactivate_or_release_new_lease() {
        let mut l = SessionLedger::new(1).unwrap();
        let now = Instant::now();
        let a = l.reserve(1, now, ttl()).unwrap();
        assert_eq!(l.activate(a, now + ttl()), Err(LedgerError::Stale));
        assert!(!l.active(a));
        assert_eq!(l.reserve(1, now, ttl()), Err(LedgerError::Busy));
        assert_eq!(l.reserve(2, now, ttl()), Err(LedgerError::Capacity));
        l.finish_cleanup(a).unwrap();
        let b = l.reserve(1, now, ttl()).unwrap();
        assert_ne!(a, b);
        assert_eq!(l.finish_cleanup(a), Err(LedgerError::Stale));
        assert_eq!(l.invalidate(a), Err(LedgerError::Stale));
        l.activate(b, now).unwrap();
        assert!(l.active(b));
        assert_eq!(l.reserved(), 1);
        assert_eq!(l.finish_cleanup(b), Err(LedgerError::Stale));
    }
    #[test]
    fn expiry_and_shutdown_invalidate_all_without_releasing_capacity() {
        let mut l = SessionLedger::new(3).unwrap();
        let now = Instant::now();
        let a = l.reserve(1, now, ttl()).unwrap();
        let b = l.reserve(2, now, ttl()).unwrap();
        let c = l.reserve(3, now, ttl()).unwrap();
        l.activate(b, now).unwrap();
        assert_eq!(l.expire_pending(now + ttl()), vec![a, c]);
        assert!(l.active(b));
        assert_eq!(l.shutdown(), vec![a, b, c]);
        assert!(!l.active(b));
        assert_eq!(l.reserved(), 3);
        assert_eq!(l.reserve(4, now, ttl()), Err(LedgerError::Closed));
        assert_eq!(l.activate(c, now), Err(LedgerError::Closed));
        l.finish_cleanup(a).unwrap();
        assert_eq!(l.reserved(), 2);
    }
    #[test]
    fn concurrent_reservations_are_serialized_and_bounded() {
        use std::sync::{Arc, Barrier, Mutex};
        let l = Arc::new(Mutex::new(SessionLedger::new(4).unwrap()));
        let gate = Arc::new(Barrier::new(16));
        let jobs: Vec<_> = (0..16)
            .map(|i| {
                let (l, g) = (l.clone(), gate.clone());
                std::thread::spawn(move || {
                    g.wait();
                    l.lock().unwrap().reserve(i, Instant::now(), ttl())
                })
            })
            .collect();
        let results: Vec<_> = jobs.into_iter().map(|j| j.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 4);
        assert_eq!(
            results
                .iter()
                .filter(|r| **r == Err(LedgerError::Capacity))
                .count(),
            12
        );
        assert_eq!(l.lock().unwrap().reserved(), 4);
    }
    #[test]
    fn rejects_invalid_configuration_and_requires_cleanup_after_revoke() {
        assert!(matches!(
            SessionLedger::new(0),
            Err(LedgerError::InvalidLimit)
        ));
        assert!(matches!(
            SessionLedger::new(21),
            Err(LedgerError::InvalidLimit)
        ));
        let mut l = SessionLedger::new(1).unwrap();
        let now = Instant::now();
        assert_eq!(
            l.reserve(1, now, Duration::ZERO),
            Err(LedgerError::InvalidDeadline)
        );
        let a = l.reserve(1, now, ttl()).unwrap();
        l.activate(a, now).unwrap();
        l.invalidate(a).unwrap();
        assert!(!l.active(a));
        assert_eq!(l.reserve(2, now, ttl()), Err(LedgerError::Capacity));
        l.finish_cleanup(a).unwrap();
        assert_eq!(l.reserved(), 0);
    }
    #[test]
    fn lease_cannot_cross_ledger_instances() {
        let now = Instant::now();
        let mut a = SessionLedger::new(1).unwrap();
        let mut b = SessionLedger::new(1).unwrap();
        let la = a.reserve(1, now, ttl()).unwrap();
        let lb = b.reserve(1, now, ttl()).unwrap();
        assert_ne!(la, lb);
        a.activate(la, now).unwrap();
        b.activate(lb, now).unwrap();
        assert!(!b.active(la));
        assert_eq!(b.invalidate(la), Err(LedgerError::Stale));
        assert!(b.active(lb));
    }
}
