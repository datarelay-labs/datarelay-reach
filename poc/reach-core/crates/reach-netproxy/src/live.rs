//! The destination policy that is in force, for everybody who decides by it.
//!
//! It is replaced as a whole and asked at the moment of each decision. Nobody keeps a policy of their own: registration, a
//! browser's question for an address and the proxy that dials it hold this handle.
use crate::policy::DpPolicy;
use std::sync::{Arc, PoisonError, RwLock};

pub struct InForce {
    /// Counts every replacement, so that what was decided and what holds now can be told apart.
    pub generation: u64,
    pub policy: Arc<DpPolicy>,
}

#[derive(Clone)]
pub struct LivePolicy(Arc<RwLock<Arc<InForce>>>);

impl LivePolicy {
    pub fn new(generation: u64, policy: DpPolicy) -> Self {
        Self::of(generation, Arc::new(policy))
    }

    fn of(generation: u64, policy: Arc<DpPolicy>) -> Self {
        Self(Arc::new(RwLock::new(Arc::new(InForce {
            generation,
            policy,
        }))))
    }

    /// What is in force. One decision asks once and uses that answer to its end.
    pub fn now(&self) -> Arc<InForce> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn replace(&self, generation: u64, policy: DpPolicy) {
        let next = Arc::new(InForce {
            generation,
            policy: Arc::new(policy),
        });
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = next;
    }
}

impl From<DpPolicy> for LivePolicy {
    fn from(policy: DpPolicy) -> Self {
        Self::new(0, policy)
    }
}

impl From<Arc<DpPolicy>> for LivePolicy {
    fn from(policy: Arc<DpPolicy>) -> Self {
        Self::of(0, policy)
    }
}
