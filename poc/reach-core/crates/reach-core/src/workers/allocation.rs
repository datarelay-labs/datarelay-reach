//! Shared registered-worker fence for optional adapters. No tenant is inferred from readiness.
use super::*;
use reach_lease::work::Scope;

pub(crate) struct Allocation {
    scope: Scope,
    site: String,
    pub(crate) worker: Arc<WorkerHandle>,
    pub(crate) lease: Lease,
    pub(crate) generation: u64,
    pub(crate) control_epoch: u64,
    control: Arc<Control>,
    _running: Operation,
}

impl Workers {
    pub(crate) async fn pin_allocation(&self, scope: &Scope, site: &str) -> Option<Allocation> {
        let pin = {
            let live = self.live.lock().await;
            let entry = live.get(&(scope.member.clone(), scope.work.clone(), site.to_owned()))?;
            Allocation {
                scope: scope.clone(),
                site: site.to_owned(),
                worker: entry.worker.clone(),
                lease: entry.lease.clone(),
                generation: entry.worker.generation(),
                control_epoch: entry.control.native_epoch.load(Ordering::Acquire),
                control: entry.control.clone(),
                _running: Operation::begin(&entry.control),
            }
        };
        (pin._running.admitted() && pin.current(self).await).then_some(pin)
    }
}

impl Allocation {
    /// Check immediately before dispatch and again before publishing bytes or an answer.
    pub(crate) async fn current(&self, workers: &Workers) -> bool {
        if !workers.connection_current(&self.scope.member)
            || !workers.settings.works.current(&self.scope)
            || !workers
                .settings
                .leases
                .snapshot()
                .is_ok_and(|s| s.leases().any(|l| l == &self.lease))
        {
            return false;
        }
        let live = workers.live.lock().await;
        let key = (
            self.scope.member.clone(),
            self.scope.work.clone(),
            self.site.clone(),
        );
        live.get(&key).is_some_and(|entry| {
            Arc::ptr_eq(&entry.worker, &self.worker)
                && Arc::ptr_eq(&entry.control, &self.control)
                && entry.worker.generation() == self.generation
                && entry.lease == self.lease
                && self.lease.member == self.scope.member
                && self.worker.ended().is_none()
                && !self.control.closed.load(Ordering::Acquire)
                && self.control.ready.load(Ordering::Acquire)
                && self.control.native_epoch.load(Ordering::Acquire) == self.control_epoch
        })
    }
}
