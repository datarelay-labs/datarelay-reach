//! Shared bookkeeping for registered browser workspaces.
use futures_util::future::BoxFuture;
use reach_sync::Mutex;
use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, Weak},
    time::Duration,
};
use tokio_util::sync::CancellationToken;

/// None is terminal for this attempt. Some(false) permits another probe.
pub trait Binding: Send + Sync {
    fn readiness(&self) -> BoxFuture<'_, Option<bool>>;
}

pub fn native_readiness(
    binding_invalid: bool,
    authenticated: Option<bool>,
    current_user_read: bool,
) -> Option<bool> {
    match (binding_invalid, authenticated, current_user_read) {
        (false, Some(true), true) => Some(true),
        (false, Some(false), _) => Some(false),
        _ => None,
    }
}

pub async fn wait_ready(
    binding: &dyn Binding,
    cancel: &CancellationToken,
    timeout_ms: u64,
    poll_ms: u64,
) -> Result<bool, &'static str> {
    if !(1..=300_000).contains(&timeout_ms) || !(1..=5000).contains(&poll_ms) {
        return Err("Invalid trusted readiness configuration");
    }
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Ok(false),
        _ = tokio::time::sleep(Duration::from_millis(timeout_ms)) => Ok(false),
        ready = async {
            loop {
                match binding.readiness().await {
                    Some(false) => tokio::time::sleep(Duration::from_millis(poll_ms)).await,
                    other => break other == Some(true),
                }
            }
        } => Ok(ready),
    }
}

pub fn native_site_end_state(reason: &str) -> &'static str {
    match reason {
        "expired" | "UPSTREAM_EXPIRED" | "UPSTREAM_SIGNED_OUT" => "closed_expired",
        "idle" => "closed_idle",
        "revoked" => "closed_revoked",
        _ => "closed_error",
    }
}

#[derive(Clone, Hash, PartialEq, Eq)]
pub struct SavedKey {
    pub member: String,
    pub site_id: String,
}

type RecordLock = tokio::sync::Mutex<()>;

#[derive(Default)]
pub struct Bookkeeping {
    parked: Mutex<HashMap<SavedKey, String>>,
    records: Mutex<HashMap<SavedKey, Weak<RecordLock>>>,
}

impl Bookkeeping {
    pub fn park(&self, key: SavedKey, origin: String) {
        self.parked.lock().unwrap().insert(key, origin);
    }

    pub fn is_parked(&self, key: &SavedKey, current_origin: &str) -> bool {
        self.parked
            .lock()
            .unwrap()
            .get(key)
            .is_some_and(|origin| origin == current_origin)
    }

    pub fn unpark(&self, key: &SavedKey) {
        self.parked.lock().unwrap().remove(key);
    }

    pub fn forget_member(&self, member: &str) {
        self.parked
            .lock()
            .unwrap()
            .retain(|key, _| key.member != member);
    }

    fn record_lock(&self, key: &SavedKey) -> Arc<RecordLock> {
        let mut records = self.records.lock().unwrap();
        records.retain(|_, lock| lock.strong_count() != 0);
        records.get(key).and_then(Weak::upgrade).unwrap_or_else(|| {
            let lock = Arc::new(RecordLock::new(()));
            records.insert(key.clone(), Arc::downgrade(&lock));
            lock
        })
    }

    /// Share one instance across all workspaces. State loads, writes and
    /// deletion use the same member/site lock, even after an origin change.
    pub async fn with_saved_record<T, F: Future<Output = T>>(
        &self,
        key: &SavedKey,
        operation: impl FnOnce() -> F,
    ) -> T {
        let _guard = self.record_lock(key).lock_owned().await;
        operation().await
    }
}

#[derive(Default)]
pub struct MemoryBinding(pub Mutex<Option<bool>>);

impl Binding for MemoryBinding {
    fn readiness(&self) -> BoxFuture<'_, Option<bool>> {
        Box::pin(async { *self.0.lock().unwrap() })
    }
}

/// The supervisor performs cleanup and provides worker-local readiness.
/// Cleanup must resolve true only when the worker binding has stopped.
pub trait ManagedBinding: Binding {
    fn close(&self) -> BoxFuture<'_, bool>;
}

impl ManagedBinding for MemoryBinding {
    fn close(&self) -> BoxFuture<'_, bool> {
        Box::pin(async {
            *self.0.lock().unwrap() = None;
            true
        })
    }
}

/// The caller holds the trusted lease and serializes competing close/replace
/// transitions. Keep accounting in place until the worker has stopped.
pub async fn release_after_close(
    leases: &reach_lease::LeaseManager,
    lease: &reach_lease::Lease,
    binding: &dyn ManagedBinding,
) -> Result<bool, reach_lease::Error> {
    if !binding.close().await {
        return Ok(false);
    }
    leases.release(lease)?;
    Ok(true)
}

impl Bookkeeping {
    /// The operation owns the unchanged record format and explicit commit.
    /// Loads that remove expired records must use this lock too.
    pub async fn with_saved_transaction<T>(
        &self,
        key: &SavedKey,
        store: reach_state::StateStore,
        operation: impl FnOnce(reach_state::Txn) -> std::io::Result<T> + Send + 'static,
    ) -> std::io::Result<T>
    where
        T: Send + 'static,
    {
        let guard = self.record_lock(key).lock_owned().await;
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            operation(store.begin()?)
        })
        .await
        .map_err(|_| std::io::Error::other("Saved record operation failed"))?
    }
}
