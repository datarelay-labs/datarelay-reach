//! Trusted asynchronous adapter boundary. No credentials, network endpoint,
//! raw response, or model-authored identity enters this interface.
use crate::{
    audit::AuditTrail,
    gateway::{Dispatch, NativeOutcome, NativeRead, ReadGateway},
    session_ledger::{Lease, LedgerError, SessionLedger},
};
use serde_json::{json, Value};
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    runtime::Handle,
    sync::{watch, Mutex as AsyncMutex, Notify},
    time::{timeout, Instant},
};

pub type AdapterFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
/// Implementation must own the isolated native session and verify identity
/// before and after protected reads. dispose() may return true ONLY once all
/// adapter activity and resources have actually terminated, even if an
/// earlier read/logout future was cancelled. No retry on uncertain logout.
pub trait NativeAdapter: Send + Sync + 'static {
    fn read(&self, op: NativeRead) -> AdapterFuture<'_, NativeOutcome>;
    fn logout(&self) -> AdapterFuture<'_, bool>;
    fn dispose(&self) -> AdapterFuture<'_, bool>;
}
#[derive(Clone, Copy)]
pub struct Limits {
    pub read: Duration,
    pub cleanup: Duration,
    pub lifetime: Duration,
}
impl Limits {
    fn valid(self) -> bool {
        [self.read, self.cleanup]
            .iter()
            .all(|d| !d.is_zero() && *d <= Duration::from_secs(120))
            && !self.lifetime.is_zero()
            && self.lifetime <= Duration::from_secs(3600)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum End {
    Revoked,
    Logout,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EndResult {
    logout_verified: bool,
    disposed: bool,
}
struct Ending {
    kind: End,
    result: watch::Receiver<Option<EndResult>>,
}
struct Shared {
    gateway: ReadGateway,
    audit: AuditTrail,
    ledger: Arc<Mutex<SessionLedger>>,
    lease: Lease,
    adapter: Arc<dyn NativeAdapter>,
    limits: Limits,
    expires: Instant,
    ending: Mutex<Option<Ending>>,
    native_gate: AsyncMutex<()>,
    stopped: Arc<Notify>,
    cancel: watch::Sender<bool>,
    transport_end: watch::Sender<Option<End>>,
    runtime: Handle,
}
#[derive(Clone)]
pub struct BoundSession(Arc<Shared>);
fn fail(s: &str) -> Value {
    json!({"status":s})
}
/// Same six names and argument schemas as the existing lifecycle-enabled JS gateway.
pub fn lifecycle_tools() -> Value {
    let mut v = crate::gateway::tools();
    let a = v.as_array_mut().expect("tool array");
    let empty = json!({"type":"object","properties":{},"additionalProperties":false});
    a.push(json!({"name":"authenticate","description":"Check native sign-in status; authentication uses the trusted web interface, never credentials in tools","inputSchema":empty}));
    a.push(json!({"name":"logout","description":"Close this binding and log out only this native session","inputSchema":empty}));
    v
}
impl BoundSession {
    pub fn new(
        ledger: Arc<Mutex<SessionLedger>>,
        lease: Lease,
        adapter: Arc<dyn NativeAdapter>,
        limits: Limits,
        initially_authenticated: bool,
    ) -> Result<Self, LedgerError> {
        if !limits.valid() {
            return Err(LedgerError::InvalidDeadline);
        }
        let runtime = Handle::try_current().map_err(|_| LedgerError::Closed)?;
        let gateway = ReadGateway::new(ledger.clone(), lease, initially_authenticated)?;
        let session = Self(Arc::new(Shared {
            gateway,
            audit: AuditTrail::default(),
            ledger,
            lease,
            adapter,
            limits,
            expires: Instant::now() + limits.lifetime,
            ending: Mutex::new(None),
            native_gate: AsyncMutex::new(()),
            stopped: Arc::new(Notify::new()),
            cancel: watch::channel(false).0,
            transport_end: watch::channel(None).0,
            runtime: runtime.clone(),
        }));
        let keep = session.clone();
        let expires = session.0.expires;
        let stopped = session.0.stopped.clone();
        runtime.spawn(async move {
            if tokio::time::timeout_at(expires, stopped.notified())
                .await
                .is_err()
            {
                keep.end(End::Revoked);
            }
        });
        Ok(session)
    }
    /// Trusted handle; keep across MCP reconnect and session teardown.
    pub fn audit(&self) -> AuditTrail {
        self.0.audit.clone()
    }
    pub(crate) fn lease(&self) -> Lease {
        self.0.lease
    }
    pub(crate) fn belongs_to(&self, l: &Arc<Mutex<SessionLedger>>) -> bool {
        Arc::ptr_eq(&self.0.ledger, l)
    }
    pub(crate) fn stop_receiver(&self) -> watch::Receiver<Option<End>> {
        self.0.transport_end.subscribe()
    }
    // Only the terminal logout response may drain; new requests are already denied.
    pub(crate) fn logout_drain(&self) -> Duration {
        self.0.limits.cleanup + Duration::from_secs(2)
    }
    pub(crate) fn begin_revoke(&self) {
        self.end(End::Revoked);
    }
    /// Trusted process controller: wake on expiry, logout, or invalidation.
    pub async fn wait_terminal(&self) {
        let mut stopped = self.0.cancel.subscribe();
        let _ = stopped.wait_for(|v| *v).await;
    }
    pub fn active(&self) -> bool {
        self.0.gateway.active() && Instant::now() < self.0.expires
    }
    // Caller must own a live Tokio runtime. Start cleanup once; no request
    // cancellation may restart a logout or free capacity without proof.
    fn end(&self, requested: End) -> Option<(End, watch::Receiver<Option<EndResult>>)> {
        let mut ending = self.0.ending.lock().ok()?;
        if let Some(e) = ending.as_ref() {
            return Some((e.kind, e.result.clone()));
        }
        let requested = {
            let mut l = self.0.ledger.lock().ok()?;
            let kind = if l.active(self.0.lease) && Instant::now() < self.0.expires {
                requested
            } else {
                End::Revoked
            };
            l.invalidate(self.0.lease).ok()?;
            kind
        };
        self.0.cancel.send_replace(true);
        self.0.transport_end.send_replace(Some(requested));
        self.0.stopped.notify_one();
        let (tx, rx) = watch::channel(None);
        *ending = Some(Ending {
            kind: requested,
            result: rx.clone(),
        });
        let s = self.0.clone();
        self.0.runtime.spawn(async move {
            let started = std::time::Instant::now();
            let logout_verified = requested == End::Logout
                && timeout(s.limits.read, async {
                    let _lock = s.native_gate.lock().await;
                    s.adapter.logout().await
                })
                .await
                    == Ok(true);
            // A stalled dispose may finish later. Retain capacity until then.
            let _gate = s.native_gate.lock().await;
            let disposed = s.adapter.dispose().await;
            let disposed = disposed
                && s.ledger
                    .lock()
                    .is_ok_and(|mut l| l.finish_cleanup(s.lease).is_ok());
            s.audit.cleanup(
                if requested == End::Logout {
                    "logout"
                } else {
                    "revoke"
                },
                disposed,
                started,
            );
            let _ = tx.send(Some(EndResult {
                logout_verified,
                disposed,
            }));
        });
        Some((requested, rx))
    }
    async fn wait_end(&self, mut rx: watch::Receiver<Option<EndResult>>) -> Option<EndResult> {
        timeout(self.0.limits.cleanup, async {
            loop {
                if let Some(v) = *rx.borrow_and_update() {
                    return Some(v);
                }
                if rx.changed().await.is_err() {
                    return None;
                }
            }
        })
        .await
        .ok()
        .flatten()
    }
    pub async fn revoke(&self) -> bool {
        match self.end(End::Revoked) {
            Some((_, rx)) => self.wait_end(rx).await.is_some_and(|v| v.disposed),
            None => false,
        }
    }
    /// The timer also runs in the owning runtime while no requests arrive.
    pub async fn expire_if_due(&self) -> bool {
        if Instant::now() < self.0.expires {
            return false;
        }
        self.revoke().await
    }
    pub async fn invoke(&self, tool: &str, args: &Value) -> Value {
        let audit = self.0.audit.start(tool, args);
        let mut result = self.invoke_inner(tool, args).await;
        audit.finish(&result);
        crate::error_contract::attach(&mut result);
        result
    }
    async fn invoke_inner(&self, tool: &str, args: &Value) -> Value {
        if tool == "logout" || tool == "authenticate" {
            if !args.as_object().is_some_and(|v| v.is_empty()) {
                return fail("INVALID_INPUT");
            }
            if tool == "logout" {
                if Instant::now() >= self.0.expires {
                    self.end(End::Revoked);
                    return fail("AUTH_REQUIRED");
                }
                let Some((kind, rx)) = self.end(End::Logout) else {
                    return fail("AUTH_REQUIRED");
                };
                if kind != End::Logout {
                    return fail("AUTH_REQUIRED");
                }
                return match self.wait_end(rx).await {
                    Some(v) if v.logout_verified => {
                        json!({"status":"OK","native_logout_verified":true,"post_logout_read_denied":true})
                    }
                    _ => fail("OUTCOME_UNKNOWN"),
                };
            }
        }
        if !self.active() {
            self.end(End::Revoked);
            if tool == "authenticate" {
                return json!({"status":"AUTH_REQUIRED","action":"RECONNECT_VIA_WEB_LOGIN"});
            }
            return fail("AUTH_REQUIRED");
        }
        let native_tool = if tool == "authenticate" {
            "auth_status"
        } else {
            tool
        };
        let result = match self.0.gateway.begin(native_tool, args) {
            Dispatch::Immediate(v) => v,
            Dispatch::Native(f) => {
                let deadline = (Instant::now() + self.0.limits.read).min(self.0.expires);
                let mut guard = CancelOnDrop(Some(self.clone()));
                let mut cancel = self.0.cancel.subscribe();
                let outcome = tokio::select! {biased;
                    _=cancel.wait_for(|v|*v)=>NativeOutcome::IdentityLost,
                    r=tokio::time::timeout_at(deadline,async{
                        let _lock=self.0.native_gate.lock().await;
                        if !self.active(){return NativeOutcome::IdentityLost}
                        self.0.adapter.read(f.operation()).await
                    })=>r.unwrap_or(NativeOutcome::Timeout),
                };
                guard.0 = None;
                if Instant::now() >= self.0.expires {
                    self.end(End::Revoked);
                    drop(f);
                    fail("AUTH_REQUIRED")
                } else {
                    f.complete(outcome)
                }
            }
        };
        if !self.0.gateway.active() {
            self.end(End::Revoked);
        }
        if tool == "authenticate" && result["status"] == "OK" {
            if !self.active() {
                return json!({"status":"AUTH_REQUIRED","action":"RECONNECT_VIA_WEB_LOGIN"});
            }
            let a = result["authenticated"] == true;
            return json!({"status":"OK","authenticated":a,"action":if a{"NONE"}else{"SIGN_IN_VIA_TRUSTED_WEB"}});
        }
        result
    }
}

// Cancellation may occur before a response is returned. Invalidate and start
// the same one-shot teardown; the adapter owns quiescence of native activity.
struct CancelOnDrop(Option<BoundSession>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(s) = self.0.take() {
            s.end(End::Revoked);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant as StdInstant;
    struct Fake {
        reads: AtomicUsize,
        logouts: AtomicUsize,
        disposals: AtomicUsize,
        started: Notify,
        release: Notify,
        hold_read: bool,
        hold_dispose: bool,
        dispose_ok: bool,
    }
    impl Fake {
        fn new(hold_read: bool, hold_dispose: bool, dispose_ok: bool) -> Arc<Self> {
            Arc::new(Self {
                reads: AtomicUsize::new(0),
                logouts: AtomicUsize::new(0),
                disposals: AtomicUsize::new(0),
                started: Notify::new(),
                release: Notify::new(),
                hold_read,
                hold_dispose,
                dispose_ok,
            })
        }
    }
    impl NativeAdapter for Fake {
        fn read(&self, op: NativeRead) -> AdapterFuture<'_, NativeOutcome> {
            Box::pin(async move {
                self.reads.fetch_add(1, Ordering::SeqCst);
                self.started.notify_one();
                if self.hold_read {
                    std::future::pending::<()>().await
                }
                match op {
                    NativeRead::Status => NativeOutcome::Authenticated,
                    NativeRead::CurrentUser => NativeOutcome::CurrentUserVerified,
                }
            })
        }
        fn logout(&self) -> AdapterFuture<'_, bool> {
            Box::pin(async move {
                self.logouts.fetch_add(1, Ordering::SeqCst);
                true
            })
        }
        fn dispose(&self) -> AdapterFuture<'_, bool> {
            Box::pin(async move {
                self.disposals.fetch_add(1, Ordering::SeqCst);
                if self.hold_dispose {
                    self.release.notified().await
                }
                self.dispose_ok
            })
        }
    }
    fn limits() -> Limits {
        Limits {
            read: Duration::from_millis(40),
            cleanup: Duration::from_millis(30),
            lifetime: Duration::from_secs(2),
        }
    }
    fn setup(fake: Arc<Fake>, limits: Limits) -> (Arc<Mutex<SessionLedger>>, Lease, BoundSession) {
        let mut l = SessionLedger::new(1).unwrap();
        let now = StdInstant::now();
        let a = l.reserve(1, now, Duration::from_secs(1)).unwrap();
        l.activate(a, now).unwrap();
        let l = Arc::new(Mutex::new(l));
        let s = BoundSession::new(l.clone(), a, fake, limits, true).unwrap();
        (l, a, s)
    }
    #[tokio::test]
    async fn duplicate_claim_and_logout_are_one_shot() {
        let f = Fake::new(false, false, true);
        let (l, a, s) = setup(f.clone(), limits());
        assert!(matches!(
            BoundSession::new(l.clone(), a, f.clone(), limits(), true),
            Err(LedgerError::Busy)
        ));
        assert_eq!(s.invoke("authenticate", &json!({})).await["action"], "NONE");
        let args = json!({});
        let (a, b) = tokio::join!(s.invoke("logout", &args), s.invoke("logout", &args));
        assert_eq!(a["status"], "OK");
        assert_eq!(a, b);
        assert_eq!(f.logouts.load(Ordering::SeqCst), 1);
        assert_eq!(f.disposals.load(Ordering::SeqCst), 1);
        assert_eq!(l.lock().unwrap().reserved(), 0);
        assert_eq!(
            s.invoke("auth_status", &args).await["status"],
            "AUTH_REQUIRED"
        );
    }
    #[tokio::test]
    async fn cancelled_request_retains_capacity_until_actual_cleanup() {
        let f = Fake::new(true, true, true);
        let (l, _, s) = setup(f.clone(), limits());
        let audit = s.audit();
        let c = s.clone();
        let task = tokio::spawn(async move { c.invoke("auth_status", &json!({})).await });
        f.started.notified().await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(!s.active());
        assert!(!s.revoke().await);
        assert_eq!(l.lock().unwrap().reserved(), 1);
        f.release.notify_one();
        assert!(s.revoke().await);
        assert_eq!(l.lock().unwrap().reserved(), 0);
        assert_eq!(f.disposals.load(Ordering::SeqCst), 1);
        assert_eq!(f.logouts.load(Ordering::SeqCst), 0);
        let events = audit.snapshot().events;
        assert!(events.iter().any(|e| e.status == "CANCELLED"));
        assert!(events.iter().any(|e| e.status == "DISPOSED"));
    }
    #[tokio::test]
    async fn timeout_and_failed_dispose_fail_closed() {
        let f = Fake::new(true, false, false);
        let (l, _, s) = setup(f.clone(), limits());
        assert_eq!(
            s.invoke("auth_status", &json!({})).await["status"],
            "UPSTREAM_TIMEOUT"
        );
        assert!(!s.active());
        assert!(!s.revoke().await);
        assert_eq!(l.lock().unwrap().reserved(), 1);
        assert_eq!(f.disposals.load(Ordering::SeqCst), 1);
        assert_eq!(
            s.invoke("logout", &json!({})).await["status"],
            "AUTH_REQUIRED"
        );
        assert_eq!(f.logouts.load(Ordering::SeqCst), 0);
    }
    #[tokio::test]
    async fn idle_expiry_disposes_without_request() {
        let f = Fake::new(false, false, true);
        let mut lim = limits();
        lim.lifetime = Duration::from_millis(10);
        let (l, _, s) = setup(f.clone(), lim);
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if l.lock().unwrap().reserved() == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await
            }
        })
        .await
        .unwrap();
        assert!(!s.active());
        assert_eq!(f.disposals.load(Ordering::SeqCst), 1);
    }
    #[tokio::test]
    async fn revoke_cancels_inflight_read_and_orphan_expiry_releases() {
        let f = Fake::new(true, false, true);
        let (l, _, s) = setup(f.clone(), limits());
        let c = s.clone();
        let job = tokio::spawn(async move { c.invoke("auth_status", &json!({})).await });
        f.started.notified().await;
        assert!(s.revoke().await);
        assert_eq!(job.await.unwrap()["status"], "AUTH_REQUIRED");
        assert_eq!(l.lock().unwrap().reserved(), 0);
        let f = Fake::new(false, false, true);
        let mut lim = limits();
        lim.lifetime = Duration::from_millis(10);
        let (l, _, s) = setup(f.clone(), lim);
        drop(s);
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if l.lock().unwrap().reserved() == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await
            }
        })
        .await
        .unwrap();
        assert_eq!(f.disposals.load(Ordering::SeqCst), 1);
    }
    #[tokio::test]
    async fn audit_survives_cleanup_and_isolated_sessions() {
        let f = Fake::new(false, false, true);
        let (_, _, s) = setup(f, limits());
        let audit = s.audit();
        assert_eq!(
            s.invoke("search_operations", &json!({})).await["status"],
            "OK"
        );
        assert_eq!(
            s.invoke(
                "execute_operation",
                &json!({"operation_id":"user.current","parameters":{"password":"never-log"}})
            )
            .await["status"],
            "INVALID_INPUT"
        );
        let (_, _, other) = setup(Fake::new(false, false, true), limits());
        assert!(other.audit().snapshot().events.is_empty());
        assert!(s.revoke().await);
        drop(s);
        let events = audit.snapshot().events;
        assert_eq!(events.len(), 3);
        assert_eq!(events[1].operation, Some("user.current"));
        assert_eq!(events[2].status, "DISPOSED");
        assert!(!format!("{events:?}").contains("never-log"));
        assert!(other.revoke().await);
    }
}
