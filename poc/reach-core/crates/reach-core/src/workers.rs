use crate::{
    config::private_dir,
    now,
    tools::{ArtifactAnswer, ArtifactOp, PageCall, PageOutcome},
};
use axum::http::HeaderMap;
use futures_util::future::BoxFuture;
use reach_artifact::{ArtifactStore, Env, SharedUsage, Spool, StoreConfig};
use reach_compose::{
    adopt_artifact, lend_artifacts, return_lent, Lending, Lent, SiteDirectory, SiteLookup,
};
use reach_gateway::{
    member::{
        console::{SiteActivation, Workspace},
        MemberAuth,
    },
    site_ticket,
    sites::{Registry, Site},
    viewer::{DriverCall, Frame, LeaseOptions, SocketDriver, Viewer, ViewerDriver, ViewerStream},
};
use reach_lease::{Lease, LeaseManager};
use reach_netproxy::proxy::{Context, Destinations, PeerProbe, Proxy, ProxyConfig};
use reach_scheduler::LinuxUsageReader;
use reach_state::{legacy, StateStore};
use reach_supervisor::{
    CloseMode, RequestOptions, Supervisor, WorkerHandle, WorkerKind, WorkerLimits,
};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    fs, io,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use uuid::Uuid;
use zeroize::Zeroizing;

tokio::task_local! {
    pub(crate) static MEMBER_HEADERS: HeaderMap;
}

pub(crate) struct Directory(pub Registry, pub MemberAuth);

impl SiteDirectory for Directory {
    fn lookup(&self, member: &str, origin: &str) -> SiteLookup {
        if self.1.member_fingerprint(member).is_none() {
            return SiteLookup::Unavailable;
        }
        site_lookup(self.0.list(member), origin)
    }
}

fn site_lookup(records: Result<Vec<Site>, &'static str>, origin: &str) -> SiteLookup {
    match records {
        Err(_) => SiteLookup::Unavailable,
        Ok(sites) => sites
            .into_iter()
            .find(|site| site.origin == origin)
            .map_or(SiteLookup::Unregistered, |site| {
                SiteLookup::Registered(site.site_id.to_string())
            }),
    }
}

pub(crate) struct Settings {
    /// What the Core's per-worker proxy asks for an address, and how it reads a peer's certificate.
    pub destinations: Arc<dyn Destinations>,
    pub probe: Arc<dyn PeerProbe>,
    pub supervisor: Arc<Supervisor<LinuxUsageReader>>,
    pub leases: Arc<LeaseManager>,
    pub registry: Registry,
    pub auth: MemberAuth,
    pub viewer: Viewer,
    pub store: StateStore,
    pub state_key: Zeroizing<[u8; 32]>,
    pub artifact_root: PathBuf,
    pub idle: Duration,
    pub headless: bool,
}

pub(crate) struct Workers {
    pub settings: Settings,
    pub stopping: Arc<AtomicBool>,
    live: tokio::sync::Mutex<HashMap<String, Live>>,
    artifact_usage: Arc<SharedUsage>,
}

struct Live {
    lease: Lease,
    site: Site,
    /// The worker's proxy. The Core owns it for exactly as long as the worker: it is closed with the worker.
    proxy: Arc<Proxy>,
    worker: Arc<WorkerHandle>,
    control: Arc<Control>,
    artifacts: ArtifactStore<ArtifactSession>,
    spool: PathBuf,
    viewer_url: String,
}

/// What a connector may learn about a member's open site.
pub(crate) struct LiveState {
    pub(crate) site: String,
    pub(crate) ready: bool,
    pub(crate) restored: bool,
}

struct ArtifactSession(Arc<Control>);

impl Env for ArtifactSession {
    fn now_ms(&self) -> i64 {
        now() as i64
    }
    fn new_id(&self) -> String {
        // The store's own identity form: lower-case hexadecimal groups of 8-4-4-4-12.
        Uuid::new_v4().to_string()
    }
    fn authenticated(&self) -> bool {
        self.0.ready.load(Ordering::Acquire) && !self.0.closed.load(Ordering::Acquire)
    }
}

struct Control {
    ready: AtomicBool,
    /// The session was restored from saved state and the person has not signed in since: the application's
    /// acceptance of it is not confirmed.
    restored: AtomicBool,
    closed: AtomicBool,
    last_activity: Mutex<Instant>,
    return_attempt: Mutex<Option<HeaderMap>>,
}

impl Control {
    fn new(ready: bool) -> Self {
        Self {
            ready: AtomicBool::new(ready),
            restored: AtomicBool::new(ready),
            closed: AtomicBool::new(false),
            last_activity: Mutex::new(Instant::now()),
            return_attempt: Mutex::new(None),
        }
    }

    fn touch(&self) {
        *self.last_activity.lock().unwrap() = Instant::now();
    }
}

// The gateway has already admitted this viewer UUID and its member. Keep the
// credential proof only while the authenticated HTTP return request is in flight.
struct ReturnAttempt<'a> {
    control: &'a Control,
    completed: bool,
}
impl Drop for ReturnAttempt<'_> {
    fn drop(&mut self) {
        self.control.return_attempt.lock().unwrap().take();
        if !self.completed {
            self.control.closed.store(true, Ordering::Release);
        }
    }
}

struct Driver {
    socket: SocketDriver,
    control: Arc<Control>,
}

impl ViewerDriver for Driver {
    fn lifetime(&self) -> tokio::sync::watch::Receiver<bool> {
        self.socket.lifetime()
    }
    fn load_issue(&self) -> Value {
        self.socket.load_issue()
    }
    fn open_stream(&self) -> BoxFuture<'_, Result<ViewerStream, u16>> {
        ViewerDriver::open_stream(&self.socket)
    }

    fn stop_stream<'a>(
        &'a self,
        frames: &'a tokio::sync::watch::Receiver<Option<Frame>>,
    ) -> BoxFuture<'a, ()> {
        ViewerDriver::stop_stream(&self.socket, frames)
    }
    fn wrote<'a>(
        &'a self,
        frames: &'a tokio::sync::watch::Receiver<Option<Frame>>,
        count: u32,
    ) -> BoxFuture<'a, ()> {
        ViewerDriver::wrote(&self.socket, frames, count)
    }

    fn call(&self, call: DriverCall) -> BoxFuture<'_, Value> {
        Box::pin(async move {
            if self.control.closed.load(Ordering::Acquire) && !matches!(call, DriverCall::End) {
                return json!(409);
            }
            if matches!(call, DriverCall::GiveBack) {
                let Ok(headers) = MEMBER_HEADERS.try_with(Clone::clone) else {
                    return json!(409);
                };
                let mut attempt = {
                    let mut pending = self.control.return_attempt.lock().unwrap();
                    if pending.is_some() || self.control.closed.load(Ordering::Acquire) {
                        return json!(409);
                    }
                    *pending = Some(headers);
                    ReturnAttempt {
                        control: &self.control,
                        completed: false,
                    }
                };
                self.control.touch();
                let answer = self.socket.call(call).await;
                attempt.completed = true;
                return answer;
            }
            if matches!(call, DriverCall::Input(..) | DriverCall::SwitchTab(_)) {
                self.control.touch();
            }
            self.socket.call(call).await
        })
    }
}

fn request(
    worker: &WorkerHandle,
    operation: &str,
    args: Value,
    deadline_ms: u64,
) -> reach_supervisor::Reply {
    request_with(worker, operation, args, deadline_ms, None)
}

fn request_with(
    worker: &WorkerHandle,
    operation: &str,
    args: Value,
    deadline_ms: u64,
    cancel: Option<reach_supervisor::CancelToken>,
) -> reach_supervisor::Reply {
    worker.request(
        operation,
        args,
        RequestOptions {
            deadline_ms,
            cancel,
        },
    )
}

fn verified_return(auth: &MemberAuth, member: &str, headers: Option<&HeaderMap>) -> bool {
    headers.is_some_and(|headers| {
        auth.same_origin(headers) && auth.identify(headers).as_deref() == Some(member)
    })
}

#[derive(Debug, PartialEq, Eq)]
enum HandBack {
    Approved,
    Refused,
    Retire,
}

fn decide_hand_back(
    verify: impl Fn() -> bool,
    return_control: impl FnOnce() -> bool,
    verdict: impl FnOnce(bool) -> bool,
) -> HandBack {
    let returned = verify() && return_control();
    let approved = returned && verify();
    let acknowledged = verdict(approved);
    if approved && acknowledged {
        HandBack::Approved
    } else if returned {
        HandBack::Retire
    } else {
        HandBack::Refused
    }
}

impl Workers {
    pub fn new(settings: Settings, stopping: Arc<AtomicBool>) -> Arc<Self> {
        Arc::new(Self {
            settings,
            stopping,
            live: Default::default(),
            artifact_usage: Default::default(),
        })
    }

    /// Opens a site for the member whose console request is in flight (the trusted sign-in route).
    async fn open(&self, member: &str, id: &str) -> SiteActivation {
        let current = || {
            !self.stopping.load(Ordering::Acquire)
                && MEMBER_HEADERS
                    .try_with(|headers| {
                        self.settings.auth.identify(headers).as_deref() == Some(member)
                    })
                    .unwrap_or(false)
        };
        self.open_while(member, id, &current).await
    }

    /// Opens a site for a connector call: the connection's grant names the member, who must still exist.
    pub(crate) async fn open_for_connection(&self, member: &str, id: &str) -> SiteActivation {
        let current = || {
            !self.stopping.load(Ordering::Acquire)
                && self.settings.auth.member_fingerprint(member).is_some()
        };
        self.open_while(member, id, &current).await
    }

    async fn open_while(
        &self,
        member: &str,
        id: &str,
        current: &(dyn Fn() -> bool + Sync),
    ) -> SiteActivation {
        if !current() {
            return SiteActivation::SiteUnavailable;
        }
        let mut live = self.live.lock().await;
        if !current() {
            return SiteActivation::SiteUnavailable;
        }
        if let Some(entry) = live.get(member) {
            if entry.site.site_id.to_string() != id || entry.control.closed.load(Ordering::Acquire)
            {
                return SiteActivation::SiteBusy;
            }
            entry.control.touch();
            return if entry.control.ready.load(Ordering::Acquire) {
                SiteActivation::Ready
            } else {
                SiteActivation::Login(entry.viewer_url.clone())
            };
        }
        let Ok(sites) = self.settings.registry.list(member) else {
            return SiteActivation::SiteUnavailable;
        };
        let Some(site) = sites
            .into_iter()
            .find(|site| site.site_id.to_string() == id)
        else {
            return SiteActivation::SiteUnavailable;
        };
        let Ok(target) = self
            .settings
            .registry
            .prepare(site.kind, site.origin.clone())
            .await
        else {
            return SiteActivation::SiteUnavailable;
        };
        if target.origin != site.origin || !current() {
            return SiteActivation::SiteUnavailable;
        }
        let settings = &self.settings;
        let Ok(session) = settings
            .leases
            .open_session(member, &Uuid::new_v4().to_string())
        else {
            return SiteActivation::LimitExceeded;
        };
        let Ok(lease) = settings.leases.acquire_site(&session, id) else {
            let _ = settings.leases.close_session(&session);
            return SiteActivation::SiteBusy;
        };
        match self.launch(lease.clone(), site, target).await {
            Ok(entry) => {
                if !current() {
                    self.close(entry, false).await;
                    return SiteActivation::SiteUnavailable;
                }
                let outcome = if entry.control.ready.load(Ordering::Acquire) {
                    SiteActivation::Ready
                } else {
                    SiteActivation::Login(entry.viewer_url.clone())
                };
                live.insert(member.to_owned(), entry);
                outcome
            }
            Err(failure) => {
                let _ = settings.leases.close_session(&session);
                failure
            }
        }
    }

    async fn launch(
        &self,
        lease: Lease,
        site: Site,
        target: reach_netproxy::Target,
    ) -> Result<Live, SiteActivation> {
        let settings = &self.settings;
        let supervisor = Arc::clone(&settings.supervisor);
        let member = lease.member.clone();
        let saved = restore(&settings.store, &settings.state_key, &lease.member, &site)
            .map_err(|_| SiteActivation::OutcomeUnknown)?;
        let headless = settings.headless;
        // The browser reaches the network only through this proxy: it decides every address, pins the site's
        // certificate and relays every byte. It exists before the worker and ends with it.
        let connect_address = target
            .connect_address
            .parse()
            .map_err(|_| SiteActivation::SiteUnavailable)?;
        let proxy = Arc::new(
            Proxy::open(ProxyConfig {
                context: Context::Site {
                    origin: target.origin.clone(),
                    pin: target.pin.clone(),
                    connect_address: Some(connect_address),
                    native_certificate_exception: target.source
                        == reach_netproxy::policy::Source::Operator,
                },
                destinations: settings.destinations.clone(),
                probe: settings.probe.clone(),
                diagnostics: None,
                now_ms: wall_clock_ms,
            })
            .map_err(|_| SiteActivation::SiteUnavailable)?,
        );
        let proxy_arguments = {
            let (username, password) = proxy.credentials();
            json!({ "port": proxy.address().port(), "username": username, "password": password })
        };
        let (worker, ready) = tokio::task::spawn_blocking(move || {
            let worker = supervisor.spawn(WorkerKind::Browser, &member, WorkerLimits {
                hello_timeout: Duration::from_secs(10),
                ..WorkerLimits::default()
            }).map_err(|error| match error {
                reach_supervisor::SpawnError::Refused(_) => SiteActivation::LimitExceeded,
                _ => SiteActivation::SiteUnavailable,
            })?;
            let mut args = json!({
                "kind":"registered", "origin":target.origin, "pin":target.pin,
                "connectAddress":target.connect_address,
                "nativeCertificateException":target.source == reach_netproxy::policy::Source::Operator,
                "headless":headless, "loginTtlMs":300_000, "sessionTtlMs":86_400_000, "idleTtlMs":null,
                "proxy":proxy_arguments
            });
            if let Some(saved) = saved {
                let allocated = request(&worker, "allocate", json!({}), 10_000);
                if !allocated.is_ok() {
                    return Err(SiteActivation::SiteUnavailable);
                }
                args["restore"] = worker.stage_state(&saved).map_err(|_| SiteActivation::OutcomeUnknown)?;
            }
            let reply = request(&worker, "open", args, 60_000);
            if !reply.is_ok() {
                return Err(SiteActivation::SiteUnavailable);
            }
            let result = worker.read_result(&reply).map_err(|_| SiteActivation::OutcomeUnknown)?;
            let ready = result["pageIds"].as_array().is_some_and(|ids| !ids.is_empty());
            if !ready && result["viewer"]["socket"] != "viewer.sock" {
                return Err(SiteActivation::ViewerUnavailable);
            }
            Ok((Arc::new(worker), ready))
        }).await.map_err(|_| SiteActivation::OutcomeUnknown)??;

        let control = Arc::new(Control::new(ready));
        let mut viewer_url = String::new();
        if !ready {
            let path = worker
                .verified_profile()
                .ok_or(SiteActivation::ViewerUnavailable)?;
            let socket = SocketDriver::connect(path.join("viewer.sock"))
                .await
                .map_err(|_| SiteActivation::ViewerUnavailable)?;
            let view = settings
                .viewer
                .attach(
                    LeaseOptions {
                        owner: lease.member.clone(),
                        secondary: false,
                        generic: true,
                        site_origin: Some(site.origin.clone()),
                    },
                    Arc::new(Driver {
                        socket,
                        control: control.clone(),
                    }),
                )
                .map_err(|_| SiteActivation::ViewerUnavailable)?;
            viewer_url = format!("{}/native-login/{}/", settings.auth.origin(), view.id);
        }
        let spool = settings.artifact_root.join(&lease.id);
        private_dir(&spool).map_err(|_| SiteActivation::OutcomeUnknown)?;
        let artifacts = ArtifactStore::new(
            ArtifactSession(control.clone()),
            StoreConfig {
                origin: site.origin.clone(),
                evict_delivered: true,
                spool: Some(Spool::new(spool.clone(), self.artifact_usage.clone())),
                limits: Default::default(),
                shared: self.artifact_usage.clone(),
            },
        );
        self.events(worker.clone(), control.clone(), lease.clone(), site.clone());
        Ok(Live {
            lease,
            site,
            proxy,
            worker,
            control,
            artifacts,
            spool,
            viewer_url,
        })
    }

    fn events(&self, worker: Arc<WorkerHandle>, control: Arc<Control>, lease: Lease, site: Site) {
        let auth = self.settings.auth.clone();
        let registry = self.settings.registry.clone();
        let leases = self.settings.leases.clone();
        let stopping = self.stopping.clone();
        tokio::task::spawn_blocking(move || {
            while worker.ended().is_none() && !control.closed.load(Ordering::Acquire) {
                let Some(event) = worker.next_event(Duration::from_millis(200)) else {
                    continue;
                };
                match event.name.as_str() {
                    "binding_ended" => {
                        control.closed.store(true, Ordering::Release);
                    }
                    "hand_back_requested" => {
                        let is_current = || {
                            !stopping.load(Ordering::Acquire)
                                && !control.closed.load(Ordering::Acquire)
                                && leases.snapshot().is_ok_and(|snapshot| {
                                    snapshot.leases().any(|stored| stored == &lease)
                                })
                                && registry
                                    .list(&lease.member)
                                    .is_ok_and(|sites| sites.contains(&site))
                                && verified_return(
                                    &auth,
                                    &lease.member,
                                    control.return_attempt.lock().unwrap().as_ref(),
                                )
                        };
                        let outcome = decide_hand_back(
                            is_current,
                            || {
                                request(&worker, "return_control", json!({}), 25_000)
                                    .result
                                    .is_some_and(|result| result["returned"] == true)
                            },
                            |approved| {
                                request(
                                    &worker,
                                    "hand_back_verdict",
                                    json!({"granted":approved}),
                                    5_000,
                                )
                                .is_ok()
                            },
                        );
                        match outcome {
                            HandBack::Approved => {
                                control.restored.store(false, Ordering::Release);
                                control.ready.store(true, Ordering::Release);
                                control.touch();
                            }
                            HandBack::Retire => control.closed.store(true, Ordering::Release),
                            HandBack::Refused => (),
                        }
                    }
                    _ => (),
                }
            }
        });
    }

    /// The member's open browser for the site, with its control; nothing once it has ended.
    async fn route(&self, member: &str, site: &str) -> Option<(Arc<WorkerHandle>, Arc<Control>)> {
        let live = self.live.lock().await;
        let entry = live.get(member).filter(|entry| {
            entry.site.site_id.to_string() == site && !entry.control.closed.load(Ordering::Acquire)
        })?;
        Some((entry.worker.clone(), entry.control.clone()))
    }

    /// The pages the member's open browser for the site has now.
    pub(crate) async fn pages(&self, member: &str, site: &str) -> Option<Vec<String>> {
        let (worker, _) = self.route(member, site).await?;
        tokio::task::spawn_blocking(move || {
            let reply = request(&worker, "pages", json!({}), 10_000);
            let result = reply
                .is_ok()
                .then(|| worker.read_result(&reply).ok())
                .flatten()?;
            (result["status"] == "OK")
                .then(|| {
                    result["pageIds"].as_array().map(|ids| {
                        ids.iter()
                            .filter_map(|id| id.as_str().map(str::to_owned))
                            .collect()
                    })
                })
                .flatten()
        })
        .await
        .ok()
        .flatten()
    }

    /// Runs one page operation in the member's open browser for the site. The operation keeps the browser awake;
    /// it ends with the caller's cancellation, and the worker's own deadline bounds it.
    pub(crate) async fn page_call(&self, member: &str, site: &str, call: PageCall) -> PageOutcome {
        let Some((worker, control)) = self.route(member, site).await else {
            return PageOutcome::Gone;
        };
        control.touch();
        let cancel = reach_supervisor::CancelToken::new();
        let forward = {
            let cancel = cancel.clone();
            let token = call.cancellation.clone();
            tokio::spawn(async move {
                token.cancelled().await;
                cancel.cancel();
            })
        };
        let operation = call.operation;
        let args = json!({"pageId": call.page, "input": call.input});
        let deadline_ms = call.deadline_ms;
        let outcome = tokio::task::spawn_blocking(move || {
            let reply = request_with(&worker, &operation, args, deadline_ms, Some(cancel));
            match reply.status.as_str() {
                "OK" => match worker.read_result(&reply) {
                    Ok(result) if result["body"].is_object() => PageOutcome::Done {
                        pages: result["pageIds"]
                            .as_array()
                            .map(|ids| {
                                ids.iter()
                                    .filter_map(|id| id.as_str().map(str::to_owned))
                                    .collect()
                            })
                            .unwrap_or_default(),
                        body: result["body"].clone(),
                    },
                    Ok(result) if result["status"].is_string() => PageOutcome::Bare(result),
                    _ => PageOutcome::Gone,
                },
                "DEADLINE_EXCEEDED" => PageOutcome::Timeout,
                "CANCELLED" => PageOutcome::Cancelled,
                "BUSY" => PageOutcome::Busy,
                _ => PageOutcome::Gone,
            }
        })
        .await
        .unwrap_or(PageOutcome::Gone);
        forward.abort();
        control.touch();
        outcome
    }

    /// A connector's member still exists and the Core is not stopping.
    pub(crate) fn connection_current(&self, member: &str) -> bool {
        !self.stopping.load(Ordering::Acquire)
            && self.settings.auth.member_fingerprint(member).is_some()
    }

    /// The member's open registered site, if one is open and has not ended.
    pub(crate) async fn live_state(&self, member: &str) -> Option<LiveState> {
        let live = self.live.lock().await;
        let entry = live
            .get(member)
            .filter(|entry| !entry.control.closed.load(Ordering::Acquire))?;
        Some(LiveState {
            site: entry.site.site_id.to_string(),
            ready: entry.control.ready.load(Ordering::Acquire),
            restored: entry.control.restored.load(Ordering::Acquire),
        })
    }

    /// Drops the member's saved sign-in for the site, so the next opening asks the person to sign in again.
    pub(crate) fn forget_saved_sign_in(&self, member: &str, id: &str) -> bool {
        let Ok(sites) = self.settings.registry.list(member) else {
            return false;
        };
        let Some(site) = sites.iter().find(|site| site.site_id.to_string() == id) else {
            return false;
        };
        (|| {
            let mut tx = self.settings.store.begin()?;
            tx.delete("session-state", &state_path(member, site))?;
            tx.commit()
        })()
        .is_ok()
    }

    /// The one stable link that opens a site's own sign-in screen for the member (never a viewer address).
    pub(crate) fn login_link(&self, id: &str) -> String {
        format!(
            "{}/native-login/site-add?site_id={id}",
            self.settings.auth.origin()
        )
    }

    pub async fn tick(&self) {
        let Ok(mut live) = self.live.try_lock() else {
            return;
        };
        let expired: Vec<_> = live
            .iter_mut()
            .filter_map(|(member, entry)| {
                entry.artifacts.tick();
                (entry.control.closed.load(Ordering::Acquire)
                    || entry.worker.ended().is_some()
                    || (entry.control.last_activity.lock().unwrap().elapsed()
                        >= self.settings.idle
                        && entry.control.return_attempt.lock().unwrap().is_none()))
                .then(|| member.clone())
            })
            .collect();
        for member in expired {
            if let Some(entry) = live.remove(&member) {
                let _ = self.close(entry, true).await;
            }
        }
    }

    async fn close(&self, mut entry: Live, save: bool) -> bool {
        entry.control.closed.store(true, Ordering::Release);
        let store = self.settings.store.clone();
        let key = self.settings.state_key.clone();
        let registry = self.settings.registry.clone();
        let manager = self.settings.leases.clone();
        tokio::task::spawn_blocking(move || {
            let eligible = save && entry.control.ready.load(Ordering::Acquire);
            let saved = if eligible {
                let snapshot = request(&entry.worker, "close", json!({"phase":"snapshot"}), 10_000);
                let capture = || {
                    if !snapshot.is_ok() {
                        return Err(io::Error::other("browser snapshot unavailable"));
                    }
                    let result = entry
                        .worker
                        .read_result(&snapshot)
                        .map_err(|_| io::Error::other("browser snapshot unavailable"))?;
                    let registered = registry
                        .list(&entry.lease.member)
                        .map_err(io::Error::other)?;
                    if !registered.contains(&entry.site) {
                        return Ok(false);
                    }
                    persist(&store, &key, &entry.lease.member, &entry.site, result)
                };
                capture()
            } else {
                Ok(false)
            };
            let preserved = saved.as_ref().is_ok_and(|saved| *saved);
            let dispose = request(
                &entry.worker,
                "close",
                json!({"phase":"dispose","preserve":preserved}),
                10_000,
            );
            // Dispose has acknowledged the explicit preserve verdict. Finish the
            // supervisor's process/profile cleanup without issuing a second snapshot.
            let clean = entry.worker.close(CloseMode::Immediate);
            entry.proxy.close();
            entry.artifacts.close();
            let spool_clean = fs::remove_dir_all(entry.spool).is_ok();
            let released = clean
                && (manager.close_session(&entry.lease.session).is_ok()
                    || manager.snapshot().is_ok_and(|snapshot| {
                        snapshot.session_state(&entry.lease.session).is_none()
                    }));
            released
                && spool_clean
                && saved.is_ok()
                && (dispose.is_ok() || entry.worker.ended() == Some(true) && !eligible)
        })
        .await
        .unwrap_or(false)
    }

    /// One operation on the artifact store of the member's open worker for the site. A take-over moves a worker's artifact
    /// as a verified file, never as base64, into the lease's own store, and the worker's copy is released only after the
    /// store holds it; the lease lock is held for the transfer (bounded by the worker's 60 s take deadline): tick, close
    /// and a second open of the same member wait for it, so a transfer never races a lease that ends.
    pub(crate) async fn artifact(
        &self,
        member: &str,
        site: &str,
        operation: ArtifactOp,
    ) -> Option<ArtifactAnswer> {
        let mut live = self.live.lock().await;
        let entry = live.get_mut(member).filter(|entry| {
            entry.site.site_id.to_string() == site && !entry.control.closed.load(Ordering::Acquire)
        })?;
        entry.control.touch();
        Some(match operation {
            ArtifactOp::List => ArtifactAnswer::Reply(entry.artifacts.list()),
            ArtifactOp::Read { id, options } => {
                ArtifactAnswer::Read(entry.artifacts.read(&id, &options))
            }
            ArtifactOp::Acknowledge {
                ticket,
                start,
                length,
            } => {
                entry.artifacts.acknowledge(&ticket, start, length);
                ArtifactAnswer::Done
            }
            ArtifactOp::Adopt { worker_artifact } => ArtifactAnswer::Reply(
                tokio::task::block_in_place(|| {
                    adopt_artifact(&*entry.worker, &mut entry.artifacts, &worker_artifact)
                })
                .reply,
            ),
            ArtifactOp::Put { input } => ArtifactAnswer::Reply(entry.artifacts.put(&input)),
        })
    }

    /// The Core lends files it holds (`ids` in the lease's store) to the member's open worker as verified uploads, without
    /// base64; the answer names the worker's own upload records, or why nothing was lent (all or nothing). The lease lock is
    /// held for the transfer, as for [`Workers::adopt_artifact`]. The MCP tools that call this arrive with MS-6C.
    #[allow(dead_code)]
    pub async fn lend_artifacts(&self, member: &str, ids: &[String]) -> Option<Lending> {
        let mut live = self.live.lock().await;
        let entry = live.get_mut(member)?;
        Some(tokio::task::block_in_place(|| {
            lend_artifacts(&*entry.worker, &mut entry.artifacts, ids)
        }))
    }

    /// Lets go of what [`Workers::lend_artifacts`] lent once the browser is done with it.
    #[allow(dead_code)]
    pub async fn return_lent(&self, member: &str, lent: &Lent) -> Option<usize> {
        let live = self.live.lock().await;
        let entry = live.get(member)?;
        Some(tokio::task::block_in_place(|| {
            return_lent(&*entry.worker, lent)
        }))
    }

    pub async fn drain_admission(&self) {
        drop(self.live.lock().await);
    }

    pub async fn close_all(&self) -> bool {
        let mut live = self.live.lock().await;
        let results =
            futures_util::future::join_all(live.drain().map(|(_, entry)| self.close(entry, true)))
                .await;
        results.into_iter().all(|result| result)
    }
}

impl Workspace for Workers {
    fn revoke<'a>(&'a self, member: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let mut live = self.live.lock().await;
            let clean = match live.remove(member) {
                Some(entry) => self.close(entry, false).await,
                None => true,
            };
            let deleted = (|| {
                let sites = self
                    .settings
                    .registry
                    .list(member)
                    .map_err(io::Error::other)?;
                let mut tx = self.settings.store.begin()?;
                for site in sites {
                    tx.delete("session-state", &state_path(member, &site))?;
                }
                tx.commit()
            })();
            clean && deleted.is_ok()
        })
    }

    fn activate<'a>(&'a self, member: &'a str, site: &'a str) -> BoxFuture<'a, SiteActivation> {
        Box::pin(self.open(member, site))
    }

    fn close_site<'a>(&'a self, member: &'a str, site: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let mut live = self.live.lock().await;
            if live
                .get(member)
                .is_some_and(|entry| entry.site.site_id.to_string() == site)
            {
                return self.close(live.remove(member).unwrap(), true).await;
            }
            true
        })
    }

    fn site_status(&self, member: &str, site: &str) -> Option<&'static str> {
        let live = self.live.try_lock().ok()?;
        let entry = live
            .get(member)
            .filter(|entry| entry.site.site_id.to_string() == site)?;
        Some(if entry.control.ready.load(Ordering::Acquire) {
            "OK"
        } else {
            "AUTH_REQUIRED"
        })
    }
}

impl site_ticket::Workspace for Workers {
    fn activate<'a>(
        &'a self,
        member: &'a str,
        site: &'a Site,
        scope: Option<Uuid>,
    ) -> BoxFuture<'a, site_ticket::Open> {
        Box::pin(async move {
            use site_ticket::Open;
            if scope.is_some() {
                return Open::Refused("CONNECT_VIA_ASSISTANT");
            }
            match self.open(member, &site.site_id.to_string()).await {
                SiteActivation::Ready => Open::Ready,
                SiteActivation::Login(url) => url
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .and_then(|id| Uuid::parse_str(id).ok())
                    .map_or(Open::Refused("VIEWER_UNAVAILABLE"), Open::Viewer),
                SiteActivation::SiteBusy => Open::Refused("SITE_BUSY"),
                SiteActivation::LimitExceeded => Open::Refused("LIMIT_EXCEEDED"),
                SiteActivation::OutcomeUnknown => Open::Refused("OUTCOME_UNKNOWN"),
                _ => Open::Refused("SITE_UNAVAILABLE"),
            }
        })
    }

    fn ticket(&self, _: &str, _: Uuid) -> Option<site_ticket::Ticket> {
        None
    }

    fn prepare<'a>(
        &'a self,
        _: &'a str,
        _: &'a Site,
        _: Uuid,
    ) -> BoxFuture<'a, Result<(), site_ticket::Failure>> {
        Box::pin(async { Err(site_ticket::Failure::Other) })
    }

    fn begin<'a>(
        &'a self,
        _: &'a str,
        _: &'a Site,
        _: Uuid,
        _: tokio_util::sync::CancellationToken,
    ) -> BoxFuture<'a, site_ticket::Begun> {
        Box::pin(async { site_ticket::Begun::Consumed })
    }
}

fn wall_clock_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as i64)
}

fn state_path(member: &str, site: &Site) -> String {
    format!("{}/{}.enc", legacy::member_hash(member), site.site_id)
}

fn valid_expiry(state: &Value) -> bool {
    ["nativeExpiresAt", "upstreamExpiresAt"]
        .into_iter()
        .all(|name| {
            state[name].is_null() || state[name].as_u64().is_some_and(|expiry| expiry > now())
        })
}

fn restore(
    store: &StateStore,
    key: &[u8; 32],
    member: &str,
    site: &Site,
) -> io::Result<Option<Value>> {
    let tx = store.begin()?;
    let Some(bytes) = tx.get("session-state", &state_path(member, site))? else {
        return Ok(None);
    };
    let aad = legacy::saved_sign_in_aad(member, &site.site_id.to_string(), &site.origin)?;
    let mut record = legacy::open_envelope(key, &aad, bytes)?;
    Ok(valid_expiry(&record["state"]).then(|| record["state"].take()))
}

fn persist(
    store: &StateStore,
    key: &[u8; 32],
    member: &str,
    site: &Site,
    mut result: Value,
) -> io::Result<bool> {
    let mut state = result["state"].take();
    if !state.is_object() {
        return Ok(false);
    }
    state["nativeExpiresAt"] = result["sessionExpiresAt"].take();
    if !valid_expiry(&state) {
        return Ok(false);
    }
    let aad = legacy::saved_sign_in_aad(member, &site.site_id.to_string(), &site.origin)?;
    let ciphertext = legacy::seal_envelope(key, &aad, &json!({"savedAt":now(), "state":state}))?;
    let mut tx = store.begin()?;
    tx.put("session-state", &state_path(member, site), ciphertext)?;
    tx.commit()?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_identities_are_in_the_stores_own_form() {
        // The store refuses to read an identity of another shape, so a Core that issued 32 unbroken digits could take
        // an artifact over and never serve it.
        let session = ArtifactSession(Arc::new(Control::new(true)));
        for _ in 0..8 {
            let id = session.new_id();
            assert!(reach_artifact::text::is_file_id(&id), "{id}");
        }
    }
    use reach_gateway::member::{hash_invitation, Config, MemberRecord, SignIn};

    #[test]
    fn hand_back_requires_current_same_origin_member_session() {
        let auth = MemberAuth::new(
            Config::new("https://reach.example".into()),
            &[MemberRecord {
                id: "alice".into(),
                code_hash: hash_invitation("fixture-invitation-12345678901234567890").unwrap(),
            }],
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("origin", "https://reach.example".parse().unwrap());
        assert!(!verified_return(&auth, "alice", None));
        assert!(!verified_return(&auth, "alice", Some(&headers)));
        let SignIn::Accepted(cookie) =
            auth.sign_in(&headers, "alice", "fixture-invitation-12345678901234567890")
        else {
            panic!("fixture sign-in refused")
        };
        headers.insert(
            "cookie",
            cookie
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .parse()
                .unwrap(),
        );
        assert!(verified_return(&auth, "alice", Some(&headers)));
        assert!(!verified_return(&auth, "bob", Some(&headers)));
        auth.close();
        assert!(!verified_return(&auth, "alice", Some(&headers)));
    }

    #[test]
    fn refused_hand_back_sends_false_without_returning_control() {
        assert_eq!(
            decide_hand_back(
                || false,
                || panic!("unverified return dispatched"),
                |approved| {
                    assert!(!approved);
                    true
                }
            ),
            HandBack::Refused
        );
        let verified = std::cell::Cell::new(true);
        assert_eq!(
            decide_hand_back(
                || verified.replace(false),
                || true,
                |approved| {
                    assert!(!approved);
                    true
                }
            ),
            HandBack::Retire
        );
    }

    #[test]
    fn saved_snapshot_is_encrypted_and_bound_to_the_site() {
        let root = tempfile::tempdir().unwrap();
        let store = StateStore::open(root.path().join("metadata")).unwrap();
        let site = Site {
            site_id: Uuid::new_v4(),
            alias: "fixture".into(),
            origin: "https://site.example".into(),
            kind: reach_gateway::sites::Kind::Generic,
            account: None,
            created: String::new(),
            updated: String::new(),
        };
        let key = [93; 32];
        let snapshot = json!({
            "state":{"cookies":[{"value":"synthetic-test-marker"}],"origins":[]},
            "sessionExpiresAt":now() + 30_000
        });
        assert!(persist(&store, &key, "alice", &site, snapshot.clone()).unwrap());
        {
            let tx = store.begin().unwrap();
            let ciphertext = tx
                .get("session-state", &state_path("alice", &site))
                .unwrap()
                .unwrap();
            assert!(!ciphertext
                .windows(21)
                .any(|bytes| bytes == b"synthetic-test-marker"));
        }
        assert_eq!(
            restore(&store, &key, "alice", &site).unwrap().unwrap()["cookies"],
            snapshot["state"]["cookies"]
        );
        assert!(restore(&store, &key, "bob", &site).unwrap().is_none());
        let other_origin = Site {
            origin: "https://other.example".into(),
            ..site
        };
        assert!(restore(&store, &key, "alice", &other_origin).is_err());
    }

    #[test]
    fn unavailable_registry_does_not_authorize_a_public_navigation() {
        assert_eq!(
            site_lookup(Err("OUTCOME_UNKNOWN"), "https://example.org"),
            SiteLookup::Unavailable
        );
        assert_eq!(
            site_lookup(Ok(vec![]), "https://example.org"),
            SiteLookup::Unregistered
        );
    }
}
