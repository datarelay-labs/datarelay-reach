use crate::{
    config::private_dir,
    now,
    tools::{ArtifactAnswer, ArtifactOp, PageCall, PageOutcome},
};
#[cfg(test)]
mod native_fixture;
mod public;
mod soc_analysis;
use crate::evidence::{digest, Durable, EvidenceVault};
use axum::http::HeaderMap;
use futures_util::future::BoxFuture;
use reach_artifact::{ArtifactStore, Env, SharedUsage, Spool, StoreConfig};
use reach_compose::{adopt_artifact, lend_artifacts, return_lent, SiteDirectory, SiteLookup};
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
    /// Where what members asked to keep is put, sealed, so that it outlives a restart of the Core.
    pub evidence_root: PathBuf,
    pub idle: Duration,
    pub headless: bool,
    pub native_reads: bool,
    /// Saved sign-ins older than this are dropped (the Node `sessionState.maxAgeMs`).
    pub session_max_age_ms: u64,
    /// An open, signed-in session is saved this often while it runs (the Node `sessionState.periodicMs`).
    pub session_periodic_ms: u64,
    /// How many registered sites one member may have open at once (the Node `capacity`, three). Opening one more
    /// closes the least recently used, with its sign-in saved.
    pub site_capacity: usize,
}

/// The browser to close for room, from (key, ended, the AI has it, last used): one that has already ended first, else the
/// one idle longest. A browser the person holds (a sign-in or a hand-over) is never chosen.
/// The browser's own settings a status may show: its locale and time zone, text of a sane length.
fn browser_settings(value: &Value) -> Option<Value> {
    let object = value.as_object()?;
    let kept: serde_json::Map<String, Value> = ["locale", "timezone_id"]
        .into_iter()
        .filter_map(|key| {
            let text = object.get(key)?.as_str()?;
            (!text.is_empty() && text.len() <= 64).then(|| (key.to_owned(), json!(text)))
        })
        .collect();
    (!kept.is_empty()).then_some(Value::Object(kept))
}

fn eviction_victim<K>(candidates: impl IntoIterator<Item = (K, bool, bool, Instant)>) -> Option<K> {
    candidates
        .into_iter()
        .filter(|(_, ended, ai_has_it, _)| *ended || *ai_has_it)
        .min_by_key(|(_, ended, _, used)| (!*ended, *used))
        .map(|(key, ..)| key)
}

pub(crate) struct Workers {
    pub settings: Settings,
    pub stopping: Arc<AtomicBool>,
    /// The open registered sites, one browser each, by (member, site).
    ///
    /// This lock guards the map and nothing else: it is held for a lookup, an insert or a removal, never across a browser
    /// starting, a sign-in being saved or a session being closed. Every tool call of every member routes through it, and so does
    /// the health check, so a slow opening must not be able to hold it.
    live: tokio::sync::Mutex<HashMap<(String, String), Live>>,
    /// One opening at a time per member (the member's capacity and room are decided by it), so that two openings of the same site
    /// cannot both start a browser. Routing never waits for it.
    opening: std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Sites closed to make room for another, with whether their sign-in was saved first; kept until the site is
    /// opened or closed again.
    evicted: std::sync::Mutex<HashMap<(String, String), bool>>,
    /// Why a site the member had open ended on its own (idle, expired, the worker's own reason), kept until the
    /// site is opened or closed again.
    ended: std::sync::Mutex<HashMap<(String, String), String>>,
    /// What the member's latest opening closed to make room, until a reply has reported it once.
    made_room: std::sync::Mutex<HashMap<String, Vec<(String, bool)>>>,
    /// The members' public Web contexts (see [`public`]).
    public: tokio::sync::Mutex<HashMap<String, public::PublicLive>>,
    /// Byte counters every artifact store of the Core shares (browser sessions and desktops alike), so that the
    /// server-wide and the per-member limits count what the member holds in both.
    artifact_usage: std::sync::Mutex<Arc<SharedUsage>>,
    /// What members asked to keep, apart from any session (see [`crate::evidence`]).
    evidence: Arc<EvidenceVault>,
}

/// An internal native effect transport never re-routes to a new browser.
struct PinnedNative<'a> {
    workers: &'a Workers,
    member: &'a str,
    site: &'a str,
    worker: Arc<WorkerHandle>,
    control: Arc<Control>,
    lease: Lease,
    record: Site,
    generation: u64,
}

impl crate::native::NativeScheduleTransport for PinnedNative<'_> {
    fn current(&self) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            self.workers
                .native_route(self.member, self.site)
                .await
                .is_some_and(|(worker, control, lease, record)| {
                    Arc::ptr_eq(&worker, &self.worker)
                        && Arc::ptr_eq(&control, &self.control)
                        && worker.generation() == self.generation
                        && lease == self.lease
                        && record == self.record
                })
        })
    }

    fn call(&self, call: PageCall) -> BoxFuture<'_, PageOutcome> {
        Box::pin(Workers::call_on_worker(
            self.worker.clone(),
            self.control.clone(),
            call,
        ))
    }
}

struct Live {
    lease: Lease,
    site: Site,
    /// The worker's proxy. The Core owns it for exactly as long as the worker: it is closed with the worker.
    proxy: Arc<Proxy>,
    worker: Arc<WorkerHandle>,
    control: Arc<Control>,
    /// Shared so that a transfer holds the session's own store, not the map of all sessions.
    artifacts: Arc<std::sync::Mutex<ArtifactStore<ArtifactSession>>>,
    spool: PathBuf,
    viewer_url: String,
}

/// What a connector may learn about a member's open site.
pub(crate) struct LiveState {
    pub(crate) site: String,
    pub(crate) ready: bool,
    pub(crate) restored: bool,
    /// What the last restore of a saved sign-in came to when it did not bring the session back: the one-word
    /// reason and whether the saved sign-in was kept.
    pub(crate) restore_failure: Option<(String, bool)>,
}

/// What asking the person to take over a signed-in browser came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Takeover {
    /// The person has the browser now; the site's stable link opens its viewer.
    Taken,
    /// A browser action is still running, so the browser cannot be handed over yet; nothing changed.
    Busy,
    /// The browser could not be handed over: the AI keeps it, or the session ended.
    Unavailable,
    /// No such site is open for the member.
    Required,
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
    /// The person has the browser by the AI's asking (`take_control`), not for a first sign-in: handing it back
    /// proves no new sign-in, so a restored session stays unconfirmed.
    handoff: AtomicBool,
    /// A person has the browser in front of them: a viewer was opened on it or the person's input reached it. A
    /// browser nobody has looked at yet is only waiting for a sign-in and holds nothing of anyone's.
    engaged: AtomicBool,
    last_activity: Mutex<Instant>,
    /// The browser's own locale and time zone, as the worker last reported them.
    settings: Mutex<Option<Value>>,
    /// Why the worker's browser ended, as the worker said it (a short token), when it did.
    end_reason: Mutex<Option<String>>,
    /// A saved sign-in was offered to the browser and did not bring the session back: why, and whether it was kept.
    restore_failure: Mutex<Option<(String, bool)>>,
    /// What the last save of the session came to (one word), so a repeated result is told once.
    save_note: Mutex<&'static str>,
    return_attempt: Mutex<Option<HeaderMap>>,
    /// Held while the session's state is captured and written, so a periodic save never lands after the final one.
    save_lock: Mutex<()>,
    last_save: Mutex<Instant>,
    saving: AtomicBool,
}

impl Control {
    fn new(ready: bool) -> Self {
        Self {
            ready: AtomicBool::new(ready),
            restored: AtomicBool::new(ready),
            closed: AtomicBool::new(false),
            handoff: AtomicBool::new(false),
            engaged: AtomicBool::new(false),
            last_activity: Mutex::new(Instant::now()),
            settings: Mutex::new(None),
            end_reason: Mutex::new(None),
            restore_failure: Mutex::new(None),
            save_note: Mutex::new(""),
            return_attempt: Mutex::new(None),
            save_lock: Mutex::new(()),
            last_save: Mutex::new(Instant::now()),
            saving: AtomicBool::new(false),
        }
    }

    /// The browser is signed in and its sign-in is saved: the last save wrote it, so the browser can be reclaimed
    /// and the next use restores the session.
    fn saved_sign_in(&self) -> bool {
        self.ready.load(Ordering::Acquire) && *self.save_note.lock().unwrap() == "saved"
    }

    fn touch(&self) {
        *self.last_activity.lock().unwrap() = Instant::now();
    }

    /// A person is looking at this browser or typing into it.
    fn engage(&self) {
        self.engaged.store(true, Ordering::Release);
        self.touch();
    }

    /// What the session is, in the words an operator needs before a restart (see `Phase`).
    fn phase(&self) -> Phase {
        if self.closed.load(Ordering::Acquire) {
            Phase::Ended
        } else if !self.ready.load(Ordering::Acquire) {
            if self.handoff.load(Ordering::Acquire) {
                Phase::HandedOver
            } else if self.engaged.load(Ordering::Acquire) {
                Phase::Authenticating
            } else {
                Phase::LoginWait
            }
        } else {
            match *self.save_note.lock().unwrap() {
                "saved" => Phase::Saved,
                "" => Phase::SavePending,
                _ => Phase::SaveIncomplete,
            }
        }
    }

    /// The AI gives its browser to the person: only a browser the AI has can be given, and only once.
    fn claim_for_person(&self) -> bool {
        let claimed = self
            .ready
            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
            .is_ok();
        if claimed {
            self.handoff.store(true, Ordering::Release);
            self.engaged.store(true, Ordering::Release);
            self.touch();
        }
        claimed
    }

    /// The worker handed nothing over: the AI keeps the browser.
    fn keep_for_ai(&self) {
        self.handoff.store(false, Ordering::Release);
        self.engaged.store(false, Ordering::Release);
        self.ready.store(true, Ordering::Release);
    }

    /// The person returned control and the Core approved it. A browser the AI handed over proves no new sign-in, so a
    /// restored session stays unconfirmed; a person who signed in replaces it.
    fn returned_to_ai(&self) {
        if !self.handoff.swap(false, Ordering::AcqRel) {
            self.restored.store(false, Ordering::Release);
        }
        self.engaged.store(false, Ordering::Release);
        self.ready.store(true, Ordering::Release);
        self.touch();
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
        self.control.engage();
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
                self.control.engage();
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
        let usage = Arc::<SharedUsage>::default();
        let evidence = EvidenceVault::new(
            usage.clone(),
            Some(Durable::new(
                settings.evidence_root.clone(),
                &settings.state_key,
            )),
        );
        // What a previous run kept is taken back before anything is served.
        evidence.restore();
        Arc::new(Self {
            settings,
            stopping,
            live: Default::default(),
            opening: Default::default(),
            evicted: Default::default(),
            ended: Default::default(),
            made_room: Default::default(),
            public: Default::default(),
            artifact_usage: std::sync::Mutex::new(usage.clone()),
            evidence,
        })
    }

    pub(crate) fn artifact_usage(&self) -> Arc<SharedUsage> {
        self.artifact_usage.lock().unwrap().clone()
    }

    /// The member's evidence store, which desktops keep to as well.
    pub(crate) fn evidence(&self) -> Arc<EvidenceVault> {
        self.evidence.clone()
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
        let gate = self
            .opening
            .lock()
            .unwrap()
            .entry(member.to_owned())
            .or_default()
            .clone();
        let _opening = gate.lock().await;
        if !current() {
            return SiteActivation::SiteUnavailable;
        }
        let key = (member.to_owned(), id.to_owned());
        {
            let live = self.live.lock().await;
            if let Some(entry) = live.get(&key) {
                if entry.control.closed.load(Ordering::Acquire) {
                    return SiteActivation::SiteBusy;
                }
                entry.control.touch();
                return if entry.control.ready.load(Ordering::Acquire) {
                    SiteActivation::Ready
                } else {
                    SiteActivation::Login(entry.viewer_url.clone())
                };
            }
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
        if let Some(refusal) = self.make_room(member, id).await {
            return refusal;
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
                let mut live = self.live.lock().await;
                if !current() {
                    drop(live);
                    self.close(entry, false).await;
                    return SiteActivation::SiteUnavailable;
                }
                let outcome = if entry.control.ready.load(Ordering::Acquire) {
                    SiteActivation::Ready
                } else {
                    SiteActivation::Login(entry.viewer_url.clone())
                };
                live.insert(key, entry);
                outcome
            }
            Err(failure) => {
                let _ = settings.leases.close_session(&session);
                failure
            }
        }
    }

    /// Closes the member's least recently used browser, with its sign-in saved, while opening one more would pass the
    /// member's site capacity. A browser the person holds (a sign-in or a hand-over) is never taken from them; when
    /// every browser is held that way, nothing is closed and the opening is refused.
    async fn make_room(&self, member: &str, id: &str) -> Option<SiteActivation> {
        self.made_room.lock().unwrap().remove(member);
        self.evicted
            .lock()
            .unwrap()
            .remove(&(member.to_owned(), id.to_owned()));
        self.ended
            .lock()
            .unwrap()
            .remove(&(member.to_owned(), id.to_owned()));
        loop {
            // The victim leaves the map under the lock; its sign-in is saved and its browser closed after the lock is let go.
            let (victim, entry) = {
                let mut live = self.live.lock().await;
                let mine = live.keys().filter(|(owner, _)| owner == member).count();
                if mine < self.settings.site_capacity {
                    return None;
                }
                let victim =
                    eviction_victim(live.iter().filter(|((owner, _), _)| owner == member).map(
                        |(key, entry)| {
                            (
                                key.clone(),
                                entry.control.closed.load(Ordering::Acquire),
                                entry.control.ready.load(Ordering::Acquire),
                                *entry.control.last_activity.lock().unwrap(),
                            )
                        },
                    ));
                let Some(victim) = victim else {
                    return Some(SiteActivation::LimitExceeded);
                };
                let Some(entry) = live.remove(&victim) else {
                    return Some(SiteActivation::OutcomeUnknown);
                };
                (victim, entry)
            };
            let signed_in = entry.control.ready.load(Ordering::Acquire)
                && !entry.control.closed.load(Ordering::Acquire);
            let (clean, written) = self.close_saved(entry, true).await;
            let saved = signed_in && clean && written;
            crate::observe::event(
                "session_closed_for_room",
                &[
                    ("site", &victim.1),
                    ("signed_in", &signed_in),
                    ("saved", &saved),
                ],
            );
            self.evicted.lock().unwrap().insert(victim.clone(), saved);
            self.made_room
                .lock()
                .unwrap()
                .entry(member.to_owned())
                .or_default()
                .push((victim.1, saved));
        }
    }

    /// The browsers open now, as counts only.
    pub(crate) async fn session_counts(&self) -> SessionCounts {
        let live = self.live.lock().await;
        tally(
            live.values().map(|entry| entry.control.as_ref()),
            LOGIN_WAIT_GRACE,
        )
    }

    /// Why a site the member had open ended on its own, and whether a saved sign-in is kept for it.
    pub(crate) fn ended(&self, member: &str, site: &str) -> Option<(String, bool)> {
        let reason = self
            .ended
            .lock()
            .unwrap()
            .get(&(member.to_owned(), site.to_owned()))
            .cloned()?;
        let saved = self
            .settings
            .registry
            .list(member)
            .ok()
            .is_some_and(|sites| {
                sites.iter().any(|stored| {
                    stored.site_id.to_string() == site
                        && self.settings.store.begin().is_ok_and(|tx| {
                            tx.get("session-state", &state_path(member, stored))
                                .is_ok_and(|bytes| bytes.is_some())
                        })
                })
            });
        Some((reason, saved))
    }

    /// What is saved for the member's site, read without opening it (see `Saved`). A site that is not registered or whose
    /// record cannot be read is reported as it is: nothing, or a record that cannot be used.
    pub(crate) fn saved_standing(&self, member: &str, site: &str) -> Saved {
        let Ok(sites) = self.settings.registry.list(member) else {
            return Saved::Absent;
        };
        let Some(site) = sites
            .iter()
            .find(|stored| stored.site_id.to_string() == site)
        else {
            return Saved::Absent;
        };
        saved_standing(
            &self.settings.store,
            &self.settings.state_key,
            member,
            site,
            self.settings.session_max_age_ms,
        )
        .unwrap_or(Saved::Ended("unreadable"))
    }

    /// Whether a site the member had open was closed to make room for another, and kept its sign-in.
    pub(crate) fn evicted(&self, member: &str, site: &str) -> Option<bool> {
        self.evicted
            .lock()
            .unwrap()
            .get(&(member.to_owned(), site.to_owned()))
            .copied()
    }

    /// What the member's latest opening closed to make room; reported once.
    pub(crate) fn take_made_room(&self, member: &str) -> Vec<(String, bool)> {
        self.made_room
            .lock()
            .unwrap()
            .remove(member)
            .unwrap_or_default()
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
        let (saved, discarded) = restore_checked(
            &settings.store,
            &settings.state_key,
            &lease.member,
            &site,
            settings.session_max_age_ms,
        )
        .map_err(|_| SiteActivation::OutcomeUnknown)?;
        let headless = settings.headless;
        let native_account = if settings.native_reads && site.kind == reach_gateway::sites::Kind::Dp
        {
            site.account.clone()
        } else {
            None
        };
        let offered = saved.is_some();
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
        let (worker, ready, browser, restore_report) = tokio::task::spawn_blocking(move || {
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
                "headless":headless, "loginTtlMs":LOGIN_TTL.as_millis() as u64, "sessionTtlMs":86_400_000, "idleTtlMs":null,
                "proxy":proxy_arguments
            });
            if let Some(account) = native_account {
                args["registeredNativeAccount"] = json!(account);
            }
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
            let browser = browser_settings(&result["browserSettings"]);
            Ok((Arc::new(worker), ready, browser, result["restore"].clone()))
        }).await.map_err(|_| SiteActivation::OutcomeUnknown)??;

        let control = Arc::new(Control::new(ready));
        *control.settings.lock().unwrap() = browser;
        if offered {
            let verdict = restore_verdict(&restore_report);
            let (word, reason) = match &verdict {
                Restore::Restored => ("restored", "none".to_owned()),
                Restore::Rejected(reason) => ("rejected", reason.clone()),
                Restore::Unconfirmed(reason) => ("unconfirmed", reason.clone()),
                Restore::Unreported => ("unreported", "none".to_owned()),
            };
            let mut kept = true;
            if matches!(verdict, Restore::Rejected(_)) {
                // The application said, in a way that cannot be mistaken, that it does not accept this sign-in:
                // it is of no further use, and the next sign-in saves a new one.
                kept = !discard_saved(&settings.store, &lease.member, &site).is_ok();
            }
            crate::observe::event(
                "session_restore",
                &[
                    ("site", &site.site_id),
                    ("session", &lease.session),
                    ("result", &word),
                    ("reason", &reason),
                    ("kept", &kept),
                ],
            );
            if !matches!(verdict, Restore::Restored) && !ready {
                *control.restore_failure.lock().unwrap() = Some((reason, kept));
            }
        }
        if let Some(reason) = discarded {
            // A saved sign-in was there and was not usable (it ended upstream, or aged out): say so, so that a sign-in
            // the application ended is not mistaken for one the service lost, and tell the caller the same.
            crate::observe::event(
                "session_restore",
                &[
                    ("site", &site.site_id),
                    ("session", &lease.session),
                    ("result", &"discarded"),
                    ("reason", &reason),
                    ("kept", &false),
                ],
            );
            if !ready {
                *control.restore_failure.lock().unwrap() = Some((reason.to_owned(), false));
            }
        }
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
        let usage = self.artifact_usage();
        let artifacts = Arc::new(std::sync::Mutex::new(
            ArtifactStore::new(
                ArtifactSession(control.clone()),
                StoreConfig {
                    origin: site.origin.clone(),
                    evict_delivered: true,
                    spool: Some(Spool::new(spool.clone(), usage.clone())),
                    limits: Default::default(),
                    shared: usage,
                },
            )
            .with_owner(lease.member.clone()),
        ));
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
        let store = self.settings.store.clone();
        let key = self.settings.state_key.clone();
        tokio::task::spawn_blocking(move || {
            while worker.ended().is_none() && !control.closed.load(Ordering::Acquire) {
                let Some(event) = worker.next_event(Duration::from_millis(200)) else {
                    continue;
                };
                match event.name.as_str() {
                    "binding_ended" => {
                        *control.end_reason.lock().unwrap() = reason_token(&event.data["reason"]);
                        control.closed.store(true, Ordering::Release);
                    }
                    // A browser refusal explained by its fixed vocabulary (kind, cause, stage, counters).
                    "diagnostic" => {
                        if let Some(kind) = event.data["kind"].as_str() {
                            let fields: Vec<(String, String)> = event
                                .data
                                .as_object()
                                .into_iter()
                                .flatten()
                                .filter(|(name, _)| name.as_str() != "kind")
                                .map(|(name, value)| {
                                    (
                                        name.clone(),
                                        value
                                            .as_str()
                                            .map_or_else(|| value.to_string(), str::to_owned),
                                    )
                                })
                                .collect();
                            let mut line: Vec<(&str, &dyn std::fmt::Display)> = vec![
                                ("site", &site.site_id),
                                ("session", &lease.session),
                                ("kind", &kind),
                            ];
                            for (name, value) in &fields {
                                line.push((name.as_str(), value));
                            }
                            crate::observe::event("browser_diagnostic", &line);
                        }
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
                                control.returned_to_ai();
                                // The sign-in is saved as soon as it is handed back, so a crash before the first
                                // periodic save does not lose it.
                                crate::observe::event(
                                    "control_returned",
                                    &[
                                        ("site", &site.site_id),
                                        ("session", &lease.session),
                                        ("to", &"ai"),
                                    ],
                                );
                                let _saving = control.save_lock.lock().unwrap();
                                let saved =
                                    save_state(&store, &key, &registry, &worker, &lease, &site);
                                note_save(&control, &lease, &site, "hand_back", &saved, true);
                                *control.last_save.lock().unwrap() = Instant::now();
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
        {
            let live = self.live.lock().await;
            if let Some(entry) = live
                .get(&(member.to_owned(), site.to_owned()))
                .filter(|entry| !entry.control.closed.load(Ordering::Acquire))
            {
                return Some((entry.worker.clone(), entry.control.clone()));
            }
        }
        self.route_public(member, site).await
    }

    /// The pages the member's open browser for the site has now.
    pub(crate) async fn pages(&self, member: &str, site: &str) -> Option<Vec<String>> {
        let (worker, control) = self.route(member, site).await?;
        tokio::task::spawn_blocking(move || {
            let reply = request(&worker, "pages", json!({}), 10_000);
            let result = reply
                .is_ok()
                .then(|| worker.read_result(&reply).ok())
                .flatten()?;
            (result["status"] == "OK")
                .then(|| {
                    if let Some(settings) = browser_settings(&result["browserSettings"]) {
                        *control.settings.lock().unwrap() = Some(settings);
                    }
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

    /// The locale and time zone of the member's open browser for the site (or of the public context), asked of the
    /// worker the first time.
    pub(crate) async fn settings_of(&self, member: &str, site: &str) -> Option<Value> {
        let (_, control) = self.route(member, site).await?;
        if control.settings.lock().unwrap().is_none() {
            self.pages(member, site).await?;
        }
        let settings = control.settings.lock().unwrap().clone();
        settings
    }

    /// A native read never falls through to the public context. The exact
    /// registered record, live worker allocation and lease must still agree.
    async fn native_route(
        &self,
        member: &str,
        site: &str,
    ) -> Option<(Arc<WorkerHandle>, Arc<Control>, Lease, Site)> {
        if !self.settings.native_reads || !self.connection_current(member) {
            return None;
        }
        let (worker, control, lease, record) = {
            let live = self.live.lock().await;
            let entry = live.get(&(member.to_owned(), site.to_owned()))?;
            if !crate::native::eligible(&entry.site) {
                return None;
            }
            (
                entry.worker.clone(),
                entry.control.clone(),
                entry.lease.clone(),
                entry.site.clone(),
            )
        };
        if lease.member != member
            || lease.site != site
            || !control.ready.load(Ordering::Acquire)
            || control.closed.load(Ordering::Acquire)
            || worker.ended().is_some()
            || self.settings.leases.native_lease_current(&lease).is_err()
            || !self.settings.registry.list(member).ok()?.contains(&record)
        {
            return None;
        }
        Some((worker, control, lease, record))
    }

    /// Private typed ATH inventory using the same registered page and
    /// original allocation fences as every native read. No write or login.
    #[allow(dead_code)]
    pub(crate) async fn read_native_ath(
        &self,
        member: &str,
        site: &str,
        page: &str,
        read: crate::native::AthRead<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(input) = read.input() else {
            return crate::tools::status("INVALID_INPUT");
        };
        self.read_native_candidate(member, site, page, input, bounds)
            .await
    }

    #[allow(dead_code)]
    pub(crate) async fn read_native_soc(
        &self,
        member: &str,
        site: &str,
        page: &str,
        read: crate::native::SocRead<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(input) = read.input() else {
            return crate::tools::status("INVALID_INPUT");
        };
        self.read_native_candidate(member, site, page, input, bounds)
            .await
    }

    /// Explicit private evidence-file request. Never accepts caller-supplied
    /// evidence bytes or a result from a different browser allocation.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_report_artifact(
        &self,
        member: &str,
        site: &str,
        page: &str,
        start: u64,
        end_exclusive: u64,
        min_score: Option<f64>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.native_soc_artifact(
            member,
            site,
            page,
            crate::native::SocRead::Report {
                start,
                end_exclusive,
                min_score,
            },
            bounds,
        )
        .await
    }

    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_selected_report_artifact(
        &self,
        member: &str,
        site: &str,
        page: &str,
        tenant: &str,
        start: u64,
        end_exclusive: u64,
        min_score: Option<f64>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.native_soc_artifact(
            member,
            site,
            page,
            crate::native::SocRead::SelectedReport {
                tenant,
                start,
                end_exclusive,
                min_score,
            },
            bounds,
        )
        .await
    }

    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_selected_investigation_artifact(
        &self,
        member: &str,
        site: &str,
        page: &str,
        tenant: &str,
        case_id: &str,
        alert: (&str, &str),
        start: u64,
        end: u64,
        min_score: Option<f64>,
        include_source: bool,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.native_soc_artifact(
            member,
            site,
            page,
            crate::native::SocRead::SelectedInvestigation {
                tenant,
                case_id,
                alert,
                start,
                end,
                min_score,
                include_source,
            },
            bounds,
        )
        .await
    }

    #[allow(dead_code)]
    pub(crate) async fn native_soc_case_inventory_artifact(
        &self,
        member: &str,
        site: &str,
        page: &str,
        tenant: &str,
        id: &str,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.native_soc_artifact(
            member,
            site,
            page,
            crate::native::SocRead::SelectedCaseInventory { tenant, id },
            bounds,
        )
        .await
    }

    pub(crate) async fn native_soc_artifact(
        &self,
        member: &str,
        site: &str,
        page: &str,
        read: crate::native::SocRead<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.native_soc_artifact_inner(member, site, page, read, bounds, 1, None, None)
            .await
    }

    /// Collect several exact source pages into one bounded existing Artifact.
    /// Every page uses the same route/lease and original relation revision.
    #[allow(dead_code)]
    pub(crate) async fn native_soc_case_source_bundle_artifact(
        &self,
        member: &str,
        site: &str,
        page: &str,
        read: crate::native::SocRead<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        if !matches!(read, crate::native::SocRead::SelectedCaseSourcePage { .. }) {
            return crate::tools::status("INVALID_INPUT");
        }
        self.native_soc_artifact_inner(member, site, page, read, bounds, 32, None, None)
            .await
    }

    /// Collect an explicit bounded set of exact, tenant-scoped SER sources
    /// through the existing private reader. Analysis admission separately
    /// requires original Case membership or a preceding scoped search.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_ser_source_batch_artifact(
        &self,
        member: &str,
        site: &str,
        page: &str,
        tenant: &str,
        references: &[(&str, &str)],
        bounds: crate::pages::Bounds,
    ) -> Value {
        if references.is_empty() || references.len() > crate::native::MAX_SER_SOURCE_BATCH {
            return crate::tools::status("INVALID_INPUT");
        }
        let mut seen = std::collections::HashSet::new();
        let mut inputs = Vec::with_capacity(references.len());
        for &(id, index) in references {
            let Some(input) =
                (crate::native::SocRead::SelectedAlertSource { tenant, id, index }).input()
            else {
                return crate::tools::status("INVALID_INPUT");
            };
            if !seen.insert((id, index)) {
                return crate::tools::status("INVALID_INPUT");
            }
            inputs.push(input);
        }
        let (id, index) = references[0];
        self.native_soc_artifact_inner(
            member,
            site,
            page,
            crate::native::SocRead::SelectedAlertSource { tenant, id, index },
            bounds,
            inputs.len(),
            Some(inputs),
            None,
        )
        .await
    }

    /// Continue Case source pagination or resolve exact search rows from
    /// immutable Core receipts. Caller never constructs a continuation token.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_receipt_followup(
        &self,
        member: &str,
        site: &str,
        page: &str,
        tenant: &str,
        origin: &crate::native::AnalysisSource<'_>,
        previous: Option<&crate::native::AnalysisSource<'_>>,
        refs: &[(&str, &str)],
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some((worker, control, lease, record)) = self.native_route(member, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let generation = worker.generation();
        let allocation = soc_analysis::allocation_digest(&lease, &record);
        let artifacts = {
            let live = self.live.lock().await;
            live.get(&(member.to_owned(), site.to_owned()))
                .filter(|e| {
                    Arc::ptr_eq(&e.worker, &worker)
                        && Arc::ptr_eq(&e.control, &control)
                        && e.lease == lease
                        && e.site == record
                })
                .map(|e| e.artifacts.clone())
        };
        let Some(artifacts) = artifacts else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
            return crate::tools::status("DEADLINE_REACHED");
        }
        let plan = tokio::task::block_in_place(|| {
            crate::native::load_source_followup(
                &mut artifacts.lock().unwrap(),
                origin,
                previous,
                tenant,
                refs,
                site,
                page,
                &allocation,
                now(),
            )
        });
        let plan = match plan {
            Ok(v) => v,
            Err(code) => return crate::tools::status(code),
        };
        let p = &plan.inputs[0]["parameters"];
        let (read, max_pages, ser_batch) = if plan.is_case() {
            (
                crate::native::SocRead::SelectedCaseSourcePage {
                    tenant,
                    id: p["id"].as_str().unwrap(),
                    offset: p["offset"].as_u64().unwrap(),
                    revision: p["expected_revision"].as_str().unwrap(),
                },
                32,
                None,
            )
        } else {
            (
                crate::native::SocRead::SelectedAlertSource {
                    tenant,
                    id: p["id"].as_str().unwrap(),
                    index: p["index"].as_str().unwrap(),
                },
                plan.inputs.len(),
                Some(plan.inputs.clone()),
            )
        };
        self.native_soc_artifact_inner(
            member,
            site,
            page,
            read,
            bounds,
            max_pages,
            ser_batch,
            Some((&plan, &allocation, generation)),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn native_soc_artifact_inner(
        &self,
        member: &str,
        site: &str,
        page: &str,
        read: crate::native::SocRead<'_>,
        bounds: crate::pages::Bounds,
        max_pages: usize,
        ser_batch: Option<Vec<Value>>,
        followup: Option<(&crate::native::SourceFollowup, &str, u64)>,
    ) -> Value {
        let Some(input) = read.input() else {
            return crate::tools::status("INVALID_INPUT");
        };
        let Some((worker, control, lease, record)) = self.native_route(member, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let generation = worker.generation();
        if followup.is_some_and(|(_, allocation, g)| {
            g != generation || soc_analysis::allocation_digest(&lease, &record) != allocation
        }) {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        }
        let current = || {
            self.connection_current(member)
                && worker.generation() == generation
                && control.ready.load(Ordering::Acquire)
                && !control.closed.load(Ordering::Acquire)
                && worker.ended().is_none()
                && self.settings.leases.native_lease_current(&lease).is_ok()
                && self
                    .settings
                    .registry
                    .list(member)
                    .is_ok_and(|sites| sites.contains(&record))
        };
        let mut next = input.clone();
        let mut pages = Vec::new();
        let mut encoded_bytes = 0usize;
        let mut continuation = Value::Null;
        let mut observed_at = 0u64;
        let mut last_page_ms = 0u64;
        for i in 0..max_pages {
            if let Some(inputs) = &ser_batch {
                next = inputs[i].clone();
            }
            let remaining = bounds
                .deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as u64;
            if remaining <= 1100 || bounds.cancellation.is_cancelled() {
                return crate::tools::status("DEADLINE_REACHED");
            }
            if !current() {
                return crate::tools::status("ROUTE_UNAVAILABLE");
            }
            // Return the already observed prefix before starting another
            // page when its measured cost would threaten the store budget.
            if ser_batch.is_none()
                && max_pages > 1
                && !pages.is_empty()
                && remaining <= last_page_ms.saturating_mul(2).saturating_add(2100)
            {
                break;
            }
            let page_started = Instant::now();
            let outcome = Self::call_on_worker(
                worker.clone(),
                control.clone(),
                PageCall {
                    operation: "native_read".into(),
                    page: page.into(),
                    input: next.clone(),
                    deadline_ms: remaining - 1100,
                    cancellation: bounds.cancellation.clone(),
                },
            )
            .await;
            if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
                return crate::tools::status("DEADLINE_REACHED");
            }
            if !current() {
                return crate::tools::status("ROUTE_UNAVAILABLE");
            }
            let body = match crate::native::validate_inspection(&record, page, &next, outcome) {
                PageOutcome::Done { body, pages } if pages.iter().any(|p| p == page) => body,
                PageOutcome::Bare(body) if body["status"] != "OK" => {
                    return crate::tools::status(
                        body["status"].as_str().unwrap_or("UPSTREAM_ERROR"),
                    )
                }
                PageOutcome::Timeout | PageOutcome::Cancelled => {
                    return crate::tools::status("DEADLINE_REACHED")
                }
                PageOutcome::Busy => return crate::tools::status("BROWSER_BUSY"),
                _ => return crate::tools::status("ROUTE_UNAVAILABLE"),
            };
            if body["status"] != "OK" {
                return crate::tools::status(body["status"].as_str().unwrap_or("UPSTREAM_ERROR"));
            }
            if followup.is_some_and(|(plan, _, _)| !plan.matches(&next["parameters"], &body)) {
                return crate::tools::status("REVISION_CHANGED");
            }
            last_page_ms = page_started.elapsed().as_millis() as u64;
            let entry =
                json!({"parameters":next["parameters"],"result":body,"observed_at_ms":now()});
            let size = serde_json::to_vec(&entry).map_or(usize::MAX, |v| v.len());
            // Reserve envelope overhead, and do not include a page that
            // would overflow the existing generated-JSON file limit.
            if (max_pages > 1 || ser_batch.is_some())
                && encoded_bytes.saturating_add(size).saturating_add(4096) > 4 * 1024 * 1024
            {
                if pages.is_empty() || ser_batch.is_some() {
                    return crate::tools::status("FILE_TOO_LARGE");
                }
                break;
            }
            encoded_bytes += size + 1;
            observed_at = entry["observed_at_ms"].as_u64().unwrap_or(0);
            continuation = entry["result"]["data"]["next_offset"].clone();
            pages.push(entry);
            if ser_batch.is_some() {
                continue;
            }
            if max_pages == 1 || continuation.is_null() {
                break;
            }
            let Some(offset) = continuation.as_u64() else {
                return crate::tools::status("UPSTREAM_ERROR");
            };
            if followup.is_some_and(|(plan, _, _)| plan.is_case() && !plan.has_offset(offset)) {
                break;
            }
            next["parameters"]["offset"] = json!(offset);
        }
        if pages.is_empty() {
            return crate::tools::status("NOT_OBSERVED");
        }
        let artifacts = {
            let live = self.live.lock().await;
            live.get(&(member.to_owned(), site.to_owned()))
                .filter(|entry| {
                    Arc::ptr_eq(&entry.worker, &worker)
                        && Arc::ptr_eq(&entry.control, &control)
                        && entry.lease == lease
                        && entry.site == record
                })
                .map(|entry| entry.artifacts.clone())
        };
        let Some(artifacts) = artifacts else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let evidence = if let Some(inputs) = &ser_batch {
            let references = inputs
                .iter()
                .map(|p| json!({"id":p["parameters"]["id"],"index":p["parameters"]["index"]}))
                .collect::<Vec<_>>();
            json!({"format":"reach-native-soc-ser-source-batch-v1","operation":"internal.soc.selected_alert",
                "site_id":site,"page_id":page,"observed_at_ms":observed_at,
                "parameters":{"selected_tenant_id":input["parameters"]["selected_tenant_id"],"references":references},
                "allocation_sha256":soc_analysis::allocation_digest(&lease,&record),"pages":pages})
        } else if max_pages == 1 {
            let entry = pages.pop().expect("nonempty");
            json!({"format":"reach-native-soc-report-v1","operation":input["operation"],
                "site_id":site,"page_id":page,"observed_at_ms":observed_at,"parameters":input["parameters"],
                "allocation_sha256":soc_analysis::allocation_digest(&lease,&record),"result":entry["result"]})
        } else {
            json!({"format":"reach-native-soc-source-bundle-v1","operation":input["operation"],
                "site_id":site,"page_id":page,"observed_at_ms":observed_at,"parameters":input["parameters"],
                "allocation_sha256":soc_analysis::allocation_digest(&lease,&record),"pages":pages,"next_offset":continuation})
        };
        // Independently validate the assembled bundle before storing it,
        // including cross-page Case drift and repeated SER references.
        if (ser_batch.is_some() && !crate::native::valid_ser_source_batch(&evidence))
            || (ser_batch.is_none()
                && max_pages > 1
                && !crate::native::valid_source_bundle(&evidence))
        {
            return crate::tools::status("REVISION_CHANGED");
        }
        let reply = tokio::task::block_in_place(|| {
            let mut store = artifacts.lock().unwrap();
            let check = || {
                if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
                    return Err("DEADLINE_REACHED");
                }
                if !current() {
                    return Err("ROUTE_UNAVAILABLE");
                }
                Ok(())
            };
            if let Err(code) = check() {
                return reach_artifact::Reply::refused(code);
            }
            store.store_generated_json(&evidence, check)
        });
        match reply.data {
            Some(mut data) if reply.status == "OK" => {
                if ser_batch.is_some() {
                    data["source_document_count"] = json!(max_pages);
                } else if max_pages > 1 {
                    data["next_offset"] = continuation;
                    data["source_page_count"] =
                        json!(evidence["pages"].as_array().map_or(0, Vec::len));
                }
                crate::pages::annotate(json!({"status":"OK","data":data}), site, Some(page))
            }
            _ => crate::tools::status(reply.status),
        }
    }

    async fn read_native_candidate(
        &self,
        member: &str,
        site: &str,
        page: &str,
        input: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let remaining = bounds
            .deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u64;
        if remaining <= 1100 || bounds.cancellation.is_cancelled() {
            return crate::tools::status("DEADLINE_REACHED");
        }
        let outcome = self
            .page_call(
                member,
                site,
                PageCall {
                    operation: "native_read".into(),
                    page: page.into(),
                    input,
                    deadline_ms: remaining - 1100,
                    cancellation: bounds.cancellation.clone(),
                },
            )
            .await;
        if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
            return crate::tools::status("DEADLINE_REACHED");
        }
        match outcome {
            PageOutcome::Done { body, pages } if pages.iter().any(|id| id == page) => body,
            PageOutcome::Bare(body) if body["status"] != "OK" => {
                crate::tools::status(body["status"].as_str().unwrap_or("UPSTREAM_ERROR"))
            }
            PageOutcome::Timeout | PageOutcome::Cancelled => {
                crate::tools::status("DEADLINE_REACHED")
            }
            PageOutcome::Busy => crate::tools::status("BROWSER_BUSY"),
            _ => crate::tools::status("ROUTE_UNAVAILABLE"),
        }
    }

    /// Private execution candidate. Public Native API write registration stays
    /// disabled until the integrated recovery and real-DP gates are met.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_schedule(
        &self,
        member: &str,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some((worker, control, lease, record)) = self.native_route(member, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let generation = worker.generation();
        let transport = PinnedNative {
            workers: self,
            member,
            site,
            worker,
            control,
            lease,
            record,
            generation,
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        crate::native::ScheduleExecution {
            store: &self.settings.store,
            leases: &self.settings.leases,
            key: &key,
            lease: &transport.lease,
            site: &transport.record,
            page,
            request,
            parameters,
            bounds,
        }
        .run(&transport)
        .await
    }

    /// Private durable ATH condition workflow.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_condition_workflow(
        &self,
        member: &str,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some((worker, control, lease, record)) = self.native_route(member, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let generation = worker.generation();
        let transport = PinnedNative {
            workers: self,
            member,
            site,
            worker,
            control,
            lease,
            record,
            generation,
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        crate::native::ScheduleExecution {
            store: &self.settings.store,
            leases: &self.settings.leases,
            key: &key,
            lease: &transport.lease,
            site: &transport.record,
            page,
            request,
            parameters,
            bounds,
        }
        .run_condition_workflow(&transport)
        .await
    }

    #[allow(dead_code)]
    pub(crate) async fn native_watchlist_revision(
        &self,
        member: &str,
        site: &str,
        page: &str,
        id: &str,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.read_native_candidate(
            member,
            site,
            page,
            json!({"operation":"internal.config.watchlist.inspect","parameters":{"id":id}}),
            bounds,
        )
        .await
    }

    /// Private revision-pinned Watchlist update candidate; no public operation is registered.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_watchlist_update(
        &self,
        member: &str,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some((worker, control, lease, record)) = self.native_route(member, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let generation = worker.generation();
        let transport = PinnedNative {
            workers: self,
            member,
            site,
            worker,
            control,
            lease,
            record,
            generation,
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        crate::native::ScheduleExecution {
            store: &self.settings.store,
            leases: &self.settings.leases,
            key: &key,
            lease: &transport.lease,
            site: &transport.record,
            page,
            request,
            parameters,
            bounds,
        }
        .run_watchlist(&transport)
        .await
    }

    #[allow(dead_code)]
    pub(crate) async fn native_log_source_revision(
        &self,
        member: &str,
        site: &str,
        page: &str,
        id: &str,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.read_native_candidate(
            member,
            site,
            page,
            json!({"operation":"internal.config.log_source.inspect","parameters":{"id":id}}),
            bounds,
        )
        .await
    }

    /// Private revision-pinned Log Source routing update candidate; no public operation is registered.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_log_source_update(
        &self,
        member: &str,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some((worker, control, lease, record)) = self.native_route(member, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let generation = worker.generation();
        let transport = PinnedNative {
            workers: self,
            member,
            site,
            worker,
            control,
            lease,
            record,
            generation,
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        crate::native::ScheduleExecution {
            store: &self.settings.store,
            leases: &self.settings.leases,
            key: &key,
            lease: &transport.lease,
            site: &transport.record,
            page,
            request,
            parameters,
            bounds,
        }
        .run_log_source_update(&transport)
        .await
    }

    /// Private revision-pinned Sensor Profile assignment candidate; no public operation is registered.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_sensor_assignment(
        &self,
        member: &str,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some((worker, control, lease, record)) = self.native_route(member, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let generation = worker.generation();
        let transport = PinnedNative {
            workers: self,
            member,
            site,
            worker,
            control,
            lease,
            record,
            generation,
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        crate::native::ScheduleExecution {
            store: &self.settings.store,
            leases: &self.settings.leases,
            key: &key,
            lease: &transport.lease,
            site: &transport.record,
            page,
            request,
            parameters,
            bounds,
        }
        .run_sensor_assignment(&transport)
        .await
    }

    #[allow(dead_code)]
    pub(crate) async fn native_sensor_config_revision(
        &self,
        member: &str,
        site: &str,
        page: &str,
        id: &str,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.read_native_candidate(
            member,
            site,
            page,
            json!({"operation":"internal.config.sensor_profile.inspect","parameters":{"id":id}}),
            bounds,
        )
        .await
    }

    /// Private revision-pinned Sensor Profile configuration candidate; no public operation is registered.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_sensor_config(
        &self,
        member: &str,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some((worker, control, lease, record)) = self.native_route(member, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let generation = worker.generation();
        let transport = PinnedNative {
            workers: self,
            member,
            site,
            worker,
            control,
            lease,
            record,
            generation,
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        crate::native::ScheduleExecution {
            store: &self.settings.store,
            leases: &self.settings.leases,
            key: &key,
            lease: &transport.lease,
            site: &transport.record,
            page,
            request,
            parameters,
            bounds,
        }
        .run_sensor_config(&transport)
        .await
    }

    #[allow(dead_code)]
    pub(crate) async fn native_connector_config_revision(
        &self,
        member: &str,
        site: &str,
        page: &str,
        id: &str,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.read_native_candidate(
            member,
            site,
            page,
            json!({"operation":"internal.config.connector.inspect","parameters":{"id":id}}),
            bounds,
        )
        .await
    }

    /// Private revision-pinned Connector configuration candidate; no public operation is registered.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_connector_config(
        &self,
        member: &str,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some((worker, control, lease, record)) = self.native_route(member, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let generation = worker.generation();
        let transport = PinnedNative {
            workers: self,
            member,
            site,
            worker,
            control,
            lease,
            record,
            generation,
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        crate::native::ScheduleExecution {
            store: &self.settings.store,
            leases: &self.settings.leases,
            key: &key,
            lease: &transport.lease,
            site: &transport.record,
            page,
            request,
            parameters,
            bounds,
        }
        .run_connector_config(&transport)
        .await
    }

    #[allow(dead_code)]
    pub(crate) async fn native_detection_config_revision(
        &self,
        member: &str,
        site: &str,
        page: &str,
        id: &str,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.read_native_candidate(
            member,
            site,
            page,
            json!({"operation":"internal.config.detection.inspect","parameters":{"id":id}}),
            bounds,
        )
        .await
    }

    /// Private revision-pinned Detection Profile configuration candidate; no public operation is registered.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_detection_config(
        &self,
        member: &str,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some((worker, control, lease, record)) = self.native_route(member, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let generation = worker.generation();
        let transport = PinnedNative {
            workers: self,
            member,
            site,
            worker,
            control,
            lease,
            record,
            generation,
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        crate::native::ScheduleExecution {
            store: &self.settings.store,
            leases: &self.settings.leases,
            key: &key,
            lease: &transport.lease,
            site: &transport.record,
            page,
            request,
            parameters,
            bounds,
        }
        .run_detection_config(&transport)
        .await
    }

    #[allow(dead_code)]
    pub(crate) async fn native_enrichment_config_revision(
        &self,
        member: &str,
        site: &str,
        page: &str,
        id: &str,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.read_native_candidate(
            member,
            site,
            page,
            json!({"operation":"internal.config.enrichment.inspect","parameters":{"id":id}}),
            bounds,
        )
        .await
    }

    /// Private revision-pinned Enrichment configuration candidate; no public operation is registered.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_enrichment_config(
        &self,
        member: &str,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some((worker, control, lease, record)) = self.native_route(member, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let generation = worker.generation();
        let transport = PinnedNative {
            workers: self,
            member,
            site,
            worker,
            control,
            lease,
            record,
            generation,
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        crate::native::ScheduleExecution {
            store: &self.settings.store,
            leases: &self.settings.leases,
            key: &key,
            lease: &transport.lease,
            site: &transport.record,
            page,
            request,
            parameters,
            bounds,
        }
        .run_enrichment_config(&transport)
        .await
    }

    #[allow(dead_code)]
    pub(crate) async fn native_traffic_config_revision(
        &self,
        member: &str,
        site: &str,
        page: &str,
        target: crate::native::TrafficConfigTarget<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.read_native_candidate(
            member,
            site,
            page,
            json!({"operation":"internal.config.traffic.inspect","parameters":{"id":target.id,"kind":target.kind,"cust_id":target.cust_id}}),
            bounds,
        )
        .await
    }

    /// Private revision-pinned Traffic configuration candidate; no public operation is registered.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_traffic_config(
        &self,
        member: &str,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some((worker, control, lease, record)) = self.native_route(member, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let generation = worker.generation();
        let transport = PinnedNative {
            workers: self,
            member,
            site,
            worker,
            control,
            lease,
            record,
            generation,
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        crate::native::ScheduleExecution {
            store: &self.settings.store,
            leases: &self.settings.leases,
            key: &key,
            lease: &transport.lease,
            site: &transport.record,
            page,
            request,
            parameters,
            bounds,
        }
        .run_traffic_config(&transport)
        .await
    }

    #[allow(dead_code)]
    pub(crate) async fn native_receiver_config_revision(
        &self,
        member: &str,
        site: &str,
        page: &str,
        id: &str,
        selected_tenant_id: &str,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.read_native_candidate(
            member,
            site,
            page,
            json!({"operation":"internal.config.receiver.inspect","parameters":{"id":id,"selected_tenant_id":selected_tenant_id}}),
            bounds,
        )
        .await
    }

    /// Private revision-pinned Receiver configuration candidate; no public operation is registered.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_receiver_config(
        &self,
        member: &str,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some((worker, control, lease, record)) = self.native_route(member, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let generation = worker.generation();
        let transport = PinnedNative {
            workers: self,
            member,
            site,
            worker,
            control,
            lease,
            record,
            generation,
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        crate::native::ScheduleExecution {
            store: &self.settings.store,
            leases: &self.settings.leases,
            key: &key,
            lease: &transport.lease,
            site: &transport.record,
            page,
            request,
            parameters,
            bounds,
        }
        .run_receiver_config(&transport)
        .await
    }

    /// Private revision-pinned saved-query rename candidate; no public operation is registered.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_query_rename(
        &self,
        member: &str,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some((worker, control, lease, record)) = self.native_route(member, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let generation = worker.generation();
        let transport = PinnedNative {
            workers: self,
            member,
            site,
            worker,
            control,
            lease,
            record,
            generation,
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        crate::native::ScheduleExecution {
            store: &self.settings.store,
            leases: &self.settings.leases,
            key: &key,
            lease: &transport.lease,
            site: &transport.record,
            page,
            request,
            parameters,
            bounds,
        }
        .run_query_rename(&transport)
        .await
    }

    /// Private manual execution candidate; no public operation is registered.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_manual(
        &self,
        member: &str,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some((worker, control, lease, record)) = self.native_route(member, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let generation = worker.generation();
        let transport = PinnedNative {
            workers: self,
            member,
            site,
            worker,
            control,
            lease,
            record,
            generation,
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        crate::native::ScheduleExecution {
            store: &self.settings.store,
            leases: &self.settings.leases,
            key: &key,
            lease: &transport.lease,
            site: &transport.record,
            page,
            request,
            parameters,
            bounds,
        }
        .run_manual(&transport)
        .await
    }

    /// Private creation execution, fenced by the same current allocation.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_creation(
        &self,
        member: &str,
        site: &str,
        page: &str,
        request: Uuid,
        creation: (&str, Value),
        bounds: crate::pages::Bounds,
    ) -> Value {
        let (operation, parameters) = creation;
        let Some((worker, control, lease, record)) = self.native_route(member, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let generation = worker.generation();
        let transport = PinnedNative {
            workers: self,
            member,
            site,
            worker,
            control,
            lease,
            record,
            generation,
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        crate::native::ScheduleExecution {
            store: &self.settings.store,
            leases: &self.settings.leases,
            key: &key,
            lease: &transport.lease,
            site: &transport.record,
            page,
            request,
            parameters,
            bounds,
        }
        .run_creation(&transport, operation)
        .await
    }

    /// Private, owner-scoped recovery inventory; never a public MCP tool.
    #[allow(dead_code)]
    pub(crate) async fn discover_native_pending(
        &self,
        member: &str,
        site: &str,
    ) -> Option<Vec<reach_state::native_intent::PendingIntent>> {
        use crate::native::NativeScheduleTransport;
        let (worker, control, lease, record) = self.native_route(member, site).await?;
        let generation = worker.generation();
        let transport = PinnedNative {
            workers: self,
            member,
            site,
            worker,
            control,
            lease,
            record,
            generation,
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        let pending = self
            .settings
            .leases
            .discover_native(&key, &transport.lease)
            .ok()?;
        transport.current().await.then_some(pending)
    }

    /// Historical receipt; this cannot establish the current upstream state.
    #[allow(dead_code)]
    pub(crate) async fn native_schedule_receipt(
        &self,
        member: &str,
        site: &str,
        request: Uuid,
    ) -> Option<reach_state::native_intent::TerminalReceipt> {
        use crate::native::NativeScheduleTransport;
        let (worker, control, lease, record) = self.native_route(member, site).await?;
        let generation = worker.generation();
        let transport = PinnedNative {
            workers: self,
            member,
            site,
            worker,
            control,
            lease,
            record,
            generation,
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        let receipt = self
            .settings
            .leases
            .native_receipt(&key, &transport.lease, request)
            .ok()??;
        transport.current().await.then_some(receipt)
    }

    /// No plan or effect IPC: recover the original durable plan and verify
    /// its positive readback only after persisted local quiescence.
    #[allow(dead_code)]
    pub(crate) async fn reconcile_native_schedule(
        &self,
        member: &str,
        site: &str,
        page: &str,
        request: Uuid,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some((worker, control, lease, record)) = self.native_route(member, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let generation = worker.generation();
        let transport = PinnedNative {
            workers: self,
            member,
            site,
            worker,
            control,
            lease,
            record,
            generation,
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        crate::native::ScheduleExecution {
            store: &self.settings.store,
            leases: &self.settings.leases,
            key: &key,
            lease: &transport.lease,
            site: &transport.record,
            page,
            request,
            parameters: Value::Null,
            bounds,
        }
        .recover(&transport)
        .await
    }

    /// Runs one page operation in the member's open browser for the site. The operation keeps the browser awake;
    /// it ends with the caller's cancellation, and the worker's own deadline bounds it.
    pub(crate) async fn page_call(&self, member: &str, site: &str, call: PageCall) -> PageOutcome {
        // Even an internal generic page caller cannot send a private effect;
        // only the durable schedule executor may use this IPC operation.
        if call.operation == "native_effect" {
            return PageOutcome::Gone;
        }
        if call.operation == "native_read" {
            let Some((worker, control, lease, record)) = self.native_route(member, site).await
            else {
                return PageOutcome::Gone;
            };
            let generation = worker.generation();
            let cancellation = call.cancellation.clone();
            if cancellation.is_cancelled() {
                return PageOutcome::Cancelled;
            }
            let input = call.input.clone();
            let page = call.page.clone();
            let outcome = Self::call_on_worker(worker.clone(), control.clone(), call).await;
            if cancellation.is_cancelled() {
                return PageOutcome::Cancelled;
            }
            let still_current = self.native_route(member, site).await.is_some_and(
                |(current, current_control, current_lease, current_record)| {
                    Arc::ptr_eq(&current, &worker)
                        && Arc::ptr_eq(&current_control, &control)
                        && current.generation() == generation
                        && current_lease == lease
                        && current_record == record
                },
            );
            return if still_current {
                crate::native::validate_inspection(&record, &page, &input, outcome)
            } else {
                PageOutcome::Gone
            };
        }
        let Some((worker, control)) = self.route(member, site).await else {
            return PageOutcome::Gone;
        };
        Self::call_on_worker(worker, control, call).await
    }

    async fn call_on_worker(
        worker: Arc<WorkerHandle>,
        control: Arc<Control>,
        call: PageCall,
    ) -> PageOutcome {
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

    /// The member's open registered sites that have not ended, the one used most recently first.
    pub(crate) async fn live_states(&self, member: &str) -> Vec<LiveState> {
        let live = self.live.lock().await;
        let mut open: Vec<(Instant, LiveState)> = live
            .iter()
            .filter(|((owner, _), entry)| {
                owner == member && !entry.control.closed.load(Ordering::Acquire)
            })
            .map(|(_, entry)| {
                (
                    *entry.control.last_activity.lock().unwrap(),
                    LiveState {
                        site: entry.site.site_id.to_string(),
                        ready: entry.control.ready.load(Ordering::Acquire),
                        restored: entry.control.restored.load(Ordering::Acquire),
                        restore_failure: entry.control.restore_failure.lock().unwrap().clone(),
                    },
                )
            })
            .collect();
        open.sort_by_key(|entry| std::cmp::Reverse(entry.0));
        open.into_iter().map(|(_, state)| state).collect()
    }

    /// Hands the member's signed-in browser for the site to the person: the same browser, page and sign-in. The worker
    /// shows a viewer for one new lease, the AI has no page until the person returns control (the same hand-back as a
    /// first sign-in), and the site's stable link opens that viewer.
    pub(crate) async fn take_control(&self, member: &str, site: &str) -> Takeover {
        let (worker, control, origin) = {
            let live = self.live.lock().await;
            let Some(entry) = live
                .get(&(member.to_owned(), site.to_owned()))
                .filter(|entry| !entry.control.closed.load(Ordering::Acquire))
            else {
                return Takeover::Required;
            };
            // One hand-over at a time; a browser the person already has needs none.
            if !entry.control.claim_for_person() {
                return Takeover::Taken;
            }
            (
                entry.worker.clone(),
                entry.control.clone(),
                entry.site.origin.clone(),
            )
        };
        let asked = worker.clone();
        let reply = tokio::task::spawn_blocking(move || {
            request(&asked, "reauthenticate", json!({}), 30_000)
        })
        .await;
        let answer = match reply {
            Ok(reply) if reply.is_ok() => reply.result,
            // The worker did not answer: what it did is unknown, so the session ends rather than guess.
            _ => {
                control.closed.store(true, Ordering::Release);
                return Takeover::Unavailable;
            }
        };
        match answer.as_ref().and_then(|answer| answer["status"].as_str()) {
            Some("OK") => (),
            refused => {
                // The worker handed nothing over: the AI keeps the browser.
                control.keep_for_ai();
                return if refused == Some("BUSY") {
                    Takeover::Busy
                } else {
                    Takeover::Unavailable
                };
            }
        }
        let url = async {
            let path = worker.verified_profile()?;
            let socket = SocketDriver::connect(path.join("viewer.sock")).await.ok()?;
            let view = self
                .settings
                .viewer
                .attach(
                    LeaseOptions {
                        owner: member.to_owned(),
                        secondary: false,
                        generic: true,
                        site_origin: Some(origin),
                    },
                    Arc::new(Driver {
                        socket,
                        control: control.clone(),
                    }),
                )
                .ok()?;
            Some(format!(
                "{}/native-login/{}/",
                self.settings.auth.origin(),
                view.id
            ))
        }
        .await;
        // The worker waits for a person nobody can reach: end the session instead of leaving the AI without a browser.
        let Some(url) = url else {
            control.closed.store(true, Ordering::Release);
            return Takeover::Unavailable;
        };
        let mut live = self.live.lock().await;
        match live
            .get_mut(&(member.to_owned(), site.to_owned()))
            .filter(|entry| Arc::ptr_eq(&entry.worker, &worker))
        {
            Some(entry) => {
                entry.viewer_url = url;
                Takeover::Taken
            }
            None => Takeover::Unavailable,
        }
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
        self.tick_public().await;
        self.evidence.tick();
        let mut live = self.live.lock().await;
        let expired: Vec<_> = live
            .iter_mut()
            .filter_map(|(member, entry)| {
                entry.artifacts.lock().unwrap().tick();
                let reason = if entry.control.closed.load(Ordering::Acquire) {
                    Some(
                        entry
                            .control
                            .end_reason
                            .lock()
                            .unwrap()
                            .clone()
                            .unwrap_or_else(|| "ended".to_owned()),
                    )
                } else if entry.worker.ended().is_some() {
                    Some("worker_exited".to_owned())
                } else if entry.control.phase() == Phase::LoginWait
                    && entry.control.last_activity.lock().unwrap().elapsed() >= LOGIN_TTL
                {
                    // Nobody started the sign-in in the time given: the browser holds nothing and goes.
                    Some("login_wait_expired".to_owned())
                } else if entry.control.last_activity.lock().unwrap().elapsed()
                    >= idle_limit(
                        self.settings.idle,
                        Duration::from_millis(self.settings.session_max_age_ms),
                        entry.control.saved_sign_in(),
                    )
                    && entry.control.return_attempt.lock().unwrap().is_none()
                {
                    Some("idle".to_owned())
                } else {
                    None
                };
                reason.map(|reason| (member.clone(), reason))
            })
            .collect();
        let mut ending = Vec::new();
        for (member, reason) in expired {
            if let Some(entry) = live.remove(&member) {
                crate::observe::event(
                    "session_ended",
                    &[
                        ("site", &entry.site.site_id),
                        ("session", &entry.lease.session),
                        ("reason", &reason),
                        ("signed_in", &entry.control.ready.load(Ordering::Acquire)),
                        ("saved", &entry.control.saved_sign_in()),
                    ],
                );
                self.ended.lock().unwrap().insert(member, reason);
                ending.push(entry);
            }
        }
        let periodic = Duration::from_millis(self.settings.session_periodic_ms);
        for entry in live.values() {
            if entry.control.ready.load(Ordering::Acquire)
                && !entry.control.closed.load(Ordering::Acquire)
                && entry.control.last_save.lock().unwrap().elapsed() >= periodic
            {
                self.save_in_background(entry);
            }
        }
        // The sessions that ended are saved and closed once the map is free again.
        drop(live);
        for entry in ending {
            let _ = self.close(entry, true).await;
        }
    }

    /// Saves the session's state without holding up the caller. One save runs at a time per session, and none starts
    /// once the session is closing: the final save at close is the last word.
    fn save_in_background(&self, entry: &Live) {
        if entry.control.saving.swap(true, Ordering::AcqRel) {
            return;
        }
        let store = self.settings.store.clone();
        let key = self.settings.state_key.clone();
        let registry = self.settings.registry.clone();
        let (worker, control) = (entry.worker.clone(), entry.control.clone());
        let (lease, site) = (entry.lease.clone(), entry.site.clone());
        tokio::task::spawn_blocking(move || {
            {
                let _saving = control.save_lock.lock().unwrap();
                if control.ready.load(Ordering::Acquire) && !control.closed.load(Ordering::Acquire)
                {
                    let saved = save_state(&store, &key, &registry, &worker, &lease, &site);
                    note_save(&control, &lease, &site, "periodic", &saved, false);
                }
            }
            *control.last_save.lock().unwrap() = Instant::now();
            control.saving.store(false, Ordering::Release);
        });
    }

    async fn close(&self, entry: Live, save: bool) -> bool {
        self.close_saved(entry, save).await.0
    }

    /// Closes the session; whether everything was released, and whether a sign-in was written for it.
    async fn close_saved(&self, entry: Live, save: bool) -> (bool, bool) {
        entry.control.closed.store(true, Ordering::Release);
        let store = self.settings.store.clone();
        let key = self.settings.state_key.clone();
        let registry = self.settings.registry.clone();
        let manager = self.settings.leases.clone();
        let native = self.settings.native_reads && crate::native::eligible(&entry.site);
        tokio::task::spawn_blocking(move || {
            let eligible = save && entry.control.ready.load(Ordering::Acquire);
            let saved = if eligible {
                let _saving = entry.control.save_lock.lock().unwrap();
                let saved = save_state(
                    &store,
                    &key,
                    &registry,
                    &entry.worker,
                    &entry.lease,
                    &entry.site,
                );
                note_save(
                    &entry.control,
                    &entry.lease,
                    &entry.site,
                    "close",
                    &saved,
                    true,
                );
                saved
            } else {
                Ok(Save::Skipped("not_signed_in"))
            };
            let preserved = matches!(saved, Ok(Save::Written | Save::WrittenPartial));
            let dispose = request(
                &entry.worker,
                "close",
                json!({"phase":"dispose","preserve":preserved}),
                10_000,
            );
            // Dispose has acknowledged the explicit preserve verdict. Finish the
            // supervisor's process/profile cleanup without issuing a second snapshot.
            let clean = entry.worker.close(CloseMode::Immediate);
            // A normal cleanup result is not enough for native recovery.
            // Require the exact verified profile to have been reaped by the
            // supervisor, plus an actually drained per-allocation proxy.
            let reaped = native && clean && entry.worker.native_reap_confirmed();
            let drained = if reaped {
                entry.proxy.close_confirmed(Duration::from_secs(2))
            } else {
                entry.proxy.close();
                false
            };
            entry.artifacts.lock().unwrap().close();
            let spool_clean = fs::remove_dir_all(entry.spool).is_ok();
            let released = clean
                && (manager.close_session(&entry.lease.session).is_ok()
                    || manager.snapshot().is_ok_and(|snapshot| {
                        snapshot.session_state(&entry.lease.session).is_none()
                    }));
            if released && drained {
                let native_key = reach_state::native_intent::NativeIntentKey::from_state_key(&key);
                let result = manager.retire_native_allocation(&native_key, &entry.lease);
                // A failed publication leaves every ambiguous row pending.
                // Do not break ordinary browser cleanup or log request data.
                crate::observe::event(
                    "native_allocation_retired",
                    &[
                        ("site", &entry.site.site_id),
                        (
                            "result",
                            &match result {
                                Ok(0) => "none",
                                Ok(_) => "recorded",
                                Err(_) => "unconfirmed",
                            },
                        ),
                    ],
                );
            }
            (
                released
                    && spool_clean
                    && saved.is_ok()
                    && (dispose.is_ok() || entry.worker.ended() == Some(true) && !eligible),
                preserved,
            )
        })
        .await
        .unwrap_or((false, false))
    }

    /// One operation on the artifact store of the member's open worker for the site. A take-over moves a worker's artifact
    /// as a verified file, never as base64, into the lease's own store, and the worker's copy is released only after the
    /// store holds it; the lease lock is held for the transfer (bounded by the worker's 60 s take deadline): tick, close
    /// and a second open of the same member wait for it, so a transfer never races a lease that ends.
    ///
    /// What the member asked to keep (`Retain`) moves on into the member's evidence store, which no session owns: it is
    /// listed with the site's own artifacts while the site is open and is all that is left of them once the site closed.
    /// An empty `site` asks for the member's kept evidence of every site.
    pub(crate) async fn artifact(
        &self,
        member: &str,
        site: &str,
        operation: ArtifactOp,
    ) -> Option<ArtifactAnswer> {
        // The map is only asked which session this is; the transfer holds that session's own store, so one member's download
        // (bounded by the worker's 60 s take deadline) never holds up another member's call or the health check.
        let session = {
            let live = self.live.lock().await;
            live.get(&(member.to_owned(), site.to_owned()))
                .filter(|entry| !entry.control.closed.load(Ordering::Acquire))
                .map(|entry| {
                    entry.control.touch();
                    (entry.worker.clone(), entry.artifacts.clone())
                })
        };
        let Some((worker, artifacts)) = session else {
            return self
                .evidence
                .serve::<ArtifactSession>(None, member, site, operation)
                .unwrap_or(None);
        };
        let mut store = artifacts.lock().unwrap();
        match self
            .evidence
            .serve(Some(&mut *store), member, site, operation)
        {
            Ok(answer) => answer,
            // A transfer into or out of the browser is the session's own.
            Err(operation) => Some(match operation {
                ArtifactOp::Adopt { worker_artifact } => ArtifactAnswer::Reply(
                    tokio::task::block_in_place(|| {
                        adopt_artifact(&*worker, &mut store, &worker_artifact)
                    })
                    .reply,
                ),
                ArtifactOp::Put { input } => ArtifactAnswer::Reply(store.put(&input)),
                ArtifactOp::Lend { ids } => {
                    ArtifactAnswer::Lending(tokio::task::block_in_place(|| {
                        lend_artifacts(&*worker, &mut *store, &ids)
                    }))
                }
                ArtifactOp::Return { lent } => {
                    // Copies the browser cannot release go with their own expiry or its close.
                    tokio::task::block_in_place(|| return_lent(&*worker, &lent));
                    ArtifactAnswer::Returned
                }
                _ => return None,
            }),
        }
    }

    /// What the artifact stores hold, for the health check: counts and bytes by kind, never an artifact or a member's name.
    /// A store a transfer holds at the moment is reported as busy rather than waited for.
    pub(crate) async fn artifact_report(&self) -> Value {
        let usage = self.artifact_usage();
        let captures = usage.capture_bytes();
        let rdp = usage.rdp_capture_bytes();
        let files = usage.held_bytes();
        let pinned = usage.pinned_bytes();
        let (reclaimed_items, reclaimed_bytes) = usage.reclaimed();
        let sessions: Vec<Value> = {
            let live = self.live.lock().await;
            live.iter()
                .map(|((member, site), entry)| match entry.artifacts.try_lock() {
                    Ok(store) => {
                        let held = store.capture_usage();
                        json!({"member":digest(member),"site":site,"captures":held.items,
                               "capture_bytes":held.bytes,"preserved_items":held.pinned_items,
                               "files":held.file_items,"file_bytes":held.file_bytes})
                    }
                    Err(_) => json!({"member":digest(member),"site":site,"busy":true}),
                })
                .collect()
        };
        let kept: Vec<Value> = self
            .evidence
            .report()
            .into_iter()
            .map(|(member, held)| json!({"member":member,"items":held.items,"bytes":held.bytes,"files":held.file_items,"file_bytes":held.file_bytes}))
            .collect();
        let mut members: std::collections::BTreeMap<String, (u64, u64)> = Default::default();
        for (member, bytes) in usage.captures_by_owner() {
            members.entry(digest(&member)).or_default().0 += bytes;
        }
        for (member, bytes) in usage.files_by_owner() {
            members.entry(digest(&member)).or_default().1 += bytes;
        }
        let members: Vec<Value> = members
            .into_iter()
            .map(|(member, (capture_bytes, file_bytes))| {
                json!({"member":member,"capture_bytes":capture_bytes,"file_bytes":file_bytes})
            })
            .collect();
        json!({
            // Everything the stores hold: pictures in memory and files on disk, Browser and desktop together.
            "held_bytes": files + captures,
            "capture_bytes": captures,
            "browser_capture_bytes": captures.saturating_sub(rdp),
            "rdp_capture_bytes": rdp,
            "file_bytes": files,
            // What was kept on request, and what only was observed and goes with its session or lifetime.
            "preserved_bytes": pinned,
            "temporary_bytes": (files + captures).saturating_sub(pinned),
            "reclaimed_items": reclaimed_items,
            "reclaimed_bytes": reclaimed_bytes,
            "members": members,
            "sessions": sessions,
            "evidence": kept,
        })
    }

    pub async fn drain_admission(&self) {
        // An opening that is still starting a browser finishes (or closes it, the Core being stopped) before admission is drained.
        let gates: Vec<_> = self.opening.lock().unwrap().values().cloned().collect();
        for gate in gates {
            drop(gate.lock().await);
        }
        drop(self.live.lock().await);
        drop(self.public.lock().await);
    }

    pub async fn close_all(&self) -> bool {
        let public = self.close_all_public().await;
        let entries: Vec<_> = self
            .live
            .lock()
            .await
            .drain()
            .map(|(_, entry)| entry)
            .collect();
        let results = futures_util::future::join_all(
            entries.into_iter().map(|entry| self.close(entry, true)),
        )
        .await;
        public && results.into_iter().all(|result| result)
    }
}

impl Workspace for Workers {
    fn revoke<'a>(&'a self, member: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            self.evidence.forget(member);
            let public = self.close_public(member).await;
            let mine: Vec<Live> = {
                let mut live = self.live.lock().await;
                let keys: Vec<_> = live
                    .keys()
                    .filter(|(owner, _)| owner == member)
                    .cloned()
                    .collect();
                keys.iter().filter_map(|key| live.remove(key)).collect()
            };
            let mut clean = public;
            for entry in mine {
                clean = self.close(entry, false).await && clean;
            }
            self.evicted
                .lock()
                .unwrap()
                .retain(|(owner, _), _| owner != member);
            self.ended
                .lock()
                .unwrap()
                .retain(|(owner, _), _| owner != member);
            self.made_room.lock().unwrap().remove(member);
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
            let key = (member.to_owned(), site.to_owned());
            let entry = self.live.lock().await.remove(&key);
            self.evicted.lock().unwrap().remove(&key);
            self.ended.lock().unwrap().remove(&key);
            if let Some(entry) = entry {
                return self.close(entry, true).await;
            }
            true
        })
    }

    fn site_status(&self, member: &str, site: &str) -> Option<&'static str> {
        let live = self.live.try_lock().ok()?;
        let entry = live.get(&(member.to_owned(), site.to_owned()))?;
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

/// How long a browser may wait for a person to sign in (the worker ends it at the same time).
const LOGIN_TTL: Duration = Duration::from_secs(900);

/// How long a browser that waits for a sign-in nobody has started still counts as a person's: a sign-in link was
/// just handed out and may be opened any moment (the shortest link lives ten minutes). After that the browser holds
/// nothing of anyone's, so it does not hold up a restart; it leaves by itself when the sign-in time is over.
const LOGIN_WAIT_GRACE: Duration = Duration::from_secs(600);

/// What a session is, as far as a restart is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Open on its sign-in page and no person has looked at it: nothing of anyone's is in it.
    LoginWait,
    /// A person is signing in (the viewer is open or their input has arrived): a restart would end it.
    Authenticating,
    /// The person has the signed-in browser by the AI's asking: a restart would end it.
    HandedOver,
    /// Signed in, and the saved copy is current: a restart brings it back.
    Saved,
    /// Signed in, and nothing has been saved yet.
    SavePending,
    /// Signed in, and the last save did not write all of it (it failed, was refused or is partial).
    SaveIncomplete,
    Ended,
}

/// What an operator may ask before restarting the Core: how many browsers are signed in, how many of those have
/// their sign-in saved (a restart brings them back), and how many the person holds (a sign-in in progress or a
/// hand-over, which a restart would end).
#[derive(Debug, Default, PartialEq, Eq, serde::Serialize)]
pub(crate) struct SessionCounts {
    pub signed_in: usize,
    pub saved: usize,
    /// Sessions a restart would cost a person something: a sign-in in progress, a hand-over, or a sign-in link
    /// handed out a moment ago (`LOGIN_WAIT_GRACE`). The operator's check reads this and `signed_in - saved`.
    pub with_person: usize,
    /// Of those, the ones in the middle of a sign-in or a hand-over.
    pub authenticating: usize,
    /// Browsers open on a sign-in page that nobody has started, however long they have waited.
    pub login_wait: usize,
    /// Signed in with nothing saved yet.
    pub save_pending: usize,
    /// Signed in and the last save was not complete (failed, refused or partial).
    pub save_incomplete: usize,
}

fn tally<'a>(controls: impl IntoIterator<Item = &'a Control>, grace: Duration) -> SessionCounts {
    let mut counts = SessionCounts::default();
    for control in controls {
        match control.phase() {
            Phase::Ended => (),
            Phase::LoginWait => {
                counts.login_wait += 1;
                if control.last_activity.lock().unwrap().elapsed() < grace {
                    counts.with_person += 1;
                }
            }
            Phase::Authenticating | Phase::HandedOver => {
                counts.authenticating += 1;
                counts.with_person += 1;
            }
            Phase::Saved => {
                counts.signed_in += 1;
                counts.saved += 1;
            }
            Phase::SavePending => {
                counts.signed_in += 1;
                counts.save_pending += 1;
            }
            Phase::SaveIncomplete => {
                counts.signed_in += 1;
                counts.save_incomplete += 1;
            }
        }
    }
    counts
}

/// How long an unused browser is kept. A browser whose sign-in is saved holds nothing that cannot come back, so
/// its resources are reclaimed after the short idle time and the next use restores it. A browser whose sign-in
/// cannot be saved (or not yet) is the only copy of the person's sign-in: it is kept for the sign-in's own life
/// and leaves only for room, never for idleness.
fn idle_limit(idle: Duration, unsaved: Duration, saved: bool) -> Duration {
    if saved {
        idle
    } else {
        unsaved.max(idle)
    }
}

/// What the worker said of a saved sign-in it was offered.
#[derive(Debug, PartialEq, Eq)]
enum Restore {
    Restored,
    /// The application does not accept the sign-in (it is signed out, shows its sign-in form, or is another
    /// account): the saved state can never be used again.
    Rejected(String),
    /// The restore did not finish for a reason that says nothing about the sign-in (the page was still moving,
    /// the browser could not apply it): the saved state is kept for the next try.
    Unconfirmed(String),
    /// The worker gave no report.
    Unreported,
}

fn restore_verdict(report: &Value) -> Restore {
    match report["outcome"].as_str() {
        Some("RESTORED") => Restore::Restored,
        Some("FAILED") => {
            let reason = reason_token(&report["reason"]).unwrap_or_else(|| "unknown".to_owned());
            if matches!(
                reason.as_str(),
                "sign_in_form"
                    | "not_authenticated"
                    | "expired"
                    | "identity_changed"
                    | "identity_mismatch"
            ) {
                Restore::Rejected(reason)
            } else {
                Restore::Unconfirmed(reason)
            }
        }
        _ => Restore::Unreported,
    }
}

fn discard_saved(store: &StateStore, member: &str, site: &Site) -> io::Result<()> {
    let mut tx = store.begin()?;
    tx.delete("session-state", &state_path(member, site))?;
    tx.commit()
}

fn state_path(member: &str, site: &Site) -> String {
    format!("{}/{}.enc", legacy::member_hash(member), site.site_id)
}

/// A short token the worker gave as its reason (letters, digits and underscores only), nothing else.
fn reason_token(value: &Value) -> Option<String> {
    let text = value.as_str()?;
    (!text.is_empty()
        && text.len() <= 40
        && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
    .then(|| text.to_owned())
}

/// A session end the browser or the application gave, in epoch milliseconds. A cookie's `expires` is fractional
/// seconds, so the end the application gave is a fractional count too: any finite number is a time. `Ok(None)` when
/// there is no end; `Err` when the value is something other than a time.
fn session_end(value: &Value) -> Result<Option<f64>, ()> {
    match value {
        Value::Null => Ok(None),
        Value::Number(number) => number
            .as_f64()
            .filter(|end| end.is_finite())
            .map(Some)
            .ok_or(()),
        _ => Err(()),
    }
}

/// Whether every end a state carries (the native session's and the application's) is still ahead.
fn valid_expiry(state: &Value) -> bool {
    ["nativeExpiresAt", "upstreamExpiresAt"]
        .into_iter()
        .all(|name| match session_end(&state[name]) {
            Ok(None) => true,
            Ok(Some(end)) => end > now() as f64,
            Err(()) => false,
        })
}

/// How long a saved sign-in is kept when the application told us when its own session ends (the Node
/// `maxUpstreamRetentionMs`).
const MAX_UPSTREAM_RETENTION_MS: f64 = 48.0 * 60.0 * 60.0 * 1000.0;

/// What is saved for a site while no browser is open for it. A saved sign-in and a running browser are different
/// things: the first is a sealed record in the state store, the second is a worker. This reads the record only, the
/// way a restore would judge it, and leaves it where it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Saved {
    /// Nothing is saved.
    Absent,
    /// A record is saved and, by its own dates, can be offered to the application again. Whether the application
    /// accepts it is not known until a browser is opened with it.
    Usable,
    /// A record is saved but cannot be used, for one reason word (`judge_reason`, or `unreadable`).
    Ended(&'static str),
}

/// Reads what is saved for the site without touching it (a restore removes a record that cannot be used; this does not).
fn saved_standing(
    store: &StateStore,
    key: &[u8; 32],
    member: &str,
    site: &Site,
    max_age_ms: u64,
) -> io::Result<Saved> {
    let tx = store.begin()?;
    let Some(bytes) = tx.get("session-state", &state_path(member, site))? else {
        return Ok(Saved::Absent);
    };
    let aad = legacy::saved_sign_in_aad(member, &site.site_id.to_string(), &site.origin)?;
    let Ok(record) = legacy::open_envelope(key, &aad, bytes) else {
        return Ok(Saved::Ended("unreadable"));
    };
    Ok(match judge_reason(&record, now(), max_age_ms) {
        Ok(_) => Saved::Usable,
        Err(reason) => Saved::Ended(reason),
    })
}

/// Reads a saved record the way the Node store does: it is usable only while the application's own session is open
/// (`upstreamExpiresAt`, `nativeExpiresAt`), while it is younger than the age limit (or, when the application gave an
/// end, 48 hours), and while it still holds a cookie or an origin after the expired cookies are dropped. Returns the
/// state to restore, or `None` when the person has to sign in again.
#[cfg(test)]
fn judge(record: &Value, now_ms: u64, max_age_ms: u64) -> Option<Value> {
    judge_reason(record, now_ms, max_age_ms).ok()
}

/// `judge` with the one word that says why a saved sign-in cannot be used: `upstream_expired` (the application's own
/// session ended), `too_old` (older than the age limit), `native_expired` (the Reach sign-in window ended), `empty`
/// (nothing left once expired cookies are dropped) or `unreadable` (no usable record). The word goes in the journal,
/// so a sign-in that ended upstream is told from one that was lost.
fn judge_reason(record: &Value, now_ms: u64, max_age_ms: u64) -> Result<Value, &'static str> {
    let now = now_ms as f64;
    let saved_at = record["savedAt"]
        .as_f64()
        .filter(|at| at.is_finite())
        .ok_or("unreadable")?;
    let mut state = record["state"].as_object().ok_or("unreadable")?.clone();
    let upstream = state
        .get("upstreamExpiresAt")
        .and_then(Value::as_f64)
        .filter(|at| at.is_finite());
    if upstream.is_some_and(|end| now >= end) {
        return Err("upstream_expired");
    }
    let limit = if upstream.is_some() {
        MAX_UPSTREAM_RETENTION_MS
    } else {
        max_age_ms as f64
    };
    if now - saved_at >= limit {
        return Err("too_old");
    }
    if state
        .get("nativeExpiresAt")
        .and_then(Value::as_f64)
        .is_some_and(|end| end.is_finite() && end <= now)
    {
        return Err("native_expired");
    }
    // Cookies the application gave a lifetime that ran out while the state was stored are dropped; session cookies
    // (`expires` of -1 or none) stay.
    let cookies: Vec<Value> = state
        .get("cookies")
        .and_then(Value::as_array)
        .map(|cookies| {
            cookies
                .iter()
                .filter(|cookie| {
                    cookie.is_object()
                        && match cookie.get("expires") {
                            None => true,
                            Some(expires) => expires
                                .as_f64()
                                .is_some_and(|at| at == -1.0 || at * 1000.0 > now),
                        }
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let origins = state
        .get("origins")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if cookies.is_empty() && origins.is_empty() {
        return Err("empty");
    }
    state.insert("cookies".to_owned(), Value::Array(cookies));
    state.insert("origins".to_owned(), Value::Array(origins));
    Ok(Value::Object(state))
}

#[cfg(test)]
fn restore(
    store: &StateStore,
    key: &[u8; 32],
    member: &str,
    site: &Site,
    max_age_ms: u64,
) -> io::Result<Option<Value>> {
    restore_checked(store, key, member, site, max_age_ms).map(|(state, _)| state)
}

/// `restore`, and when a saved sign-in was there but could not be used, the word that says why (`judge_reason`).
fn restore_checked(
    store: &StateStore,
    key: &[u8; 32],
    member: &str,
    site: &Site,
    max_age_ms: u64,
) -> io::Result<(Option<Value>, Option<&'static str>)> {
    let mut tx = store.begin()?;
    let path = state_path(member, site);
    let Some(bytes) = tx.get("session-state", &path)? else {
        return Ok((None, None));
    };
    let aad = legacy::saved_sign_in_aad(member, &site.site_id.to_string(), &site.origin)?;
    let record = legacy::open_envelope(key, &aad, bytes)?;
    match judge_reason(&record, now(), max_age_ms) {
        Ok(state) => Ok((Some(state), None)),
        Err(reason) => {
            // Expired or empty: it can never be used again, so it goes (the next sign-in saves a new one).
            tx.delete("session-state", &path)?;
            tx.commit()?;
            Ok((None, Some(reason)))
        }
    }
}

/// Captures the open session's state from its worker and saves it, sealed to the member and site. `false` when there
/// is nothing to save (no state yet, or the site is no longer registered).
fn save_state(
    store: &StateStore,
    key: &[u8; 32],
    registry: &Registry,
    worker: &WorkerHandle,
    lease: &Lease,
    site: &Site,
) -> io::Result<Save> {
    let snapshot = request(worker, "close", json!({"phase":"snapshot"}), 10_000);
    if !snapshot.is_ok() {
        // Why the browser gave nothing is the one thing a journal line has to say: a worker that did not answer in time, one
        // that is gone and one that refused are three different faults.
        let word = match snapshot.status.as_str() {
            "DEADLINE_EXCEEDED" => "snapshot_timeout",
            "WORKER_LOST" => "worker_lost",
            _ => "snapshot_refused",
        };
        return Err(io::Error::other(word));
    }
    let result = worker
        .read_result(&snapshot)
        .map_err(|_| io::Error::other("snapshot_unreadable"))?;
    let registered = registry
        .list(&lease.member)
        .map_err(|_| io::Error::other("registry_unreadable"))?;
    if !registered.contains(site) {
        return Ok(Save::Skipped("site_not_registered"));
    }
    persist_state(store, key, &lease.member, site, result)
        .map_err(|error| io::Error::other(known_word(&error, "persist_failed")))
}

/// The reason words a failed save may carry into the journal; anything else is reported as `fallback`.
const SAVE_WORDS: [&str; 7] = [
    "snapshot_timeout",
    "worker_lost",
    "snapshot_refused",
    "snapshot_unreadable",
    "registry_unreadable",
    "persist_failed",
    "snapshot_failed",
];

fn known_word(error: &io::Error, fallback: &'static str) -> &'static str {
    let text = error.to_string();
    SAVE_WORDS
        .iter()
        .copied()
        .find(|word| *word == text)
        .unwrap_or(fallback)
}

/// What saving a session's state came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Save {
    Written,
    /// The sign-in was saved without its localStorage, which the page did not hand over in time; the localStorage of the last
    /// good save was kept in its place.
    WrittenPartial,
    /// Nothing was written, for one reason: `no_state` (the browser had nothing to hand over), `session_end_passed`
    /// (the session's own end or the application's has passed or is not a time) or `site_not_registered`.
    Skipped(&'static str),
}

/// Tells the journal what a save came to, once per change of result and always for the saves that matter
/// (`always`: the hand-back and the close), so a session that cannot be saved is said once, not every minute.
fn note_save(
    control: &Control,
    lease: &Lease,
    site: &Site,
    trigger: &str,
    saved: &io::Result<Save>,
    always: bool,
) {
    let word: &'static str = match saved {
        Ok(Save::Written) => "saved",
        Ok(Save::WrittenPartial) => "saved_partial",
        Ok(Save::Skipped(reason)) => reason,
        Err(error) => known_word(error, "snapshot_failed"),
    };
    let mut last = control.save_note.lock().unwrap();
    if !always && *last == word {
        return;
    }
    *last = word;
    crate::observe::event(
        if word == "saved" || word == "saved_partial" {
            "session_saved"
        } else {
            "session_not_saved"
        },
        &[
            ("site", &site.site_id),
            ("session", &lease.session),
            ("trigger", &trigger),
            ("result", &word),
        ],
    );
}

/// Removes saved sign-ins that nothing can use any more: those of members who left the roster and those of sites
/// that are no longer registered (the Node startup sweep). Returns how many were removed. When any member's site
/// list cannot be read nothing is removed.
pub(crate) fn sweep_saved_sign_ins(
    store: &StateStore,
    registry: &Registry,
    members: &[String],
) -> io::Result<usize> {
    let mut wanted = std::collections::HashSet::new();
    for member in members {
        for site in registry.list(member).map_err(io::Error::other)? {
            wanted.insert(format!(
                "{}/{}.enc",
                legacy::member_hash(member),
                site.site_id
            ));
        }
    }
    prune_saved_sign_ins(store, &wanted)
}

/// Deletes every saved sign-in whose key is not in `wanted` (the session key itself stays).
fn prune_saved_sign_ins(
    store: &StateStore,
    wanted: &std::collections::HashSet<String>,
) -> io::Result<usize> {
    let mut tx = store.begin()?;
    let stale: Vec<String> = tx
        .keys("session-state")?
        .into_iter()
        .filter(|key| key != "state.key" && !wanted.contains(key))
        .collect();
    for key in &stale {
        tx.delete("session-state", key)?;
    }
    if !stale.is_empty() {
        tx.commit()?;
    }
    Ok(stale.len())
}

#[cfg(test)]
fn persist(
    store: &StateStore,
    key: &[u8; 32],
    member: &str,
    site: &Site,
    result: Value,
) -> io::Result<bool> {
    Ok(matches!(
        persist_state(store, key, member, site, result)?,
        Save::Written | Save::WrittenPartial
    ))
}

fn persist_state(
    store: &StateStore,
    key: &[u8; 32],
    member: &str,
    site: &Site,
    mut result: Value,
) -> io::Result<Save> {
    let mut state = result["state"].take();
    if !state.is_object() {
        // The browser says why it had nothing to hand over, in a fixed word; a bare "no state" is only the answer of a browser
        // that gave no reason.
        return Ok(Save::Skipped(
            match result["reason"].as_str().unwrap_or_default() {
                "not_ai_phase" => "not_ai_phase",
                "state_timeout" => "state_timeout",
                "state_error" => "state_error",
                "superseded" => "superseded",
                _ => "no_state",
            },
        ));
    }
    state["nativeExpiresAt"] = result["sessionExpiresAt"].take();
    if !valid_expiry(&state) {
        return Ok(Save::Skipped("session_end_passed"));
    }
    let aad = legacy::saved_sign_in_aad(member, &site.site_id.to_string(), &site.origin)?;
    let mut tx = store.begin()?;
    let path = state_path(member, site);
    let partial = result["partial"].as_str() == Some("origins_unreadable");
    if partial {
        // The pages did not hand over their localStorage. The cookies are fresh; the localStorage is what the last good save held,
        // which is more of the sign-in than none. Without an earlier save there is nothing to complete, and the cookies stand alone.
        let earlier = match tx.get("session-state", &path)? {
            Some(bytes) => legacy::open_envelope(key, &aad, bytes).ok(),
            None => None,
        };
        if let Some(origins) = earlier
            .as_ref()
            .and_then(|record| record["state"]["origins"].as_array())
        {
            state["origins"] = Value::Array(origins.clone());
        }
    }
    let ciphertext = legacy::seal_envelope(key, &aad, &json!({"savedAt":now(), "state":state}))?;
    tx.put("session-state", &path, ciphertext)?;
    tx.commit()?;
    Ok(if partial {
        Save::WrittenPartial
    } else {
        Save::Written
    })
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
    fn the_browser_goes_to_the_person_once_and_comes_back_to_the_ai_with_its_sign_in() {
        // A restored session: the AI has the browser and the application's acceptance is not confirmed.
        let control = Control::new(true);
        assert!(control.restored.load(Ordering::Acquire));
        assert!(control.claim_for_person());
        assert!(!control.ready.load(Ordering::Acquire), "the person has it");
        assert!(
            !control.claim_for_person(),
            "a browser the person has is not handed over again"
        );
        control.returned_to_ai();
        assert!(control.ready.load(Ordering::Acquire));
        assert!(
            control.restored.load(Ordering::Acquire),
            "handing over and back proves no sign-in"
        );
        // A hand-over is one trip: the next return is a person's own sign-in again.
        assert!(!control.handoff.load(Ordering::Acquire));
        control.ready.store(false, Ordering::Release);
        control.returned_to_ai();
        assert!(
            !control.restored.load(Ordering::Acquire),
            "a person who signed in replaces the restored state"
        );
        // A worker that handed nothing over leaves the browser with the AI.
        assert!(control.claim_for_person());
        control.keep_for_ai();
        assert!(control.ready.load(Ordering::Acquire));
        assert!(!control.handoff.load(Ordering::Acquire));
        assert!(control.claim_for_person(), "and it can be asked again");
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
    fn a_page_that_cannot_hand_over_its_storage_keeps_the_last_good_origins() {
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
        let key = [94; 32];
        let origins =
            json!([{"origin":"https://site.example","localStorage":[{"name":"k","value":"v"}]}]);
        let first = json!({
            "state":{"cookies":[{"value":"one"}],"origins":origins},
            "sessionExpiresAt":now() + 30_000
        });
        assert_eq!(
            persist_state(&store, &key, "alice", &site, first).unwrap(),
            Save::Written
        );
        // Fresh cookies, no origins: the page did not answer. The earlier origins stand and the save says it was partial.
        let second = json!({
            "state":{"cookies":[{"value":"two"}],"origins":[]},
            "partial":"origins_unreadable",
            "sessionExpiresAt":now() + 30_000
        });
        assert_eq!(
            persist_state(&store, &key, "alice", &site, second).unwrap(),
            Save::WrittenPartial
        );
        let restored = restore(&store, &key, "alice", &site, 86_400_000)
            .unwrap()
            .unwrap();
        assert_eq!(restored["cookies"][0]["value"], "two");
        assert_eq!(restored["origins"], origins);
        // Nothing handed over says why, in the browser's fixed word; an unknown word is only "no_state".
        let nothing = |reason: &str| {
            persist_state(
                &store,
                &key,
                "alice",
                &site,
                json!({"state":null,"reason":reason}),
            )
            .unwrap()
        };
        assert_eq!(nothing("state_timeout"), Save::Skipped("state_timeout"));
        assert_eq!(nothing("anything else"), Save::Skipped("no_state"));
        // A failed save names its cause when it is one of the known ones.
        assert_eq!(
            known_word(&io::Error::other("snapshot_timeout"), "snapshot_failed"),
            "snapshot_timeout"
        );
        assert_eq!(
            known_word(&io::Error::other("something odd"), "snapshot_failed"),
            "snapshot_failed"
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
            restore(&store, &key, "alice", &site, 86_400_000)
                .unwrap()
                .unwrap()["cookies"],
            snapshot["state"]["cookies"]
        );
        assert!(restore(&store, &key, "bob", &site, 86_400_000)
            .unwrap()
            .is_none());
        let other_origin = Site {
            origin: "https://other.example".into(),
            ..site
        };
        assert!(restore(&store, &key, "alice", &other_origin, 86_400_000).is_err());
    }

    const HOUR: u64 = 3_600_000;

    fn record(saved_ago: u64, state: Value) -> (u64, Value) {
        let now = 10 * 24 * HOUR;
        (now, json!({"savedAt": now - saved_ago, "state": state}))
    }

    fn live_cookie() -> Value {
        json!({"name":"s","value":"v"})
    }

    #[test]
    fn the_counts_say_what_a_restart_would_lose() {
        let saved = Control::new(true);
        *saved.save_note.lock().unwrap() = "saved";
        let unsaved = Control::new(true);
        let signing_in = Control::new(false);
        let ended = Control::new(true);
        ended.closed.store(true, Ordering::Release);
        signing_in.engage();
        assert_eq!(
            tally([&saved, &unsaved, &signing_in, &ended], LOGIN_WAIT_GRACE),
            SessionCounts {
                signed_in: 2,
                saved: 1,
                with_person: 1,
                authenticating: 1,
                save_pending: 1,
                ..SessionCounts::default()
            }
        );
        assert_eq!(tally([], LOGIN_WAIT_GRACE), SessionCounts::default());
    }

    #[test]
    fn a_sign_in_page_nobody_started_stops_counting_as_a_person_once_its_link_has_had_its_time() {
        let waiting = Control::new(false);
        assert_eq!(waiting.phase(), Phase::LoginWait);
        let fresh = tally([&waiting], Duration::from_secs(600));
        assert_eq!(
            (fresh.with_person, fresh.login_wait),
            (1, 1),
            "a link just handed out may be opened any moment"
        );
        let stale = tally([&waiting], Duration::ZERO);
        assert_eq!(
            (stale.with_person, stale.login_wait),
            (0, 1),
            "past its time it holds nothing of anyone's and does not hold up a restart"
        );
        waiting.engage();
        assert_eq!(waiting.phase(), Phase::Authenticating);
        let started = tally([&waiting], Duration::ZERO);
        assert_eq!(
            (started.with_person, started.authenticating, started.login_wait),
            (1, 1, 0),
            "a person who began signing in is never let go, however long ago the link was handed out"
        );
    }

    #[test]
    fn a_hand_over_is_a_person_s_and_the_save_words_tell_what_a_restart_would_lose() {
        let held = Control::new(true);
        assert_eq!(held.phase(), Phase::SavePending);
        assert!(held.claim_for_person());
        assert_eq!(held.phase(), Phase::HandedOver);
        held.returned_to_ai();
        assert_eq!(held.phase(), Phase::SavePending);
        for (note, phase) in [
            ("saved", Phase::Saved),
            ("saved_partial", Phase::SaveIncomplete),
            ("snapshot_failed", Phase::SaveIncomplete),
        ] {
            *held.save_note.lock().unwrap() = note;
            assert_eq!(held.phase(), phase, "{note}");
        }
        held.closed.store(true, Ordering::Release);
        assert_eq!(held.phase(), Phase::Ended);
    }

    #[test]
    fn an_unused_browser_is_reclaimed_early_only_when_its_sign_in_can_come_back() {
        let (idle, life) = (Duration::from_secs(900), Duration::from_secs(86_400));
        assert_eq!(
            idle_limit(idle, life, true),
            idle,
            "saved: reclaimed after the idle time"
        );
        assert_eq!(
            idle_limit(idle, life, false),
            life,
            "not saved: kept for the sign-in's life"
        );
        assert_eq!(
            idle_limit(Duration::from_secs(7200), Duration::from_secs(60), false),
            Duration::from_secs(7200),
            "never shorter than the idle time"
        );
    }

    #[test]
    fn a_failed_restore_discards_the_saved_sign_in_only_when_the_application_refused_it() {
        assert_eq!(
            restore_verdict(&json!({"outcome":"RESTORED"})),
            Restore::Restored
        );
        for reason in [
            "sign_in_form",
            "not_authenticated",
            "expired",
            "identity_changed",
            "identity_mismatch",
        ] {
            assert_eq!(
                restore_verdict(&json!({"outcome":"FAILED","reason":reason})),
                Restore::Rejected(reason.to_owned())
            );
        }
        for reason in [
            "apply_failed",
            "proof_navigated",
            "not_settled",
            "proof_page_closed",
            "not_ready",
            "phase_changed",
        ] {
            assert_eq!(
                restore_verdict(&json!({"outcome":"FAILED","reason":reason})),
                Restore::Unconfirmed(reason.to_owned()),
                "{reason} says nothing about the sign-in"
            );
        }
        assert_eq!(
            restore_verdict(&json!({"outcome":"FAILED"})),
            Restore::Unconfirmed("unknown".to_owned())
        );
        assert_eq!(restore_verdict(&Value::Null), Restore::Unreported);
    }

    #[test]
    fn the_workers_reason_for_ending_is_kept_only_as_a_short_token() {
        assert_eq!(
            reason_token(&json!("UPSTREAM_EXPIRED")).as_deref(),
            Some("UPSTREAM_EXPIRED")
        );
        assert_eq!(reason_token(&json!("idle")).as_deref(), Some("idle"));
        assert!(reason_token(&json!("has a space")).is_none());
        assert!(reason_token(&json!("x".repeat(41))).is_none());
        assert!(reason_token(&json!("")).is_none());
        assert!(reason_token(&json!(7)).is_none());
    }

    #[test]
    fn only_the_locale_and_time_zone_of_a_sane_length_are_taken_from_the_worker() {
        assert_eq!(
            browser_settings(
                &json!({"locale": "ko-KR", "timezone_id": "Asia/Seoul", "cookies": "x"})
            ),
            Some(json!({"locale": "ko-KR", "timezone_id": "Asia/Seoul"}))
        );
        assert_eq!(
            browser_settings(&json!({"locale": 5, "timezone_id": ""})),
            None
        );
        assert_eq!(browser_settings(&json!({"locale": "x".repeat(65)})), None);
        assert_eq!(browser_settings(&json!("ko-KR")), None);
    }

    #[test]
    fn the_browser_closed_for_room_is_one_that_ended_else_the_one_idle_longest_and_never_one_the_person_holds(
    ) {
        let start = Instant::now();
        let at = |seconds: u64| start + Duration::from_secs(seconds);
        // (name, ended, the AI has it, last used)
        let pick = |browsers: Vec<(&'static str, bool, bool, Instant)>| eviction_victim(browsers);
        assert_eq!(
            pick(vec![
                ("a", false, true, at(30)),
                ("b", false, true, at(10)),
                ("c", false, true, at(20))
            ]),
            Some("b"),
            "the one idle longest"
        );
        assert_eq!(
            pick(vec![("a", false, true, at(1)), ("b", true, false, at(50))]),
            Some("b"),
            "one that has ended frees its place at no cost, however recently it was used"
        );
        assert_eq!(
            pick(vec![("a", false, false, at(1)), ("b", false, true, at(50))]),
            Some("b"),
            "a sign-in or a hand-over in progress is not taken from the person"
        );
        assert_eq!(
            pick(vec![("a", false, false, at(1)), ("b", false, false, at(2))]),
            None,
            "when the person holds every browser nothing is closed"
        );
        assert_eq!(pick(Vec::new()), None);
    }

    #[test]
    fn a_saved_sign_in_is_usable_only_while_the_application_and_the_age_limit_allow() {
        let day = 24 * HOUR;
        let usable = |ago: u64, state: Value, max_age: u64| {
            let (now, saved) = record(ago, state);
            judge(&saved, now, max_age)
        };
        let plain = json!({"cookies":[live_cookie()],"origins":[]});
        assert!(usable(HOUR, plain.clone(), day).is_some());
        // The age limit: strictly younger passes, equal or older does not.
        assert!(usable(day - 1, plain.clone(), day).is_some());
        assert!(usable(day, plain.clone(), day).is_none());
        // The limit does not apply when the application gave its own end: 48 hours instead.
        let (now, _) = record(0, Value::Null);
        let with_end =
            json!({"cookies":[live_cookie()],"origins":[],"upstreamExpiresAt":now + HOUR});
        assert!(usable(30 * HOUR, with_end.clone(), day).is_some());
        assert!(usable(48 * HOUR, with_end.clone(), day).is_none());
        // The application's end, native end: reaching it ends the sign-in, a later one does not.
        let ended = json!({"cookies":[live_cookie()],"origins":[],"upstreamExpiresAt":now});
        assert!(usable(HOUR, ended, day).is_none());
        for (end, ok) in [(now - 1, false), (now, false), (now + 1, true)] {
            let state = json!({"cookies":[live_cookie()],"origins":[],"nativeExpiresAt":end});
            assert_eq!(usable(HOUR, state, day).is_some(), ok, "native end {end}");
        }
        let null_end = json!({"cookies":[live_cookie()],"origins":[],"nativeExpiresAt":null,"upstreamExpiresAt":null});
        assert!(usable(HOUR, null_end, day).is_some());
        // A record without a time or state is unusable; so is a state of the wrong shape.
        assert!(judge(&json!({"state":plain}), now, day).is_none());
        assert!(judge(&json!({"savedAt":now,"state":[1]}), now, day).is_none());
        assert!(judge(&json!({"savedAt":now}), now, day).is_none());
        // A record saved in the future (clock set back) is not too old.
        assert!(judge(&json!({"savedAt":now + HOUR,"state":plain}), now, day).is_some());
    }

    #[test]
    fn a_session_end_the_application_gave_in_fractional_milliseconds_is_a_time() {
        // A cookie's `expires` is fractional seconds, so the end taken from it is a fractional millisecond count.
        let ahead = now() as f64 + 3_600_000.0 + 0.25;
        let behind = now() as f64 - 3_600_000.0 + 0.25;
        for (end, ok) in [
            (json!(ahead), true),
            (json!(behind), false),
            (json!(null), true),
            (json!("later"), false),
            (json!(true), false),
        ] {
            let state = json!({"upstreamExpiresAt":end,"nativeExpiresAt":now() + 3_600_000});
            assert_eq!(valid_expiry(&state), ok, "{end:?}");
        }
        assert!(
            valid_expiry(&json!({"cookies":[]})),
            "no end at all is valid"
        );
    }

    #[test]
    fn a_saved_sign_in_that_cannot_be_used_says_why() {
        let (now, _) = record(0, Value::Null);
        let live = json!({"cookies":[{"name":"session","expires":-1}],"origins":[]});
        let why = |saved_at: u64, state: Value, max: u64| {
            judge_reason(&json!({"savedAt":saved_at,"state":state}), now, max).err()
        };
        // The application's own session ended an hour ago: a loss upstream, not one of ours.
        let mut ended = live.clone();
        ended["upstreamExpiresAt"] = json!(now - HOUR);
        assert_eq!(
            why(now - 2 * HOUR, ended, 24 * HOUR),
            Some("upstream_expired")
        );
        assert_eq!(
            why(now - 25 * HOUR, live.clone(), 24 * HOUR),
            Some("too_old")
        );
        let mut window = live.clone();
        window["nativeExpiresAt"] = json!(now - 1);
        assert_eq!(why(now - HOUR, window, 24 * HOUR), Some("native_expired"));
        let spent = json!({"cookies":[{"name":"past","expires":now / 1000 - 10}],"origins":[]});
        assert_eq!(why(now, spent, 24 * HOUR), Some("empty"));
        assert_eq!(
            judge_reason(&json!({"state":live}), now, 24 * HOUR).err(),
            Some("unreadable")
        );
        assert!(judge_reason(&json!({"savedAt":now - HOUR,"state":live}), now, 24 * HOUR).is_ok());
        // `judge` stays what it was.
        assert!(judge(
            &json!({"savedAt":now - 25 * HOUR,"state":live}),
            now,
            24 * HOUR
        )
        .is_none());
    }

    #[test]
    fn restoring_a_sign_in_that_aged_out_reports_why_and_removes_it_once() {
        let root = tempfile::tempdir().unwrap();
        let store = StateStore::open(root.path().join("metadata")).unwrap();
        let site = fixture_site();
        let key = [93; 32];
        let snapshot = json!({
            "state":{"cookies":[{"value":"synthetic-test-marker"}],"origins":[]},
            "sessionExpiresAt":now() + 30_000
        });
        assert!(persist(&store, &key, "alice", &site, snapshot).unwrap());
        // A zero age limit makes the record too old the moment it is read.
        let (state, why) = restore_checked(&store, &key, "alice", &site, 0).unwrap();
        assert!(state.is_none());
        assert_eq!(why, Some("too_old"));
        // It is gone, and a second look says nothing was there rather than saying why again.
        let (state, why) = restore_checked(&store, &key, "alice", &site, 0).unwrap();
        assert!(state.is_none());
        assert_eq!(why, None);
    }

    #[test]
    fn a_saved_sign_in_is_read_without_a_worker_and_is_left_where_it_is() {
        let root = tempfile::tempdir().unwrap();
        let store = StateStore::open(root.path().join("metadata")).unwrap();
        let site = fixture_site();
        let key = [91; 32];
        let standing =
            |key: &[u8; 32], max: u64| saved_standing(&store, key, "alice", &site, max).unwrap();
        assert_eq!(standing(&key, 24 * HOUR), Saved::Absent);
        let snapshot = json!({
            "state":{"cookies":[{"name":"session","expires":-1}],"origins":[]},
            "sessionExpiresAt":now() + 30_000
        });
        assert!(persist(&store, &key, "alice", &site, snapshot).unwrap());
        assert_eq!(standing(&key, 24 * HOUR), Saved::Usable);
        // Too old to use: it says why, and the record is still there (reading is not restoring).
        assert_eq!(standing(&key, 0), Saved::Ended("too_old"));
        assert_eq!(standing(&key, 24 * HOUR), Saved::Usable);
        // A record this service cannot open is not a usable one, and is named as such.
        assert_eq!(standing(&[7; 32], 24 * HOUR), Saved::Ended("unreadable"));
    }

    #[test]
    fn expired_cookies_are_dropped_and_a_state_with_nothing_left_is_unusable() {
        let (now, _) = record(0, Value::Null);
        let seconds = now / 1000;
        let state = json!({
            "cookies":[
                {"name":"session","expires":-1},
                {"name":"none"},
                {"name":"future","expires":seconds + 10},
                {"name":"past","expires":seconds - 10},
                {"name":"edge","expires":seconds},
                {"name":"null","expires":null},
                {"name":"text","expires":"later"},
                "not an object"
            ],
            "origins":[],
            "keep":"other fields stay"
        });
        let saved = json!({"savedAt":now - HOUR,"state":state});
        let restored = judge(&saved, now, 24 * HOUR).unwrap();
        let names: Vec<_> = restored["cookies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|cookie| cookie["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["session", "none", "future"]);
        assert_eq!(restored["keep"], "other fields stay");
        // Only expired cookies and no origin: nothing to restore. An origin alone is enough.
        let spent = json!({"savedAt":now,"state":{"cookies":[{"name":"past","expires":seconds - 10}],"origins":[]}});
        assert!(judge(&spent, now, 24 * HOUR).is_none());
        let origin_only =
            json!({"savedAt":now,"state":{"origins":[{"origin":"https://site.example"}]}});
        let restored = judge(&origin_only, now, 24 * HOUR).unwrap();
        assert_eq!(restored["cookies"], json!([]));
    }

    fn fixture_site() -> Site {
        Site {
            site_id: Uuid::new_v4(),
            alias: "fixture".into(),
            origin: "https://site.example".into(),
            kind: reach_gateway::sites::Kind::Generic,
            account: None,
            created: String::new(),
            updated: String::new(),
        }
    }

    #[test]
    fn an_expired_saved_sign_in_is_removed_when_it_is_found_and_a_current_one_stays() {
        let root = tempfile::tempdir().unwrap();
        let store = StateStore::open(root.path().join("metadata")).unwrap();
        let site = fixture_site();
        let key = [93; 32];
        let snapshot =
            json!({"state":{"cookies":[live_cookie()],"origins":[]},"sessionExpiresAt":null});
        assert!(persist(&store, &key, "alice", &site, snapshot).unwrap());
        // Younger than the limit: restored and kept. Older: not restored, and gone from the store afterwards.
        assert!(restore(&store, &key, "alice", &site, 60_000)
            .unwrap()
            .is_some());
        assert!(store
            .begin()
            .unwrap()
            .get("session-state", &state_path("alice", &site))
            .unwrap()
            .is_some());
        std::thread::sleep(Duration::from_millis(30));
        assert!(restore(&store, &key, "alice", &site, 20).unwrap().is_none());
        assert!(store
            .begin()
            .unwrap()
            .get("session-state", &state_path("alice", &site))
            .unwrap()
            .is_none());
        assert!(restore(&store, &key, "alice", &site, 20).unwrap().is_none());
    }

    #[test]
    fn saved_sign_ins_nobody_can_use_are_pruned_and_the_session_key_stays() {
        let root = tempfile::tempdir().unwrap();
        let store = StateStore::open(root.path().join("metadata")).unwrap();
        let key = [93; 32];
        let mut tx = store.begin().unwrap();
        tx.put("session-state", "state.key", key.to_vec()).unwrap();
        tx.put("oauth", "oauth-grants.key", vec![2; 32]).unwrap();
        tx.commit().unwrap();
        let snapshot =
            json!({"state":{"cookies":[live_cookie()],"origins":[]},"sessionExpiresAt":null});
        let kept = (fixture_site(), fixture_site());
        let gone = (fixture_site(), fixture_site());
        for (member, site) in [
            ("alice", &kept.0),
            ("bob", &kept.1),
            ("alice", &gone.0),
            ("carol", &gone.1),
        ] {
            assert!(persist(&store, &key, member, site, snapshot.clone()).unwrap());
        }
        let wanted: std::collections::HashSet<String> =
            [state_path("alice", &kept.0), state_path("bob", &kept.1)].into();
        assert_eq!(prune_saved_sign_ins(&store, &wanted).unwrap(), 2);
        let tx = store.begin().unwrap();
        let mut left = tx.keys("session-state").unwrap();
        let mut expected: Vec<String> = wanted.iter().cloned().collect();
        expected.push("state.key".to_owned());
        left.sort();
        expected.sort();
        assert_eq!(left, expected);
        assert_eq!(tx.keys("oauth").unwrap(), ["oauth-grants.key"]);
        drop(tx);
        // Nothing stale: nothing is written.
        assert_eq!(prune_saved_sign_ins(&store, &wanted).unwrap(), 0);
        assert!(restore(&store, &key, "alice", &kept.0, 86_400_000)
            .unwrap()
            .is_some());
        assert!(restore(&store, &key, "alice", &gone.0, 86_400_000)
            .unwrap()
            .is_none());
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
