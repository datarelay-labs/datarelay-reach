use crate::{
    config::private_dir,
    now,
    tools::{ArtifactAnswer, ArtifactOp, PageCall, PageOutcome},
};
use reach_sync::Mutex;
#[cfg(test)]
mod native_fixture;
mod native_worker;
use native_worker::PinnedNative;
mod collection;
pub(crate) use collection::{may_name, shown_address};
mod public;
mod public_soc;
mod soc_analysis;
mod view;
use crate::evidence::{aside, digest, when_free, Durable, EvidenceVault};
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
use reach_lease::{work::WorkRegistry, Lease, LeaseManager};
use reach_netproxy::proxy::{Context, Destinations, PeerProbe, Proxy, ProxyConfig};
use reach_scheduler::LinuxUsageReader;
use reach_state::{legacy, StateStore};
use reach_supervisor::{
    CloseMode, RequestOptions, Supervisor, WorkerHandle, WorkerKind, WorkerLimits,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs, io,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc,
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
        if self.1.scope_access(member).is_none() {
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

/// The key of an open browser: (member, work session, site).
pub(crate) type LiveKey = (String, String, String);

/// The work session of the browsers the person opens from the console on their own (a sign-in link nobody asked an AI
/// work session for). It is not a work session of the registry: no connector can name it.
pub(crate) const CONSOLE_WORK: &str = "console";

pub(crate) struct Settings {
    /// Which applications may be opened, and the policy in force.
    pub access: Arc<crate::access::Access>,
    pub policy: reach_netproxy::LivePolicy,
    /// What the Core's per-worker proxy asks for an address, and how it reads a peer's certificate.
    pub destinations: Arc<dyn Destinations>,
    pub probe: Arc<dyn PeerProbe>,
    pub supervisor: Arc<Supervisor<LinuxUsageReader>>,
    pub leases: Arc<LeaseManager>,
    /// The work sessions: who may use which scope, and for how long.
    pub works: Arc<WorkRegistry>,
    pub registry: Registry,
    pub auth: MemberAuth,
    pub viewer: Viewer,
    pub store: StateStore,
    pub state_key: Zeroizing<[u8; 32]>,
    pub artifact_root: PathBuf,
    /// Where what members asked to keep is put, sealed, so that it outlives a restart of the Core.
    pub evidence_root: PathBuf,
    pub operating: Arc<crate::operating::Live>,
    pub headless: bool,
    pub native_reads: bool,
    #[cfg(test)]
    pub(crate) native_dormant: bool,
    pub(crate) native_builds: Arc<crate::native_builds::NativeBuilds>,
    pub(crate) native_writes: Arc<crate::native_writes::NativeWrites>,
    /// An open, signed-in session is saved this often while it runs (the Node `sessionState.periodicMs`).
    pub session_periodic_ms: u64,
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

/// The zone a browser of this person is opened in: the person's own, else the one of the server, else UTC. The browser says
/// which one it has (`browser_settings`), and a change holds for the browsers that are opened after it.
fn zone_of(auth: &MemberAuth, member: &str) -> String {
    let (own, server) = auth.timezones(member);
    own.or(server).unwrap_or_else(|| "UTC".to_owned())
}

/// A page operation in flight in a browser, for as long as it is held.
struct Operation(Arc<Control>);

impl Operation {
    fn begin(control: &Arc<Control>) -> Self {
        // Counted first and asked after: whoever takes control says so first and counts after.
        control.running.fetch_add(1, Ordering::SeqCst);
        Self(control.clone())
    }

    /// Whether it may go on: control is not on its way to the person.
    fn admitted(&self) -> bool {
        !self.0.taking.load(Ordering::SeqCst)
    }
}

impl Drop for Operation {
    fn drop(&mut self) {
        self.0.running.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A lock by key that is forgotten when nobody holds or waits for it, so the map never grows with the work sessions.
struct Gate<'a, K: Eq + std::hash::Hash + Clone> {
    map: &'a reach_sync::Mutex<HashMap<K, Arc<tokio::sync::Mutex<()>>>>,
    key: K,
    mutex: Arc<tokio::sync::Mutex<()>>,
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl<'a, K: Eq + std::hash::Hash + Clone> Gate<'a, K> {
    async fn enter(
        map: &'a reach_sync::Mutex<HashMap<K, Arc<tokio::sync::Mutex<()>>>>,
        key: K,
    ) -> Self {
        let mutex = map.lock().unwrap().entry(key.clone()).or_default().clone();
        let guard = mutex.clone().lock_owned().await;
        Self {
            map,
            key,
            mutex,
            guard: Some(guard),
        }
    }
}

impl<K: Eq + std::hash::Hash + Clone> Drop for Gate<'_, K> {
    fn drop(&mut self) {
        self.guard.take();
        let mut map = self.map.lock().unwrap();
        // The map's own handle and this one: nobody else holds the lock or waits for it.
        if Arc::strong_count(&self.mutex) == 2 {
            map.remove(&self.key);
        }
    }
}

/// The seats browsers that are being opened already hold, by member.
#[derive(Clone, Default)]
struct Reserved(Arc<reach_sync::Mutex<HashMap<String, HashSet<LiveKey>>>>);

/// A seat held for a browser that is starting; given back when it is dropped, whether the browser came up or not.
struct Reservation {
    held: Reserved,
    key: LiveKey,
}

impl Reserved {
    fn reserve(&self, key: &LiveKey) -> Reservation {
        self.0
            .lock()
            .unwrap()
            .entry(key.0.clone())
            .or_default()
            .insert(key.clone());
        Reservation {
            held: self.clone(),
            key: key.clone(),
        }
    }

    /// The seats other openings of the member hold: in the same work session, and in all.
    fn others(&self, member: &str, work: &str, except: &LiveKey) -> (usize, usize) {
        let held = self.0.lock().unwrap();
        let others = held
            .get(member)
            .into_iter()
            .flatten()
            .filter(|key| *key != except);
        let (mut in_work, mut in_member) = (0, 0);
        for key in others {
            in_member += 1;
            in_work += usize::from(key.1 == work);
        }
        (in_work, in_member)
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut held = self.held.0.lock().unwrap();
        if let Some(keys) = held.get_mut(&self.key.0) {
            keys.remove(&self.key);
            if keys.is_empty() {
                held.remove(&self.key.0);
            }
        }
    }
}

/// One of the member's open browsers, as admission sees it.
#[derive(Clone, Debug)]
struct Slot {
    /// It belongs to the work session that is opening a browser.
    own: bool,
    /// It has ended: nothing is left to take from anyone.
    closed: bool,
    /// It is signed in and the AI has it (nobody is signing in on it or holding it).
    ready: bool,
    /// A page operation is running in it.
    running: bool,
    used: Instant,
}

#[derive(Debug, PartialEq, Eq)]
enum Admission {
    /// There is a seat.
    Room,
    /// There is a seat once this one (an index into the slots) is closed.
    Evict(usize),
    /// There is none and nothing may be closed for it: which limit it is.
    Full(&'static str),
}

/// Only this Work may recycle an idle page at its own site limit.
/// The account limit belongs to the scheduler, across Works and groups.
fn admit(slots: &[Slot], others_in_work: usize, work_capacity: usize) -> Admission {
    let held = slots.iter().filter(|slot| slot.own).count() + others_in_work;
    if held > work_capacity {
        return Admission::Full("work_session_sites");
    }
    if held < work_capacity {
        return Admission::Room;
    }
    slots
        .iter()
        .enumerate()
        .filter(|(_, s)| s.own && (s.closed || s.ready && !s.running))
        .min_by_key(|(_, s)| (!s.closed, s.used))
        .map_or(Admission::Full("work_session_sites"), |(index, _)| {
            Admission::Evict(index)
        })
}

pub(crate) struct Workers {
    pub(crate) grants: std::sync::OnceLock<reach_gateway::oauth::GrantAuthorizer>,
    /// Itself, for what outlives a call: the viewers ask about their session at any time.
    me: std::sync::Weak<Workers>,
    pub settings: Settings,
    pub stopping: Arc<AtomicBool>,
    /// Whether the Core is making room for a restart, and the calls it still has.
    pub(crate) restart: Arc<crate::restart::Restart>,
    /// The open registered sites, one browser each, by (member, work session, site).
    ///
    /// The work session is part of the key: two jobs of the same member on the same site have two browsers, two cookie
    /// jars, two page sets and two artifact stores, so nothing one does can reach the other's. What they share is only
    /// what the member and the site own: the encrypted sign-in saved for (member, site).
    ///
    /// This lock guards the map and nothing else: it is held for a lookup, an insert or a removal, never across a browser
    /// starting, a sign-in being saved or a session being closed. Every tool call of every member routes through it, and so does
    /// the health check, so a slow opening must not be able to hold it.
    live: tokio::sync::Mutex<HashMap<LiveKey, Live>>,
    /// Sessions that are over for everybody and of which something is still there (`finish_leaving`).
    leaving: Arc<Mutex<Vec<Leaving>>>,
    /// One opening at a time for one site of one work session, so that two calls of the same job for the same site cannot
    /// both start a browser. Nothing else waits for it: not another site of the work session, not another work session, and
    /// routing never does.
    opening: reach_sync::Mutex<GateMap<LiveKey>>,
    /// The same for the public context of one work session, opened and closed one at a time.
    opening_public: reach_sync::Mutex<GateMap<(String, String)>>,
    /// One sign-in at a time for one site of one member, held only by openings that have no saved sign-in to restore: the
    /// person signs in to the site once, whichever work session asked, and the work sessions that follow find that
    /// sign-in waiting. Openings that restore a saved sign-in never take it.
    signing_in: reach_sync::Mutex<GateMap<(String, String)>>,
    /// The seats of the member's browsers that are being opened: capacity is decided and taken in one step under the map's
    /// lock, so two openings never take the same seat and a browser that is starting counts as one.
    reserved: Reserved,
    /// Sites closed to make room for another, with whether their sign-in was saved first; kept until the site is
    /// opened or closed again in that work session.
    evicted: reach_sync::Mutex<HashMap<LiveKey, bool>>,
    /// Why a site the work session had open ended on its own (idle, expired, the worker's own reason), kept until the
    /// site is opened or closed again.
    ended: reach_sync::Mutex<HashMap<LiveKey, String>>,
    /// What the work session's latest opening closed to make room, until a reply has reported it once.
    made_room: reach_sync::Mutex<MadeRoom>,
    /// The work session a person's console request about (member, site) is for: the one that asked for the sign-in or
    /// for the hand-over. The site's stable link has no work session in it, so this is how it finds its browser.
    attention: reach_sync::Mutex<HashMap<(String, String), String>>,
    /// When the registry last looked for idle work sessions.
    last_work_check: reach_sync::Mutex<Instant>,
    /// The members' public Web contexts (see [`public`]).
    public: tokio::sync::Mutex<HashMap<(String, String), public::PublicLive>>,
    /// Byte counters every artifact store of the Core shares (browser sessions and desktops alike), so that the
    /// server-wide and the per-member limits count what the member holds in both.
    artifact_usage: reach_sync::Mutex<Arc<SharedUsage>>,
    /// What members asked to keep, apart from any session (see [`crate::evidence`]).
    evidence: Arc<EvidenceVault>,
}

mod allocation;
mod allowed;
pub(crate) mod live_view;
struct Live {
    // Only an ordinary first sign-in can be shared by sibling Works.
    forced_login: bool,
    work: String,
    lease: Lease,
    site: Site,
    /// Where it was allowed to go when it was opened, and by which certificate.
    target: reach_netproxy::Target,
    /// The worker's proxy. The Core owns it for exactly as long as the worker: it is closed with the worker.
    proxy: Arc<Proxy>,
    worker: Arc<WorkerHandle>,
    control: Arc<Control>,
    /// Shared so that a transfer holds the session's own store, not the map of all sessions.
    artifacts: Artifacts,
    spool: PathBuf,
    viewer_url: String,
    /// The one viewer of this session, whoever has control.
    view: reach_gateway::viewer::Lease,
    // Independent of both the Work id and the viewer address. Rotated on each takeover.
    handoff_scope: Option<Uuid>,
}

/// What is left of a session that ended: its worker or its files could not be removed yet.
struct Leaving {
    member: String,
    work: String,
    session: String,
    worker: Arc<WorkerHandle>,
    spool: Option<PathBuf>,
    leased: bool,
}

impl Leaving {
    fn empty_spool(&mut self) -> bool {
        if let Some(spool) = &self.spool {
            match fs::remove_dir_all(spool) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return false,
                _ => self.spool = None,
            }
        }
        true
    }

    /// `true` when nothing is left. The supervisor goes on ending the process by itself.
    fn finish(&mut self, manager: &LeaseManager) -> bool {
        let files = self.empty_spool();
        if self.leased && self.worker.ended() == Some(true) {
            self.leased = !(manager.close_session(&self.session).is_ok()
                || manager
                    .snapshot()
                    .is_ok_and(|snapshot| snapshot.session_state(&self.session).is_none()));
        }
        let done = files && !self.leased;
        if done {
            crate::observe::event("session_reclaimed", &[("session", &self.session)]);
        }
        done
    }
}

/// What each (member, work session)'s latest opening closed to make room: the site and whether its sign-in was saved.
/// The gates of one kind of key: one async lock each, forgotten when nobody holds or waits for it.
type GateMap<K> = HashMap<K, Arc<tokio::sync::Mutex<()>>>;

type MadeRoom = HashMap<(String, String), Vec<(String, bool)>>;

/// What a connector may learn about a member's open site.
pub(crate) struct LiveState {
    /// Open without a sign-in.
    pub anonymous: bool,
    /// The site shows its sign-in, or one was asked for.
    pub wanted: bool,
    pub(crate) handoff_scope: Option<Uuid>,
    pub(crate) site: String,
    pub(crate) ready: bool,
    pub(crate) restored: bool,
    /// The site refused this sign-in the last time a product operation needed it.
    pub(crate) refused: bool,
    /// What the last restore of a saved sign-in came to when it did not bring the session back: the one-word
    /// reason and whether the saved sign-in was kept.
    pub(crate) restore_failure: Option<(String, bool)>,
    /// The person asked for control and has it in a moment: the request that runs still ends, and none begins.
    pub(crate) taking: bool,
    /// The browser is another work session's, waiting for the person's sign-in to the site: this work session has no
    /// browser for the site, and opens its own from the saved sign-in once the person is done.
    pub(crate) elsewhere: bool,
}

/// What asking the person to take over a signed-in browser came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Takeover {
    /// The person has the browser now. Its handoff link opens this viewer.
    Taken,
    /// A browser action is still running, so the browser cannot be handed over yet; nothing changed.
    Busy,
    /// The browser could not be handed over: the AI keeps it, or the session ended.
    Unavailable,
    /// No such site is open for the member.
    Required,
}

type Artifacts = Arc<reach_sync::Mutex<ArtifactStore<ArtifactSession>>>;
struct ArtifactSession(Arc<Control>);

/// Whose browser it is and in which Work, for the files it downloads.
#[derive(Clone)]
struct Place {
    owner: std::sync::Weak<Workers>,
    evidence: Arc<EvidenceVault>,
    member: String,
    work: String,
    site: String,
}

impl Place {
    /// Takes a worker's artifact over into the session's store. A download is kept for the member at once.
    fn adopt(
        &self,
        worker: &WorkerHandle,
        store: &mut ArtifactStore<ArtifactSession>,
        worker_artifact: &str,
    ) -> reach_artifact::Reply {
        let reply = adopt_artifact(worker, store, worker_artifact).reply;
        self.preserve(store, reply)
    }

    fn preserve<E: reach_artifact::Env>(
        &self,
        store: &mut ArtifactStore<E>,
        mut reply: reach_artifact::Reply,
    ) -> reach_artifact::Reply {
        let Some(Value::Object(data)) = reply.data.as_mut().filter(|_| reply.status == "OK") else {
            return reply;
        };
        let id = data["id"].as_str().unwrap_or_default().to_owned();
        if let Some(owner) = self.owner.upgrade() {
            let mut facts = owner.collection(self, data);
            store.describe_collection(&id, &mut facts);
            data.extend(facts);
        }
        if data.get("kind").is_some_and(|kind| kind == "download") {
            let kept =
                self.evidence
                    .keep_download(store, &self.member, &self.site, &self.work, &id);
            match kept.data {
                Some(kept_as) if kept.status == "OK" => {
                    if let Some(removed) = kept_as.get("removed") {
                        data.insert("removed".into(), removed.clone());
                    }
                    data.insert("expires_at".into(), kept_as["expires_at"].clone());
                    data.insert("preserved".into(), json!("member"));
                }
                // The session still has it: it can be fetched until the Work ends, and the caller is told so.
                _ => {
                    data.insert("preserved".into(), json!("work_session"));
                    data.insert("not_preserved".into(), json!(kept.status));
                    crate::observe::event(
                        "download_not_kept",
                        &[("site", &self.site), ("result", &kept.status)],
                    );
                }
            }
        }
        let kept = data.get("preserved").is_some_and(|p| p == "member");
        data.insert("evidence".into(),json!({"id":id,"state":if kept{"kept"}else{"temporary"},
            "until":data.get("expires_at"),"removed_when":if kept{"Expiry, deletion, clearing all evidence or download storage pressure"}else{"Expiry, deletion, Work or browser end, restart or storage pressure after delivery"},
            "keep_with":"artifact_retain","in_portal":true}));
        reply
    }

    /// The browser said something about a download. A finished one is taken over here, whether or not a call is waiting for
    /// it, beside the session's other events.
    fn download_event(
        &self,
        worker: &Arc<WorkerHandle>,
        artifacts: &Artifacts,
        control: &Arc<Control>,
        said: &Value,
    ) {
        let Some(sequence) = said["sequence"].as_u64() else {
            return;
        };
        control.touch();
        match said["phase"].as_str() {
            Some("started") => {
                control.downloads.lock().unwrap().running.insert(sequence);
            }
            Some("ready") => {
                let (place, worker) = (self.clone(), worker.clone());
                let (artifacts, control) = (artifacts.clone(), control.clone());
                let id = said["id"].as_str().unwrap_or_default().to_owned();
                tokio::task::spawn_blocking(move || {
                    let reply = place.adopt(&worker, &mut artifacts.lock().unwrap(), &id);
                    control
                        .downloads
                        .lock()
                        .unwrap()
                        .finish(sequence, reply.status);
                    control.touch();
                    place.note(reply.status);
                });
            }
            _ => {
                let status = reach_artifact::download_failure(&said["status"]);
                control.downloads.lock().unwrap().finish(sequence, status);
                self.note(status);
            }
        }
    }

    fn note(&self, result: &str) {
        crate::observe::event("download", &[("site", &self.site), ("result", &result)]);
    }
}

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
    /// The site refused this sign-in for the last product operation, while the browser itself still counts as signed
    /// in. The next accepted operation or a person's return of control clears it.
    refused: AtomicBool,
    /// The site opened without a sign-in and nobody has signed in since. There is nothing of a sign-in in it to save, to
    /// lose or to end; a site that shows its sign-in page says so when it does (`wanted`).
    anonymous: AtomicBool,
    /// The page shows the site's sign-in, or the caller asked for one: the next time the person opens the site's link,
    /// this very browser is given to them.
    wanted: AtomicBool,
    closed: AtomicBool,
    /// The person has the browser by the AI's asking (`take_control`), not for a first sign-in: handing it back
    /// proves no new sign-in, so a restored session stays unconfirmed.
    handoff: AtomicBool,
    /// A person has the browser in front of them: a viewer was opened on it or the person's input reached it. A
    /// browser nobody has looked at yet is only waiting for a sign-in and holds nothing of anyone's.
    engaged: AtomicBool,
    /// The person asked for control and the AI's running request is waited for: nothing new of the AI begins.
    taking: AtomicBool,
    takeover: tokio::sync::watch::Sender<()>,
    withdrawn: Mutex<bool>,
    /// Why the last taking of control came to nothing.
    take_refused: Mutex<Option<&'static str>>,
    /// The person closed the viewer and kept control: the AI stays paused until they come back.
    paused: AtomicBool,
    /// How long the browser waits for the person who has it.
    person_until: Mutex<Instant>,
    last_activity: Mutex<Instant>,
    /// The browser's own locale and time zone, as the worker last reported them.
    settings: Mutex<Option<Value>>,
    /// Why the worker's browser ended, as the worker said it (a short token), when it did.
    end_reason: Mutex<Option<String>>,
    /// A saved sign-in was offered to the browser and did not bring the session back: why, and whether it was kept.
    restore_failure: Mutex<Option<(String, bool)>>,
    /// What the last save of the session came to (one word), so a repeated result is told once.
    save_note: Mutex<&'static str>,
    sign_in_ends: Mutex<SignInEnds>,
    /// The sign-in cookies this browser was given, or last saved: whether it has renewed them itself since.
    given: Mutex<SignInCookies>,
    return_attempt: Mutex<Option<HeaderMap>>,
    /// Held while the session's state is captured and written, so a periodic save never lands after the final one.
    save_lock: Mutex<()>,
    /// Held from before the browser counts as signed in until the sign-in the person handed back is saved. Whoever sees
    /// the browser signed in and wants its saved sign-in finds this held, and waits for the save.
    hand_back: Mutex<()>,
    last_save: Mutex<Instant>,
    saving: AtomicBool,
    opened_at: Instant,
    /// Page operations running in the browser now. A browser with one is never closed to make room for another.
    running: AtomicUsize,
    native_tenant: Mutex<Option<native_worker::NativeTenantBinding>>,
    /// The build the site runs, when it is not approved or only a candidate: its digest, and whether it is a candidate.
    native_build: Mutex<Option<(String, bool)>>,
    /// The site runs a build that no operator has approved: Native API answers nothing there.
    native_unapproved: AtomicBool,
    native_scope_gate: tokio::sync::Mutex<()>,
    native_epoch: AtomicU64,
    #[cfg(test)]
    native_dispatches: AtomicUsize,
    downloads: Mutex<Downloads>,
}

/// What the browser is fetching now, by the number the worker gave it, and why the last ones did not arrive. A site can
/// take minutes to make a file: the call that asked for it is long answered when it comes, or fails to.
#[derive(Default)]
struct Downloads {
    running: std::collections::BTreeSet<u64>,
    failed: std::collections::VecDeque<String>,
}

impl Downloads {
    fn finish(&mut self, sequence: u64, status: &str) {
        self.running.remove(&sequence);
        if status != "OK" {
            self.failed.push_back(status.to_owned());
            if self.failed.len() > 8 {
                self.failed.pop_front();
            }
        }
    }
}

impl Control {
    fn new(ready: bool) -> Self {
        Self {
            ready: AtomicBool::new(ready),
            restored: AtomicBool::new(ready),
            refused: AtomicBool::new(false),
            anonymous: AtomicBool::new(false),
            wanted: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            handoff: AtomicBool::new(false),
            engaged: AtomicBool::new(false),
            taking: AtomicBool::new(false),
            takeover: tokio::sync::watch::channel(()).0,
            withdrawn: Mutex::new(false),
            take_refused: Mutex::new(None),
            paused: AtomicBool::new(false),
            person_until: Mutex::new(Instant::now() + LOGIN_TTL),
            last_activity: Mutex::new(Instant::now()),
            settings: Mutex::new(None),
            end_reason: Mutex::new(None),
            restore_failure: Mutex::new(None),
            save_note: Mutex::new(""),
            sign_in_ends: Mutex::new(SignInEnds::default()),
            given: Mutex::default(),
            return_attempt: Mutex::new(None),
            save_lock: Mutex::new(()),
            hand_back: Mutex::new(()),
            last_save: Mutex::new(Instant::now()),
            saving: AtomicBool::new(false),
            opened_at: Instant::now(),
            running: AtomicUsize::new(0),
            native_tenant: Mutex::new(None),
            native_build: Mutex::new(None),
            native_unapproved: AtomicBool::new(false),
            native_scope_gate: tokio::sync::Mutex::new(()),
            native_epoch: AtomicU64::new(0),
            #[cfg(test)]
            native_dispatches: AtomicUsize::new(0),
            downloads: Default::default(),
        }
    }

    /// The browser is fetching a file: it is not idle, whoever is looking.
    fn downloading(&self) -> bool {
        !self.downloads.lock().unwrap().running.is_empty()
    }

    fn running(&self) -> bool {
        self.running.load(Ordering::SeqCst) > 0
    }

    /// The browser is signed in and its sign-in is saved: the last save wrote it, so the browser can be reclaimed
    /// and the next use restores the session.
    fn saved_sign_in(&self) -> bool {
        self.ready.load(Ordering::Acquire) && *self.save_note.lock().unwrap() == "saved"
    }

    /// The AI's browser of a site nobody has signed in to.
    fn anonymous(&self) -> bool {
        self.ready.load(Ordering::Acquire) && self.anonymous.load(Ordering::Acquire)
    }

    /// The person is to sign in here, or is doing so: a browser that was opened for the sign-in, or one that was open
    /// without a sign-in and was asked for one. One handed over for any other reason is not meant.
    fn awaits_sign_in(&self) -> bool {
        !self.closed.load(Ordering::Acquire)
            && (!self.ready.load(Ordering::Acquire) && !self.handoff.load(Ordering::Acquire)
                || self.anonymous.load(Ordering::Acquire) && self.wanted.load(Ordering::Acquire))
    }

    /// Nothing is lost when this browser goes: the next use brings back all there was.
    fn replaceable(&self) -> bool {
        self.saved_sign_in() || self.anonymous()
    }

    /// The person who opens the site's sign-in link is to have this browser, although the AI has it now.
    fn sign_in_due(&self) -> bool {
        self.ready.load(Ordering::Acquire)
            && (self.anonymous.load(Ordering::Acquire) || self.wanted.load(Ordering::Acquire))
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
        } else if self.anonymous.load(Ordering::Acquire) {
            Phase::Open
        } else {
            match *self.save_note.lock().unwrap() {
                "saved" | "current" => Phase::Saved,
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
            self.native_epoch.fetch_add(1, Ordering::AcqRel);
            self.handoff.store(true, Ordering::Release);
            self.engaged.store(true, Ordering::Release);
            *self.person_until.lock().unwrap() = Instant::now() + LOGIN_TTL;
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
        let asked = self.wanted.swap(false, Ordering::AcqRel)
            | self.anonymous.swap(false, Ordering::AcqRel);
        if !self.handoff.swap(false, Ordering::AcqRel) || asked {
            self.restored.store(false, Ordering::Release);
        }
        self.refused.store(false, Ordering::Release);
        self.engaged.store(false, Ordering::Release);
        self.paused.store(false, Ordering::Release);
        self.ready.store(true, Ordering::Release);
        self.touch();
    }
}

/// How long a hand-back that the browser confirmed may take to be noted by the Core's own watcher of that browser.
const HAND_BACK_NOTED: Duration = Duration::from_secs(5);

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
        self.control.paused.store(false, Ordering::Release);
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
                // The browser says the control went over a moment before the Core has noted it. The person is told when both
                // have: an AI that goes on at once would otherwise still be asked for the sign-in that was just made.
                if answer == json!(204) || answer == json!(200) {
                    let noted = Instant::now() + HAND_BACK_NOTED;
                    while !self.control.ready.load(Ordering::Acquire)
                        && !self.control.closed.load(Ordering::Acquire)
                        && Instant::now() < noted
                    {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
                return answer;
            }
            if matches!(call, DriverCall::Input(..) | DriverCall::SwitchTab(_)) {
                self.control.engage();
            }
            self.socket.call(call).await
        })
    }
}

/// Who opens a site, and for what.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Opening {
    /// The AI goes to work in it.
    Assistant,
    /// The person wants to sign in to it.
    Person,
    /// The caller asked for a new sign-in: what was saved is forgotten.
    Fresh,
}

/// The name of an opening's outcome, and nothing it carries (a sign-in link is not for the journal).
fn outcome_word(outcome: &SiteActivation) -> &'static str {
    match outcome {
        SiteActivation::Ready => "ready",
        SiteActivation::Login(_) => "login",
        SiteActivation::AuthRequired => "auth_required",
        SiteActivation::ConnectViaAssistant => "connect_via_assistant",
        SiteActivation::InvalidInput => "invalid_input",
        SiteActivation::LimitExceeded => "limit_exceeded",
        SiteActivation::OutcomeUnknown => "outcome_unknown",
        SiteActivation::ReauthUnavailable => "reauth_unavailable",
        SiteActivation::Capacity(reason) => reason,
        SiteActivation::SiteBusy => "site_busy",
        SiteActivation::SiteUnavailable => "site_unavailable",
        SiteActivation::Unconfirmed => "sign_in_not_confirmed",
        SiteActivation::ViewerUnavailable => "viewer_unavailable",
    }
}

fn spawn_failure(error: &reach_supervisor::SpawnError) -> SiteActivation {
    match error {
        reach_supervisor::SpawnError::Refused(r) => SiteActivation::Capacity(r.reason),
        _ => SiteActivation::SiteUnavailable,
    }
}

/// A refusal that says where it came from. The caller still gets one status; the journal gets the step.
fn refused(stage: &str, site: impl std::fmt::Display, work: &str) -> SiteActivation {
    crate::observe::event(
        "site_open_failed",
        &[("stage", &stage), ("site", &site), ("work", &work)],
    );
    SiteActivation::SiteUnavailable
}

fn refused_reply(stage: &str, status: &str) -> SiteActivation {
    crate::observe::event(
        "site_open_failed",
        &[("stage", &stage), ("status", &status)],
    );
    SiteActivation::SiteUnavailable
}

fn request(
    worker: &WorkerHandle,
    operation: &str,
    args: Value,
    deadline_ms: u64,
) -> reach_supervisor::Reply {
    request_with(worker, operation, args, deadline_ms, None)
}

/// The largest input that travels in the request frame itself, with room for the frame's own words (the frame holds 4,096 bytes).
const INLINE_INPUT: usize = 3_800;
/// The page operations that may change something. Every other one only reads.
const ACTING: [&str; 7] = [
    "navigate",
    "act_ref",
    "act_point",
    "batch",
    "scroll",
    "dialog",
    "file_put",
];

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
        // What members keep has a bound of its own (`VAULT_BYTES`, and one per member). It takes nothing from the room that
        // everybody's uploads, downloads and pictures share while they work.
        let mut durable = Durable::new(settings.evidence_root.clone(), &settings.state_key);
        durable.state = Some(settings.store.clone());
        let evidence = EvidenceVault::new(Default::default(), Some(durable));
        // What a previous run kept is taken back before anything is served.
        usage.set_policy(evidence.limits.clone());
        evidence.restore();
        Arc::new_cyclic(|me| Self {
            me: me.clone(),
            grants: Default::default(),
            settings,
            stopping,
            restart: Default::default(),
            live: Default::default(),
            leaving: Default::default(),
            opening: Default::default(),
            opening_public: Default::default(),
            signing_in: Default::default(),
            reserved: Default::default(),
            evicted: Default::default(),
            ended: Default::default(),
            made_room: Default::default(),
            attention: Default::default(),
            last_work_check: reach_sync::Mutex::new(Instant::now()),
            public: Default::default(),
            artifact_usage: reach_sync::Mutex::new(usage.clone()),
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

    fn current_member(&self, member: &str) -> bool {
        !self.stopping.load(Ordering::Acquire)
            && MEMBER_HEADERS
                .try_with(|headers| self.settings.auth.identify(headers).as_deref() == Some(member))
                .unwrap_or(false)
    }

    /// Whether the person may sign in to an application of this kind here, for whichever engine uses it.
    pub(crate) fn signs_in_to(&self, member: &str, kind: reach_gateway::sites::Kind) -> bool {
        self.settings.auth.signs_in_to(member, kind)
    }

    /// Whether the person has the browser itself, beyond signing in with it.
    fn browses(&self, member: &str) -> bool {
        self.settings
            .auth
            .allows(member, reach_gateway::member::team::Engine::Browser)
    }

    /// Opens a site for the member whose console request is in flight (the trusted sign-in route). The browser is the
    /// one the person's request is about: the work session that asked for the sign-in or the hand-over, else the
    /// member's most recently used browser for the site, else one of the console's own.
    async fn open(&self, member: &str, id: &str) -> SiteActivation {
        if !self.settings.auth.signs_in(member) {
            return SiteActivation::SiteUnavailable;
        }
        let current = || self.current_member(member);
        let work = self.console_work(member, id).await;
        // The AI is in the site without a sign-in, or stands before its sign-in page: the person signs in right there.
        if current() && self.sign_in_due(member, &work, id).await {
            match self.take_control(member, &work, id).await {
                Takeover::Taken => {
                    let live = self.live.lock().await;
                    return live
                        .get(&(member.to_owned(), work.clone(), id.to_owned()))
                        .filter(|entry| !entry.viewer_url.is_empty())
                        .map_or(SiteActivation::SiteBusy, |entry| {
                            SiteActivation::Login(entry.viewer_url.clone())
                        });
                }
                Takeover::Busy => return SiteActivation::SiteBusy,
                // That browser is gone or going: a new one is opened below.
                Takeover::Unavailable | Takeover::Required => {}
            }
        }
        self.open_while(member, &work, id, Opening::Person, &current)
            .await
    }

    async fn sign_in_due(&self, member: &str, work: &str, id: &str) -> bool {
        self.live
            .lock()
            .await
            .get(&(member.to_owned(), work.to_owned(), id.to_owned()))
            .is_some_and(|entry| {
                !entry.control.closed.load(Ordering::Acquire) && entry.control.sign_in_due()
            })
    }

    /// The caller wants the person's own account on the site. A browser that is signed in stays as it is.
    pub(crate) async fn want_sign_in(&self, member: &str, work: &str, id: &str) {
        let live = self.live.lock().await;
        let anonymous = live
            .get(&(member.to_owned(), work.to_owned(), id.to_owned()))
            .filter(|entry| entry.control.anonymous());
        if let Some(entry) = anonymous {
            entry.control.wanted.store(true, Ordering::Release);
            // Where another Work waits for this site's sign-in already, the person signs in there, and once.
            if !Self::sign_in_awaited(&live, member, work, id) {
                drop(live);
                self.attend(member, work, id);
            }
        }
    }

    /// Whether another Work of the member waits for the person to sign in to the site.
    fn sign_in_awaited(
        live: &HashMap<LiveKey, Live>,
        member: &str,
        work: &str,
        site: &str,
    ) -> bool {
        live.iter().any(|((owner, other, id), entry)| {
            owner == member && id == site && other != work && entry.control.awaits_sign_in()
        })
    }

    /// The same for this Work: it waits with the others, and needs no browser of its own for that. One it has is left as it
    /// is, unless it is to be replaced. A sign-in that somebody forced is that Work's own, and is not joined.
    pub(crate) async fn sign_in_wanted_elsewhere(
        &self,
        member: &str,
        work: &str,
        id: &str,
        replace: bool,
    ) -> bool {
        let own = {
            let live = self.live.lock().await;
            if !Self::sign_in_awaited(&live, member, work, id)
                || live.iter().any(|((owner, _, site), entry)| {
                    owner == member && site == id && entry.forced_login
                })
            {
                return false;
            }
            live.contains_key(&(member.to_owned(), work.to_owned(), id.to_owned()))
        };
        !own || replace && self.end_work_site(member, work, id, false).await
    }

    /// Opens a site in a work session for a connector call: the connection's grant names the member, who must still exist.
    pub(crate) async fn open_for_connection(
        &self,
        member: &str,
        work: &str,
        id: &str,
    ) -> SiteActivation {
        let current = || self.connection_current(member) && self.work_open(member, work);
        self.open_while(member, work, id, Opening::Assistant, &current)
            .await
    }

    /// The work session whose browser a person's console request about (member, site) is for.
    async fn console_work(&self, member: &str, site: &str) -> String {
        let named = self
            .attention
            .lock()
            .unwrap()
            .get(&(member.to_owned(), site.to_owned()))
            .cloned();
        let live = self.live.lock().await;
        let open = |entry: &Live| !entry.control.closed.load(Ordering::Acquire);
        // The unscoped, shared first-login URL must continue to reach the
        // pending sign-in even when a sibling requests a separate handoff.
        if let Some(((_, work, _), _)) = live.iter().find(|((owner, _, id), entry)| {
            owner == member
                && id == site
                && !entry.control.ready.load(Ordering::Acquire)
                && entry.control.awaits_sign_in()
        }) {
            return work.clone();
        }
        if let Some(work) = named.filter(|work| {
            live.get(&(member.to_owned(), work.clone(), site.to_owned()))
                .is_some_and(open)
        }) {
            return work;
        }
        live.iter()
            .filter(|((owner, _, id), entry)| owner == member && id == site && open(entry))
            .max_by_key(|(_, entry)| *entry.control.last_activity.lock().unwrap())
            .map_or_else(|| CONSOLE_WORK.to_owned(), |((_, work, _), _)| work.clone())
    }

    /// Records that the person's next console request about the site is for this work session's browser.
    fn attend(&self, member: &str, work: &str, site: &str) {
        self.attention
            .lock()
            .unwrap()
            .insert((member.to_owned(), site.to_owned()), work.to_owned());
    }

    /// The sign-in another work session's browser for the same site is waiting for, as its viewer address: the one
    /// browser the person signs in on. A second browser asking for the same sign-in would make the person sign in twice,
    /// and two sign-ins at once are two sessions at the site; the others restore the saved sign-in once it is there.
    async fn login_elsewhere(
        &self,
        member: &str,
        work: &str,
        site: &str,
    ) -> Option<(String, SiteActivation)> {
        let live = self.live.lock().await;
        live.iter()
            .find(|((owner, other, id), entry)| {
                owner == member
                    && id == site
                    && other != work
                    && !entry.control.closed.load(Ordering::Acquire)
                    && !entry.control.ready.load(Ordering::Acquire)
                    && !entry.control.handoff.load(Ordering::Acquire)
            })
            .map(|((_, other, _), entry)| {
                let outcome = if entry.forced_login {
                    SiteActivation::SiteBusy
                } else {
                    SiteActivation::Login(entry.viewer_url.clone())
                };
                (other.clone(), outcome)
            })
    }

    /// Whether there is a saved sign-in to open the site from. One that the person has handed back in another work session a
    /// moment ago is about to be saved: that is waited for, a sign-in of this work session's own would ask the person twice.
    async fn sign_in_to_restore(&self, member: &str, work: &str, site: &str) -> bool {
        let usable = || matches!(self.saved_standing(member, site), Saved::Usable);
        if usable() {
            return true;
        }
        let signed_in: Vec<Arc<Control>> = {
            let live = self.live.lock().await;
            live.iter()
                .filter(|((owner, other, id), entry)| {
                    owner == member
                        && id == site
                        && other != work
                        && entry.control.ready.load(Ordering::Acquire)
                })
                .map(|(_, entry)| entry.control.clone())
                .collect()
        };
        for control in signed_in {
            if control.hand_back.try_lock().is_ok() {
                continue;
            }
            let _ = tokio::task::spawn_blocking(move || drop(control.hand_back.lock())).await;
        }
        usable()
    }

    pub(crate) async fn fresh_login(&self, member: &str, work: &str, id: &str) -> SiteActivation {
        let current = || self.connection_current(member) && self.work_open(member, work);
        self.open_while(member, work, id, Opening::Fresh, &current)
            .await
    }

    async fn open_while(
        &self,
        member: &str,
        work: &str,
        id: &str,
        opening: Opening,
        current: &(dyn Fn() -> bool + Sync),
    ) -> SiteActivation {
        let fresh = opening == Opening::Fresh;
        if !current() {
            return SiteActivation::SiteUnavailable;
        }
        let key = (member.to_owned(), work.to_owned(), id.to_owned());
        let _opening = Gate::enter(&self.opening, key.clone()).await;
        if !current() {
            return SiteActivation::SiteUnavailable;
        }
        // This Work asked for the person's account on a browser that was opened without a sign-in, and the person has signed
        // in to the site in another Work since: it goes on with that sign-in instead of asking again.
        if opening == Opening::Assistant {
            let asked = {
                let live = self.live.lock().await;
                live.get(&key).is_some_and(|entry| {
                    entry.control.anonymous() && entry.control.awaits_sign_in()
                })
            };
            if asked
                && self.sign_in_to_restore(member, work, id).await
                && !self.end_work_site(member, work, id, false).await
            {
                return SiteActivation::OutcomeUnknown;
            }
        }
        // Force replaces only this Work's browser. If another Work is already
        // signing in, join its pending viewer instead of invalidating it.
        if fresh && !self.end_work_site(member, work, id, false).await {
            return SiteActivation::OutcomeUnknown;
        }
        {
            let live = self.live.lock().await;
            if let Some(entry) = live.get(&key) {
                if entry.control.closed.load(Ordering::Acquire) {
                    return SiteActivation::SiteBusy;
                }
                entry.control.touch();
                if entry.control.ready.load(Ordering::Acquire) {
                    return SiteActivation::Ready;
                }
                let viewer = entry.viewer_url.clone();
                drop(live);
                self.attend(member, work, id);
                return SiteActivation::Login(viewer);
            }
            // Nobody begins a sign-in that ends with the restart a moment later.
            if self.restart.draining() {
                return SiteActivation::SiteBusy;
            }
        }
        // Another work session of the member is already waiting for this site's sign-in: it is the one the person signs
        // in on, once. Nothing starts here; this work session opens from the saved sign-in when the person is done.
        if let Some(held) = self.held_login(member, work, id).await {
            return held;
        }
        let Ok(sites) = self.settings.registry.list(member) else {
            return refused("registry", id, work);
        };
        let Some(site) = sites
            .into_iter()
            .find(|site| site.site_id.to_string() == id)
        else {
            return refused("site_unknown", id, work);
        };
        if !self.signs_in_to(member, site.kind) {
            return refused("engine_off", id, work);
        }
        let Ok(target) = self
            .settings
            .registry
            .prepare_for(member, site.kind, site.origin.clone())
            .await
        else {
            return refused("target", id, work);
        };
        if target.origin != site.origin || !current() {
            return refused("target_changed", id, work);
        }
        // Without a saved sign-in the person has to sign in to the site, and does so once, whichever work session asked:
        // these openings go one after another, so that the next finds this one's sign-in waiting. With a saved sign-in
        // every work session restores its own browser and none waits for another.
        let _sign_in = if !fresh && self.sign_in_to_restore(member, work, id).await {
            None
        } else {
            let gate = Gate::enter(&self.signing_in, (member.to_owned(), id.to_owned())).await;
            if let Some(held) = self.held_login(member, work, id).await {
                return held;
            }
            if !current() {
                return SiteActivation::SiteUnavailable;
            }
            if fresh && !self.forget_saved_sign_in(member, id) {
                return SiteActivation::OutcomeUnknown;
            }
            Some(gate)
        };
        let reservation = match self.make_room(member, work, id).await {
            Ok(reservation) => reservation,
            Err(refusal) => return refusal,
        };
        let settings = &self.settings;
        let grant =
            match crate::admission::reserve(settings.supervisor.scheduler(), member, false).await {
                Ok(g) => g,
                Err(r) => return SiteActivation::Capacity(r.reason),
            };
        if !current() {
            return SiteActivation::SiteUnavailable;
        }
        // The work session is the lease's connection: its browsers are leased under it, so the lease state says whose
        // each one is, and the work session's own limit is the lease manager's per-connection limit.
        let Ok(session) = settings.leases.open_session(member, work) else {
            return SiteActivation::LimitExceeded;
        };
        let Ok(lease) = settings.leases.acquire_site(&session, id) else {
            let _ = settings.leases.close_session(&session);
            return SiteActivation::SiteBusy;
        };
        match self
            .launch(lease.clone(), work, site, target, opening, grant)
            .await
        {
            Ok(mut entry) => {
                entry.forced_login = fresh;
                // The saved sign-in could not be tried to an end, which says nothing against it: nobody is asked to sign in. The
                // browser goes, and the next call tries again. A person who wants to sign in anew says so (`force`).
                let ready = entry.control.ready.load(Ordering::Acquire);
                let kept = matches!(
                    *entry.control.restore_failure.lock().unwrap(),
                    Some((_, true))
                );
                if opening == Opening::Assistant && !ready && kept
                {
                    self.close(entry, false).await;
                    crate::observe::event(
                        "sign_in_not_confirmed",
                        &[("site", &id), ("work", &work)],
                    );
                    return SiteActivation::Unconfirmed;
                }
                let mut live = self.live.lock().await;
                if !current()
                    || !self.still_allowed(&entry)
                    || !settings
                        .registry
                        .list(member)
                        .is_ok_and(|sites| sites.contains(&entry.site))
                {
                    drop(live);
                    self.close(entry, false).await;
                    return SiteActivation::SiteUnavailable;
                }
                let outcome = if entry.control.ready.load(Ordering::Acquire) {
                    SiteActivation::Ready
                } else {
                    SiteActivation::Login(entry.viewer_url.clone())
                };
                let waiting = !entry.control.ready.load(Ordering::Acquire);
                // The seat is given up in the step that fills it, under the lock admission counts under.
                live.insert(key, entry);
                drop(reservation);
                drop(live);
                if waiting {
                    self.attend(member, work, id);
                }
                outcome
            }
            Err(failure) => {
                let _ = settings.leases.close_session(&session);
                crate::observe::event(
                    "site_open_failed",
                    &[
                        ("site", &id),
                        ("work", &work),
                        ("outcome", &outcome_word(&failure)),
                    ],
                );
                failure
            }
        }
    }

    /// The sign-in another work session of the member is waiting for on the site, as the answer for this one.
    async fn held_login(&self, member: &str, work: &str, id: &str) -> Option<SiteActivation> {
        let (holder, outcome) = self.login_elsewhere(member, work, id).await?;
        crate::observe::event(
            "login_held_by_other_work",
            &[("site", &id), ("work", &work), ("holder", &holder)],
        );
        Some(outcome)
    }

    /// Takes a seat for one more browser of the work session, closing what may be closed to have one (see `admit`: the
    /// work session's own idle signed-in browser, the least recently used, and browsers that have already ended). The
    /// browser closed has its sign-in saved. A browser the person holds (a sign-in or a hand-over), a browser running an
    /// operation and a live browser of another work session are never taken; when nothing may be closed the opening is
    /// refused and nothing else is touched.
    ///
    /// The seat is decided and held in one step, under the lock that guards the map, so that openings that run at the
    /// same time never take the same seat; closing the browser that gave it up happens after the lock is let go.
    async fn make_room(
        &self,
        member: &str,
        work: &str,
        id: &str,
    ) -> Result<Reservation, SiteActivation> {
        let own = (member.to_owned(), work.to_owned(), id.to_owned());
        self.made_room
            .lock()
            .unwrap()
            .remove(&(member.to_owned(), work.to_owned()));
        self.evicted.lock().unwrap().remove(&own);
        self.ended.lock().unwrap().remove(&own);
        let mut seat: Option<Reservation> = None;
        loop {
            let (victim, entry) = {
                let mut live = self.live.lock().await;
                let (keys, slots): (Vec<LiveKey>, Vec<Slot>) = live
                    .iter()
                    .filter(|((owner, _, _), _)| owner == member)
                    .map(|(key, entry)| {
                        (
                            key.clone(),
                            Slot {
                                own: key.1 == work,
                                closed: entry.control.closed.load(Ordering::Acquire),
                                ready: entry.control.ready.load(Ordering::Acquire),
                                running: entry.control.running() || entry.control.downloading(),
                                used: *entry.control.last_activity.lock().unwrap(),
                            },
                        )
                    })
                    .unzip();
                let (others_in_work, _) = self.reserved.others(member, work, &own);
                match admit(
                    &slots,
                    others_in_work,
                    self.settings.operating.get().work("member_sites") as usize,
                ) {
                    Admission::Room => {
                        return Ok(seat.unwrap_or_else(|| self.reserved.reserve(&own)));
                    }
                    Admission::Evict(index) => {
                        let victim = keys[index].clone();
                        let Some(entry) = live.remove(&victim) else {
                            return Err(SiteActivation::OutcomeUnknown);
                        };
                        // This opening takes the seat the victim leaves in the same step, so no other opening can.
                        seat.get_or_insert_with(|| self.reserved.reserve(&own));
                        (victim, entry)
                    }
                    Admission::Full(limit) => {
                        crate::observe::event(
                            "site_open_refused",
                            &[("site", &id), ("work", &work), ("limit", &limit)],
                        );
                        return Err(SiteActivation::LimitExceeded);
                    }
                }
            };
            let signed_in = entry.control.ready.load(Ordering::Acquire)
                && !entry.control.closed.load(Ordering::Acquire);
            let (clean, written) = self.close_saved(entry, true).await;
            let saved = signed_in && clean && written;
            crate::observe::event(
                "session_closed_for_room",
                &[
                    ("site", &victim.2),
                    ("work", &victim.1),
                    ("signed_in", &signed_in),
                    ("saved", &saved),
                ],
            );
            self.evicted.lock().unwrap().insert(victim.clone(), saved);
            self.made_room
                .lock()
                .unwrap()
                .entry((member.to_owned(), work.to_owned()))
                .or_default()
                .push((victim.2, saved));
        }
    }

    /// Whose sign-in a restart would end for good, and how many are being saved right now.
    pub(crate) async fn restart_losses(&self) -> (usize, Vec<crate::restart::Loss>) {
        let live = self.live.lock().await;
        let mut pending = 0;
        let mut losses = Vec::new();
        for ((member, _, _), entry) in live.iter() {
            let control = &entry.control;
            let what = match control.phase() {
                Phase::Authenticating | Phase::HandedOver => "sign_in_under_way",
                Phase::LoginWait
                    if control.last_activity.lock().unwrap().elapsed() < LOGIN_WAIT_GRACE =>
                {
                    "sign_in_under_way"
                }
                Phase::SavePending => {
                    pending += 1;
                    continue;
                }
                Phase::SaveIncomplete => "sign_in_not_saved",
                Phase::LoginWait | Phase::Saved | Phase::Open | Phase::Ended => continue,
            };
            losses.push(crate::restart::Loss {
                member: member.clone(),
                what,
                name: entry.site.alias.clone(),
            });
        }
        (pending, losses)
    }

    /// The browsers open now, as counts only.
    pub(crate) async fn session_counts(&self) -> SessionCounts {
        let live = self.live.lock().await;
        let public = self.public.lock().await;
        let public = public.values().filter(|entry| entry.open()).count();
        tally_browsers(live.values().map(|entry| entry.control.as_ref()), public)
    }

    /// Why a site the member had open ended on its own, and whether a saved sign-in is kept for it.
    pub(crate) fn ended(&self, member: &str, work: &str, site: &str) -> Option<(String, bool)> {
        let reason = self
            .ended
            .lock()
            .unwrap()
            .get(&(member.to_owned(), work.to_owned(), site.to_owned()))
            .cloned()?;
        let saved = self
            .settings
            .registry
            .list(member)
            .ok()
            .is_some_and(|sites| {
                sites.iter().any(|stored| {
                    stored.site_id.to_string() == site
                        && self.settings.store.begin_read().is_ok_and(|tx| {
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
        let standing = saved_standing(
            &self.settings.store,
            &self.settings.state_key,
            member,
            site,
            self.settings.operating.get().work("max_age_ms"),
        )
        .unwrap_or(Saved::Ended("unreadable"));
        // Control given back on a site that keeps nothing leaves an empty record: no sign-in that could have ended.
        if standing == Saved::Ended("empty") && site.kind == reach_gateway::sites::Kind::Generic {
            return Saved::Absent;
        }
        standing
    }

    /// Whether a site the member had open was closed to make room for another, and kept its sign-in.
    pub(crate) fn evicted(&self, member: &str, work: &str, site: &str) -> Option<bool> {
        self.evicted
            .lock()
            .unwrap()
            .get(&(member.to_owned(), work.to_owned(), site.to_owned()))
            .copied()
    }

    /// What the member's latest opening closed to make room; reported once.
    pub(crate) fn take_made_room(&self, member: &str, work: &str) -> Vec<(String, bool)> {
        self.made_room
            .lock()
            .unwrap()
            .remove(&(member.to_owned(), work.to_owned()))
            .unwrap_or_default()
    }

    async fn launch(
        &self,
        lease: Lease,
        work: &str,
        site: Site,
        target: reach_netproxy::Target,
        opening: Opening,
        grant: crate::admission::Reserved,
    ) -> Result<Live, SiteActivation> {
        let settings = &self.settings;
        let scope = if reach_lease::work::valid_id(work) {
            Some(
                settings
                    .works
                    .open_of(&lease.member)
                    .ok()
                    .and_then(|rows| {
                        rows.iter()
                            .find(|row| row.id == work)
                            .map(reach_lease::work::Scope::from)
                    })
                    .ok_or(SiteActivation::ViewerUnavailable)?,
            )
        } else {
            None
        };
        let supervisor = Arc::clone(&settings.supervisor);
        let member = lease.member.clone();
        let opened_at = Instant::now();
        // Which saved sign-in this browser is given. Another Work may save a newer one while the site looks at it.
        let offered_as = saved_mark(&settings.store, &lease.member, &site);
        let (saved, discarded) = restore_checked(
            &settings.store,
            &settings.state_key,
            &lease.member,
            work,
            &site,
            settings.operating.get().work("max_age_ms"),
        )
        .map_err(|_| SiteActivation::OutcomeUnknown)?;
        let given = saved.as_ref().map(SignInCookies::of).unwrap_or_default();
        let headless = settings.headless;
        let zone = zone_of(&settings.auth, &lease.member);
        let native_account = if settings.native_reads && site.kind == reach_gateway::sites::Kind::Dp
        {
            site.account.clone()
        } else {
            None
        };
        let native_builds = settings.native_builds.wire(&site.origin);
        let opened = target.clone();
        #[cfg(test)]
        let native_dormant = settings.native_dormant;
        let offered = saved.is_some();
        // A web application that no sign-in is known for is simply opened. Whether it asks for one is for the site to say:
        // where its sign-in page comes up, the person gets it as before. A sign-in that was there and has ended is not
        // passed over: the person is asked for it again.
        let without = opening == Opening::Assistant
            && site.kind == reach_gateway::sites::Kind::Generic
            && !offered
            && matches!(discarded, None | Some("empty"));
        let discarded = discarded.filter(|reason| !(without && *reason == "empty"));
        let saved = saved.or_else(|| without.then(|| json!({"cookies": [], "origins": []})));
        // The browser reaches the network only through this proxy: it decides every address, pins the site's
        // certificate and relays every byte. It exists before the worker and ends with it.
        let connect_address = target
            .connect_address
            .parse()
            .map_err(|_| refused("connect_address", site.site_id, ""))?;
        let proxy = Arc::new(
            Proxy::open(ProxyConfig {
                context: Context::Site {
                    origin: target.origin.clone(),
                    pin: target.pin.clone(),
                    connect_address: Some(connect_address),
                    native_certificate_exception: target.source
                        == reach_netproxy::policy::Source::Operator,
                },
                destinations: Arc::new(reach_netproxy::proxy::MemberDestinations(
                    settings.destinations.clone(),
                    member.to_owned(),
                )),
                probe: settings.probe.clone(),
                diagnostics: None,
                now_ms: wall_clock_ms,
            })
            .map_err(|_| refused("proxy", site.site_id, ""))?,
        );
        let proxy_arguments = {
            let (username, password) = proxy.credentials();
            json!({ "port": proxy.address().port(), "username": username, "password": password })
        };

        let file_limits = self.evidence.limits.worker();
        let timed_site = site.site_id;
        let (worker, ready, browser, restore_report) = tokio::task::spawn_blocking(move || {
            let prepared = opened_at.elapsed();
            let worker = supervisor.spawn_admitted(WorkerKind::Browser, &member, WorkerLimits {
                hello_timeout: Duration::from_secs(10),
                ..WorkerLimits::default()
            },grant.start()).map_err(|error| {
                crate::observe::event(
                    "site_open_failed",
                    &[("stage", &"spawn"), ("cause", &format!("{error:?}"))],
                );
                spawn_failure(&error)
            })?;
            let spawned = opened_at.elapsed();
            let mut args = json!({
                "fileLimits":file_limits,"kind":"registered", "origin":target.origin, "pin":target.pin,
                "connectAddress":target.connect_address,
                "nativeCertificateException":target.source == reach_netproxy::policy::Source::Operator,
                "headless":headless, "timezoneId":zone, "loginTtlMs":LOGIN_TTL.as_millis() as u64, "sessionTtlMs":86_400_000, "idleTtlMs":null,
                "proxy":proxy_arguments
            });
            if let Some(account) = native_account {
                args["registeredNativeAccount"] = json!(account);
                args["nativeBuilds"] = native_builds;
                #[cfg(test)]
                if native_dormant {
                    args["nativeDormant"] = json!(true);
                }
            }
            if let Some(saved) = saved {
                let allocated = request(&worker, "allocate", json!({}), 10_000);
                if !allocated.is_ok() {
                    return Err(refused_reply("allocate", &allocated.status));
                }
                args["restore"] = worker.stage_state(&saved).map_err(|_| SiteActivation::OutcomeUnknown)?;
            }
            let staged = opened_at.elapsed();
            let reply = request(&worker, "open", args, 60_000);
            // Where the time went before the browser's own steps (`restore_timed`) began.
            crate::observe::event(
                "site_open_timed",
                &[
                    ("site", &timed_site),
                    ("prepare_ms", &prepared.as_millis()),
                    ("spawn_ms", &(spawned - prepared).as_millis()),
                    ("stage_ms", &(staged - spawned).as_millis()),
                    ("open_ms", &(opened_at.elapsed() - staged).as_millis()),
                ],
            );
            if !reply.is_ok() {
                return Err(refused_reply("open", &reply.status));
            }
            let result = worker.read_result(&reply).map_err(|_| SiteActivation::OutcomeUnknown)?;
            let ready = result["pageIds"].as_array().is_some_and(|ids| !ids.is_empty());
            if !ready && result["viewer"]["socket"] != "viewer.sock" {
                return Err(SiteActivation::ViewerUnavailable);
            }
            let browser = browser_settings(&result["browserSettings"]);
            Ok((Arc::new(worker), ready, browser, result["restore"].clone()))
        }).await.map_err(|_| SiteActivation::OutcomeUnknown)??;

        let control = Arc::new(Control {
            opened_at,
            given: Mutex::new(given),
            ..Control::new(ready)
        });
        *control.settings.lock().unwrap() = browser;
        if without {
            control.anonymous.store(ready, Ordering::Release);
            control.restored.store(false, Ordering::Release);
            let word = restore_report["reason"].as_str().unwrap_or("none");
            crate::observe::event(
                "site_opened_without_sign_in",
                &[
                    ("site", &site.site_id),
                    ("session", &lease.session),
                    ("ready", &ready),
                    ("reason", &reason_token(&json!(word)).unwrap_or_default()),
                ],
            );
        }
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
                kept = !matches!(
                    end_saved(
                        &settings.store,
                        &settings.state_key,
                        &lease.member,
                        &site,
                        "rejected_by_site",
                        offered_as,
                    ),
                    Ok(true)
                );
            }
            crate::observe::event(
                "session_restore",
                &[
                    ("site", &site.site_id),
                    ("session", &lease.session),
                    ("result", &word),
                    ("reason", &reason),
                    ("kept", &kept),
                    ("ms", &opened_at.elapsed().as_millis()),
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
        let view = settings
            .viewer
            .attach_live(
                LeaseOptions {
                    owner: lease.member.clone(),
                    secondary: false,
                    generic: true,
                    site_origin: Some(site.origin.clone()),
                },
                Arc::new(live_view::Source {
                    scope,
                    workers: self.me.clone(),
                    member: lease.member.clone(),
                    work: work.to_owned(),
                    site: site.clone(),
                    worker: Arc::downgrade(&worker),
                    control: control.clone(),
                }),
            )
            .map_err(|_| SiteActivation::ViewerUnavailable)?;
        let viewer_url = format!("{}/native-login/{}/", settings.auth.origin(), view.id);
        let gone = || {
            let view = view.clone();
            tokio::spawn(async move { view.finish("lost").await });
        };
        if !ready {
            let path = worker
                .verified_profile()
                .ok_or(SiteActivation::ViewerUnavailable)
                .inspect_err(|_| gone())?;
            let socket = SocketDriver::connect(path.join("viewer.sock"))
                .await
                .map_err(|_| SiteActivation::ViewerUnavailable)
                .inspect_err(|_| gone())?;
            view.hold(Arc::new(Driver {
                socket,
                control: control.clone(),
            }));
        }
        let (artifacts, spool) = self
            .artifact_store(&lease.id, &site.origin, &lease.member, &control)
            .map_err(|_| SiteActivation::OutcomeUnknown)
            .inspect_err(|_| gone())?;
        self.events(
            worker.clone(),
            artifacts.clone(),
            control.clone(),
            lease.clone(),
            work.to_owned(),
            site.clone(),
        );
        Ok(Live {
            forced_login: false,
            work: work.to_owned(),
            lease,
            site,
            target: opened,
            proxy,
            worker,
            control,
            artifacts,
            spool,
            viewer_url,
            view,
            handoff_scope: None,
        })
    }

    /// A browser's own artifact store, with its files in a directory `name` of its own.
    fn artifact_store(
        &self,
        name: &str,
        origin: &str,
        member: &str,
        control: &Arc<Control>,
    ) -> io::Result<(Artifacts, PathBuf)> {
        let spool = self.settings.artifact_root.join(name);
        private_dir(&spool)?;
        let usage = self.artifact_usage();
        let store = ArtifactStore::new(
            ArtifactSession(control.clone()),
            StoreConfig {
                origin: origin.to_owned(),
                evict_delivered: true,
                spool: Some(Spool::new(spool.clone(), usage.clone())),
                limits: Default::default(),
                shared: usage,
            },
        )
        .with_owner(member)
        .with_sealer(Arc::new(reach_seal::ChunkSealer::new(
            &self.settings.state_key,
        )));
        Ok((Arc::new(reach_sync::Mutex::new(store)), spool))
    }

    fn events(
        &self,
        worker: Arc<WorkerHandle>,
        artifacts: Artifacts,
        control: Arc<Control>,
        lease: Lease,
        work: String,
        site: Site,
    ) {
        let auth = self.settings.auth.clone();
        let registry = self.settings.registry.clone();
        let leases = self.settings.leases.clone();
        let stopping = self.stopping.clone();
        let store = self.settings.store.clone();
        let key = self.settings.state_key.clone();
        let place = Place {
            owner: self.me.clone(),
            evidence: self.evidence.clone(),
            member: lease.member.clone(),
            work: work.clone(),
            site: site.site_id.to_string(),
        };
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
                    "download" => place.download_event(&worker, &artifacts, &control, &event.data),
                    // What the operator needs to know to approve the build of a site.
                    "native_build" => {
                        let build = event.data["build_sha256"].as_str().unwrap_or_default();
                        let standing = event.data["standing"].as_str().unwrap_or_default();
                        *control.native_build.lock().unwrap() =
                            Some((build.to_owned(), standing == "candidate"));
                        control
                            .native_unapproved
                            .store(standing == "unapproved", Ordering::Release);
                        crate::observe::event(
                            "native_build",
                            &[
                                ("site", &site.site_id),
                                ("build_sha256", &build),
                                ("standing", &standing),
                            ],
                        );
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
                                let _handing_back = control.hand_back.lock().unwrap();
                                control.returned_to_ai();
                                live_view::told(
                                    &reach_gateway::viewer::Moved {
                                        action: "control_returned",
                                        member: &lease.member,
                                        work: &work,
                                        target: &site.alias,
                                        from: "person",
                                        to: "ai",
                                        result: "ok",
                                    },
                                    &auth,
                                );
                                // The sign-in is saved as soon as it is handed back, so a crash before the first
                                // periodic save does not lose it.
                                let _saving = control.save_lock.lock().unwrap();
                                let saved = save_state(
                                    &store,
                                    &key,
                                    &registry,
                                    &worker,
                                    Opened {
                                        lease: &lease,
                                        work: &work,
                                        site: &site,
                                        control: &control,
                                    },
                                );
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

    /// The work session's open browser for the site, with its control; nothing once it has ended. Another work
    /// session's browser is never found here, even for the same member and site.
    async fn route(
        &self,
        member: &str,
        work: &str,
        site: &str,
    ) -> Option<(Arc<WorkerHandle>, Arc<Control>)> {
        {
            let live = self.live.lock().await;
            if let Some(entry) = live
                .get(&(member.to_owned(), work.to_owned(), site.to_owned()))
                .filter(|entry| !entry.control.closed.load(Ordering::Acquire))
            {
                return Some((entry.worker.clone(), entry.control.clone()));
            }
        }
        self.route_public(member, work, site).await
    }

    /// The pages the member's open browser for the site has now.
    pub(crate) async fn pages(&self, member: &str, work: &str, site: &str) -> Option<Vec<String>> {
        let (worker, control) = self.route(member, work, site).await?;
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
    pub(crate) async fn settings_of(&self, member: &str, work: &str, site: &str) -> Option<Value> {
        let (_, control) = self.route(member, work, site).await?;
        if control.settings.lock().unwrap().is_none() {
            self.pages(member, work, site).await?;
        }
        let settings = control.settings.lock().unwrap().clone();
        settings
    }

    /// Runs one page operation in the member's open browser for the site. The operation keeps the browser awake;
    /// it ends with the caller's cancellation, and the worker's own deadline bounds it.
    pub(crate) async fn page_call(
        &self,
        member: &str,
        work: &str,
        site: &str,
        call: PageCall,
    ) -> PageOutcome {
        if matches!(call.operation.as_str(), "native_effect" | "native_read") {
            return PageOutcome::Gone;
        }
        let Some((worker, control)) = self.route(member, work, site).await else {
            return PageOutcome::Gone;
        };
        let pin = if reach_lease::work::valid_id(work)
            && self.route_public(member, work, site).await.is_none()
        {
            let Some(record) = self
                .settings
                .works
                .open_of(member)
                .ok()
                .and_then(|rows| rows.into_iter().find(|r| r.id == work))
            else {
                return PageOutcome::Gone;
            };
            let Some(pin) = self.pin_allocation(&(&record).into(), site).await else {
                // It was the AI's a moment ago, when the call was let in.
                return if !control.closed.load(Ordering::Acquire)
                    && (control.taking.load(Ordering::SeqCst)
                        || !control.ready.load(Ordering::Acquire))
                {
                    Self::person_has_it()
                } else {
                    PageOutcome::Gone
                };
            };
            if !Arc::ptr_eq(&pin.worker, &worker) {
                return PageOutcome::Gone;
            }
            Some(Arc::new(pin))
        } else {
            None
        };
        let operation_guard = if pin.is_none() {
            let operation = Operation::begin(&control);
            if !operation.admitted() {
                return Self::person_has_it();
            }
            Some(operation)
        } else {
            None
        };
        let in_flight = pin.clone();
        let outcome = self
            .call_on_worker(worker, control.clone(), call, operation_guard, in_flight)
            .await;
        if let Some(pin) = pin {
            if !pin.current(self).await {
                return PageOutcome::Bare(
                    json!({"status":"OUTCOME_UNKNOWN","data":{"effect":"unknown","reason":"allocation_ended"}}),
                );
            }
        }
        control.touch();
        // The page the call met is the site's sign-in, or is not any more.
        if let PageOutcome::Done { body, .. } | PageOutcome::Bare(body) = &outcome {
            let shown =
                body["status"] == "AUTH_REQUIRED" || body["data"]["stop_reason"] == "AUTH_REQUIRED";
            control.wanted.store(shown, Ordering::Release);
            if shown {
                self.attend(member, work, site);
            }
        }
        outcome
    }

    /// Nothing was done: the person has the browser, or is about to.
    fn person_has_it() -> PageOutcome {
        PageOutcome::Bare(json!({"status":"HUMAN_CONTROL","data":{"effect":"none"}}))
    }

    /// One page operation on an already routed worker. The caller keeps the operation accounted (a guard for an
    /// unpinned call, the in-flight allocation for a pinned one) until the worker has answered.
    async fn call_on_worker(
        &self,
        worker: Arc<WorkerHandle>,
        control: Arc<Control>,
        call: PageCall,
        operation_guard: Option<Operation>,
        in_flight: Option<Arc<allocation::Allocation>>,
    ) -> PageOutcome {
        #[cfg(test)]
        if matches!(call.operation.as_str(), "native_read" | "native_effect") {
            control.native_dispatches.fetch_add(1, Ordering::SeqCst);
        }
        control.touch();
        let cancel = reach_supervisor::CancelToken::new();
        let forward = {
            let cancel = cancel.clone();
            let token = call.cancellation.clone();
            let mut takeover = control.takeover.subscribe();
            let pending = control.taking.load(Ordering::SeqCst);
            let page_call = !call.operation.starts_with("native_");
            tokio::spawn(async move {
                if page_call {
                    if pending {
                        cancel.take_over();
                    }
                    tokio::select! {
                        _=takeover.changed()=>{cancel.take_over();token.cancelled().await;}
                        _=token.cancelled()=>{}
                    }
                    cancel.stop_and_wait();
                } else {
                    token.cancelled().await;
                    cancel.cancel();
                }
            })
        };
        let operation = call.operation;
        // Core names this operation itself. It is never text from a caller or a page.
        let native = matches!(operation.as_str(), "native_read" | "native_effect").then(|| {
            call.input["operation"]
                .as_str()
                .unwrap_or("unknown")
                .to_owned()
        });
        let page = call.page.clone();
        let deadline_ms = call.deadline_ms;
        let file_limits = self.evidence.limits.worker();
        let outcome = tokio::task::spawn_blocking(move || {
            let _running = (operation_guard, in_flight);
            let args = json!({"fileLimits":file_limits,"pageId": call.page, "input": call.input});
            // A long text (a query, a rule, a comment) does not fit a control frame. It is handed over as a file in the worker's
            // own directory, as a large answer comes back.
            let staged = (call.input.is_object()
                && serde_json::to_vec(&args).is_ok_and(|bytes| bytes.len() > INLINE_INPUT))
            .then(|| worker.stage_state(&call.input).ok())
            .flatten();
            let args = match &staged {
                Some(handle) => {
                    json!({"fileLimits":file_limits,"pageId": args["pageId"], "inputSpool": handle})
                }
                None => args,
            };
            let reply = request_with(&worker, &operation, args, deadline_ms, Some(cancel));
            if let (Some(handle), Some(reach_supervisor::Dispatched::No)) =
                (&staged, reply.dispatched)
            {
                worker.forget_staged(handle);
            }
            if operation == "native_effect"
                && reply.dispatched == Some(reach_supervisor::Dispatched::No)
                && reply.status != "OK"
            {
                return PageOutcome::NotSent;
            }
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
                // The operation threw in a worker that lives on: the browser is there, and what a read or an action did is
                // told apart. A native operation has its own way to settle what happened.
                "FAILED"
                    if reply.dispatched == Some(reach_supervisor::Dispatched::Unknown)
                        && worker.ended().is_none()
                        && !operation.starts_with("native_") =>
                {
                    PageOutcome::Bare(if ACTING.contains(&operation.as_str()) {
                        json!({"status":"OUTCOME_UNVERIFIED",
                            "data":{"effect":"unknown","reason":"operation_failed"}})
                    } else {
                        json!({"status":"OBSERVATION_FAILED",
                            "data":{"effect":"none","reason":"operation_failed"}})
                    })
                }
                _ => PageOutcome::Gone,
            }
        })
        .await
        .unwrap_or(PageOutcome::Gone);
        forward.abort();
        control.touch();
        // The browser can still look signed in here: a refused native identity stays refused until the next sign-in.
        if let (Some(native), PageOutcome::Done { body, .. } | PageOutcome::Bare(body)) =
            (native, &outcome)
        {
            if body["status"] == "OK" {
                control.refused.store(false, Ordering::Release);
            } else if body["status"] == "AUTH_REQUIRED" {
                control.refused.store(true, Ordering::Release);
                crate::observe::event(
                    "native_sign_in_refused",
                    &[("operation", &native), ("page", &page)],
                );
            }
        }
        outcome
    }

    /// A connector's member still exists and the Core is not stopping.
    fn work_open(&self, member: &str, work: &str) -> bool {
        work == CONSOLE_WORK
            || self
                .settings
                .works
                .open_of(member)
                .is_ok_and(|rows| rows.iter().any(|r| r.id == work))
    }

    pub(crate) fn connection_current(&self, member: &str) -> bool {
        !self.stopping.load(Ordering::Acquire) && self.settings.auth.scope_access(member).is_some()
    }

    /// The work session's open registered sites that have not ended, the one used most recently first. A site whose
    /// sign-in another work session of the member is waiting for is listed as waiting for a sign-in too: this work
    /// session has no browser for it yet, and the sign-in the person is to complete is that one.
    pub(crate) async fn live_states(&self, member: &str, work: &str) -> Vec<LiveState> {
        let live = self.live.lock().await;
        let mut open: Vec<(Instant, LiveState)> = live
            .iter()
            .filter(|((owner, own, _), entry)| {
                owner == member && own == work && !entry.control.closed.load(Ordering::Acquire)
            })
            .map(|(_, entry)| {
                (
                    *entry.control.last_activity.lock().unwrap(),
                    LiveState {
                        anonymous: entry.control.anonymous(),
                        wanted: entry.control.wanted.load(Ordering::Acquire),
                        site: entry.site.site_id.to_string(),
                        // A scoped link only resumes a running handoff; after hand-back the plain link applies.
                        handoff_scope: entry
                            .handoff_scope
                            .filter(|_| entry.control.phase() == Phase::HandedOver),
                        ready: entry.control.ready.load(Ordering::Acquire),
                        restored: entry.control.restored.load(Ordering::Acquire),
                        refused: entry.control.refused.load(Ordering::Acquire),
                        restore_failure: entry.control.restore_failure.lock().unwrap().clone(),
                        taking: entry.control.taking.load(Ordering::SeqCst),
                        elsewhere: false,
                    },
                )
            })
            .collect();
        let mine: std::collections::HashSet<String> =
            open.iter().map(|(_, state)| state.site.clone()).collect();
        let waiting: Vec<(Instant, LiveState)> = live
            .iter()
            .filter(|((owner, own, _), entry)| {
                owner == member
                    && own != work
                    && !entry.forced_login
                    && !entry.control.closed.load(Ordering::Acquire)
                    && !entry.control.ready.load(Ordering::Acquire)
                    && !entry.control.handoff.load(Ordering::Acquire)
                    && !mine.contains(&entry.site.site_id.to_string())
            })
            .map(|(_, entry)| {
                (
                    *entry.control.last_activity.lock().unwrap(),
                    LiveState {
                        anonymous: false,
                        wanted: false,
                        site: entry.site.site_id.to_string(),
                        handoff_scope: None,
                        ready: false,
                        restored: false,
                        refused: false,
                        restore_failure: None,
                        taking: false,
                        elsewhere: true,
                    },
                )
            })
            .collect();
        open.extend(waiting);
        open.sort_by_key(|entry| std::cmp::Reverse(entry.0));
        open.into_iter().map(|(_, state)| state).collect()
    }

    /// Hands the member's signed-in browser for the site to the person: the same browser, page and sign-in. The worker
    /// shows a viewer for one new lease, the AI has no page until the person returns control (the same hand-back as a
    /// first sign-in), with a fresh link bound to this handoff.
    pub(crate) async fn take_control(&self, member: &str, work: &str, site: &str) -> Takeover {
        self.claim_control(member, work, site, None).await
    }

    async fn claim_control(
        &self,
        member: &str,
        work: &str,
        site: &str,
        expected: Option<&Control>,
    ) -> Takeover {
        let due;
        let (worker, control, view, alias) = {
            let mut live = self.live.lock().await;
            let Some(entry) = live
                .get_mut(&(member.to_owned(), work.to_owned(), site.to_owned()))
                .filter(|entry| !entry.control.closed.load(Ordering::Acquire))
            else {
                return Takeover::Required;
            };
            // For a person without the browser it is there to sign in, not to work in.
            if !self.browses(member) && !entry.control.sign_in_due() {
                return Takeover::Unavailable;
            }
            if entry.control.running() {
                return Takeover::Busy;
            }
            // What the site asks a sign-in for starts at the site's own page; any other hand-over leaves the pages as they are.
            due = entry.control.sign_in_due();
            // One hand-over at a time; a browser the person already has needs none.
            // Withdrawal and the last decision to hand over are ordered together.
            let _decision = if let Some(expected) = expected {
                let withdrawn = expected.withdrawn.lock().unwrap();
                if *withdrawn
                    || !std::ptr::eq(expected, entry.control.as_ref())
                    || (reach_lease::work::valid_id(work) && !self.work_open(member, work))
                {
                    return Takeover::Unavailable;
                }
                Some(withdrawn)
            } else {
                None
            };
            if !entry.control.claim_for_person() {
                return Takeover::Taken;
            }
            entry.handoff_scope = Some(Uuid::new_v4());
            (
                entry.worker.clone(),
                entry.control.clone(),
                entry.view.clone(),
                entry.site.alias.clone(),
            )
        };
        let asked = worker.clone();
        let reply = tokio::task::spawn_blocking(move || {
            let how = if due {
                json!({})
            } else {
                json!({"keep": true})
            };
            request(&asked, "reauthenticate", how, 30_000)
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
        let socket = match worker.verified_profile() {
            Some(path) => SocketDriver::connect(path.join("viewer.sock")).await.ok(),
            None => None,
        };
        // The worker waits for a person nobody can reach: end the session instead of leaving the AI without a browser.
        let Some(socket) = socket else {
            control.closed.store(true, Ordering::Release);
            return Takeover::Unavailable;
        };
        view.hold(Arc::new(Driver {
            socket,
            control: control.clone(),
        }));
        live_view::told(
            &reach_gateway::viewer::Moved {
                action: "control_taken",
                member,
                work,
                target: &alias,
                from: "ai",
                to: "person",
                result: "ok",
            },
            &self.settings.auth,
        );
        let live = self.live.lock().await;
        match live
            .get(&(member.to_owned(), work.to_owned(), site.to_owned()))
            .filter(|entry| Arc::ptr_eq(&entry.worker, &worker))
        {
            Some(_) => {
                drop(live);
                // Keep the console's default selection separate from scoped handoff links.
                self.attend(member, work, site);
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
        let mut order = SAVED_CAPTURE.lock().unwrap();
        let deleted = (|| {
            let mut tx = self.settings.store.begin()?;
            tx.delete("session-state", &state_path(member, site))?;
            tx.commit()
        })()
        .is_ok();
        if deleted {
            // Live siblings keep their pages, but their old cookies must not
            // repopulate the cleared snapshot on a periodic save or close.
            order
                .entry((member.to_owned(), id.to_owned()))
                .or_default()
                .reset = Some(Instant::now());
        }
        deleted
    }

    /// Reads the operator's product builds again. Browsers that open from now on take them.
    pub(crate) fn reload_native_builds(&self) -> io::Result<usize> {
        self.settings.native_builds.reload()
    }

    /// Reads again which tenants and changes the configuration opens. The next request is asked by it.
    pub(crate) fn reload_native_writes(&self) -> io::Result<(usize, usize)> {
        self.settings.native_writes.reload()
    }

    /// The one stable link that opens a site's own sign-in screen for the member (never a viewer address).
    pub(crate) fn login_link(&self, id: &str) -> String {
        format!(
            "{}/native-login/site-add?site_id={id}",
            self.settings.auth.origin()
        )
    }

    pub async fn tick(&self) {
        self.expire_works().await;
        self.finish_leaving().await;
        self.tick_public().await;
        self.evidence.tick();
        let mut live = self.live.lock().await;
        let expired: Vec<_> = live
            .iter_mut()
            .filter_map(|(member, entry)| {
                // A store that a transfer holds at the moment is busy for up to a minute; its next turn is a moment away, and
                // the map all calls route through is not kept waiting for it.
                match entry.artifacts.try_lock() {
                    Ok(mut store) => store.tick(),
                    Err(std::sync::TryLockError::Poisoned(broken)) => broken.into_inner().tick(),
                    Err(std::sync::TryLockError::WouldBlock) => (),
                }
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
                        Duration::from_millis(self.settings.operating.get().work("idle_ms")),
                        Duration::from_millis(self.settings.operating.get().work("max_age_ms")),
                        entry.control.replaceable(),
                    )
                    && !entry.control.running()
                    && !entry.control.downloading()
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
                && !entry.control.anonymous()
                && !entry.control.closed.load(Ordering::Acquire)
                && (entry.control.last_save.lock().unwrap().elapsed() >= periodic
                    // A restart is coming: what has never been saved does not wait for its minute.
                    || self.restart.draining() && matches!(entry.control.phase(), Phase::SavePending))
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
        let (lease, work, site) = (entry.lease.clone(), entry.work.clone(), entry.site.clone());
        tokio::task::spawn_blocking(move || {
            {
                let _saving = control.save_lock.lock().unwrap();
                if control.ready.load(Ordering::Acquire) && !control.closed.load(Ordering::Acquire)
                {
                    let saved = save_state(
                        &store,
                        &key,
                        &registry,
                        &worker,
                        Opened {
                            lease: &lease,
                            work: &work,
                            site: &site,
                            control: &control,
                        },
                    );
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

    /// Goes on with what could not be ended when its session closed. Whoever had it has no way to it any more; what is left is a
    /// process, a file or a place in the count.
    async fn finish_leaving(&self) {
        if self.leaving.lock().unwrap().is_empty() {
            return;
        }
        let (leaving, manager) = (self.leaving.clone(), self.settings.leases.clone());
        let _ = tokio::task::spawn_blocking(move || {
            let mut left = std::mem::take(&mut *leaving.lock().unwrap());
            left.retain_mut(|one| !one.finish(&manager));
            leaving.lock().unwrap().extend(left);
        })
        .await;
    }

    /// Whether something of the member's Work (of all of them without one) is still being cleaned up.
    fn is_leaving(&self, member: &str, work: Option<&str>) -> bool {
        self.leaving
            .lock()
            .unwrap()
            .iter()
            .any(|left| left.member == member && work.is_none_or(|work| left.work == work))
    }

    /// Closes the session; whether everything was released, and whether a sign-in was written for it.
    async fn close_saved(&self, entry: Live, save: bool) -> (bool, bool) {
        let key = (
            entry.lease.member.clone(),
            entry.work.clone(),
            entry.site.site_id.to_string(),
        );
        let (view, word) = (entry.view.clone(), self.end_word(&key, &entry));
        entry.control.closed.store(true, Ordering::Release);
        // Whoever looks on is told at once, and is not waited for.
        tokio::spawn(async move { view.finish(word).await });
        let leaving = self.leaving.clone();
        let store = self.settings.store.clone();
        let key = self.settings.state_key.clone();
        let registry = self.settings.registry.clone();
        let manager = self.settings.leases.clone();
        let native = self.settings.native_reads && crate::native::eligible(&entry.site);
        tokio::task::spawn_blocking(move || {
            let eligible =
                save && entry.control.ready.load(Ordering::Acquire) && !entry.control.anonymous();
            let saved = if eligible {
                let _saving = entry.control.save_lock.lock().unwrap();
                let saved = save_state(
                    &store,
                    &key,
                    &registry,
                    &entry.worker,
                    Opened {
                        lease: &entry.lease,
                        work: &entry.work,
                        site: &entry.site,
                        control: &entry.control,
                    },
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
            let preserved = matches!(
                saved,
                Ok(Save::Written | Save::WrittenPartial | Save::Current)
            );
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
            let mut left = Leaving {
                member: entry.lease.member.clone(),
                work: entry.work.clone(),
                session: entry.lease.session.clone(),
                worker: entry.worker.clone(),
                spool: Some(entry.spool),
                leased: true,
            };
            let spool_clean = left.empty_spool();
            let released = clean
                && (manager.close_session(&entry.lease.session).is_ok()
                    || manager.snapshot().is_ok_and(|snapshot| {
                        snapshot.session_state(&entry.lease.session).is_none()
                    }));
            left.leased = !released;
            if !(released && spool_clean) {
                leaving.lock().unwrap().push(left);
            }
            if released && drained {
                let native_key = reach_state::native_intent::NativeIntentKey::from_state_key(&key);
                let result = if reach_lease::work::valid_id(&entry.work) {
                    manager.retire_work_native_allocation(&native_key, &entry.lease, &entry.work)
                } else {
                    manager.retire_native_allocation(&native_key, &entry.lease)
                };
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
        work: &str,
        site: &str,
        operation: ArtifactOp,
    ) -> Option<ArtifactAnswer> {
        if work.is_empty() && matches!(operation, ArtifactOp::List) {
            let open = self.settings.works.open_of(member).ok()?;
            let items: Vec<_> = self
                .evidence
                .items(member, site)
                .into_iter()
                .filter(|item| {
                    item["work_session"]
                        .as_str()
                        .is_none_or(|id| id != CONSOLE_WORK && !open.iter().any(|r| r.id == id))
                })
                .collect();
            return Some(ArtifactAnswer::Reply(reach_artifact::Reply {
                status: "OK",
                data: Some(json!({"artifacts":items})),
            }));
        }
        // What an ended Work of the member left is read where it was made; nothing of an open one is reached from here.
        if let ArtifactOp::Read { id, .. } | ArtifactOp::Retain { id } = &operation {
            let left = self
                .evidence
                .left_by_an_ended_work(member, site, id, |own| {
                    (own != work || work.is_empty())
                        && own != CONSOLE_WORK
                        && matches!(self.settings.works.is_open(member, own), Ok(false))
                });
            if let Some((work, site)) = left {
                return self
                    .evidence
                    .serve_work::<ArtifactSession>(None, member, &site, &work, operation)
                    .unwrap_or(None);
            }
        }
        if !matches!(&operation, ArtifactOp::Return { .. }) && !self.work_open(member, work) {
            return None;
        }
        let listing = matches!(&operation, ArtifactOp::List);
        let place = Place {
            owner: self.me.clone(),
            evidence: self.evidence.clone(),
            member: member.to_owned(),
            work: work.to_owned(),
            site: site.to_owned(),
        };
        // The map is only asked which session this is; the transfer holds that session's own store, so one member's download
        // (bounded by the worker's 60 s take deadline) never holds up another member's call or the health check.
        let session = {
            let live = self.live.lock().await;
            live.get(&(member.to_owned(), work.to_owned(), site.to_owned()))
                .filter(|entry| !entry.control.closed.load(Ordering::Acquire))
                .map(|entry| {
                    entry.control.touch();
                    (
                        entry.worker.clone(),
                        entry.artifacts.clone(),
                        entry.control.clone(),
                        Operation::begin(&entry.control),
                    )
                })
        };
        let session = match session {
            None => self.public_artifacts(member, work, site).await,
            open => open,
        };
        let Some((worker, artifacts, control, _running)) = session else {
            let answer = self
                .evidence
                .serve_work::<ArtifactSession>(None, member, site, work, operation)
                .unwrap_or(None);
            return match (answer, listing) {
                (Some(ArtifactAnswer::Reply(list)), true) => {
                    Some(self.listed(member, work, site, None, list))
                }
                (answer, _) => answer,
            };
        };
        let mut store = when_free(&artifacts);
        // To keep a file is to copy it whole.
        let answer = if matches!(&operation, ArtifactOp::Retain { .. }) {
            aside(|| {
                self.evidence
                    .serve_work(Some(&mut *store), member, site, work, operation)
            })
        } else {
            self.evidence
                .serve_work(Some(&mut *store), member, site, work, operation)
        };
        match answer {
            Ok(Some(ArtifactAnswer::Reply(list))) if listing => {
                Some(self.listed(member, work, site, Some(&control), list))
            }
            Ok(answer) => answer,
            // A transfer into or out of the browser is the session's own.
            Err(operation) => Some(match operation {
                ArtifactOp::Adopt { worker_artifact } => {
                    ArtifactAnswer::Reply(tokio::task::block_in_place(|| {
                        place.adopt(&worker, &mut store, &worker_artifact)
                    }))
                }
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

    /// A list of artifacts with what a caller needs to know beside it: downloads that are still on their way or did not
    /// arrive, and what the member's ended Works left, each under the Work and the site it was made in.
    fn listed(
        &self,
        member: &str,
        work: &str,
        site: &str,
        control: Option<&Control>,
        mut list: reach_artifact::Reply,
    ) -> ArtifactAnswer {
        if let Some(Value::Object(data)) = list.data.as_mut() {
            if let Some(control) = control {
                let downloads = control.downloads.lock().unwrap();
                if !downloads.running.is_empty() {
                    data.insert(
                        "downloads_in_progress".into(),
                        json!(downloads.running.len()),
                    );
                }
                if !downloads.failed.is_empty() {
                    data.insert("downloads_failed".into(), json!(downloads.failed));
                }
            }
            let mut left: Vec<_> = self
                .evidence
                .items(member, site)
                .iter()
                .filter(|item| {
                    item["work_session"].as_str().is_some_and(|own| {
                        own != work
                            && own != CONSOLE_WORK
                            && matches!(self.settings.works.is_open(member, own), Ok(false))
                    })
                })
                .map(crate::artifacts::left_item)
                .collect();
            left.reverse();
            if !left.is_empty() {
                data.insert("from_ended_work".into(), json!(left));
            }
        }
        ArtifactAnswer::Reply(list)
    }

    /// What the artifact stores hold, for the health check: counts and bytes by kind, never an artifact or a member's name.
    /// A store a transfer holds at the moment is reported as busy rather than waited for.
    pub(crate) async fn owner_captures(&self, member: &str) -> Vec<Value> {
        let stores: Vec<_> = self
            .live
            .lock()
            .await
            .iter()
            .filter(|((m, _, _), entry)| {
                m == member && !entry.control.closed.load(Ordering::Acquire)
            })
            .map(|((_, work, site), entry)| (work.clone(), site.clone(), entry.artifacts.clone()))
            .collect();
        let mut rows = Vec::new();
        for (work, site, store) in stores {
            if !reach_lease::work::valid_id(&work) || !self.work_open(member, &work) {
                continue;
            }
            let reply = when_free(&store).list();
            rows.extend(crate::artifacts::live_items(reply.data, &work, &site));
        }
        rows
    }

    pub(crate) async fn capacity_report(&self) -> Value {
        let scheduler = self.settings.supervisor.scheduler();
        let (used, limit, refused) = scheduler.status();
        let (released, reused) = scheduler.slot_counters();
        let mut samples: Vec<_> = self
            .live
            .lock()
            .await
            .iter()
            .map(|((_, work, _), entry)| {
                (
                    digest(work),
                    entry.worker.process_id(),
                    entry.proxy.relayed_bytes(),
                )
            })
            .collect();
        samples.extend(self.public.lock().await.iter().map(|((_, work), entry)| {
            (
                digest(work),
                entry.worker.process_id(),
                entry.proxy.relayed_bytes(),
            )
        }));
        let web: Vec<_> = samples
            .into_iter()
            .map(|(work, pid, bytes)| crate::capacity::sample(&work, pid, Some(bytes as u64)))
            .collect();
        json!({"used":used,"limit":limit,"refused":refused,"released":released,"reused":reused,"web":web})
    }

    pub(crate) async fn artifact_report(&self) -> Value {
        let usage = self.artifact_usage();
        let captures = usage.capture_bytes();
        let rdp = usage.rdp_capture_bytes();
        let files = usage.held_bytes() + self.evidence.usage().held_bytes();
        let pinned = usage.pinned_bytes() + self.evidence.usage().pinned_bytes();
        let (reclaimed_items, reclaimed_bytes) = usage.reclaimed();
        let sessions: Vec<Value> = {
            let live = self.live.lock().await;
            live.iter()
                .map(|((member, work, site), entry)| match entry.artifacts.try_lock() {
                    Ok(store) => {
                        let held = store.capture_usage();
                        json!({"member":digest(member),"work":digest(work),"site":site,"captures":held.items,
                               "capture_bytes":held.bytes,"preserved_items":held.pinned_items,
                               "files":held.file_items,"file_bytes":held.file_bytes})
                    }
                    Err(_) => json!({"member":digest(member),"work":digest(work),"site":site,"busy":true}),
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
        for (member, bytes) in usage
            .files_by_owner()
            .into_iter()
            .chain(self.evidence.usage().files_by_owner())
        {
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
        let mut gates: Vec<_> = self.opening.lock().unwrap().values().cloned().collect();
        gates.extend(self.signing_in.lock().unwrap().values().cloned());
        for gate in gates {
            drop(gate.lock().await);
        }
        drop(self.live.lock().await);
        self.settle_public_openings(|_| true).await;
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

impl Workers {
    /// Ends one work session's browser for the site and keeps the saved sign-in for the next opening. `true` when
    /// nothing of it remains. No other work session's browser is touched.
    pub(crate) async fn close_work_site(&self, member: &str, work: &str, site: &str) -> bool {
        self.end_work_site(member, work, site, true).await
    }

    async fn end_work_site(&self, member: &str, work: &str, site: &str, save: bool) -> bool {
        let key = (member.to_owned(), work.to_owned(), site.to_owned());
        let entry = self.live.lock().await.remove(&key);
        self.evicted.lock().unwrap().remove(&key);
        self.ended.lock().unwrap().remove(&key);
        self.attention
            .lock()
            .unwrap()
            .retain(|(owner, id), held| !(owner == member && id == site && held == work));
        match entry {
            Some(entry) => self.close(entry, save).await,
            None => true,
        }
    }

    /// Ends every browser of the member for the site, whichever work session had it: a sign-out, a removal or a new
    /// destination ends what the site's session was, for all of them. `true` when nothing of them remains.
    pub(crate) async fn close_site_everywhere(&self, member: &str, site: &str) -> bool {
        let entries: Vec<Live> = {
            let mut live = self.live.lock().await;
            let keys: Vec<_> = live
                .keys()
                .filter(|(owner, _, id)| owner == member && id == site)
                .cloned()
                .collect();
            keys.iter().filter_map(|key| live.remove(key)).collect()
        };
        self.evicted
            .lock()
            .unwrap()
            .retain(|(owner, _, id), _| !(owner == member && id == site));
        self.ended
            .lock()
            .unwrap()
            .retain(|(owner, _, id), _| !(owner == member && id == site));
        self.attention
            .lock()
            .unwrap()
            .remove(&(member.to_owned(), site.to_owned()));
        let results = futures_util::future::join_all(
            entries.into_iter().map(|entry| self.close(entry, true)),
        )
        .await;
        results.into_iter().all(|clean| clean)
    }

    /// Ends every browser and the public context of a work session. What the member saved stays saved: closing a job
    /// signs nobody out of anything.
    pub(crate) async fn close_work(&self, member: &str, work: &str) -> bool {
        let public = self.close_public(member, work).await;
        let entries: Vec<Live> = {
            let mut live = self.live.lock().await;
            let keys: Vec<_> = live
                .keys()
                .filter(|(owner, own, _)| owner == member && own == work)
                .cloned()
                .collect();
            keys.iter().filter_map(|key| live.remove(key)).collect()
        };
        self.evicted
            .lock()
            .unwrap()
            .retain(|(owner, own, _), _| !(owner == member && own == work));
        self.ended
            .lock()
            .unwrap()
            .retain(|(owner, own, _), _| !(owner == member && own == work));
        self.made_room
            .lock()
            .unwrap()
            .remove(&(member.to_owned(), work.to_owned()));
        self.attention
            .lock()
            .unwrap()
            .retain(|(owner, _), held| !(owner == member && held == work));
        let results = futures_util::future::join_all(
            entries.into_iter().map(|entry| self.close(entry, true)),
        )
        .await;
        public && results.into_iter().all(|clean| clean) && !self.is_leaving(member, Some(work))
    }

    /// Ends the work sessions the registry has let go of (idle past the limit), at most every half minute.
    async fn expire_works(&self) {
        {
            let mut last = self.last_work_check.lock().unwrap();
            if last.elapsed() < Duration::from_secs(30) {
                return;
            }
            *last = Instant::now();
        }
        let Ok(ended) = self.settings.works.expire() else {
            return;
        };
        for record in ended {
            crate::observe::event(
                "work_session_ended",
                &[("work", &record.id), ("reason", &"idle")],
            );
            let _ = self.close_work(&record.member, &record.id).await;
        }
    }
}

impl Workers {
    pub(crate) async fn close_scope_browsers(&self, member: &str) -> bool {
        let public = self.close_public_of(member).await;
        let mine: Vec<Live> = {
            let mut live = self.live.lock().await;
            let keys: Vec<_> = live
                .keys()
                .filter(|(owner, _, _)| owner == member)
                .cloned()
                .collect();
            keys.iter().filter_map(|key| live.remove(key)).collect()
        };
        let mut clean = public;
        for entry in mine {
            clean = self.close(entry, false).await && clean;
        }
        clean && !self.is_leaving(member, None)
    }
}

impl Workspace for Workers {
    fn revoke<'a>(&'a self, member: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            self.evidence.forget(member);
            self.revoke_scope(member).await
        })
    }
    fn revoke_scope<'a>(&'a self, member: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            // Every work session of the member ends with the member's access.
            let revoked = self.settings.works.revoke_member(member).is_ok();
            let clean = self.close_scope_browsers(member).await;
            self.evicted
                .lock()
                .unwrap()
                .retain(|(owner, _, _), _| owner != member);
            self.ended
                .lock()
                .unwrap()
                .retain(|(owner, _, _), _| owner != member);
            self.made_room
                .lock()
                .unwrap()
                .retain(|(owner, _), _| owner != member);
            self.attention
                .lock()
                .unwrap()
                .retain(|(owner, _), _| owner != member);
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
            revoked && clean && deleted.is_ok()
        })
    }

    fn suspend<'a>(&'a self, member: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            // The same as an end of the access, but what is saved stays for when the account is enabled again.
            let ended = self.settings.works.revoke_member(member).is_ok();
            self.close_scope_browsers(member).await && ended
        })
    }

    fn activate<'a>(&'a self, member: &'a str, site: &'a str) -> BoxFuture<'a, SiteActivation> {
        Box::pin(self.open(member, site))
    }

    /// The person closes the site from the console: it ends for every work session of the member.
    fn close_site<'a>(&'a self, member: &'a str, site: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(self.close_site_everywhere(member, site))
    }

    fn disconnect<'a>(&'a self, member: &'a str, site: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            // Advance the registration revision and drop saved state atomically.
            // An opening or snapshot carrying the prior revision cannot republish it.
            {
                let _order = SAVED_CAPTURE.lock().unwrap();
                if self
                    .settings
                    .registry
                    .disconnect(member, site, now())
                    .is_err()
                {
                    return false;
                }
            }
            self.close_site_everywhere(member, site).await
        })
    }

    fn site_status(&self, member: &str, site: &str) -> Option<&'static str> {
        let Ok(live) = self.live.try_lock() else {
            return Some("unavailable");
        };
        // Signed in when any work session's browser for the site is; waiting for a sign-in when one is.
        let mut found = None;
        for ((owner, _, id), entry) in live.iter() {
            if owner != member || id != site || entry.control.closed.load(Ordering::Acquire) {
                continue;
            }
            if entry.control.ready.load(Ordering::Acquire) {
                if entry.control.wanted.load(Ordering::Acquire) {
                    found = Some("login_required");
                    continue;
                }
                if entry.control.anonymous() {
                    found.get_or_insert("open");
                    continue;
                }
                if !entry.control.restored.load(Ordering::Acquire) {
                    return Some("ready");
                }
                found.get_or_insert("saved");
            } else if entry.control.handoff.load(Ordering::Acquire) {
                found = Some("human");
            } else {
                found = Some("login_required");
            }
        }
        drop(live);
        found.or_else(|| match self.saved_standing(member, site) {
            Saved::Usable => Some("saved"),
            Saved::Ended(reason) => Some(reason),
            Saved::Absent => self
                .settings
                .registry
                .list(member)
                .is_ok_and(|sites| {
                    sites.iter().any(|stored| {
                        stored.site_id.to_string() == site
                            && stored.kind == reach_gateway::sites::Kind::Generic
                    })
                })
                .then_some("open"),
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
            let viewer = |url: &str| {
                url.trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .and_then(|id| Uuid::parse_str(id).ok())
                    .map_or(Open::Refused("VIEWER_UNAVAILABLE"), Open::Viewer)
            };
            if let Some(scope) = scope {
                // A handoff link may only resume that live viewer. Never open a new browser
                // or fall back to the last Work that requested attention for this site.
                if !self.current_member(member) {
                    return Open::Refused("CONNECT_VIA_ASSISTANT");
                }
                let live = self.live.lock().await;
                return live
                    .iter()
                    .find(|((owner, _, _), entry)| {
                        owner == member
                            && entry.site == *site
                            && entry.handoff_scope == Some(scope)
                            && entry.control.phase() == Phase::HandedOver
                    })
                    .map_or(Open::Refused("VIEWER_UNAVAILABLE"), |(_, entry)| {
                        viewer(&entry.viewer_url)
                    });
            }
            match self.open(member, &site.site_id.to_string()).await {
                SiteActivation::Ready => Open::Ready,
                SiteActivation::Login(url) => viewer(&url),
                SiteActivation::Capacity(_) => Open::Refused("CAPACITY_WAIT"),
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
    /// Open without a sign-in: a restart opens it again the same way.
    Open,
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
    /// All that are open, each once. The other numbers say what they are doing and overlap.
    pub open: usize,
    /// Of those, the ones of registered applications, and the ones of the open web, which hold no sign-in.
    pub managed: usize,
    pub public: usize,
    /// Signed in with nothing saved yet.
    pub save_pending: usize,
    /// Signed in and the last save was not complete (failed, refused or partial).
    pub save_incomplete: usize,
}

fn tally_browsers<'a>(
    managed: impl IntoIterator<Item = &'a Control>,
    public: usize,
) -> SessionCounts {
    let counts = tally(managed, LOGIN_WAIT_GRACE);
    SessionCounts {
        managed: counts.open,
        public,
        open: counts.open + public,
        ..counts
    }
}

#[test]
fn both_kinds_of_browser_count_once() {
    let control = Control::new(true);
    control.engage();
    let counts = serde_json::to_value(tally_browsers([&control], 2)).unwrap();
    assert_eq!(counts["open"], 3);
    assert_eq!(counts["managed"], 1);
    assert_eq!(counts["public"], 2);
}

fn tally<'a>(controls: impl IntoIterator<Item = &'a Control>, grace: Duration) -> SessionCounts {
    let mut counts = SessionCounts::default();
    for control in controls {
        let phase = control.phase();
        counts.open += usize::from(!matches!(phase, Phase::Ended));
        match phase {
            Phase::Ended | Phase::Open => (),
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

/// Ends a saved sign-in that is of no further use: what it held goes, and the word that says why stays, so that the
/// site is told as a sign-in that ended rather than as one that never was. Only the one that was `offered` ends: `false` when
/// another one has been saved since, which nobody refused.
fn end_saved(
    store: &StateStore,
    key: &[u8; 32],
    member: &str,
    site: &Site,
    reason: &'static str,
    offered: Option<[u8; 32]>,
) -> io::Result<bool> {
    let aad = legacy::saved_sign_in_aad(member, &site.site_id.to_string(), &site.origin)?;
    let mut tx = store.begin()?;
    let there = tx.get("session-state", &state_path(member, site))?;
    if there.map(|sealed| Sha256::digest(sealed).into()) != offered {
        return Ok(false);
    }
    let ended = json!({"savedAt": now(), "state": {}, "ended": reason});
    tx.put(
        "session-state",
        &state_path(member, site),
        legacy::seal_envelope(key, &aad, &ended)?,
    )?;
    tx.commit()?;
    Ok(true)
}

/// Stands for the saved sign-in there is now: every save makes another one.
fn saved_mark(store: &StateStore, member: &str, site: &Site) -> Option<[u8; 32]> {
    let tx = store.begin().ok()?;
    let sealed = tx.get("session-state", &state_path(member, site)).ok()??;
    Some(Sha256::digest(sealed).into())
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
    let tx = store.begin_read()?;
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
    // What is left of a sign-in that ended: only the word that says why.
    if let Some(ended) = record.get("ended") {
        return Err(match ended.as_str() {
            Some("upstream_expired") => "upstream_expired",
            Some("too_old") => "too_old",
            Some("native_expired") => "native_expired",
            Some("empty") => "empty",
            Some("rejected_by_site") => "rejected_by_site",
            _ => "unreadable",
        });
    }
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
    restore_checked(store, key, member, "ws_test", site, max_age_ms).map(|(state, _)| state)
}

/// `restore`, and when a saved sign-in was there but could not be used, the word that says why (`judge_reason`).
/// The state is the site's newest saved sign-in with what this work session had chosen on the site (see `view`).
fn restore_checked(
    store: &StateStore,
    key: &[u8; 32],
    member: &str,
    work: &str,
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
        Ok(mut state) => {
            view::put_back(record.get("works"), work, &mut state);
            Ok((Some(state), None))
        }
        Err(reason) => {
            // Expired or empty: it can never be used again, so what it held (cookies, storage) goes. What stays is that
            // the member had signed in and why that ended, so the site is still told as expired, with its reason, to
            // whoever asks next; the next sign-in saves over it.
            if record.get("ended").is_none() {
                let ended = json!({"savedAt": record["savedAt"], "state": {}, "ended": reason});
                tx.put(
                    "session-state",
                    &path,
                    legacy::seal_envelope(key, &aad, &ended)?,
                )?;
                tx.commit()?;
            }
            Ok((None, Some(reason)))
        }
    }
}

/// Whose browser of which site a save is for.
struct Opened<'a> {
    lease: &'a Lease,
    work: &'a str,
    site: &'a Site,
    control: &'a Control,
}

/// Captures the open session's state from its worker and saves it, sealed to the member and site. `false` when there
/// is nothing to save (no state yet, or the site is no longer registered).
fn save_state(
    store: &StateStore,
    key: &[u8; 32],
    registry: &Registry,
    worker: &WorkerHandle,
    of: Opened<'_>,
) -> io::Result<Save> {
    let Opened {
        lease,
        work,
        site,
        control,
    } = of;
    let captured = Instant::now();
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
    *control.sign_in_ends.lock().unwrap() = SignInEnds::of(&result["state"]);
    persist_in_order(
        &lease.member,
        &site.site_id.to_string(),
        control.opened_at,
        captured,
        || {
            let registered = registry
                .list(&lease.member)
                .map_err(|_| io::Error::other("registry_unreadable"))?;
            if !registered.contains(site) {
                return Ok(Save::Skipped("site_not_registered"));
            }
            let mut given = control.given.lock().unwrap();
            persist_state(store, key, &lease.member, work, site, result, &mut given)
                .map_err(|error| io::Error::other(known_word(&error, "persist_failed")))
        },
    )
}

/// What a captured state says of its sign-in, for the journal: when the person signed in, and when the site ends it unless it is
/// used. Times only.
#[derive(Debug, Clone, Copy, Default)]
struct SignInEnds {
    signed_in: Option<f64>,
    until: Option<f64>,
}

impl SignInEnds {
    fn of(state: &Value) -> Self {
        Self {
            signed_in: state["signedInAt"].as_f64(),
            until: state["renewedUntil"]
                .as_f64()
                .or_else(|| state["upstreamExpiresAt"].as_f64()),
        }
    }
    fn seconds(ms: Option<f64>) -> String {
        ms.map_or_else(
            || "unknown".to_owned(),
            |ms| format!("{:.0}", (ms / 1000.0).max(0.0)),
        )
    }
    fn age(self) -> String {
        Self::seconds(self.signed_in.map(|at| now() as f64 - at))
    }
    fn left(self) -> String {
        Self::seconds(self.until.map(|at| at - now() as f64))
    }
}

/// Browsers of several work sessions save the one sign-in of the site. A snapshot taken before another browser's was
/// written is older than what is saved: written last, it would put an older cookie jar (a refresh token the site has
/// already replaced) over the newer one. Writes are ordered by when their snapshot was taken, and the older is skipped.
fn persist_in_order(
    member: &str,
    site: &str,
    opened_at: Instant,
    captured: Instant,
    persist: impl FnOnce() -> io::Result<Save>,
) -> io::Result<Save> {
    let mut order = SAVED_CAPTURE.lock().unwrap();
    let key = (member.to_owned(), site.to_owned());
    if order.get(&key).is_some_and(|saved| {
        saved.last.is_some_and(|last| last > captured)
            || saved.reset.is_some_and(|reset| opened_at <= reset)
    }) {
        return Ok(Save::Skipped("stale"));
    }
    let saved = persist()?;
    if matches!(saved, Save::Written | Save::WrittenPartial) {
        order.entry(key).or_default().last = Some(captured);
    }
    Ok(saved)
}

#[derive(Default)]
struct SaveOrder {
    last: Option<Instant>,
    reset: Option<Instant>,
}

/// When the snapshot behind each saved sign-in was taken (this run only; a restart has no browser of an earlier run).
static SAVED_CAPTURE: std::sync::LazyLock<reach_sync::Mutex<HashMap<(String, String), SaveOrder>>> =
    std::sync::LazyLock::new(|| reach_sync::Mutex::new(HashMap::new()));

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
    /// What is saved is this sign-in already, or a newer one of the same site: it stays, and only what the work session had chosen
    /// on the site is added.
    Current,
    /// Nothing was written, for one reason: `no_state` (the browser had nothing to hand over), `signed_out` (it shows the site's sign-in page), `session_end_passed`
    /// (the session's own end or the application's has passed or is not a time), `site_not_registered`, `stale`
    /// (another browser of the site saved a snapshot taken after this one) or `ended_meanwhile` (this very sign-in is not saved any
    /// more: the site refused it in another browser, or its time ran out).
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
        Ok(Save::Current) => "current",
        Ok(Save::Skipped(reason)) => reason,
        Err(error) => known_word(error, "snapshot_failed"),
    };
    let mut last = control.save_note.lock().unwrap();
    if !always && *last == word {
        return;
    }
    *last = word;
    let ends = *control.sign_in_ends.lock().unwrap();
    crate::observe::event(
        if matches!(word, "saved" | "saved_partial" | "current") {
            "session_saved"
        } else {
            "session_not_saved"
        },
        &[
            ("site", &site.site_id),
            ("session", &lease.session),
            ("trigger", &trigger),
            ("result", &word),
            // How long ago the person signed in, when the sign-in ends at the site unless it is used, and when an assistant or
            // the person last did something in this browser.
            ("age_s", &ends.age()),
            ("left_s", &ends.left()),
            (
                "used_s",
                &control.last_activity.lock().unwrap().elapsed().as_secs(),
            ),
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

/// The cookies that make a sign-in, each as a digest of its value and end: those no script of the site can read, or all where the
/// site has none of these. What a page counts or remembers changes all the time and says nothing of the sign-in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SignInCookies(std::collections::BTreeMap<String, [u8; 32]>);

impl SignInCookies {
    fn of(state: &Value) -> Self {
        let cookies = state["cookies"].as_array().map_or(&[][..], Vec::as_slice);
        let closed = cookies.iter().any(|cookie| cookie["httpOnly"] == true);
        Self(
            cookies
                .iter()
                .filter(|cookie| !closed || cookie["httpOnly"] == true)
                .map(|cookie| {
                    let end = cookie["expires"].as_f64().unwrap_or(-1.0).round();
                    (
                        json!([cookie["name"], cookie["domain"], cookie["path"]]).to_string(),
                        Sha256::digest(json!([cookie["value"], end]).to_string()).into(),
                    )
                })
                .collect(),
        )
    }
    /// Whether another browser has renewed the sign-in and this one has not. A site that tells no end for its sign-in leaves only
    /// this to tell the older from the newer. What both have replaced (a mark of the network in front of the site) decides nothing.
    fn renewed_elsewhere(&self, held: &Self, saved: &Value, state: &Value) -> bool {
        let signed_in = |state: &Value| state["signedInAt"].as_f64();
        let there = Self::of(saved);
        let replaced = |by: &Self, kept_by: &Self| {
            by.0.iter().any(|(name, one)| {
                let was = self.0.get(name);
                was != Some(one) && kept_by.0.get(name) == was
            })
        };
        !self.0.is_empty()
            && signed_in(state) <= signed_in(saved)
            && replaced(&there, held)
            && !replaced(held, &there)
    }
}

/// Whether `held` is an older sign-in than the `saved` one: the person has signed in again since, or the site has given the same
/// sign-in a later end since. Only what both carry is compared.
fn older_sign_in(saved: &Value, held: &Value) -> bool {
    let time = |state: &Value, name: &str| state[name].as_f64().filter(|at| at.is_finite());
    let both = |name| time(saved, name).zip(time(held, name));
    if let Some((saved_at, held_at)) = both("signedInAt") {
        if saved_at != held_at {
            return held_at < saved_at;
        }
        // The product's own marks have run out in this browser, and not in the saved sign-in.
        if time(saved, "renewedUntil").is_some() && time(held, "renewedUntil").is_none() {
            return true;
        }
    }
    both("renewedUntil")
        .or_else(|| both("upstreamExpiresAt"))
        .is_some_and(|(saved, held)| held + 1000.0 < saved)
}

#[cfg(test)]
pub(crate) fn persist(
    store: &StateStore,
    key: &[u8; 32],
    member: &str,
    site: &Site,
    result: Value,
) -> io::Result<bool> {
    Ok(matches!(
        persist_state(
            store,
            key,
            member,
            "ws_test",
            site,
            result,
            &mut SignInCookies::default()
        )?,
        Save::Written | Save::WrittenPartial
    ))
}

fn persist_state(
    store: &StateStore,
    key: &[u8; 32],
    member: &str,
    work: &str,
    site: &Site,
    mut result: Value,
    given: &mut SignInCookies,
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
                "signed_out" => "signed_out",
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
    let earlier = match tx.get("session-state", &path)? {
        Some(bytes) => legacy::open_envelope(key, &aad, bytes).ok(),
        None => None,
    };
    let mut works = earlier
        .as_ref()
        .and_then(|record| record.get("works"))
        .cloned();
    if !partial {
        works = Some(view::remember(works.as_ref(), work, &state, now()));
    }
    // A browser that was opened with a saved sign-in and has not changed it has nothing newer. One that holds an older sign-in, or
    // the same one as it was before another browser renewed it, must not put it over the newer: that one would end sooner, or has
    // been replaced at the site already.
    let unchanged = result["unchanged"] == true;
    let usable = earlier
        .as_ref()
        .is_some_and(|record| judge_reason(record, now(), u64::MAX).is_ok());
    if unchanged && !usable {
        return Ok(Save::Skipped("ended_meanwhile"));
    }
    let held = SignInCookies::of(&state);
    if let Some(record) = earlier.as_ref().filter(|record| {
        usable
            && (unchanged
                || older_sign_in(&record["state"], &state)
                || given.renewed_elsewhere(&held, &record["state"], &state))
    }) {
        if let Some(works) = works {
            let mut record = record.clone();
            record["works"] = works;
            tx.put(
                "session-state",
                &path,
                legacy::seal_envelope(key, &aad, &record)?,
            )?;
            tx.commit()?;
        }
        return Ok(Save::Current);
    }
    if partial {
        // The pages did not hand over their localStorage. The cookies are fresh; the localStorage is what the last good save held,
        // which is more of the sign-in than none. Without an earlier save there is nothing to complete, and the cookies stand alone.
        if let Some(origins) = earlier
            .as_ref()
            .and_then(|record| record["state"]["origins"].as_array())
        {
            state["origins"] = Value::Array(origins.clone());
        }
    }
    let mut record = json!({"savedAt":now(), "state":state});
    if let Some(works) = works {
        record["works"] = works;
    }
    let ciphertext = legacy::seal_envelope(key, &aad, &record)?;
    tx.put("session-state", &path, ciphertext)?;
    tx.commit()?;
    *given = held;
    // A sign-in with more cookies or storage than is kept is saved without the rest. It may not be enough to come back with.
    let cut = result["partial"].as_str() == Some("limit_exceeded");
    Ok(if partial || cut {
        Save::WrittenPartial
    } else {
        Save::Written
    })
}

impl Workers {
    /// What the Core itself holds about a browser's Native capability. Registration as a DP never raises it: only a
    /// tenant the provider confirmed for this Work generation, worker and control epoch does.
    fn native_writes_open(&self, entry: &Live) -> Option<usize> {
        let tenant = {
            let binding = entry.control.native_tenant.lock().unwrap();
            binding.as_ref()?.tenant().to_owned()
        };
        let build = entry.control.native_build.lock().unwrap().clone();
        let (build, candidate) = build?;
        let open = self.settings.native_writes.operations(&tenant);
        let builds = &self.settings.native_builds;
        Some(
            open.iter()
                .filter(|change| !candidate && builds.admits(&entry.site.origin, &build, change))
                .count(),
        )
    }

    fn native_status(&self, entry: &Live, work_generation: u64) -> &'static str {
        if !crate::native::eligible(&entry.site) {
            return "unsupported";
        }
        if !self.settings.native_reads {
            return "off";
        }
        let current = entry.control.ready.load(Ordering::Acquire)
            && !entry.control.closed.load(Ordering::Acquire)
            && entry.worker.ended().is_none()
            && entry
                .control
                .native_tenant
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|binding| {
                    binding.current(
                        work_generation,
                        entry.worker.generation(),
                        entry.control.native_epoch.load(Ordering::Acquire),
                    )
                });
        let control = &entry.control;
        if current {
            "tenant verified"
        } else if !control.ready.load(Ordering::Acquire) || control.wanted.load(Ordering::Acquire) {
            "sign_in"
        } else if control.refused.load(Ordering::Acquire) {
            "refused"
        } else if control.native_unapproved.load(Ordering::Acquire) {
            "unverified_build"
        } else {
            "candidate"
        }
    }

    /// Whether this deployment runs Native API reads at all (the `off` state of every browser otherwise).
    pub(crate) fn portal_native_deployed(&self) -> bool {
        self.settings.native_reads
    }

    /// The sessions of a person that a viewer can show: the Work, the application and its name, and the address.
    pub(crate) async fn open_viewers(&self, member: &str) -> Vec<(String, String, String, String)> {
        let live = self.live.lock().await;
        // As the rights are now, not as they were when the wait began.
        if !self.browses(member) {
            return Vec::new();
        }
        live.iter()
            .filter(|((owner, _, _), entry)| {
                owner == member
                    && !entry.viewer_url.is_empty()
                    && !entry.control.closed.load(Ordering::Acquire)
            })
            .map(|((_, work, app), entry)| {
                (
                    work.clone(),
                    app.clone(),
                    entry.site.alias.clone(),
                    entry.viewer_url.clone(),
                )
            })
            .collect()
    }

    pub(crate) async fn portal_browsers(
        &self,
        member: &str,
        work: &str,
        work_generation: u64,
    ) -> Vec<reach_gateway::member::console::portal::Browser> {
        let browses = self.browses(member);
        self.live
            .lock()
            .await
            .iter()
            .filter(|((owner, w, _), entry)| {
                owner == member && w == work && !entry.control.closed.load(Ordering::Acquire)
            })
            .map(|((_, _, site), entry)| {
                let c = &entry.control;
                let (phase, control, ready) = match c.phase() {
                    _ if c.ready.load(Ordering::Acquire) && c.wanted.load(Ordering::Acquire) => (
                        "login_required",
                        "AI \u{b7} the site asks for a sign-in",
                        false,
                    ),
                    Phase::Open => ("open", "AI \u{b7} no sign-in used", true),
                    Phase::Saved | Phase::SavePending | Phase::SaveIncomplete
                        if c.restored.load(Ordering::Acquire) =>
                    {
                        ("restored", "AI · restored from a saved sign-in", true)
                    }
                    Phase::Saved => ("saved", "AI · control returned", true),
                    Phase::SavePending => ("saving", "AI · saving sign-in", true),
                    Phase::SaveIncomplete => ("incomplete", "AI · sign-in not saved", true),
                    Phase::HandedOver => ("human", "Human · awaiting return", false),
                    Phase::LoginWait | Phase::Authenticating => {
                        ("login_required", "Human · sign-in required", false)
                    }
                    Phase::Ended => ("unavailable", "Unavailable", false),
                };
                reach_gateway::member::console::portal::Browser {
                    site: site.clone(),
                    ready,
                    phase,
                    control,
                    // Who has no browser signs in, and does not look on.
                    viewer: if c.ready.load(Ordering::Acquire) && !browses {
                        String::new()
                    } else {
                        entry.viewer_url.clone()
                    },
                    native: self.native_status(entry, work_generation),
                    native_writes: self.native_writes_open(entry),
                }
            })
            .collect()
    }
    pub(crate) async fn discard_browser_copy(
        &self,
        member: &str,
        work: &str,
        site: &str,
        id: &str,
    ) {
        let live = self
            .live
            .lock()
            .await
            .get(&(member.into(), work.into(), site.into()))
            .map(|e| e.artifacts.clone());
        if let Some(store) = live {
            when_free(&store).discard(id);
        } else if let Some((_, store, _, _running)) =
            self.public_artifacts(member, work, site).await
        {
            when_free(&store).discard(id);
        }
    }

    pub(crate) async fn portal_file(
        &self,
        a: &reach_gateway::member::console::portal::Actor,
        s: &reach_gateway::member::console::portal::Scope,
        op: crate::runtime::portal::Operation,
    ) -> Result<crate::runtime::portal::Answer, &'static str> {
        let store = self
            .live
            .lock()
            .await
            .get(&(a.member.clone(), s.work.clone(), s.site.clone()))
            .map(|entry| entry.artifacts.clone());
        let public = if store.is_none() {
            self.public_artifacts(&a.member, &s.work, &s.site).await
        } else {
            None
        };
        let store = store
            .or_else(|| public.as_ref().map(|(_, store, _, _)| store.clone()))
            .ok_or("DENIED")?;
        let mut store = when_free(&store);
        if !self.settings.works.is_current(&s.work, s.generation) {
            return Err("DENIED");
        }
        crate::runtime::portal::access(&mut store, &self.evidence, a, s, op)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_start_refusal_keeps_the_scheduler_reason() {
        for reason in [
            "memory_pressure",
            "memory",
            "class_full",
            "files",
            "cpu",
            "personal_limit",
            "over_share",
            "usage_unavailable",
        ] {
            let error = reach_supervisor::SpawnError::Refused(reach_scheduler::Refusal {
                reason,
                place: 1,
                retry_after_seconds: 5,
            });
            assert!(
                matches!(spawn_failure(&error),SiteActivation::Capacity(actual) if actual==reason)
            );
        }
        assert!(matches!(
            spawn_failure(&reach_supervisor::SpawnError::Hello),
            SiteActivation::SiteUnavailable
        ));
    }

    #[test]
    fn a_live_sibling_cannot_restore_pre_reset_cookies_by_saving_later() {
        let before = Instant::now();
        let reset = before + Duration::from_secs(1);
        let after = reset + Duration::from_secs(1);
        SAVED_CAPTURE
            .lock()
            .unwrap()
            .entry(("m-reset".into(), "s".into()))
            .or_default()
            .reset = Some(reset);
        assert_eq!(
            persist_in_order("m-reset", "s", before, after, || panic!(
                "stale browser wrote"
            ))
            .unwrap(),
            Save::Skipped("stale")
        );
        assert_eq!(
            persist_in_order("m-reset", "s", after, after, || Ok(Save::Written)).unwrap(),
            Save::Written
        );
    }

    #[test]
    fn an_older_snapshot_never_replaces_a_newer_saved_sign_in() {
        let (older, newer) = (Instant::now(), Instant::now() + Duration::from_millis(5));
        let written = |save: Save| move || -> io::Result<Save> { Ok(save) };
        // Another site and another member are ordered on their own.
        assert_eq!(
            persist_in_order("m-order", "s-1", older, newer, written(Save::Written)).unwrap(),
            Save::Written
        );
        assert_eq!(
            persist_in_order("m-order", "s-1", older, older, || panic!(
                "an older snapshot is not written"
            ))
            .unwrap(),
            Save::Skipped("stale")
        );
        assert_eq!(
            persist_in_order("m-order", "s-2", older, older, written(Save::Written)).unwrap(),
            Save::Written
        );
        assert_eq!(
            persist_in_order(
                "m-other",
                "s-1",
                older,
                older,
                written(Save::WrittenPartial)
            )
            .unwrap(),
            Save::WrittenPartial
        );
        // A snapshot taken later, or the same one again, is written; a failed or skipped write orders nothing.
        let later = newer + Duration::from_millis(5);
        assert_eq!(
            persist_in_order(
                "m-order",
                "s-1",
                older,
                later,
                written(Save::Skipped("no_state"))
            )
            .unwrap(),
            Save::Skipped("no_state")
        );
        assert_eq!(
            persist_in_order("m-order", "s-1", older, newer, written(Save::Written)).unwrap(),
            Save::Written
        );
        assert!(
            persist_in_order("m-order", "s-1", older, later, || Err(io::Error::other(
                "x"
            )))
            .is_err()
        );
        assert_eq!(
            persist_in_order("m-order", "s-1", older, later, written(Save::Written)).unwrap(),
            Save::Written
        );
    }

    fn slot(own: bool, closed: bool, ready: bool, running: bool, idle_secs: u64) -> Slot {
        Slot {
            own,
            closed,
            ready,
            running,
            used: Instant::now() - Duration::from_secs(idle_secs),
        }
    }

    /// A live, signed-in, idle browser.
    fn idle(own: bool, idle_secs: u64) -> Slot {
        slot(own, false, true, false, idle_secs)
    }

    #[test]
    fn a_job_never_closes_another_jobs_live_browser_to_open_its_own() {
        let slots = [idle(false, 3600), idle(false, 60), idle(false, 1)];
        assert_eq!(admit(&slots, 0, 3), Admission::Room);
        let slots = [
            idle(true, 5),
            idle(true, 4),
            slot(false, true, true, false, 1),
        ];
        assert_eq!(admit(&slots, 0, 2), Admission::Evict(0));
        let slots = [idle(true, 5), slot(true, true, false, false, 1)];
        assert_eq!(admit(&slots, 0, 2), Admission::Evict(1));
    }

    #[test]
    fn a_browser_running_an_operation_or_held_by_the_person_is_never_closed_for_room() {
        // The job's own limit is full: the idle one goes, not the one running something (though it is older).
        let slots = [slot(true, false, true, true, 3600), idle(true, 5)];
        assert_eq!(admit(&slots, 0, 2), Admission::Evict(1));
        // Both running: nothing may be closed.
        let slots = [
            slot(true, false, true, true, 3600),
            slot(true, false, true, true, 5),
        ];
        assert_eq!(admit(&slots, 0, 2), Admission::Full("work_session_sites"));
        // One the person is signing in on or holds (not ready) is not the AI's to close.
        let slots = [
            slot(true, false, false, false, 3600),
            slot(true, false, false, false, 5),
        ];
        assert_eq!(admit(&slots, 0, 2), Admission::Full("work_session_sites"));
    }

    #[test]
    fn the_least_recently_used_idle_browser_of_the_job_goes_first() {
        let slots = [
            idle(true, 5),
            idle(true, 500),
            idle(true, 50),
            idle(false, 9000),
        ];
        assert_eq!(admit(&slots, 0, 3), Admission::Evict(1));
    }

    #[test]
    fn openings_in_progress_hold_their_seats() {
        // Nothing is open, but three openings of the job are starting: the fourth has no seat and nothing to close.
        assert_eq!(admit(&[], 3, 3), Admission::Full("work_session_sites"));

        assert_eq!(admit(&[], 2, 3), Admission::Room);
    }

    #[test]
    fn a_reservation_counts_for_others_until_it_is_dropped() {
        let reserved = Reserved::default();
        let key = |work: &str, site: &str| ("alice".to_owned(), work.to_owned(), site.to_owned());
        let (a, b, c) = (key("w1", "s1"), key("w1", "s2"), key("w2", "s1"));
        let first = reserved.reserve(&a);
        let second = reserved.reserve(&b);
        let third = reserved.reserve(&c);
        // An opening does not count its own seat; it counts the others'.
        assert_eq!(reserved.others("alice", "w1", &a), (1, 2));
        assert_eq!(reserved.others("alice", "w2", &c), (0, 2));
        assert_eq!(reserved.others("bob", "w1", &key("w1", "s1")), (0, 0));
        drop(second);
        assert_eq!(reserved.others("alice", "w1", &a), (0, 1));
        drop((first, third));
        assert!(
            reserved.0.lock().unwrap().is_empty(),
            "nothing is kept for a member with no openings"
        );
    }

    #[tokio::test]
    async fn an_opening_waits_only_for_the_same_site_of_the_same_work_session() {
        let gates = reach_sync::Mutex::new(HashMap::new());
        let key = |work: &str, site: &str| ("alice".to_owned(), work.to_owned(), site.to_owned());
        let held = Gate::enter(&gates, key("w1", "s1")).await;
        let wait = Duration::from_millis(150);
        // Another work session, another site of the same one: no wait.
        let other_job = tokio::time::timeout(wait, Gate::enter(&gates, key("w2", "s1"))).await;
        assert!(other_job.is_ok(), "another work session waited");
        let other_site = tokio::time::timeout(wait, Gate::enter(&gates, key("w1", "s2"))).await;
        assert!(
            other_site.is_ok(),
            "another site of the work session waited"
        );
        drop((other_job, other_site));
        // The same site of the same work session waits.
        assert!(
            tokio::time::timeout(wait, Gate::enter(&gates, key("w1", "s1")))
                .await
                .is_err()
        );
        // Once released, it is forgotten: the map does not grow with the work sessions.
        drop(held);
        assert!(
            gates.lock().unwrap().is_empty(),
            "{} gates kept",
            gates.lock().unwrap().len()
        );
    }

    #[test]
    fn handback_does_not_restore_a_prior_control_epoch() {
        let control = Control::new(true);
        let original = control.native_epoch.load(Ordering::Acquire);
        assert!(control.claim_for_person());
        control.returned_to_ai();
        assert_ne!(control.native_epoch.load(Ordering::Acquire), original);
        assert!(control.restored.load(Ordering::Acquire));
    }

    #[test]
    fn an_operation_is_running_for_as_long_as_it_is_held() {
        let control = Arc::new(Control::new(true));
        assert!(!control.running());
        let first = Operation::begin(&control);
        let second = Operation::begin(&control);
        drop(first);
        assert!(control.running(), "one operation is still running");
        drop(second);
        assert!(!control.running());
    }

    #[test]
    fn a_download_that_cannot_be_kept_lives_until_close() {
        use crate::evidence::{
            tests::{download, spooled},
            Durable,
        };
        use reach_artifact::{ReadOptions, ReadOutcome};
        let root = tempfile::tempdir().unwrap();
        let usage = Arc::new(SharedUsage::default());
        let mut live = spooled(&root.path().join("session"), &usage);
        let id = download(&mut live, 7, 10);
        let blocked = root.path().join("blocked");
        std::fs::write(&blocked, b"file").unwrap();
        let place = Place {
            owner: Default::default(),
            member: "alice".into(),
            work: "ws_one".into(),
            site: "site".into(),
            evidence: EvidenceVault::new(usage, Some(Durable::new(blocked, &[7; 32]))),
        };
        let reply = place.preserve(
            &mut live,
            reach_artifact::Reply {
                status: "OK",
                data: Some(json!({"id":id,"kind":"download"})),
            },
        );
        let data = reply.data.unwrap();
        assert_eq!(data["preserved"], "work_session");
        assert_eq!(data["not_preserved"], "DOWNLOAD_FAILED");
        assert_eq!(data["evidence"]["state"], "temporary");
        assert_eq!(data["evidence"]["id"], id);
        assert_eq!(data["evidence"]["in_portal"], true);
        assert!(
            matches!(live.read(&id,&ReadOptions::default()),ReadOutcome::Data{bytes,..} if bytes==[7;10])
        );
        live.close();
        assert!(matches!(
            live.read(&id, &ReadOptions::default()),
            ReadOutcome::Status(_)
        ));
    }

    #[tokio::test]
    async fn all_downloads_of_an_ended_work_are_listed_and_readable() {
        use crate::evidence::{
            tests::{download, spooled},
            VaultEnv,
        };
        use reach_artifact::{ReadOptions, ReadOutcome};
        let root = tempfile::tempdir().unwrap();
        let app = crate::tests::central::portal_fixture(root.path());
        let workers = &app.workers;
        let work = workers.settings.works.open("alice", "conn", "one").unwrap();
        let mut live = spooled(&root.path().join("session"), &workers.artifact_usage());
        for i in 0..32 {
            let id = download(&mut live, i, 10);
            assert_eq!(
                workers
                    .evidence
                    .keep_download(&mut live, "alice", "site", &work.id, &id)
                    .status,
                "OK"
            );
        }
        live.close();
        workers
            .settings
            .works
            .close("alice", "conn", &work.id)
            .unwrap();
        let ArtifactAnswer::Reply(list) = workers.listed(
            "alice",
            "other",
            "site",
            None,
            // The next Work has a store of its own, with nothing in it.
            spooled(&root.path().join("next"), &workers.artifact_usage()).list(),
        ) else {
            panic!()
        };
        let data = list.data.unwrap();
        let left = data["from_ended_work"].as_array().unwrap();
        assert_eq!(left.len(), 32);
        let mut marks = vec![];
        for row in left {
            let id = row["id"].as_str().unwrap().to_owned();
            let read = workers.evidence.serve_work::<VaultEnv>(
                None,
                "alice",
                "site",
                &work.id,
                ArtifactOp::Read {
                    id,
                    options: ReadOptions::default(),
                },
            );
            let Ok(Some(ArtifactAnswer::Read(ReadOutcome::Data { bytes, .. }))) = read else {
                panic!()
            };
            marks.push(bytes[0]);
        }
        marks.sort();
        assert_eq!(marks, (0..32).collect::<Vec<_>>());
    }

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
        control.refused.store(true, Ordering::Release);
        control.returned_to_ai();
        assert!(
            !control.restored.load(Ordering::Acquire),
            "a person who signed in replaces the restored state"
        );
        assert!(!control.refused.load(Ordering::Acquire));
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
    fn a_truncated_save_is_restorable_but_incomplete() {
        let root = tempfile::tempdir().unwrap();
        let store = StateStore::open(root.path().join("state")).unwrap();
        let site = Site {
            site_id: Uuid::new_v4(),
            alias: "fixture".into(),
            origin: "https://site.example".into(),
            kind: reach_gateway::sites::Kind::Generic,
            account: None,
            created: String::new(),
            updated: String::new(),
        };
        let cut = json!({"state":{"cookies":[{"value":"kept"}],"origins":[]},"partial":"limit_exceeded","sessionExpiresAt":now()+30_000});
        let saved = persist_state(
            &store,
            &[7; 32],
            "alice",
            "ws_test",
            &site,
            cut,
            &mut given(),
        )
        .unwrap();
        assert_eq!(
            restore(&store, &[7; 32], "alice", &site, 86_400_000)
                .unwrap()
                .unwrap()["cookies"][0]["value"],
            "kept"
        );
        assert_eq!(saved, Save::WrittenPartial);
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
            persist_state(&store, &key, "alice", "ws_test", &site, first, &mut given()).unwrap(),
            Save::Written
        );
        // Fresh cookies, no origins: the page did not answer. The earlier origins stand and the save says it was partial.
        let second = json!({
            "state":{"cookies":[{"value":"two"}],"origins":[]},
            "partial":"origins_unreadable",
            "sessionExpiresAt":now() + 30_000
        });
        assert_eq!(
            persist_state(
                &store,
                &key,
                "alice",
                "ws_test",
                &site,
                second,
                &mut given()
            )
            .unwrap(),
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
                "ws_test",
                &site,
                json!({"state":null,"reason":reason}),
                &mut given(),
            )
            .unwrap()
        };
        assert_eq!(nothing("state_timeout"), Save::Skipped("state_timeout"));
        assert_eq!(nothing("anything else"), Save::Skipped("no_state"));
        // A browser that shows the site's sign-in page has no sign-in to hand over, and the one that was saved is not replaced.
        assert_eq!(nothing("signed_out"), Save::Skipped("signed_out"));
        let kept = restore(&store, &key, "alice", &site, 86_400_000)
            .unwrap()
            .unwrap();
        assert_eq!(kept["cookies"][0]["value"], "two");
        // More than is kept: what was handed over is saved as it is, and the save is not called complete.
        let cut = json!({
            "state":{"cookies":[{"value":"three"}],"origins":[]},
            "partial":"limit_exceeded",
            "sessionExpiresAt":now() + 30_000
        });
        assert_eq!(
            persist_state(&store, &key, "alice", "ws_test", &site, cut, &mut given()).unwrap(),
            Save::WrittenPartial
        );
        let restored = restore(&store, &key, "alice", &site, 86_400_000)
            .unwrap()
            .unwrap();
        assert_eq!(restored["cookies"][0]["value"], "three");
        assert_eq!(restored["origins"], json!([]));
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

    fn given() -> SignInCookies {
        SignInCookies::default()
    }

    /// PoC APAC, 2027-01-01: one browser renewed the sign-in and saved it; eight seconds later one that had rested since before was
    /// closed for being idle, and its older copy took the place of the renewed one. The product ended it an hour after that.
    #[test]
    fn an_older_sign_in_never_takes_the_place_of_a_newer_one() {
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
        let hour = 3_600_000;
        let begun = now();
        let held = |cookie: &str, signed_in: u64, until: Option<u64>, tenant: &str| {
            let mut state = json!({"cookies":[{"value":cookie}],"signedInAt":signed_in,"origins":[{
                "origin":"https://site.example","localStorage":[{"name":"viewedEntity","value":tenant}]}]});
            if let Some(until) = until {
                state["renewedUntil"] = json!(until);
            }
            json!({"state":state,"sessionExpiresAt":null})
        };
        let save = |work: &str, result| {
            persist_state(&store, &key, "alice", work, &site, result, &mut given()).unwrap()
        };
        let there = |work: &str| {
            let (state, _) =
                restore_checked(&store, &key, "alice", work, &site, 86_400_000).unwrap();
            let state = state.unwrap();
            (
                state["cookies"][0]["value"].as_str().unwrap().to_owned(),
                state["origins"][0]["localStorage"][0]["value"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            )
        };
        let is = |cookie: &str, tenant: &str| (cookie.to_owned(), tenant.to_owned());
        assert_eq!(
            save(
                "ws_a",
                held("first", begun, Some(begun + hour), "Rick Test")
            ),
            Save::Written
        );
        assert_eq!(
            save(
                "ws_b",
                held("renewed", begun, Some(begun + 2 * hour), "Sales")
            ),
            Save::Written
        );
        // The same sign-in as it was before: later in time, older in what it holds. What the Work had chosen is kept all the same.
        assert_eq!(
            save("ws_a", held("first", begun, Some(begun + hour), "Lab")),
            Save::Current
        );
        assert_eq!(there("ws_a"), is("renewed", "Lab"));
        // One whose marks have run out altogether.
        assert_eq!(
            save("ws_a", held("first", begun, None, "Lab")),
            Save::Current
        );
        // The person has signed in again. The browser of the sign-in before goes on using its own, and even renews it.
        assert_eq!(
            save(
                "ws_c",
                held("again", begun + 10, Some(begun + hour), "Sales")
            ),
            Save::Written
        );
        assert_eq!(
            save(
                "ws_b",
                held("renewed", begun, Some(begun + 3 * hour), "Sales")
            ),
            Save::Current
        );
        assert_eq!(there("ws_b"), is("again", "Sales"));
        // A browser that never changed what it was given.
        let mut untouched = held("first", begun + 10, Some(begun + hour), "Rick Test");
        untouched["unchanged"] = json!(true);
        assert_eq!(save("ws_d", untouched.clone()), Save::Current);
        assert_eq!(there("ws_d"), is("again", "Rick Test"));
        // The site refused this sign-in in another browser: that is not undone by one that still holds it.
        let offered = saved_mark(&store, "alice", &site);
        assert!(end_saved(&store, &key, "alice", &site, "rejected_by_site", offered).unwrap());
        assert_eq!(save("ws_d", untouched), Save::Skipped("ended_meanwhile"));
        assert_eq!(
            saved_standing(&store, &key, "alice", &site, 86_400_000).unwrap(),
            Saved::Ended("rejected_by_site")
        );
        // What a browser did renew takes the place of one that ended.
        assert_eq!(
            save(
                "ws_d",
                held("alive", begun + 10, Some(begun + 2 * hour), "Lab")
            ),
            Save::Written
        );
    }

    /// An application that replaces its session cookie now and then and tells no end for it. A browser that rested keeps the
    /// one it was given, which the site no longer takes, and is saved last.
    #[test]
    fn a_browser_that_rested_does_not_undo_what_another_has_renewed() {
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
        let key = [95; 32];
        // The page counts its views in a cookie and in its storage: that is no renewal.
        let held = |sid: &str, views: u32| {
            json!({"state":{"cookies":[
                {"name":"sid","domain":"site.example","path":"/","value":sid,"httpOnly":true,"expires":-1},
                {"name":"views","domain":"site.example","path":"/","value":views.to_string(),"httpOnly":false,"expires":-1}],
                "origins":[{"origin":"https://site.example","localStorage":[{"name":"views","value":views.to_string()}]}]},
                "sessionExpiresAt":null})
        };
        let save = |work: &str, result, given: &mut SignInCookies| {
            persist_state(&store, &key, "alice", work, &site, result, given).unwrap()
        };
        let sid = || {
            let state = restore(&store, &key, "alice", &site, 86_400_000)
                .unwrap()
                .unwrap();
            state["cookies"][0]["value"].as_str().unwrap().to_owned()
        };
        // The person signed in here, so nothing had been given to this browser.
        let mut first = SignInCookies::default();
        assert_eq!(save("ws_a", held("one", 1), &mut first), Save::Written);
        let mut second = SignInCookies::of(&held("one", 1)["state"]);
        let mut third = second.clone();
        assert_eq!(save("ws_b", held("two", 2), &mut second), Save::Written);
        assert_eq!(save("ws_a", held("one", 9), &mut first), Save::Current);
        assert_eq!(save("ws_c", held("one", 5), &mut third), Save::Current);
        assert_eq!(sid(), "two");
        // A mark that the network in front of the site gives to every browser anew is no renewal of the sign-in.
        let marked = |sid: &str, mark: &str| {
            let mut result = held(sid, 1);
            result["state"]["cookies"][1] = json!({"name":"mark","domain":"site.example","path":"/","value":mark,
                "httpOnly":true,"expires":-1});
            result
        };
        let mut fourth = SignInCookies::of(&marked("two", "a")["state"]);
        let mut fifth = fourth.clone();
        assert_eq!(save("ws_b", marked("two", "a"), &mut second), Save::Written);
        assert_eq!(save("ws_d", marked("new", "b"), &mut fourth), Save::Written);
        assert_eq!(save("ws_e", marked("two", "c"), &mut fifth), Save::Current);
        assert_eq!(sid(), "new");
        assert_eq!(
            save("ws_b", held("two", 7), &mut SignInCookies::default()),
            Save::Written
        );
        second = SignInCookies::of(&held("two", 7)["state"]);
        // One that goes on with what is saved, and one whose own cookie was replaced, are saved as ever.
        assert_eq!(save("ws_b", held("two", 7), &mut second), Save::Written);
        assert_eq!(save("ws_b", held("three", 8), &mut second), Save::Written);
        assert_eq!(sid(), "three");
    }

    /// PoC APAC, 2026-12-25: a work session that had chosen one tenant was closed for being idle, two others saved after it,
    /// and it came back in their tenant.
    #[test]
    fn a_work_session_that_comes_back_opens_with_its_own_choices_on_the_newest_sign_in() {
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
        let save = |work: &str, cookie: &str, tenant: &str| {
            let state = json!({
                "state":{"cookies":[{"value":cookie}],"origins":[{"origin":"https://site.example",
                    "localStorage":[{"name":"viewedEntity","value":tenant}]}]},
                "sessionExpiresAt":now() + 30_000
            });
            persist_state(&store, &key, "alice", work, &site, state, &mut given()).unwrap()
        };
        assert_eq!(save("ws_a", "first", "Rick Test"), Save::Written);
        assert_eq!(save("ws_b", "renewed", "Sales"), Save::Written);
        for (work, tenant) in [("ws_a", "Rick Test"), ("ws_b", "Sales"), ("ws_c", "Sales")] {
            let (state, _) =
                restore_checked(&store, &key, "alice", work, &site, 86_400_000).unwrap();
            let state = state.unwrap();
            assert_eq!(state["cookies"][0]["value"], "renewed", "{work}");
            assert_eq!(
                state["origins"][0]["localStorage"],
                json!([{"name":"viewedEntity","value":tenant}]),
                "{work}"
            );
        }
        // A sign-in that ended takes the choices with it.
        let end = |offered| end_saved(&store, &key, "alice", &site, "rejected_by_site", offered);
        let offered = saved_mark(&store, "alice", &site);
        // Another Work saves a newer one while the site refuses the older: that one stays.
        assert_eq!(save("ws_c", "newer", "Sales"), Save::Written);
        assert!(!end(offered).unwrap());
        let (state, _) = restore_checked(&store, &key, "alice", "ws_a", &site, 86_400_000).unwrap();
        assert_eq!(state.unwrap()["cookies"][0]["value"], "newer");
        assert!(end(saved_mark(&store, "alice", &site)).unwrap());
        assert_eq!(save("ws_b", "again", "Sales"), Save::Written);
        let (state, _) = restore_checked(&store, &key, "alice", "ws_a", &site, 86_400_000).unwrap();
        assert_eq!(
            state.unwrap()["origins"][0]["localStorage"][0]["value"],
            "Sales"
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
                open: 3,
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
            "product_unavailable",
            "site_unavailable",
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
        let (state, why) = restore_checked(&store, &key, "alice", "ws_test", &site, 0).unwrap();
        assert!(state.is_none());
        assert_eq!(why, Some("too_old"));
        // What it held is gone, but not that it ended and why: a second look, and whoever asks for the site's status,
        // is told the same word instead of a site nobody ever signed in to.
        let (state, why) = restore_checked(&store, &key, "alice", "ws_test", &site, 0).unwrap();
        assert!(state.is_none());
        assert_eq!(why, Some("too_old"));
        assert_eq!(
            saved_standing(&store, &key, "alice", &site, 60_000).unwrap(),
            Saved::Ended("too_old")
        );
        let aad =
            legacy::saved_sign_in_aad("alice", &site.site_id.to_string(), &site.origin).unwrap();
        let tx = store.begin().unwrap();
        let left = tx
            .get("session-state", &state_path("alice", &site))
            .unwrap()
            .unwrap();
        let left = legacy::open_envelope(&key, &aad, left).unwrap();
        assert_eq!(left["state"], json!({}), "no cookie or storage is kept");
        assert!(!left.to_string().contains("synthetic-test-marker"));
        drop(tx);
        // Reading it again changes nothing in the store, and the next sign-in saves over it as over nothing.
        let before = store
            .begin()
            .unwrap()
            .get("session-state", &state_path("alice", &site))
            .unwrap()
            .unwrap()
            .to_vec();
        restore_checked(&store, &key, "alice", "ws_test", &site, 60_000).unwrap();
        let after = store
            .begin()
            .unwrap()
            .get("session-state", &state_path("alice", &site))
            .unwrap()
            .unwrap()
            .to_vec();
        assert_eq!(before, after);
        let snapshot = json!({
            "state":{"cookies":[live_cookie()],"origins":[]},
            "sessionExpiresAt":now() + 30_000
        });
        assert!(persist(&store, &key, "alice", &site, snapshot).unwrap());
        assert_eq!(
            saved_standing(&store, &key, "alice", &site, 60_000).unwrap(),
            Saved::Usable
        );
    }

    #[test]
    fn what_is_left_of_an_ended_sign_in_reads_the_same_before_and_after_this_version() {
        let now_ms = now();
        // A record saved by any earlier version has no `ended`: it is judged by its dates and cookies as before.
        let earlier =
            json!({"savedAt": now_ms, "state": {"cookies": [live_cookie()], "origins": []}});
        assert!(judge_reason(&earlier, now_ms, 60_000).is_ok());
        let aged = json!({"savedAt": 0, "state": {"cookies": [live_cookie()], "origins": []}});
        assert_eq!(judge_reason(&aged, now_ms, 60_000), Err("too_old"));
        // What this version leaves of an ended sign-in says its word, whatever the dates are.
        for word in [
            "upstream_expired",
            "too_old",
            "native_expired",
            "empty",
            "rejected_by_site",
        ] {
            let left = json!({"savedAt": now_ms, "state": {}, "ended": word});
            assert_eq!(judge_reason(&left, now_ms, 60_000), Err(word));
            assert_eq!(judge_reason(&left, u64::MAX, 0), Err(word));
            // An earlier version does not know the word and reads the same record as a sign-in with nothing in it:
            // unusable there too, never a sign-in to restore.
            let mut unknown_to_earlier = left.clone();
            unknown_to_earlier.as_object_mut().unwrap().remove("ended");
            assert_eq!(
                judge_reason(&unknown_to_earlier, now_ms, 60_000),
                Err("empty")
            );
        }
        // A word this version does not know, or something that is not a word, is unreadable and never usable.
        for odd in [json!("later_reason"), json!(7), Value::Null, json!({})] {
            let left = json!({"savedAt": now_ms, "state": {}, "ended": odd});
            assert_eq!(judge_reason(&left, now_ms, 60_000), Err("unreadable"));
        }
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

    #[tokio::test]
    async fn live_browser_rights_end_before_work_cleanup() {
        use reach_gateway::viewer::LiveSource;
        let root = tempfile::tempdir().unwrap();
        let app = crate::tests::central::portal_fixture(root.path());
        let workers = &app.workers;
        let works = &workers.settings.works;
        let work = works.open("alice", "conn", "viewer").unwrap();
        let source = live_view::Source {
            workers: workers.me.clone(),
            member: "alice".into(),
            work: work.id.clone(),
            scope: Some((&work).into()),
            site: fixture_site(),
            worker: std::sync::Weak::new(),
            control: Arc::new(Control::new(true)),
        };
        assert!(source.watchable() && source.holdable());
        let running = Operation::begin(&source.control);
        source.take().unwrap();
        assert!(!Operation::begin(&source.control).admitted());
        source.withdraw().await;
        assert_eq!(source.facts().holder, reach_gateway::viewer::Holder::Ai);
        assert!(Operation::begin(&source.control).admitted());
        drop(running);
        works.close("alice", "conn", &work.id).unwrap();
        assert_eq!((source.watchable(), source.holdable()), (false, false));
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
    fn an_expired_saved_sign_in_keeps_only_why_it_ended_and_a_current_one_stays() {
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
        // Only the word that says why it ended is left of it.
        assert_eq!(
            saved_standing(&store, &key, "alice", &site, 60_000).unwrap(),
            Saved::Ended("too_old")
        );
        assert!(restore(&store, &key, "alice", &site, 60_000)
            .unwrap()
            .is_none());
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
