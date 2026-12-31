mod guide;
mod live;
mod socket;

pub use guide::{Guide, OpenView, Shown, WorkGuide};
pub use live::{Facts, Holder, LiveSource, Moved, Of};
pub use socket::{Frame, SocketDriver, ViewerStream};

use axum::{
    body::{to_bytes, Body, Bytes},
    extract::{OriginalUri, State},
    http::{header, request::Parts, HeaderMap, HeaderValue, Method, Request, StatusCode},
    response::Response,
    Router,
};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use futures_util::{future::BoxFuture, stream};
use reach_sync::Mutex;
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::sync::watch;
use uuid::Uuid;

const BASE_CSP: &str = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'";
const PAGE_CSP: &str = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; connect-src 'self'; img-src 'self' blob:; script-src 'self'; style-src 'self'; form-action 'none'";
const BODY_LIMIT: usize = 12 * 1024;
/// How often somebody who looks at a live session is asked for again while the picture stands still.
const LIVE_CHECK: Duration = Duration::from_secs(1);
/// How long a page that showed a session can still ask why it ended.
const ENDED_IS_TOLD: Duration = Duration::from_secs(600);

pub trait AuthorizeOwner: Send + Sync {
    fn authorize_owner<'a>(&'a self, request: &'a Parts) -> BoxFuture<'a, Option<String>>;

    fn authorize_with_cookie<'a>(
        &'a self,
        request: &'a Parts,
    ) -> BoxFuture<'a, Option<(String, Option<HeaderValue>)>> {
        Box::pin(async {
            self.authorize_owner(request)
                .await
                .map(|owner| (owner, None))
        })
    }
}

#[derive(Clone, Default)]
struct CookieRenewal(Arc<Mutex<bool>>);

pub(crate) type Attempt = (Uuid, Uuid);

fn page_id(headers: &HeaderMap) -> Option<Uuid> {
    headers.get("x-reach-page")?.to_str().ok()?.parse().ok()
}

pub(crate) fn attempt(headers: &HeaderMap) -> Option<Attempt> {
    let id = |name: &str| {
        let mut values = headers.get_all(name).iter();
        let value = values.next()?.to_str().ok()?.parse::<Uuid>().ok()?;
        values.next().is_none().then_some(value)
    };
    Some((id("x-reach-page")?, id("x-viewer-attempt")?))
}

/// The inputs of one viewer that came in. A browser whose connection breaks before the answer sends the same request once more by
/// itself, and the desktop or page may have taken the first: the page gives each input an identifier, and one that comes again is
/// not carried out again.
#[derive(Default)]
pub(crate) struct Inputs(Mutex<std::collections::VecDeque<Uuid>>);

impl Inputs {
    pub(crate) fn again(&self, headers: &HeaderMap) -> bool {
        let id = headers
            .get("x-reach-input")
            .and_then(|value| value.to_str().ok()?.parse().ok());
        let Some(id) = id else { return false };
        let mut seen = self.0.lock().unwrap();
        if seen.contains(&id) {
            return true;
        }
        if seen.len() == 256 {
            seen.pop_front();
        }
        seen.push_back(id);
        false
    }
}

pub(crate) fn remember(history: &mut std::collections::VecDeque<Attempt>, attempt: Attempt) {
    if !history.contains(&attempt) {
        if history.len() == 32 {
            history.pop_front();
        }
        history.push_back(attempt);
    }
}

pub enum DriverCall {
    Readiness,
    Tabs,
    Paint(Value),
    SwitchTab(Value),
    Viewport(Value),
    Input(Value, Option<String>),
    GiveBack,
    Cancel,
    End,
}

pub trait ViewerDriver: Send + Sync {
    fn lifetime(&self) -> watch::Receiver<bool>;
    fn load_issue(&self) -> Value;
    fn call(&self, call: DriverCall) -> BoxFuture<'_, Value>;
    fn open_stream(&self) -> BoxFuture<'_, Result<ViewerStream, u16>>;
    fn stop_stream<'a>(&'a self, frames: &'a watch::Receiver<Option<Frame>>) -> BoxFuture<'a, ()>;
    fn wrote<'a>(
        &'a self,
        frames: &'a watch::Receiver<Option<Frame>>,
        count: u32,
    ) -> BoxFuture<'a, ()>;
}

impl ViewerDriver for SocketDriver {
    fn lifetime(&self) -> watch::Receiver<bool> {
        self.lifetime()
    }

    fn load_issue(&self) -> Value {
        self.load_issue()
    }

    fn call(&self, call: DriverCall) -> BoxFuture<'_, Value> {
        Box::pin(async move {
            match call {
                DriverCall::Readiness => json!(self.readiness(json!({})).await),
                DriverCall::Tabs => self.tabs().await,
                DriverCall::Paint(body) => json!(self.paint(body).await),
                DriverCall::SwitchTab(body) => json!(self.switch_tab(body).await),
                DriverCall::Viewport(body) => json!(self.viewport(body).await),
                DriverCall::Input(body, stream) => self.input(body, stream.as_deref()).await,
                DriverCall::GiveBack => json!(self.give_back().await),
                DriverCall::Cancel => json!(self.cancel().await),
                DriverCall::End => json!(self.end().await),
            }
        })
    }

    fn open_stream(&self) -> BoxFuture<'_, Result<ViewerStream, u16>> {
        Box::pin(self.open_stream())
    }
    fn stop_stream<'a>(&'a self, frames: &'a watch::Receiver<Option<Frame>>) -> BoxFuture<'a, ()> {
        Box::pin(self.stop_current(frames))
    }

    fn wrote<'a>(
        &'a self,
        frames: &'a watch::Receiver<Option<Frame>>,
        count: u32,
    ) -> BoxFuture<'a, ()> {
        Box::pin(self.wrote_current(frames, count))
    }
}

pub type Diagnostics = Arc<dyn Fn(&'static str, &[(&'static str, u64)]) + Send + Sync>;

pub struct LeaseOptions {
    pub owner: String,
    pub secondary: bool,
    pub generic: bool,
    pub site_origin: Option<String>,
}

struct Entry {
    options: LeaseOptions,
    driver: Arc<dyn ViewerDriver>,
    /// The session outlives the person's control of it: the same viewer shows it before, during and after.
    live: Option<Arc<live::LiveView>>,
    created: Instant,
    reported_ready: Mutex<Option<bool>>,
    inputs: Inputs,
}

#[derive(Default)]
struct Leases {
    closed: bool,
    entries: HashMap<Uuid, Arc<Entry>>,
    misses: u8,
}

#[derive(Clone)]
pub struct Viewer {
    origin: String,
    authorize: Arc<dyn AuthorizeOwner>,
    leases: Arc<Mutex<Leases>>,
    assets: Arc<Value>,
    owner_channel: Option<crate::owner::OwnerChannel>,
    diagnostics: Option<Diagnostics>,
    pub guide: Guide,
}

/// A name for this run of Reach, by which an open page tells a restart from a session that ended.
pub(crate) static RUN: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| Uuid::new_v4().to_string());

static ASSETS: std::sync::LazyLock<Value> = std::sync::LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../../contract/viewer_assets.json"))
        .expect("generated viewer assets")
});

fn with_host(template: &str, origin: &str) -> String {
    let host = origin.strip_prefix("https://").unwrap_or(origin);
    template.replace("REACH_HOST", &crate::member::console::escape(host))
}

pub(crate) fn warning(origin: &str) -> String {
    format!(
        r#"<p lang="ko">{}</p>"#,
        with_host(ASSETS["addressWarning"].as_str().unwrap(), origin)
    )
}

pub(crate) fn site_reason(code: &str) -> &'static str {
    ASSETS["siteReasons"][code]
        .as_str()
        .unwrap_or("The site is unavailable.")
}

/// The files of the desktop's page, which is the browser's page with another source of pictures.
pub(crate) fn desktop_asset(name: &'static str) -> &'static str {
    ASSETS[name].as_str().unwrap()
}

pub(crate) fn brand() -> &'static str {
    ASSETS["brand"].as_str().unwrap()
}

impl Viewer {
    pub fn new(
        origin: String,
        authorize: Arc<dyn AuthorizeOwner>,
        continuation: Option<&str>,
        diagnostics: Option<Diagnostics>,
    ) -> Result<Self, &'static str> {
        let parsed = url::Url::parse(&origin).map_err(|_| "Trusted human origin required")?;
        if parsed.scheme() != "https" || parsed.origin().ascii_serialization() != origin {
            return Err("Trusted human origin required");
        }
        if continuation.is_some_and(|path| {
            !path.starts_with('/')
                || path.starts_with("//")
                || !(2..=65).contains(&path.len())
                || !path[1..]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/?=&._-".contains(&b))
        }) {
            return Err("Invalid continuation path");
        }
        let mut assets = ASSETS.clone();
        for name in ["script", "genericScript"] {
            assets[name] = json!(assets[name].as_str().unwrap().replacen(
                "\"/REACH_VIEW_CONTINUATION\"",
                &json!(continuation).to_string(),
                1
            ));
        }
        Ok(Self {
            origin,
            authorize,
            leases: Arc::default(),
            assets: Arc::new(assets),
            owner_channel: None,
            diagnostics,
            guide: Guide::default(),
        })
    }

    pub fn for_owner_channel(
        channel: crate::owner::OwnerChannel,
        continuation: Option<&str>,
        diagnostics: Option<Diagnostics>,
    ) -> Result<Self, &'static str> {
        let mut viewer = Self::new(
            channel.origin().to_owned(),
            Arc::new(channel.clone()),
            continuation,
            diagnostics,
        )?;
        viewer.owner_channel = Some(channel);
        Ok(viewer)
    }

    pub fn router(&self) -> Router {
        // Dispatch in one place to preserve Express middleware ordering across methods.
        let router = Router::new().fallback(route).with_state(self.clone());
        match &self.owner_channel {
            Some(channel) => router.merge(channel.router()),
            None => router,
        }
    }

    pub fn attach(
        &self,
        options: LeaseOptions,
        driver: Arc<dyn ViewerDriver>,
    ) -> Result<Lease, &'static str> {
        self.lease(options, driver, None)
    }

    /// A viewer for as long as the session lives. The driver of a person who has control is put in with [`Lease::hold`].
    pub fn attach_live(
        &self,
        options: LeaseOptions,
        source: Arc<dyn LiveSource>,
    ) -> Result<Lease, &'static str> {
        let live = live::LiveView::new(source);
        self.lease(options, live.clone(), Some(live))
    }

    fn lease(
        &self,
        options: LeaseOptions,
        driver: Arc<dyn ViewerDriver>,
        live: Option<Arc<live::LiveView>>,
    ) -> Result<Lease, &'static str> {
        let mut lifetime = driver.lifetime();
        let valid_origin = options.site_origin.as_ref().is_none_or(|origin| {
            origin.strip_prefix("https://").is_some_and(|host| {
                (1..=255).contains(&host.len())
                    && host
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".:[]-".contains(&b))
            })
        });
        let mut leases = self.leases.lock().unwrap();
        if leases.closed
            || options.owner.is_empty()
            || !valid_origin
            || !*lifetime.borrow_and_update()
        {
            return Err("Trusted human lease required");
        }
        let id = Uuid::new_v4();
        let entry = Arc::new(Entry {
            options,
            driver,
            live,
            created: Instant::now(),
            reported_ready: Mutex::new(None),
            inputs: Inputs::default(),
        });
        leases.entries.insert(id, entry.clone());
        let entries = Arc::downgrade(&self.leases);
        // A page that is open when its session ends is told why; nothing else of the session is left by then.
        let told = entry.live.is_some();
        tokio::spawn(async move {
            while *lifetime.borrow_and_update() && lifetime.changed().await.is_ok() {}
            if told {
                tokio::time::sleep(ENDED_IS_TOLD).await;
            }
            if let Some(entries) = entries.upgrade() {
                entries.lock().unwrap().entries.remove(&id);
            }
        });
        Ok(Lease {
            id,
            viewer: self.clone(),
            entry,
        })
    }

    pub async fn close(&self) {
        if let Some(channel) = &self.owner_channel {
            channel.close();
        }
        let entries = {
            let mut leases = self.leases.lock().unwrap();
            leases.closed = true;
            std::mem::take(&mut leases.entries)
        };
        futures_util::future::join_all(
            entries
                .values()
                .map(|entry| entry.driver.call(DriverCall::End)),
        )
        .await;
    }

    fn note(&self, reason: &'static str, fields: &[(&'static str, u64)]) {
        if let Some(note) = &self.diagnostics {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| note(reason, fields)));
        }
    }

    /// The entry the person who asks owns, ended or not. Nothing is renewed by it.
    async fn owned(&self, id: Uuid, request: &Parts) -> Option<Arc<Entry>> {
        let entry = self.leases.lock().unwrap().entries.get(&id)?.clone();
        (self.authorize.authorize_owner(request).await? == entry.options.owner).then_some(entry)
    }

    async fn admitted(&self, id: Uuid, request: &Parts, initial: bool) -> Option<Arc<Entry>> {
        let entry = self.leases.lock().unwrap().entries.get(&id)?.clone();
        if !*entry.driver.lifetime().borrow() {
            return None;
        }
        let owner = self.authorize.authorize_owner(request).await?;
        if owner != entry.options.owner || entry.live.as_ref().is_some_and(|live| !live.admits()) {
            return None;
        }
        let leases = self.leases.lock().unwrap();
        if leases
            .entries
            .get(&id)
            .is_some_and(|current| Arc::ptr_eq(current, &entry))
            && *entry.driver.lifetime().borrow()
        {
            if initial {
                if let Some(renewal) = request.extensions.get::<CookieRenewal>() {
                    *renewal.0.lock().unwrap() = true;
                }
            }
            Some(entry)
        } else {
            None
        }
    }
}

#[derive(Clone)]
pub struct Lease {
    pub id: Uuid,
    viewer: Viewer,
    entry: Arc<Entry>,
}

impl Lease {
    pub fn lifetime(&self) -> watch::Receiver<bool> {
        self.entry.driver.lifetime()
    }

    /// The person has control now, by this driver.
    pub fn hold(&self, driver: Arc<dyn ViewerDriver>) {
        if let Some(live) = &self.entry.live {
            live.hold(driver);
        }
    }

    /// The session is over, and why. A page that shows it says so.
    pub async fn finish(&self, reason: &'static str) {
        if let Some(live) = &self.entry.live {
            for driver in live.finish(reason) {
                driver.call(DriverCall::End).await;
            }
        }
    }

    pub async fn revoke(&self) -> bool {
        self.viewer.leases.lock().unwrap().entries.remove(&self.id);
        self.entry.driver.call(DriverCall::End).await == true
    }

    pub async fn close(&self) -> bool {
        self.revoke().await
    }
}

async fn route(State(viewer): State<Viewer>, mut request: Request<Body>) -> Response {
    let renewal = CookieRenewal::default();
    request.extensions_mut().insert(renewal.clone());
    let head = request.method() == Method::HEAD;
    let not_modified = (head || request.method() == Method::GET)
        .then(|| request.headers().get(header::IF_NONE_MATCH).cloned())
        .flatten();
    let force_fresh = request
        .headers()
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|value| value.split(',').any(|part| part.trim() == "no-cache"));
    let (parts, body) = request.into_parts();
    let mut response = dispatch(viewer.clone(), Request::from_parts(parts.clone(), body)).await;
    if response.status().is_success() && *renewal.0.lock().unwrap() {
        if let Some((_, Some(cookie))) = viewer.authorize.authorize_with_cookie(&parts).await {
            response.headers_mut().append(header::SET_COOKIE, cookie);
        }
    }
    if !force_fresh
        && response.status().is_success()
        && etag_matches(not_modified.as_ref(), response.headers().get(header::ETAG))
    {
        *response.status_mut() = StatusCode::NOT_MODIFIED;
        response.headers_mut().remove(header::CONTENT_TYPE);
        response.headers_mut().remove(header::CONTENT_LENGTH);
        *response.body_mut() = empty_unsized();
    }
    let headers = response.headers_mut();
    for (name, value) in [
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    headers
        .entry("content-security-policy")
        .or_insert(HeaderValue::from_static(BASE_CSP));
    if head {
        *response.body_mut() = empty_unsized();
    }
    response
}

/// The policy of a page that needs nothing but its own icon and the one style written in it, named by its digest.
fn page_with_own_style(page: &str) -> Option<HeaderValue> {
    let style = page.split_once("<style>")?.1.split_once("</style>")?.0;
    let digest = base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(style));
    HeaderValue::from_str(&format!(
        "{BASE_CSP}; img-src 'self'; style-src 'sha256-{digest}'"
    ))
    .ok()
}

async fn dispatch(viewer: Viewer, request: Request<Body>) -> Response {
    let (parts, body) = request.into_parts();
    let path = parts.uri.path();
    let Some((raw_id, action)) = path
        .strip_prefix('/')
        .map(|path| path.split_once('/').unwrap_or((path, "")))
    else {
        return status(404);
    };
    let action = action
        .strip_suffix('/')
        .unwrap_or(action)
        .to_ascii_lowercase();
    let id = parse_id(raw_id);
    let origin = parts.headers.get("origin");
    let duplicate_origin = parts.headers.get_all("origin").iter().nth(1).is_some();
    let fetch_site = parts.headers.get("sec-fetch-site");
    let cross_site = parts
        .headers
        .get_all("sec-fetch-site")
        .iter()
        .nth(1)
        .is_some()
        || fetch_site.is_some_and(|v| !v.is_empty() && v != "same-origin");
    let wrong_origin = duplicate_origin
        || origin.is_some_and(|v| !v.is_empty() && v.as_bytes() != viewer.origin.as_bytes());
    let post = parts.method == Method::POST;
    if post
        && !raw_id.is_empty()
        && (duplicate_origin || origin.is_none_or(|v| v.as_bytes() != viewer.origin.as_bytes()))
    {
        return status(403);
    }
    if !post {
        if parts.method != Method::GET && parts.method != Method::HEAD {
            return status(404);
        }
        if !matches!(
            action.as_str(),
            "" | "view.js"
                | "view.css"
                | "favicon.svg"
                | "ready"
                | "tabs"
                | "stream"
                | "state"
                | "views"
        ) {
            return status(404);
        }
        if (matches!(
            action.as_str(),
            "ready" | "tabs" | "stream" | "state" | "views"
        ) && cross_site)
            || (action == "stream" && wrong_origin)
        {
            return status(403);
        }
    }
    if !post && matches!(action.as_str(), "state" | "views") {
        let entry = match id {
            Some(id) => viewer.owned(id, &parts).await,
            None => None,
        };
        let Some(live) = entry.as_ref().and_then(|entry| entry.live.as_ref()) else {
            // A page that knew another run of Reach learns that this is a new one, and nothing else.
            let mut response = status(404);
            response
                .headers_mut()
                .insert("x-reach-run", HeaderValue::from_str(&RUN).unwrap());
            return response;
        };
        let entry = entry.as_ref().unwrap();
        let member = &entry.options.owner;
        if action == "views" {
            let views = viewer.guide.views(member).await;
            // The sign-in can have ended while they were gathered.
            let still = match id {
                Some(id) => viewer.owned(id, &parts).await.is_some(),
                None => false,
            };
            return if still {
                json_response(views)
            } else {
                status(404)
            };
        }
        let mut state = live.state().await;
        state["run"] = json!(*RUN);
        if state["ended"].is_string() {
            if let Some(saved) = live.saved() {
                state["saved"] = json!(saved);
            }
        }
        if let Some(of) = live.of() {
            viewer
                .guide
                .name(&mut state, member, &of.work, Some((&of.app, &of.name)));
        }
        return json_response(state);
    }
    // To look on is not to use Reach: only opening the page and acting in it keep the person's own session alive.
    let acts = post && action != "viewport"
        || action.is_empty()
        || id.is_none_or(|id| {
            let leases = viewer.leases.lock().unwrap();
            let live = leases.entries.get(&id).and_then(|entry| entry.live.clone());
            drop(leases);
            live.is_none_or(|live| !live.watching())
        });
    let entry = match id {
        Some(id) => viewer.admitted(id, &parts, acts).await,
        None => None,
    };
    let Some(entry) = entry else {
        if !post && action.is_empty() && uuid_shape(raw_id) {
            let mut leases = viewer.leases.lock().unwrap();
            if leases.misses < 32 {
                leases.misses += 1;
                let reason = if id.is_some_and(|id| leases.entries.contains_key(&id)) {
                    "lease_not_admitted"
                } else {
                    "lease_unknown"
                };
                drop(leases);
                viewer.note(reason, &[]);
            }
        }
        if !post && action.is_empty() {
            let page = with_host(&asset(&viewer, "expiredHtml"), &viewer.origin);
            let policy = page_with_own_style(&page);
            let mut response = reply(404, "text/html; charset=utf-8", page);
            if let Some(policy) = policy {
                response
                    .headers_mut()
                    .insert("content-security-policy", policy);
            }
            return response;
        }
        return status(404);
    };
    let driver = &entry.driver;
    if post {
        // The driver at admission owns the request, even if the body takes a long time.
        let admitted = entry.live.as_ref().and_then(|live| live.person());
        let Ok(body) = parse_body(&parts.headers, body).await else {
            return status(400);
        };
        let driver = if let Some(live) = &entry.live {
            let current = live.person();
            let same_driver = match (&admitted, &current) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            };
            if !same_driver || live.ended().is_some() || !live.admits() {
                return status(409);
            }
            match action.as_str() {
                "take" => {
                    let Some(id) = attempt(&parts.headers) else {
                        return status(400);
                    };
                    return match live.take(id).await {
                        Ok(()) => status(202),
                        Err(reason) => {
                            let mut response = json_response(json!({"refused":reason}));
                            *response.status_mut() = StatusCode::CONFLICT;
                            response
                        }
                    };
                }
                "leave" => {
                    if parts.headers.contains_key("x-viewer-withdraw") {
                        if parts
                            .headers
                            .get_all("x-viewer-withdraw")
                            .iter()
                            .map(|v| v.as_bytes())
                            .ne([b"1".as_slice()])
                        {
                            return status(400);
                        }
                        let Some(id) = attempt(&parts.headers) else {
                            return status(400);
                        };
                        return json_response(live.withdraw(id).await);
                    }
                    live.left();
                    return status(204);
                }
                // The size of the page follows the window that shows it, also while the AI has control.
                "viewport" if live.watching() => {
                    return status(socket::status(
                        &live.fit(page_id(&parts.headers), body).await,
                    ));
                }
                _ => {}
            }
            let Some(person) = admitted.as_ref().filter(|_| !live.watching()) else {
                return status(409);
            };
            // A window that no longer shows the session has no say in the size of what another one shows.
            if action == "viewport" && !live.shows(page_id(&parts.headers)) {
                return status(409);
            }
            person
        } else {
            driver
        };
        // What became of the first is not known here, as with a gateway that got no answer.
        if action == "input" && entry.inputs.again(&parts.headers) {
            return status(504);
        }
        let call = match action.as_str() {
            "painted" => DriverCall::Paint(body),
            "switch" => DriverCall::SwitchTab(body),
            "viewport" => DriverCall::Viewport(body),
            "input" => DriverCall::Input(
                body,
                parts
                    .headers
                    .get("x-isoc-viewer-stream")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned),
            ),
            "return" => DriverCall::GiveBack,
            "cancel" => DriverCall::Cancel,
            _ => return status(404),
        };
        let answer = driver.call(call).await;
        return if action != "input" {
            status(socket::status(&answer))
        } else if let Some(cursor) = answer.get("cursor") {
            json_response(json!({"cursor":cursor}))
        } else {
            status(socket::status(&answer["status"]))
        };
    }
    match action.as_str() {
        "" if !path.ends_with('/') => {
            let original = parts
                .extensions
                .get::<OriginalUri>()
                .map_or(&parts.uri, |original| &original.0);
            let base = original.path().strip_suffix(path).unwrap_or_default();
            let target = format!("{base}/{raw_id}/");
            let body = format!("Permanent Redirect. Redirecting to {target}");
            Response::builder()
                .status(308)
                .header(header::LOCATION, target)
                .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .header(header::CONTENT_LENGTH, body.len())
                .header(header::VARY, "Accept")
                .body(Body::from(body))
                .unwrap_or_else(|_| status(400))
        }
        "" => {
            let name = if entry.live.is_some() {
                "liveHtml"
            } else if entry.options.generic {
                "genericHtml"
            } else {
                "html"
            };
            let mut response = reply(200, "text/html; charset=utf-8", asset(&viewer, name));
            response.headers_mut().insert(
                "content-security-policy",
                HeaderValue::from_static(PAGE_CSP),
            );
            response
        }
        "view.js" => {
            let name = if entry.live.is_some() {
                "liveScript"
            } else if entry.options.secondary {
                "secondaryScript"
            } else if entry.options.generic {
                "genericScript"
            } else {
                "script"
            };
            reply(200, "text/javascript; charset=utf-8", asset(&viewer, name))
        }
        "favicon.svg" => reply(
            200,
            "image/svg+xml; charset=utf-8",
            include_str!("../../../../portal-ui/assets/brand/reach-favicon.svg"),
        ),
        "view.css" => reply(200, "text/css; charset=utf-8", asset(&viewer, "css")),
        "ready" => {
            let ready = driver.call(DriverCall::Readiness).await == true;
            if !*driver.lifetime().borrow() {
                return status(404);
            }
            let previous = entry.reported_ready.lock().unwrap().replace(ready);
            if previous != Some(ready) {
                viewer.note(
                    if ready { "ready_true" } else { "ready_false" },
                    &[("ms", elapsed(entry.created))],
                );
            }
            let mut response = status(if ready { 204 } else { 425 });
            if !ready {
                let issue = driver.load_issue();
                if issue == true {
                    response.headers_mut().insert(
                        "x-isoc-login-load",
                        HeaderValue::from_static("upstream-error"),
                    );
                } else if let Some(retry) = issue
                    .as_str()
                    .and_then(|s| s.strip_prefix("retry:"))
                    .filter(|s| s.len() == 1 && matches!(s.as_bytes()[0], b'1'..=b'9'))
                {
                    response.headers_mut().insert(
                        "x-isoc-login-load",
                        HeaderValue::from_static("upstream-retrying"),
                    );
                    response
                        .headers_mut()
                        .insert("x-isoc-login-retry", HeaderValue::from_str(retry).unwrap());
                }
            }
            response
        }
        "tabs" => {
            let tabs = driver.call(DriverCall::Tabs).await;
            if tabs.is_null() {
                status(404)
            } else {
                json_response(tabs)
            }
        }
        "stream" => stream_response(viewer, id.unwrap(), entry, parts).await,
        _ => status(404),
    }
}

fn uuid_shape(raw: &str) -> bool {
    raw.len() == 36
        && raw.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

fn parse_id(raw: &str) -> Option<Uuid> {
    (uuid_shape(raw) && !raw.bytes().any(|b| b.is_ascii_uppercase()))
        .then(|| Uuid::parse_str(raw).unwrap())
}

async fn parse_body(headers: &HeaderMap, body: Body) -> Result<Value, ()> {
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("application/json"))
        });
    if !is_json {
        return Ok(Value::Null);
    }
    if headers
        .get(header::CONTENT_ENCODING)
        .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err(());
    }
    let bytes = to_bytes(body, BODY_LIMIT).await.map_err(|_| ())?;
    if bytes.is_empty() {
        return Ok(json!({}));
    }
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| ())?;
    if value.is_object() || value.is_array() {
        Ok(value)
    } else {
        Err(())
    }
}

fn asset(viewer: &Viewer, name: &str) -> String {
    viewer.assets[name].as_str().unwrap().to_owned()
}

fn elapsed(began: Instant) -> u64 {
    began.elapsed().as_millis().try_into().unwrap_or(u64::MAX)
}

pub(crate) fn status(code: u16) -> Response {
    let code = StatusCode::from_u16(code).unwrap_or(StatusCode::BAD_GATEWAY);
    let phrase = match code.as_u16() {
        422 => "Unprocessable Entity",
        _ => code.canonical_reason().unwrap_or(""),
    };
    if matches!(code.as_u16(), 204 | 304) {
        return Response::builder()
            .status(code)
            .header(header::ETAG, etag(phrase.as_bytes()))
            .body(empty_unsized())
            .unwrap();
    }
    reply(code.as_u16(), "text/plain; charset=utf-8", phrase)
}

fn etag(body: &[u8]) -> String {
    format!(
        "W/\"{:x}-{}\"",
        body.len(),
        STANDARD_NO_PAD.encode(Sha1::digest(body))
    )
}

fn etag_matches(candidate: Option<&HeaderValue>, current: Option<&HeaderValue>) -> bool {
    let Some(current) = current.and_then(|header| header.to_str().ok()) else {
        return false;
    };
    candidate
        .and_then(|header| header.to_str().ok())
        .is_some_and(|candidate| {
            candidate.split(',').map(str::trim).any(|tag| {
                tag == "*" || tag.trim_start_matches("W/") == current.trim_start_matches("W/")
            })
        })
}

fn empty_unsized() -> Body {
    Body::from_stream(stream::empty::<Result<Bytes, std::io::Error>>())
}

pub(crate) fn reply(code: u16, content_type: &'static str, body: impl Into<Bytes>) -> Response {
    let body = body.into();
    Response::builder()
        .status(code)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, body.len())
        .header(header::ETAG, etag(&body))
        .body(Body::from(body))
        .unwrap()
}

fn json_response(value: Value) -> Response {
    reply(200, "application/json; charset=utf-8", value.to_string())
}

struct Streaming {
    viewer: Viewer,
    id: Uuid,
    entry: Arc<Entry>,
    parts: Parts,
    frames: watch::Receiver<Option<Frame>>,
    heartbeat: tokio::time::Interval,
    began: Instant,
    sequence: u32,
    bytes: u64,
    offered: Arc<AtomicU64>,
    polls: u64,
    /// Whoever lost the right to the picture loses it within a second, also when the picture stands still.
    check: tokio::time::Interval,
    turnover: Option<watch::Receiver<u64>>,
}

impl Drop for Streaming {
    fn drop(&mut self) {
        self.viewer.note(
            "stream_closed",
            &[
                ("frames", u64::from(self.sequence)),
                ("bytes", self.bytes),
                ("offered", self.offered.load(Ordering::Relaxed)),
                ("drains", self.polls),
                ("ms", elapsed(self.began)),
            ],
        );
        if self.frames.has_changed().is_ok() {
            let entry = self.entry.clone();
            let frames = self.frames.clone();
            tokio::spawn(async move {
                entry.driver.stop_stream(&frames).await;
            });
        }
    }
}

impl Streaming {
    async fn next(&mut self) -> Option<Bytes> {
        self.polls += 1;
        let live = self.turnover.is_some();
        let frame_ready = loop {
            tokio::select! {
                biased;
                // Another window shows the session now.
                _ = async { self.turnover.as_mut().unwrap().changed().await }, if live => return None,
                update = self.frames.changed() => {
                    update.ok()?;
                    break true;
                }
                _ = self.check.tick(), if live => {
                    self.viewer.admitted(self.id, &self.parts, false).await?;
                }
                _ = self.heartbeat.tick() => break false,
            }
        };
        self.viewer.admitted(self.id, &self.parts, false).await?;
        let changed = self.frames.has_changed().ok()?;
        let frame = if frame_ready || changed {
            self.frames.borrow_and_update().clone()
        } else {
            None
        };
        let bytes = if let Some(frame) = frame {
            self.sequence = self.sequence.checked_add(1)?;
            let bytes = encode_frame(self.sequence, frame.width, frame.height, &frame.jpeg);
            if self.sequence == 1 {
                self.viewer.note(
                    "first_frame",
                    &[
                        ("ms", elapsed(self.began)),
                        ("bytes", bytes.len() as u64),
                        ("width", frame.width.into()),
                        ("height", frame.height.into()),
                    ],
                );
            }
            bytes
        } else {
            encode_frame(self.sequence, 0, 0, &[])
        };
        self.bytes += bytes.len() as u64;
        self.entry.driver.wrote(&self.frames, self.sequence).await;
        self.frames.has_changed().ok()?;
        Some(bytes)
    }
}

fn encode_frame(sequence: u32, width: u16, height: u16, jpeg: &[u8]) -> Bytes {
    let mut bytes = Vec::with_capacity(12 + jpeg.len());
    bytes.extend_from_slice(&(jpeg.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&sequence.to_be_bytes());
    bytes.extend_from_slice(&width.to_be_bytes());
    bytes.extend_from_slice(&height.to_be_bytes());
    bytes.extend_from_slice(jpeg);
    bytes.into()
}

async fn stream_response(viewer: Viewer, id: Uuid, entry: Arc<Entry>, parts: Parts) -> Response {
    let began = Instant::now();
    let turnover = match &entry.live {
        Some(live) => {
            let page = parts
                .headers
                .get("x-reach-page")
                .and_then(|value| parse_id(value.to_str().ok()?));
            if !live.admit_page(page) {
                let mut refused = status(409);
                refused
                    .headers_mut()
                    .insert("x-reach-view", HeaderValue::from_static("elsewhere"));
                return refused;
            }
            Some(live.turnover())
        }
        None => None,
    };
    let ViewerStream {
        metadata,
        frames,
        offered,
    } = match entry.driver.open_stream().await {
        Ok(stream) => stream,
        Err(code) => return status(code),
    };
    let period = Duration::from_millis(viewer.assets["heartbeatMs"].as_u64().unwrap());
    let mut heartbeat = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    viewer.note("stream_started", &[]);
    let mut response = Response::builder()
        .status(200)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header("x-accel-buffering", "no");
    if let Some(live) = &entry.live {
        let view = if live.watching() { "watch" } else { "control" };
        response = response.header("x-reach-view", view);
    }
    if let Some(stream) = metadata["streamId"].as_str() {
        response = response.header("x-isoc-viewer-stream", stream);
    }
    if let Some(tab) = metadata["tabId"].as_str() {
        response = response.header("x-isoc-viewer-tab", tab).header(
            "x-isoc-viewer-origin",
            metadata["tabOrigin"].as_str().unwrap_or(""),
        );
    } else if let Some(origin) = &entry.options.site_origin {
        response = response.header("x-isoc-viewer-origin", origin);
    }
    let state = Streaming {
        viewer,
        id,
        entry,
        parts,
        frames,
        heartbeat,
        began,
        sequence: 0,
        bytes: 0,
        offered,
        polls: 0,
        check: {
            let mut check = tokio::time::interval(LIVE_CHECK);
            check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            check
        },
        turnover,
    };
    let body = stream::unfold(Some(state), |state| async move {
        let mut state = state?;
        match state.next().await {
            Some(frame) => Some((Ok(frame), Some(state))),
            None => Some((
                Err(std::io::Error::from(std::io::ErrorKind::ConnectionAborted)),
                None,
            )),
        }
    });
    response
        .body(Body::from_stream(body))
        .unwrap_or_else(|_| status(502))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn viewer_brand_assets() {
        assert!(PAGE_CSP.contains("img-src 'self' blob:;"));
        for name in ["html", "genericHtml", "expiredHtml"] {
            let html = ASSETS[name].as_str().unwrap();
            // A link that is over has no files of its own any more; its icon is the portal's.
            let icon = if name == "expiredHtml" {
                "/native-login/member/assets/reach-favicon.svg"
            } else {
                "favicon.svg"
            };
            assert!(html.contains(&format!(
                r#"<link rel="icon" type="image/svg+xml" href="{icon}">"#
            )));
            for path in include_str!("../../../../portal-ui/assets/brand/reach-symbol.svg")
                .split("<path ")
                .skip(1)
            {
                assert!(html.contains(path.split("/>").next().unwrap()));
            }
        }
        let expired = ASSETS["expiredHtml"].as_str().unwrap();
        assert!(!expired.contains("<script"));
        let policy = page_with_own_style(expired).unwrap();
        let policy = policy.to_str().unwrap();
        assert!(policy.starts_with(BASE_CSP) && policy.contains("style-src 'sha256-"));
    }

    #[test]
    fn frame_and_heartbeat_wire() {
        assert_eq!(
            encode_frame(4, 640, 480, &[0xff, 0xd8, 0xff, 0xd9]).as_ref(),
            [0, 0, 0, 4, 0, 0, 0, 4, 2, 128, 1, 224, 255, 216, 255, 217]
        );
        assert_eq!(
            encode_frame(4, 0, 0, &[]).as_ref(),
            [0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0]
        );
    }

    #[test]
    #[ignore = "Manual synthetic copy-cost measurement"]
    fn viewer_frame_copy_cost() {
        let jpeg = vec![0xaa; 256 * 1024];
        let started = Instant::now();
        for sequence in 1..=20_000 {
            let record = encode_frame(sequence, 1920, 1080, std::hint::black_box(&jpeg));
            std::hint::black_box(record);
        }
        eprintln!(
            "20000 frames of 262144 bytes, elapsed {:?}",
            started.elapsed()
        );
    }
}
