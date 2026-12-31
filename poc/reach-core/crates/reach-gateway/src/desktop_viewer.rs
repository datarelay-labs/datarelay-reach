//! The person's native view of a desktop: the picture, the person's own input, and the hand-back to the AI.
//!
//! One viewer belongs to one member and one desktop. The AI asks for it (`site_request_control`); the Core gives
//! control of the desktop to the person and hands over a link that only that member, signed in to this console, can
//! use. The link is not a credential for the desktop: every request needs the member's session as well as the
//! link and the page's own proof, so a link that leaks opens nothing. The desktop's own sign-in is never typed
//! here (that is the Native Login's job); the viewer sends what the person does with the pointer and keyboard.
//!
//! The page is the one a browser has (`mcp/viewer`). A viewer that only watches has no right to act: the right is the session's,
//! given when the person takes control in that viewer, and gone when control goes back.
use crate::{
    desktop_login::{opaque, Target},
    member::{console::escape, MemberAuth},
    private_body,
    viewer::{attempt, desktop_asset, remember, reply, Attempt, Inputs, Moved},
};
use axum::{
    extract::{Path, Request, State},
    http::{header, HeaderMap, HeaderValue, Method},
    response::Response,
    routing::{get, post},
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use futures_util::future::BoxFuture;
use reach_sync::Mutex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};
use subtle::ConstantTimeEq;
use tokio_util::sync::CancellationToken;

pub const PREFIX: &str = "/native-login/desktop-view";
/// How long a viewer may sit unused before the person is taken to have left it.
const IDLE_MS: u64 = 600_000;
const INPUT_LIMIT: usize = 4096;
/// How many viewers of one person are kept at once; the one used longest ago makes way.
const VIEWERS: usize = 8;
type Hash = [u8; 32];

/// Who controls the desktop, and how many hand-overs it has seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Controller {
    pub owner: &'static str,
    pub epoch: u64,
}

/// One whole picture of the desktop.
pub struct Picture {
    pub png: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub revision: u64,
    pub controller: Option<Controller>,
}

/// How a desktop stands, for whoever looks at it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    Taking,
    Live {
        controller: Option<Controller>,
        /// A request of the AI for this desktop is running at this moment.
        working: bool,
        /// Seconds since anybody used it.
        idle_s: u64,
        /// How long it still stays open when nobody uses it.
        keeps_s: u64,
    },
    Ended(&'static str),
}

pub enum Frame {
    /// The picture the viewer shows is still the desktop's picture.
    NotModified,
    Picture(Picture),
    /// No picture, and the fixed code why.
    Failed(&'static str),
}

/// What the viewer needs from the Core. The implementation decides whether the member may use the desktop and
/// whether the desktop is there; the viewer never sees the worker.
pub trait Backend: Send + Sync {
    fn enabled(&self) -> bool {
        true
    }
    /// The desktop the member may look at by this name, if it is open.
    fn target(&self, member: &str, id: &str) -> Option<Target>;
    fn standing(&self, member: &str, target: &Target) -> Standing;
    /// Gives control of the desktop to the person.
    fn take<'a>(
        &'a self,
        withdraw: CancellationToken,
        member: &'a str,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<Controller, &'static str>>;
    /// Gives control of the desktop back to the AI.
    fn give_back<'a>(
        &'a self,
        member: &'a str,
        target: &'a Target,
    ) -> BoxFuture<'a, Result<Controller, &'static str>>;
    fn frame<'a>(
        &'a self,
        member: &'a str,
        target: &'a Target,
        since: Option<u64>,
        // The person has control and is there: the desktop is in use. Whoever only watches does not keep it open.
        used: bool,
    ) -> BoxFuture<'a, Frame>;
    /// Sends the person's input, as the controller of the epoch the viewer saw. `OK` when the desktop took it;
    /// otherwise a fixed word for why not (`UNKNOWN` when it may have).
    fn input<'a>(
        &'a self,
        member: &'a str,
        target: &'a Target,
        epoch: u64,
        input: &'a Value,
    ) -> BoxFuture<'a, &'static str>;
}

pub struct Issued {
    pub url: String,
    pub expires_in_s: u64,
    pub controller: Controller,
}

struct Session {
    member: String,
    member_fingerprint: String,
    target: Target,
    expires: u64,
    /// The member's console session and the page's proof, fixed when the page was opened.
    proof: Option<(Hash, Hash)>,
    /// Control is still on its way to the person: nobody has the link yet.
    pending: bool,
    taking: Option<(Attempt, CancellationToken)>,
    withdrawn: std::collections::VecDeque<Attempt>,
    generation: u64,
    /// This viewer has control, not only the picture.
    held: bool,
    /// The desktop is over, and why; kept so that the open page can say it.
    ended: Option<&'static str>,
    inputs: Arc<Inputs>,
}

impl Session {
    fn shows(&self, member: &str, target: &str) -> bool {
        self.ended.is_none() && self.member == member && self.target.id == target
    }
}

#[derive(Clone)]
pub struct DesktopViewer {
    auth: MemberAuth,
    backend: Arc<dyn Backend>,
    book: Arc<Mutex<Book>>,
    turns: Arc<Mutex<Turns>>,
    pub guide: crate::viewer::Guide,
}

#[derive(Default)]
struct Book {
    sessions: HashMap<Hash, Session>,
    kept: HashSet<Kept>,
}

impl Book {
    fn end(&mut self, matches: impl Fn(&str, &str, Option<uuid::Uuid>) -> bool) {
        for own in self.sessions.values_mut() {
            if matches(&own.member, &own.target.id, own.target.session) {
                if let Some((_, taking)) = &own.taking {
                    taking.cancel();
                }
                own.held = false;
                own.ended.get_or_insert("closed");
            }
        }
        self.kept
            .retain(|(owner, id, session)| !matches(owner, id, *session));
    }
}

type Kept = (String, String, Option<uuid::Uuid>);

/// The desktops whose control moves now, of a person each. To the person and back to the AI are one after the other, so that a
/// hand-back never reaches the control somebody has just been given.
type Turns = HashMap<(String, String), Arc<tokio::sync::Mutex<()>>>;

impl DesktopViewer {
    pub fn new(auth: MemberAuth, backend: Arc<dyn Backend>) -> Self {
        Self {
            auth,
            backend,
            book: Arc::default(),
            turns: Arc::default(),
            guide: Default::default(),
        }
    }

    fn gate(&self, member: &str, target: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut turns = self.turns.lock().unwrap();
        turns.retain(|_, gate| Arc::strong_count(gate) > 1);
        turns
            .entry((member.to_owned(), target.to_owned()))
            .or_default()
            .clone()
    }
    async fn turn(&self, member: &str, target: &str) -> tokio::sync::OwnedMutexGuard<()> {
        self.gate(member, target).lock_owned().await
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route(&format!("{PREFIX}/app.js"), get(script))
            .route(&format!("{PREFIX}/view.css"), get(style))
            .route(&format!("{PREFIX}/watch/{{target}}"), get(watch))
            .route(&format!("{PREFIX}/{{token}}"), get(open))
            .route(&format!("{PREFIX}/{{token}}/state"), get(state))
            .route(&format!("{PREFIX}/{{token}}/views"), get(views))
            .route(&format!("{PREFIX}/{{token}}/take"), post(take))
            .route(&format!("{PREFIX}/{{token}}/leave"), post(leave))
            .route(&format!("{PREFIX}/{{token}}/frame"), get(picture))
            .route(&format!("{PREFIX}/{{token}}/input"), post(input))
            .route(&format!("{PREFIX}/{{token}}/return"), post(give_back))
            .with_state(self.clone())
    }

    /// Takes the desktop for the person and makes the link they use. `Err` is the fixed code why control did not
    /// move; nothing is left behind then.
    pub async fn issue(&self, member: &str, target: Target) -> Result<Issued, &'static str> {
        if !self.backend.enabled() {
            return Err("DESKTOP_OFF");
        }
        let fingerprint = self.auth.desktop_access(member).ok_or("CANCELLED")?;
        let token = random().ok_or("VIEWER_UNAVAILABLE")?;
        // The link is on the books before control moves: a desktop the person holds without any viewer is one they left, and an AI
        // call that found it so in between would take it back from under the link that is about to be handed out.
        let key = digest(&token);
        let _turn = self.turn(member, &target.id).await;
        self.book().sessions.insert(
            key,
            Session {
                member: member.into(),
                member_fingerprint: fingerprint.clone(),
                target: target.clone(),
                expires: self.auth.clock_ms().saturating_add(IDLE_MS),
                proof: None,
                pending: true,
                taking: None,
                withdrawn: Default::default(),
                generation: 0,
                held: false,
                ended: None,
                inputs: Arc::default(),
            },
        );
        let taken = self
            .backend
            .take(CancellationToken::new(), member, &target)
            .await;
        let controller = {
            let mut book = self.book();
            let sessions = &mut book.sessions;
            match taken {
                // The member may have been revoked while control was moving; the desktop goes back to the AI then.
                // The same when the desktop was closed meanwhile, which took this link off the books. A link made before this one that
                // nobody opened ends, an open viewer goes on watching; a link that is being made now takes control over from this one
                // when it is done.
                Ok(controller)
                    if self.auth.desktop_access(member).as_ref() == Some(&fingerprint)
                        && sessions.get(&key).is_some_and(|own| own.ended.is_none()) =>
                {
                    sessions.retain(|own, held| {
                        *own == key
                            || held.pending
                            || held.proof.is_some()
                            || held.target.session != target.session
                            || !held.shows(member, &target.id)
                    });
                    if let Some(own) = sessions.get_mut(&key) {
                        own.pending = false;
                    }
                    self.give_right(&mut book, &key);
                    self.moved("control_taken", member, &target, ("ai", "person"), "ok");
                    Ok(controller)
                }
                taken => {
                    sessions.remove(&key);
                    Err(taken.err())
                }
            }
        };
        let controller = match controller {
            Ok(controller) => controller,
            Err(Some(code)) => return Err(code),
            Err(None) => {
                let _ = self.let_go(member, &target).await;
                return Err("CANCELLED");
            }
        };
        Ok(Issued {
            url: format!("{}{PREFIX}/{token}", self.auth.origin()),
            expires_in_s: IDLE_MS / 1000,
            controller,
        })
    }

    /// The one viewer that may act is this one now.
    fn give_right(&self, book: &mut Book, key: &Hash) {
        let sessions = &mut book.sessions;
        let Some((member, target, session_id)) = sessions.get(key).map(|own| {
            (
                own.member.clone(),
                own.target.id.clone(),
                own.target.session,
            )
        }) else {
            return;
        };
        for (other, session) in sessions.iter_mut() {
            if session.shows(&member, &target) && session.target.session == session_id {
                session.held = other == key;
                if session.held {
                    session.generation += 1;
                }
            }
        }
        book.kept.remove(&(member, target, session_id));
    }

    fn moved(
        &self,
        action: &'static str,
        member: &str,
        target: &Target,
        (from, to): (&'static str, &'static str),
        result: &'static str,
    ) {
        Moved {
            action,
            member,
            work: target.id.split(':').next().unwrap_or_default(),
            target: &target.alias,
            from,
            to,
            result,
        }
        .note(&self.auth);
    }

    /// A take may be waiting for this very AI request. In that case leave it the turn.
    pub async fn reclaim(&self, member: &str, target: &Target) {
        if let Ok(_turn) = self.gate(member, &target.id).try_lock_owned() {
            let _ = self.let_go(member, target).await;
        }
    }

    /// Only automatic cleanup may silently defer to a holder or a reservation.
    async fn let_go(&self, member: &str, target: &Target) -> Result<(), &'static str> {
        if self.holds_session(member, target) {
            return Ok(());
        }
        self.backend.give_back(member, target).await.map(|_| ())
    }

    /// Whether the member has control of the desktop by a viewer or a link that is still good, or kept it when they left.
    pub fn holds(&self, member: &str, target: &str) -> bool {
        self.backend
            .target(member, target)
            .is_some_and(|current| self.holds_session(member, &current))
    }

    fn holds_session(&self, member: &str, target: &Target) -> bool {
        let book = self.book();
        book.sessions.values().any(|own| {
            (own.held || own.pending || own.taking.is_some())
                && own.shows(member, &target.id)
                && own.target.session == target.session
        }) || book
            .kept
            .contains(&(member.to_owned(), target.id.clone(), target.session))
    }

    /// Ends the member's viewer for one desktop, or for all of them.
    pub fn clear(&self, member: &str, target: Option<&str>) {
        self.book
            .lock()
            .unwrap()
            .end(|owner, id, _| owner == member && target.is_none_or(|t| t == id));
    }

    /// The manager outlives individual viewers. Keep no strong path back to its backend.
    pub fn retirement(&self) -> Arc<dyn Fn(uuid::Uuid) + Send + Sync> {
        let book = Arc::downgrade(&self.book);
        Arc::new(move |id| {
            if let Some(book) = book.upgrade() {
                book.lock()
                    .unwrap()
                    .end(|_, _, session| session == Some(id));
            }
        })
    }

    pub fn close(&self) {
        let mut book = self.book.lock().unwrap();
        book.end(|_, _, _| true);
        book.sessions.clear();
    }

    fn book(&self) -> std::sync::MutexGuard<'_, Book> {
        let now = self.auth.clock_ms();
        let mut book = self.book.lock().unwrap();
        let Book { sessions, kept } = &mut *book;
        sessions.retain(|_, own| {
            if own.expires > now || own.taking.is_some() {
                return true;
            }
            if own.held && own.proof.is_some() && own.ended.is_none() {
                kept.insert((
                    own.member.clone(),
                    own.target.id.clone(),
                    own.target.session,
                ));
            }
            false
        });
        book
    }

    /// Who is asking, and for which desktop: the member's console session, this link, and the proof the page was
    /// given when it was opened must all agree. A request from another site, or without them, is refused.
    fn access(&self, headers: &HeaderMap, token: &str, post: bool) -> Result<Access, Response> {
        let Some((member, key)) = self.auth.lookup_browser(headers) else {
            return Err(invalid());
        };
        let site = single(headers, "sec-fetch-site");
        let same_site = headers.get("sec-fetch-site").is_none() || site == Some("same-origin");
        let proof = single(headers, "x-viewer-proof")
            .filter(|value| opaque(value))
            .map(digest);
        let (Some(proof), true, true) = (
            proof,
            opaque(token),
            same_site && (!post || self.auth.same_origin(headers)),
        ) else {
            return Err(invalid());
        };
        let now = self.auth.clock_ms();
        let mut book = self.book();
        let sessions = &mut book.sessions;
        let Some(held) = sessions.get_mut(&digest(token)).filter(|held| {
            held.member == member
                && self.auth.desktop_access(&member).as_ref() == Some(&held.member_fingerprint)
                && held.proof.is_some_and(|(expected_key, expected_proof)| {
                    bool::from(expected_key.ct_eq(&key)) && bool::from(expected_proof.ct_eq(&proof))
                })
        }) else {
            return Err(invalid());
        };
        held.expires = now.saturating_add(IDLE_MS);
        Ok(Access {
            member,
            target: held.target.clone(),
            held: held.held,
            generation: held.generation,
            ended: held.ended,
        })
    }
}

impl DesktopViewer {
    /// With the turn held, only the same opening of the same holder may return or keep it.
    fn relinquish(
        &self,
        headers: &HeaderMap,
        token: &str,
        access: &Access,
        keep: bool,
    ) -> Result<(), Box<Response>> {
        let current = self.live(headers, token)?;
        let mut book = self.book();
        let Some(own) = book.sessions.get_mut(&digest(token)).filter(|own| {
            access.held
                && current.held
                && own.held
                && own.ended.is_none()
                && own.generation == access.generation
        }) else {
            return Err(Box::new(data(200, json!({"status":"NOT_CONTROLLER"}))));
        };
        own.held = false;
        if keep {
            book.kept.insert((
                access.member.clone(),
                access.target.id.clone(),
                access.target.session,
            ));
        }
        Ok(())
    }

    fn renew(&self, headers: &HeaderMap) -> Option<HeaderValue> {
        self.auth.renew(headers).map(|(_, cookie)| cookie)
    }

    fn live(&self, headers: &HeaderMap, token: &str) -> Result<Access, Box<Response>> {
        let access = self.access(headers, token, true).map_err(Box::new)?;
        if access.ended.is_some() {
            return Err(Box::new(invalid()));
        }
        Ok(access)
    }
}

struct Access {
    member: String,
    target: Target,
    held: bool,
    generation: u64,
    ended: Option<&'static str>,
}

fn digest(value: &str) -> Hash {
    Sha256::digest(value).into()
}

fn random() -> Option<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).ok()?;
    Some(URL_SAFE_NO_PAD.encode(bytes))
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn hardened(mut response: Response, csp: &'static str) -> Response {
    for (name, value) in [
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
        ("content-security-policy", csp),
    ] {
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    response
}

const PAGE_CSP: &str = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; connect-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob:; form-action 'none'";
const PLAIN_CSP: &str =
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; style-src 'self'; img-src 'self'";

fn page(code: u16, csp: &'static str, body: &str) -> Response {
    hardened(
        reply(
            code,
            "text/html; charset=utf-8",
            crate::shell::document(body),
        ),
        csp,
    )
}

fn invalid() -> Response {
    let mut response = page(400, PLAIN_CSP, "<h1>Desktop view unavailable</h1><p>This link has ended: it was not opened in time, or the desktop was closed.</p><p>Open the desktop in Reach, or ask your AI for a new link.</p>");
    // A page that knew another run of Reach learns that this is a new one.
    if let Ok(run) = HeaderValue::from_str(&crate::viewer::RUN) {
        response.headers_mut().insert("x-reach-run", run);
    }
    response
}

fn data(code: u16, value: Value) -> Response {
    hardened(
        reply(code, "application/json; charset=utf-8", value.to_string()),
        "default-src 'none'",
    )
}

fn finish(mut response: Response, cookie: impl Into<Option<HeaderValue>>) -> Response {
    if let Some(cookie) = cookie.into() {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    response
}

async fn script() -> Response {
    hardened(
        reply(
            200,
            "text/javascript; charset=utf-8",
            desktop_asset("desktopScript"),
        ),
        "default-src 'none'",
    )
}

async fn style() -> Response {
    hardened(
        reply(200, "text/css; charset=utf-8", desktop_asset("css")),
        "default-src 'none'",
    )
}

/// The person looks on while the AI works: a viewer of their own for a desktop that is open. It has no control.
async fn watch(
    State(view): State<DesktopViewer>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    if !view.backend.enabled() {
        return page(403, PLAIN_CSP, crate::desktop_login::OFF);
    }
    let Some((member, _)) = view.auth.lookup_browser(request.headers()) else {
        return page(200, PLAIN_CSP, "<h1>Sign in to Reach first</h1><p>Then open the desktop again.</p><p><a href=\"/native-login/member/portal\">Open Reach</a></p>");
    };
    let issued = view
        .auth
        .desktop_access(&member)
        .and_then(|fingerprint| Some((fingerprint, view.backend.target(&member, &id)?, random()?)));
    let Some((fingerprint, target, token)) = issued else {
        return invalid();
    };
    {
        let mut book = view.book();
        let sessions = &mut book.sessions;
        let mut own: Vec<_> = sessions
            .iter()
            .filter(|(_, session)| {
                session.member == member
                    && !session.held
                    && !session.pending
                    && session.taking.is_none()
            })
            .map(|(key, session)| (session.expires, *key))
            .collect();
        own.sort_unstable();
        let over = (own.len() + 1).saturating_sub(VIEWERS);
        for (_, key) in own.into_iter().take(over) {
            sessions.remove(&key);
        }
        sessions.insert(
            digest(&token),
            Session {
                member,
                member_fingerprint: fingerprint,
                target,
                expires: view.auth.clock_ms().saturating_add(IDLE_MS),
                proof: None,
                pending: false,
                taking: None,
                withdrawn: Default::default(),
                generation: 0,
                held: false,
                ended: None,
                inputs: Arc::default(),
            },
        );
    }
    let mut response = hardened(
        Response::builder()
            .status(303)
            .body(axum::body::Body::empty())
            .unwrap(),
        "default-src 'none'",
    );
    if let Ok(place) = HeaderValue::from_str(&format!("{PREFIX}/{token}")) {
        response.headers_mut().insert(header::LOCATION, place);
    }
    response
}

/// Who has control, whether the AI works, and why the desktop is over: what the page says, and no picture.
async fn state(
    State(view): State<DesktopViewer>,
    Path(token): Path<String>,
    request: Request,
) -> Response {
    let access = match view.access(request.headers(), &token, false) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let standing = match (
        access.ended,
        view.backend.standing(&access.member, &access.target),
    ) {
        // The desktop was closed, and it may be known why.
        (Some(closed), Standing::Live { .. } | Standing::Taking) => Standing::Ended(closed),
        (_, standing) => standing,
    };
    let value_is_live = matches!(standing, Standing::Live { .. });
    let mut value = match standing {
        Standing::Taking => json!({"control":"taking","mine":false,"working":true}),
        Standing::Ended(reason) => json!({"control": "none", "ended": reason}),
        Standing::Live {
            controller,
            working,
            idle_s,
            keeps_s,
        } => {
            let control = match controller.map(|now| now.owner) {
                Some("human") => "person",
                Some(_) => "ai",
                None => "none",
            };
            json!({"control": control, "mine": access.held && control == "person", "working": working,
                "idle_s": idle_s, "keeps_s": keeps_s, "epoch": controller.map_or(0, |now| now.epoch)})
        }
    };
    value["run"] = json!(*crate::viewer::RUN);
    // A desktop of a Work is known by `work:generation:desktop`.
    let mut key = access.target.id.rsplitn(2, ':');
    let desktop = format!("desktop-{}", key.next().unwrap_or_default());
    let work = key.next().and_then(|rest| rest.split(':').next());
    view.guide.name(
        &mut value,
        &access.member,
        work.unwrap_or_default(),
        Some((&desktop, &access.target.alias)),
    );
    finish(
        data(200, value),
        (access.held && value_is_live)
            .then(|| view.renew(request.headers()))
            .flatten(),
    )
}

/// What else of the person a viewer can show now.
async fn views(
    State(view): State<DesktopViewer>,
    Path(token): Path<String>,
    request: Request,
) -> Response {
    match view.access(request.headers(), &token, false) {
        Ok(access) => {
            let views = view.guide.views(&access.member).await;
            // The sign-in can have ended while they were gathered.
            match view.access(request.headers(), &token, false) {
                Ok(_) => data(200, views),
                Err(response) => response,
            }
        }
        Err(response) => response,
    }
}

/// The person takes control in this viewer. What the AI sent before has its answer first; what waited is not sent.
async fn take(
    State(view): State<DesktopViewer>,
    Path(token): Path<String>,
    request: Request,
) -> Response {
    let access = match view.live(request.headers(), &token) {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let key = digest(&token);
    let Some(id) = attempt(request.headers()) else {
        return invalid();
    };
    let withdraw = CancellationToken::new();
    {
        let mut book = view.book();
        let sessions = &mut book.sessions;
        let Some(own) = sessions.get_mut(&key).filter(|own| own.ended.is_none()) else {
            return invalid();
        };
        if own.taking.is_some() || own.withdrawn.contains(&id) {
            return data(409, json!({"refused":"busy"}));
        }
        own.taking = Some((id, withdraw.clone()));
    }
    // A dropped connection withdraws the request. If the worker already has it, still record its answer.
    let _cancel = withdraw.clone().drop_guard();
    tokio::spawn(finish_take(
        view,
        token,
        access,
        withdraw,
        request.headers().clone(),
    ))
    .await
    .unwrap_or_else(|_| invalid())
}

async fn finish_take(
    view: DesktopViewer,
    token: String,
    access: Access,
    withdraw: CancellationToken,
    headers: HeaderMap,
) -> Response {
    let key = digest(&token);
    // Another window may be waiting for the AI in its turn. A wish that is withdrawn does not stand in line behind it.
    let _turn = tokio::select! {
        biased;
        _ = withdraw.cancelled() => {
            if let Some(own) = view.book().sessions.get_mut(&key) {
                own.taking = None;
            }
            return data(409, json!({"refused": "unavailable"}));
        }
        turn = view.turn(&access.member, &access.target.id) => turn,
    };
    let taken = if withdraw.is_cancelled() || view.live(&headers, &token).is_err() {
        Err("WITHDRAWN")
    } else {
        view.backend
            .take(withdraw, &access.member, &access.target)
            .await
    };
    let there = {
        let mut book = view.book();
        let sessions = &mut book.sessions;
        if let Some(own) = sessions.get_mut(&key) {
            own.taking = None;
        }
        let there = taken.is_ok()
            && view.auth.desktop_access(&access.member).is_some()
            && sessions.get(&key).is_some_and(|own| own.ended.is_none());
        if there {
            view.give_right(&mut book, &key);
        }
        there
    };
    let result = match taken {
        Err(code) => code,
        Ok(_) if there => "ok",
        Ok(_) => "CANCELLED",
    };
    view.moved(
        "control_taken",
        &access.member,
        &access.target,
        ("ai", if there { "person" } else { "ai" }),
        result,
    );
    if there {
        return finish(data(200, json!({"status": "OK"})), view.renew(&headers));
    }
    if result == "CANCELLED" {
        let _ = view.let_go(&access.member, &access.target).await;
    }
    data(
        409,
        json!({"refused": if result=="BUSY" {"busy"} else {"unavailable"}}),
    )
}

/// The person closes the viewer and keeps control: the AI stays paused until they come back.
async fn leave(
    State(view): State<DesktopViewer>,
    Path(token): Path<String>,
    request: Request,
) -> Response {
    let access = match view.live(request.headers(), &token) {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let key = digest(&token);
    if request.headers().contains_key("x-viewer-withdraw") {
        if single(request.headers(), "x-viewer-withdraw") != Some("1") {
            return invalid();
        }
        let Some(id) = attempt(request.headers()) else {
            return invalid();
        };
        {
            let mut book = view.book();
            let Some(own) = book.sessions.get_mut(&key) else {
                return invalid();
            };
            remember(&mut own.withdrawn, id);
            if let Some((_, cancel)) = own.taking.as_ref().filter(|(pending, _)| *pending == id) {
                cancel.cancel();
            }
        }
        // The desktop may have been asked already: its answer comes first, then it is said who has control.
        while view
            .book()
            .sessions
            .get(&key)
            .and_then(|own| own.taking.as_ref())
            .is_some_and(|(pending, _)| *pending == id)
        {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        return state(State(view.clone()), Path(token), request).await;
    }
    let _turn = view.turn(&access.member, &access.target.id).await;
    if let Err(response) = view.relinquish(request.headers(), &token, &access, true) {
        return *response;
    }
    view.moved(
        "control_kept",
        &access.member,
        &access.target,
        ("person", "person"),
        "ok",
    );
    finish(
        data(200, json!({"status": "OK"})),
        view.renew(request.headers()),
    )
}

async fn open(
    State(view): State<DesktopViewer>,
    Path(token): Path<String>,
    request: Request,
) -> Response {
    let headers = request.headers();
    if !view.backend.enabled() {
        return page(403, PLAIN_CSP, crate::desktop_login::OFF);
    }
    let session = view.auth.lookup_browser(headers);
    if !opaque(&token) {
        return invalid();
    }
    let path = format!("{PREFIX}/{token}");
    let Some((member, key)) = session else {
        let bounced = url::form_urlencoded::parse(request.uri().query().unwrap_or("").as_bytes())
            .filter(|(name, _)| name == "b")
            .map(|(_, value)| value)
            .collect::<Vec<_>>();
        if !matches!(bounced.as_slice(), [value] if value == "1") {
            return page(
                200,
                PLAIN_CSP,
                &format!("<meta http-equiv=\"refresh\" content=\"0;url={path}?b=1\"><h1>Opening the desktop</h1><p><a href=\"{path}?b=1\">Continue</a></p>"),
            );
        }
        if let Some(body) = view.auth.sign_in_for(&path) {
            return page(200, PLAIN_CSP, &body);
        }
        return page(
            200,
            PLAIN_CSP,
            &format!("<meta name=\"referrer\" content=\"strict-origin\"><h1>Sign in to continue</h1><form method=\"post\" action=\"/native-login/member/session\"><input type=\"hidden\" name=\"next\" value=\"{path}\"><label>Username <input name=\"member\" autocomplete=\"username\" required></label> <label>Invitation code <input name=\"code\" type=\"password\" autocomplete=\"off\" required></label> <button>Sign in</button></form>"),
        );
    };
    let Some(proof) = random() else {
        return invalid();
    };
    let alias = {
        let mut book = view.book();
        let sessions = &mut book.sessions;
        let Some(held) = sessions.get_mut(&digest(&token)).filter(|held| {
            held.ended.is_none()
                && held.member == member
                && view.auth.desktop_access(&member).as_ref() == Some(&held.member_fingerprint)
        }) else {
            return invalid();
        };
        held.proof = Some((key, digest(&proof)));
        held.expires = view.auth.clock_ms().saturating_add(IDLE_MS);
        let (alias, target) = (escape(&held.target.alias), held.target.id.clone());
        // The person comes back to what they kept.
        let session = held.target.session;
        let kept = book.kept.contains(&(member.clone(), target, session));
        if kept {
            view.give_right(&mut book, &digest(&token));
        }
        alias
    };
    // The name is written once in the page, already escaped, and the proof is of this opening alone.
    let html = desktop_asset("desktopHtml")
        .replace("REACH_BASE", PREFIX)
        .replace("REACH_PROOF", &proof)
        .replace("REACH_NAME", &alias);
    finish(
        hardened(reply(200, "text/html; charset=utf-8", html), PAGE_CSP),
        view.renew(headers),
    )
}

fn since(query: Option<&str>) -> Result<Option<u64>, ()> {
    let mut found = None;
    for (name, value) in url::form_urlencoded::parse(query.unwrap_or("").as_bytes()) {
        if name != "since" || found.is_some() {
            return Err(());
        }
        let digits =
            !value.is_empty() && value.len() <= 16 && value.bytes().all(|b| b.is_ascii_digit());
        found = Some(value.parse::<u64>().ok().filter(|_| digits).ok_or(())?);
    }
    Ok(found)
}

async fn picture(
    State(view): State<DesktopViewer>,
    Path(token): Path<String>,
    request: Request,
) -> Response {
    let access = match view.access(request.headers(), &token, false) {
        Ok(access) => access,
        Err(response) => return response,
    };
    if access.ended.is_some() {
        return data(409, json!({"status": "NOT_READY"}));
    }
    let Ok(since) = since(request.uri().query()) else {
        return data(400, json!({"status": "INVALID_INPUT"}));
    };
    let response = match view
        .backend
        .frame(&access.member, &access.target, since, access.held)
        .await
    {
        Frame::NotModified => hardened(
            Response::builder()
                .status(204)
                .body(axum::body::Body::empty())
                .unwrap(),
            "default-src 'none'",
        ),
        Frame::Failed(code) => data(409, json!({"status": code})),
        Frame::Picture(picture) => {
            let mut response = hardened(reply(200, "image/png", picture.png), "default-src 'none'");
            let (owner, epoch) = picture.controller.map_or(("none", 0), |controller| {
                (controller.owner, controller.epoch)
            });
            for (name, value) in [
                ("x-frame-revision", picture.revision.to_string()),
                ("x-frame-width", picture.width.to_string()),
                ("x-frame-height", picture.height.to_string()),
                ("x-controller-owner", owner.to_owned()),
                ("x-controller-epoch", epoch.to_string()),
            ] {
                response
                    .headers_mut()
                    .insert(name, HeaderValue::from_str(&value).unwrap());
            }
            response
        }
    };
    let renew = access.held && response.status().is_success();
    finish(
        response,
        renew.then(|| view.renew(request.headers())).flatten(),
    )
}

async fn input(
    State(view): State<DesktopViewer>,
    Path(token): Path<String>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let json_body = single(&parts.headers, "content-type").is_some_and(|value| {
        value
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/json")
    }) && parts.method == Method::POST
        && !(parts.headers.contains_key(header::CONTENT_ENCODING)
            && single(&parts.headers, "content-encoding") != Some("identity"));
    if !json_body {
        return invalid();
    }
    let access = match view.access(&parts.headers, &token, true) {
        Ok(access) => access,
        Err(response) => return response,
    };
    let Ok(bytes) = private_body::read(body, INPUT_LIMIT).await else {
        return data(400, json!({"status": "INVALID_INPUT"}));
    };
    let parsed = serde_json::from_slice::<Value>(&bytes.0).ok();
    drop(bytes);
    let message = parsed.as_ref().and_then(Value::as_object).filter(|fields| {
        fields.len() == 2 && fields.contains_key("epoch") && fields.contains_key("input")
    });
    let epoch = message
        .and_then(|fields| fields.get("epoch"))
        .and_then(Value::as_u64);
    let (Some(message), Some(epoch)) = (message, epoch) else {
        return data(400, json!({"status": "INVALID_INPUT"}));
    };
    // The body may have waited while a different window took control.
    let _turn = view.turn(&access.member, &access.target.id).await;
    let current = match view.live(&parts.headers, &token) {
        Ok(current) => current,
        Err(response) => return *response,
    };
    if !access.held || !current.held || current.generation != access.generation {
        return data(200, json!({"status": "NOT_CONTROLLER"}));
    }
    let inputs = view
        .book()
        .sessions
        .get(&digest(&token))
        .map(|own| own.inputs.clone());
    if inputs.is_some_and(|inputs| inputs.again(&parts.headers)) {
        return data(200, json!({"status": "UNKNOWN"}));
    }
    let status = view
        .backend
        .input(&access.member, &access.target, epoch, &message["input"])
        .await;
    finish(
        data(200, json!({"status": status})),
        (status == "OK")
            .then(|| view.renew(&parts.headers))
            .flatten(),
    )
}

async fn give_back(
    State(view): State<DesktopViewer>,
    Path(token): Path<String>,
    request: Request,
) -> Response {
    let access = match view.live(request.headers(), &token) {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let key = digest(&token);
    let _turn = view.turn(&access.member, &access.target.id).await;
    if let Err(response) = view.relinquish(request.headers(), &token, &access, false) {
        return *response;
    }
    let result = view.backend.give_back(&access.member, &access.target).await;
    if result.is_err() {
        // Control did not move: it is still the person's, here, for as long as there is a desktop.
        if let Some(own) = view
            .book()
            .sessions
            .get_mut(&key)
            .filter(|own| own.ended.is_none())
        {
            own.held = true;
        }
    }
    let status = result.as_ref().map_or_else(|code| *code, |_| "OK");
    view.moved(
        "control_returned",
        &access.member,
        &access.target,
        ("person", if result.is_ok() { "ai" } else { "person" }),
        if result.is_ok() { "ok" } else { status },
    );
    finish(
        data(200, json!({"status": status})),
        result
            .is_ok()
            .then(|| view.renew(request.headers()))
            .flatten(),
    )
}
