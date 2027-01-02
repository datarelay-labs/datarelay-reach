//! Trusted Member Console routes. Mount the router at the gateway root.
use super::{digest, mfa, sign_in::Standing, MemberAuth, MemberRecord, MemberReload, SignIn};
use axum::{
    body::{to_bytes, Body},
    extract::{OriginalUri, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::Response,
    routing::{get, post},
    Router,
};
use futures_util::future::BoxFuture;
use reach_sync::Mutex;
use std::{collections::HashMap, sync::Arc};
use tokio_util::sync::CancellationToken;
use url::Url;

pub mod access;
mod admin;
pub mod api;
mod applications;
mod connection;
mod desktops;
mod groups;
mod model;
mod networks;
mod outcomes;
use model::{Block, Model, Post};
pub mod portal;
mod sign_ins;
pub const PREFIX: &str = "/native-login/member";
const PAGE: &str = "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>DataRelay Reach</title>";
const CSP: &str = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
const POLL_CSP: &str = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; script-src 'self'; connect-src 'self'";
const COPY_SCRIPT: &str = include_str!("copy.js");
const PENDING_SCRIPT: &str = include_str!("pending.js");

/// Operations supplied by the trusted workspace, keyed by the console identity.
pub trait Workspace: Send + Sync {
    fn revoke_scope<'a>(&'a self, _owner: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async { false })
    }
    fn revoke<'a>(&'a self, member: &'a str) -> BoxFuture<'a, bool>;
    /// Ends everything that is open for the owner and keeps what is saved.
    fn suspend<'a>(&'a self, _owner: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async { false })
    }
    fn site_status(&self, _member: &str, _site_id: &str) -> Option<&'static str> {
        None
    }
    fn disconnect<'a>(&'a self, _member: &'a str, _site: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async { false })
    }
    fn close_site<'a>(&'a self, _member: &'a str, _site_id: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async { false })
    }
    fn activate<'a>(
        &'a self,
        _member: &'a str,
        _site_id: &'a str,
    ) -> BoxFuture<'a, SiteActivation> {
        Box::pin(async { SiteActivation::ConnectViaAssistant })
    }
}

/// Fixed workspace outcomes that can appear in the Member Console.
pub enum SiteActivation {
    Ready,
    Login(String),
    AuthRequired,
    ConnectViaAssistant,
    InvalidInput,
    LimitExceeded,
    OutcomeUnknown,
    ReauthUnavailable,
    Capacity(&'static str),
    SiteBusy,
    SiteUnavailable,
    /// The saved sign-in could not be tried to an end (the site gave no answer to go by). It is kept and nobody has to sign in:
    /// the same call is made again in a moment.
    Unconfirmed,
    ViewerUnavailable,
}

impl SiteActivation {
    fn status(&self) -> crate::sites::Status {
        match self {
            Self::Ready => "OK",
            Self::Login(_) | Self::ViewerUnavailable => "VIEWER_UNAVAILABLE",
            Self::AuthRequired => "AUTH_REQUIRED",
            Self::ConnectViaAssistant => "CONNECT_VIA_ASSISTANT",
            Self::InvalidInput => "INVALID_INPUT",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
            Self::OutcomeUnknown => "OUTCOME_UNKNOWN",
            Self::ReauthUnavailable => "REAUTH_UNAVAILABLE",
            Self::Capacity(reason) => reason,
            Self::SiteBusy => "SITE_BUSY",
            Self::SiteUnavailable | Self::Unconfirmed => "SITE_UNAVAILABLE",
        }
    }
}

#[derive(Clone)]
pub struct Console {
    caller: Option<super::Caller>,
    mcp: Option<crate::mcp::Mcp>,
    auth: MemberAuth,
    workspace: Arc<dyn Workspace>,
    portal: Option<Arc<dyn portal::Portal>>,
    platform: Option<Arc<dyn api::Platform>>,
    pending: Arc<Mutex<Vec<Pending>>>,
    login_ttl_ms: u64,
    max_pending: usize,
    max_sessions: usize,
    desktop: bool,
    desktop_login: Option<crate::desktop_login::DesktopLogin>,
    sites: Option<crate::sites::Registry>,
    destination: Option<crate::sites::Destination>,
    generic: bool,
    profiles: Arc<Mutex<HashMap<String, Profile>>>,
    validating: Arc<Mutex<std::collections::HashSet<String>>>,
    outcomes: outcomes::Outcomes,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Profile {
    pub address: String,
    pub account: Option<String>,
    pub target: reach_netproxy::Target,
}

struct Pending {
    member: String,
    invitation: String,
    url: String,
    expires: u64,
    cancelled: CancellationToken,
}

impl Console {
    pub fn new(
        auth: MemberAuth,
        workspace: Arc<dyn Workspace>,
        login_ttl_ms: u64,
        max_pending: usize,
        max_sessions: usize,
    ) -> Result<Self, &'static str> {
        if !(1..=2_147_483_647).contains(&login_ttl_ms)
            || !(1..=64).contains(&max_pending)
            || !(1..=64).contains(&max_sessions)
        {
            return Err("Trusted member channel configuration required");
        }
        Ok(Self {
            outcomes: outcomes::Outcomes::new(auth.clock_ms()),
            auth,
            workspace,
            caller: None,
            mcp: None,
            portal: None,
            platform: None,
            pending: Default::default(),
            login_ttl_ms,
            max_pending,
            max_sessions,
            desktop: false,
            desktop_login: None,
            sites: None,
            destination: None,
            generic: false,
            profiles: Default::default(),
            validating: Default::default(),
        })
    }

    pub fn with_mcp(mut self, mcp: crate::mcp::Mcp) -> Self {
        self.mcp = Some(mcp);
        self
    }
    pub fn with_portal(mut self, portal: Arc<dyn portal::Portal>) -> Self {
        self.portal = Some(portal);
        self
    }

    /// What administers the machine around the accounts.
    pub fn with_platform(mut self, platform: Arc<dyn api::Platform>) -> Self {
        self.platform = Some(platform);
        self
    }

    pub fn with_sites(mut self, sites: crate::sites::Registry) -> Self {
        self.sites = Some(sites);
        self.generic = true;
        self
    }

    pub fn with_target(mut self, destination: crate::sites::Destination, generic: bool) -> Self {
        self.destination = Some(destination);
        self.generic = generic;
        self
    }

    fn profile(&self, member: &str) -> Option<Profile> {
        self.profiles.lock().unwrap().get(member).cloned()
    }

    /// Revalidate a configured legacy target for the trusted member's next binding.
    pub async fn prepare_profile(&self, member: &str) -> Option<Profile> {
        let fingerprint = self.auth.scope_access(member)?;
        let profile = self.profile(member)?;
        let kind = if profile.account.is_some() {
            crate::sites::Kind::Dp
        } else {
            crate::sites::Kind::Generic
        };
        let fresh = self
            .destination
            .as_ref()?
            .prepare(kind, profile.address.clone())
            .await
            .ok()?;
        if self.auth.is_closed()
            || self.auth.scope_access(member).as_deref() != Some(&fingerprint)
            || self.profile(member).as_ref() != Some(&profile)
            || fresh.origin != profile.target.origin
            || fresh.pin != profile.target.pin
        {
            return None;
        }
        Some(Profile {
            target: fresh,
            ..profile
        })
    }

    /// The deployment also mounts its trusted desktop route when enabling this return path.
    pub fn with_desktop_return(mut self) -> Self {
        self.desktop = true;
        self
    }

    pub fn with_desktop_login(mut self, login: crate::desktop_login::DesktopLogin) -> Self {
        self.desktop = true;
        self.desktop_login = Some(login);
        self
    }

    async fn revoke_member(&self, member: &str) -> bool {
        if let Some(desktop) = &self.desktop_login {
            let (workspace, desktop) =
                tokio::join!(self.workspace.revoke(member), desktop.revoke_member(member));
            return workspace && desktop;
        }
        self.workspace.revoke(member).await
    }

    pub fn auth(&self) -> &MemberAuth {
        &self.auth
    }

    pub fn router(&self) -> Router {
        let mut router = Router::new()
            .route("/native-login/member/join", get(joined_before))
            .route(
                "/native-login/member/portal/team",
                get(portal::teams_before),
            )
            .route(PREFIX, get(home))
            .route("/native-login/member/", get(home))
            .route("/native-login/member/pending", get(pending))
            .route(
                "/native-login/member/pending.js",
                get(|| async { script(PENDING_SCRIPT) }),
            )
            .route(
                "/native-login/member/copy.js",
                get(|| async { script(COPY_SCRIPT) }),
            )
            .route("/native-login/member/session", post(sign_in))
            .route("/native-login/member/session/code", post(second_factor))
            .route("/native-login/member/logout", post(logout))
            .route("/native-login/member/target", post(target));
        if self.sites.is_some() {
            router = router
                .route("/native-login/member/sites", post(site_action))
                .route("/native-login/member/batch", post(batch));
        }
        if self.portal.is_some() {
            router = router.merge(portal::routes()).merge(api::routes());
        }
        router.with_state(self.clone())
    }

    pub fn publish_login(&self, member: &str, url: &str, cancelled: CancellationToken) -> bool {
        let Some(url) = self.login_url(url) else {
            return false;
        };
        let now = (self.auth.config.clock)();
        let mut pending = self.pending.lock().unwrap();
        self.sweep(&mut pending, now);
        let state = self.auth.state.lock().unwrap();
        if state.closed
            || cancelled.is_cancelled()
            || !state.present(&self.auth.config, member)
            || pending.len() >= self.max_sessions * self.max_pending
            || pending
                .iter()
                .filter(|entry| entry.member == member)
                .count()
                >= self.max_pending
        {
            return false;
        }
        let Some(invitation) = state.scoped(member) else {
            return false;
        };

        pending.push(Pending {
            member: member.into(),
            invitation,
            url,
            expires: now.saturating_add(self.login_ttl_ms),
            cancelled,
        });
        true
    }

    pub fn login_link(&self, member: &str) -> Option<String> {
        let mut pending = self.pending.lock().unwrap();
        self.sweep(&mut pending, (self.auth.config.clock)());
        pending
            .iter()
            .rev()
            .find(|entry| entry.member == member)
            .map(|entry| entry.url.clone())
    }

    pub async fn reload(&self, members: &[MemberRecord]) -> Result<MemberReload, &'static str> {
        let changed = self.auth.reload(members)?;
        // A rotation preserves the configured target as in the reference channel.
        self.profiles
            .lock()
            .unwrap()
            .retain(|member, _| members.iter().any(|record| record.id == *member));
        self.pending
            .lock()
            .unwrap()
            .retain(|entry| !changed.ended.contains(&entry.member));
        let outcomes = futures_util::future::join_all(
            changed
                .ended
                .iter()
                .map(|member| self.revoke_member(member)),
        )
        .await;
        if outcomes.contains(&false) {
            return Err("Member workspace revocation incomplete");
        }
        Ok(changed)
    }

    pub fn close(&self) {
        self.auth.close();
        self.pending.lock().unwrap().clear();
        self.profiles.lock().unwrap().clear();
    }

    fn sweep(&self, pending: &mut Vec<Pending>, now: u64) {
        pending.retain(|entry| {
            entry.expires > now
                && !entry.cancelled.is_cancelled()
                && self.auth.scope_access(&entry.member).as_deref() == Some(&entry.invitation)
        });
    }

    fn login_url(&self, raw: &str) -> Option<String> {
        self.trusted_login_url(raw, false)
    }

    fn trusted_login_url(&self, raw: &str, site_ticket: bool) -> Option<String> {
        let url = Url::parse(raw).ok()?;
        (url.origin().ascii_serialization() == self.auth.config.origin
            && url.path().starts_with("/native-login/")
            && url.username().is_empty()
            && url.password().is_none()
            && (url.query().is_none()
                || site_ticket
                    && url
                        .query()
                        .is_some_and(|query| site_next(&format!("{}?{query}", url.path()))))
            && url.fragment().is_none())
        .then(|| url.into())
    }

    fn pending_html(&self, member: &str) -> String {
        let mut pending = self.pending.lock().unwrap();
        self.sweep(&mut pending, (self.auth.config.clock)());
        let links = pending
            .iter()
            .filter(|entry| entry.member == member)
            .enumerate()
            .map(|(index, entry)| {
                format!(
                    "<li><a href=\"{}\">Open trusted login {}</a> (expires {})</li>",
                    escape(&entry.url),
                    index + 1,
                    crate::sites::iso_date(entry.expires)
                )
            })
            .collect::<String>();
        if self.portal.is_some() {
            // Nothing waits: nothing is said. The page asks again by itself, so a new link appears here.
            return if links.is_empty() {
                String::new()
            } else {
                format!(
                    "<h2>Finish signing in</h2><ul>{}</ul>",
                    links.replace("Open trusted login", "Open sign-in page")
                )
            };
        }
        if links.is_empty() {
            "<p>None. Approve a connection in your assistant, then this page lists the link.</p>"
                .into()
        } else {
            format!("<ul>{links}</ul><p>If the sign-in page stays blank or shows a server error, it reloads itself up to three times. If it still does not appear, close it and use Start or redo sign-in for a new link.</p>")
        }
    }
}

pub(crate) fn escape(value: &str) -> String {
    let mut escaped = String::new();
    for c in value.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            c => escaped.push(c),
        }
    }
    escaped
}

fn response(status: StatusCode, content_type: &str, body: impl Into<Body>) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .body(body.into())
        .unwrap()
}

fn script(source: &'static str) -> Response {
    secured(
        response(StatusCode::OK, "text/javascript; charset=utf-8", source),
        false,
    )
}

fn status(code: StatusCode) -> Response {
    response(
        code,
        "text/plain; charset=utf-8",
        code.canonical_reason().unwrap_or(""),
    )
}

fn secured(mut reply: Response, poll: bool) -> Response {
    for (name, value) in [
        ("cache-control", "no-store"),
        ("referrer-policy", "same-origin"),
        ("x-content-type-options", "nosniff"),
        ("content-security-policy", if poll { POLL_CSP } else { CSP }),
    ] {
        reply
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    reply
}

pub(crate) fn html(code: StatusCode, body: String, poll: bool) -> Response {
    secured(
        response(code, "text/html; charset=utf-8", format!("{PAGE}{body}")),
        poll,
    )
}

/// A page outside the portal, in the look all of them have.
pub(crate) fn shown(code: StatusCode, body: &str) -> Response {
    let mut reply = secured(
        response(
            code,
            "text/html; charset=utf-8",
            crate::shell::document(body),
        ),
        false,
    );
    let headers = reply.headers_mut();
    let policy = headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
    let policy = HeaderValue::from_str(&format!("{policy}{}", crate::shell::LOOK)).unwrap();
    headers.insert(header::CONTENT_SECURITY_POLICY, policy);
    reply
}

fn redirect(location: &str, secure: bool) -> Response {
    let mut reply = response(
        StatusCode::SEE_OTHER,
        "text/plain; charset=utf-8",
        format!("See Other. Redirecting to {location}"),
    );
    let Ok(mut value) = HeaderValue::from_str(location) else {
        return status(StatusCode::INTERNAL_SERVER_ERROR);
    };
    value.set_sensitive(true);
    reply.headers_mut().insert(header::LOCATION, value);
    if secure {
        secured(reply, false)
    } else {
        reply
    }
}

pub(crate) fn set_cookie(mut reply: Response, cookie: HeaderValue) -> Response {
    reply.headers_mut().append(header::SET_COOKIE, cookie);
    reply
}

fn opaque(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// The administration page somebody was on the way to: the one a new address of Reach is confirmed at, among others.
/// The way on after a sign-in. Whether an administration page is one of this person's is asked once they are known.
fn onward(next: &str) -> String {
    if !admin_next(next) {
        return next.to_owned();
    }
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair("next", next);
    format!("{PREFIX}/?{}", query.finish())
}

fn admin_next(value: &str) -> bool {
    value
        .strip_prefix("/native-login/member/portal/administration")
        .is_some_and(|rest| rest.is_empty() || rest.strip_prefix('/').is_some_and(portal::is_task))
}

fn site_next(value: &str) -> bool {
    if admin_next(value) {
        return true;
    }
    let id = |value: &str| {
        value.len() == 36
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b'-')
    };
    let Some(query) = value.strip_prefix("/native-login/site-add?") else {
        return false;
    };
    if let Some(value) = query.strip_prefix("request=") {
        return id(value);
    }
    query.strip_prefix("site_id=").is_some_and(|value| {
        value
            .split_once("&workspace=")
            .map_or_else(|| id(value), |(site, workspace)| id(site) && id(workspace))
    })
}

fn fields(input: &[u8], limit: usize) -> Option<HashMap<String, String>> {
    let mut fields = HashMap::new();
    for (key, value) in url::form_urlencoded::parse(input) {
        if fields.len() == limit
            || fields
                .insert(key.into_owned(), value.into_owned())
                .is_some()
        {
            return None;
        }
    }
    Some(fields)
}

async fn form(
    request: Request,
    limit: usize,
    parameters: usize,
) -> Option<HashMap<String, String>> {
    if !request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
    {
        return Some(HashMap::new());
    }
    let bytes = to_bytes(request.into_body(), limit).await.ok()?;
    fields(&bytes, parameters)
}

fn resume_field(resume: Option<&str>) -> String {
    resume.map_or_else(String::new, |resume| {
        format!("<input type=\"hidden\" name=\"resume\" value=\"{resume}\">")
    })
}

/// The sign-in form, with what the person needs to know about it. What they were on the way to goes along.
fn sign_in_page(
    console: &Console,
    code: StatusCode,
    notice: Option<(&str, &str, &str)>,
    resume: Option<&str>,
    next: Option<&str>,
) -> Response {
    let origin = &console.auth.config.origin;
    let mut hidden = resume_field(resume);
    if let Some(next) = next {
        hidden.push_str(&format!(
            "<input type=\"hidden\" name=\"next\" value=\"{}\">",
            escape(next)
        ));
    }
    let mut model = Model::login(origin);
    let mut told = String::new();
    if let Some((tone, title, text)) = notice {
        told = format!(
            "<p role=\"alert\"><strong>{}</strong> {}</p>",
            escape(title),
            escape(text)
        );
        model = model.notice(tone, title, text);
    }
    portal::styled(
        console,
        code,
        if console.portal.is_none() {
            // The standalone console keeps the page the Node gateway serves.
            format!("<h1>Sign in to DataRelay Reach</h1>{told}<p>Gateway: <strong>{}</strong></p><form method=\"post\" action=\"{PREFIX}/session\">{hidden}<label>Username <input name=\"member\" autocomplete=\"username\" required></label> <label>Invitation code <input name=\"code\" type=\"password\" autocomplete=\"off\" required></label> <button>Sign in</button></form><p>Use your own invitation code here. Never enter your DP password on this page.</p>", escape(origin))
        } else {
            format!("<h1>Welcome to DataRelay Reach</h1>{told}<p>Address: <strong>{}</strong></p><form method=\"post\" action=\"{PREFIX}/session\">{hidden}<label>Username <input name=\"member\" autocomplete=\"username\" required></label> <label>Password <input name=\"password\" type=\"password\" autocomplete=\"current-password\" required></label> <button>Sign in</button></form><p>Use your Reach account here. Never enter the password of an application on this page.</p>", escape(origin))
        },
        false,
        model,
    )
}

/// An address from before there were accounts.
async fn joined_before(State(console): State<Console>) -> Response {
    sign_in_page(
        &console,
        StatusCode::OK,
        Some((
            "info",
            "Enrollment codes are not used any more",
            "Your administrator makes your account and gives you a username and an initial password. Sign in with them here.",
        )),
        None,
        None,
    )
}

/// Where a person goes who has to choose a password first.
fn password_page(resume: Option<&str>, next: Option<&str>) -> Response {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    if let Some(resume) = resume {
        query.append_pair("resume", resume);
    }
    if let Some(next) = next {
        query.append_pair("next", next);
    }
    let query = query.finish();
    let mark = if query.is_empty() { "" } else { "?" };
    redirect(&format!("{PREFIX}/portal/password{mark}{query}"), true)
}

/// The answer to a page or an action of a browser that is not signed in: why not, and the form to sign in.
fn signed_out(console: &Console, headers: &HeaderMap) -> Response {
    signed_out_on(console, headers, None)
}

/// The same, for a page to come back to after signing in.
fn signed_out_on(console: &Console, headers: &HeaderMap, next: Option<&str>) -> Response {
    if console.portal.is_some() && console.auth.standing(headers) == Standing::PasswordNeeded {
        return password_page(None, next);
    }
    let message = console
        .auth
        .standing(headers)
        .message()
        .unwrap_or("Sign in to Reach to open this page.");
    sign_in_page(
        console,
        StatusCode::UNAUTHORIZED,
        Some(("warning", "Sign-in needed", message)),
        None,
        next,
    )
}

async fn home(
    State(console): State<Console>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    if console.auth.state.lock().unwrap().closed {
        return status(StatusCode::SERVICE_UNAVAILABLE);
    }
    let query = fields(uri.query().unwrap_or_default().as_bytes(), 64).unwrap_or_default();
    let resume = query
        .get("resume")
        .map(String::as_str)
        .filter(|v| opaque(v));
    // A link somebody opened before signing in, which goes on afterwards.
    let next = query
        .get("next")
        .map(String::as_str)
        .filter(|v| site_next(v) || (console.desktop && desktop_next(v)));
    let hidden = resume_field(resume);
    let Some((actor, cookie)) = portal::actor(&console, &headers) else {
        if console.portal.is_some() && console.auth.standing(&headers) == Standing::PasswordNeeded {
            return password_page(resume, next);
        }
        let (code, notice) = match console.auth.standing(&headers).message() {
            Some(message) => (StatusCode::OK, Some(("warning", "Signed out", message))),
            None => (StatusCode::OK, None),
        };
        return sign_in_page(&console, code, notice, resume, next);
    };
    if let Some(next) = next {
        // Where somebody was going may be a page this person has no part in: another person signed in on this browser before.
        let next = if portal::may_open(&console, &actor.member, next) {
            next.to_owned()
        } else {
            model::path("overview")
        };
        return set_cookie(redirect(&next, true), cookie);
    }
    let member = actor.member.clone();
    let profile = console.profile(&member);
    if let Some(resume) = resume.filter(|_| console.sites.is_some() || profile.is_some()) {
        return set_cookie(
            redirect(&format!("/authorize?resume={resume}"), true),
            cookie,
        );
    }
    let mut model = Model::member("applications", &console.auth.display_member(&member));
    model.scope_drafts(&member, &headers);
    model.zone(&api::zone(&console, &member));
    if console.auth.admin(&member) {
        model.team_menu(false)
    }
    let manager = match &console.sites {
        Some(sites) => match sites.list(&member) {
            Ok(sites) => {
                let data = match &console.portal {
                    Some(api) => api.summary(&actor).await.ok(),
                    None => None,
                };
                render_sites(&console, &member, sites, data.as_ref(), &mut model)
            }
            Err(_) => {
                return set_cookie(
                    secured(status(StatusCode::INTERNAL_SERVER_ERROR), false),
                    cookie,
                )
            }
        },
        None => match profile {
            Some(profile) => match profile.account {
                Some(account) => {
                    let trust = if profile.target.source == reach_netproxy::Source::Ca {
                        "certificate verified"
                    } else {
                        "operator-approved key"
                    };
                    model.subtitle = Some(format!(
                        "Your DP: {} as {account} ({trust})",
                        profile.address
                    ));
                    format!(
                        "<p>Your DP: <strong>{}</strong> as <strong>{}</strong> ({trust})</p>",
                        escape(&profile.address),
                        escape(&account)
                    )
                }
                None => {
                    model.subtitle =
                        Some(format!("Your web application: {}", profile.target.origin));
                    format!(
                        "<p>Your web application: <strong>{}</strong></p>",
                        escape(&profile.target.origin)
                    )
                }
            },
            None => {
                let help = "Enter your DP address and your DP account name, or the HTTPS address of a web application.";
                model.subtitle = Some(help.into());
                format!("<p>{help}</p>")
            }
        },
    };
    let dp_button = if console.sites.is_some() {
        "Add DP"
    } else {
        "Save"
    };
    let generic_button = if console.sites.is_some() {
        "Add web application"
    } else {
        "Save web application"
    };
    let generic = if console.generic {
        format!("<form method=\"post\" action=\"{PREFIX}/target\">{hidden}<label>Web application HTTPS origin <input name=\"genericOrigin\" type=\"url\" required></label> <button>{generic_button}</button></form>")
    } else {
        String::new()
    };
    model.register(
        console.generic,
        dp_button,
        generic_button,
        console.portal.is_some(),
    );
    let links = if console.portal.is_some() {
        portal::links(console.auth.admin(&member))
    } else {
        String::new()
    };
    let poll_script = format!(r#"<script defer src="{PREFIX}/pending.js"></script>"#);
    let waiting = if console.portal.is_some() {
        ""
    } else {
        "<h2>Pending trusted logins</h2>"
    };
    let logout_note = if console.portal.is_some() {
        connection::LOGOUT
    } else {
        ""
    };
    set_cookie(portal::styled(&console,StatusCode::OK, format!("{links}<h1>Signed in as {}</h1>{manager}<form method=\"post\" action=\"{PREFIX}/target\">{hidden}<label>DP address <input name=\"address\" required></label> <label>DP account <input name=\"account\" required></label> <button>{dp_button}</button></form>{generic}{waiting}<div id=\"pending-logins\">{}</div>{poll_script}<form method=\"post\" action=\"{PREFIX}/logout\">{logout_note}<button>Sign out</button></form>", escape(&member), console.pending_html(&member)), true,model), cookie)
}

async fn pending(State(console): State<Console>, headers: HeaderMap) -> Response {
    let reply = match console.auth.renew(&headers) {
        Some((member, cookie)) => set_cookie(
            response(
                StatusCode::OK,
                "text/html; charset=utf-8",
                console.pending_html(&member),
            ),
            cookie,
        ),
        None => status(StatusCode::UNAUTHORIZED),
    };
    secured(reply, false)
}

fn check_post(console: &Console, headers: &HeaderMap) -> Option<Response> {
    if console.auth.state.lock().unwrap().closed {
        Some(status(StatusCode::SERVICE_UNAVAILABLE))
    } else if !console.auth.same_origin(headers) {
        Some(status(StatusCode::FORBIDDEN))
    } else {
        None
    }
}

/// A page of the desktops' own that signing in may lead on to: the Native Login form and the person's view.
fn desktop_next(value: &str) -> bool {
    ["/native-login/desktop/", "/native-login/desktop-view/"]
        .iter()
        .any(|prefix| value.strip_prefix(prefix).is_some_and(opaque))
}

async fn sign_in(State(console): State<Console>, request: Request) -> Response {
    if let Some(reply) = check_post(&console, request.headers()) {
        return reply;
    }
    let headers = request.headers().clone();
    let Some(form) = form(request, 2048, 4).await else {
        return status(StatusCode::BAD_REQUEST);
    };
    let resume = form.get("resume").filter(|v| opaque(v));
    let next = form
        .get("next")
        .filter(|v| site_next(v) || (console.desktop && desktop_next(v)));
    let given = if console.portal.is_some() {
        "password"
    } else {
        "code"
    };
    let (Some(member), Some(code)) = (form.get("member"), form.get(given)) else {
        return status(StatusCode::FORBIDDEN);
    };
    if form.len() != 2 + usize::from(resume.is_some()) + usize::from(next.is_some()) {
        return status(StatusCode::FORBIDDEN);
    }
    let answer = {
        let (auth, member, code) = (console.auth.clone(), member.clone(), code.clone());
        sign_ins::apart(move || auth.sign_in(&headers, &member, &code)).await
    };
    let going = Going {
        resume: resume.map(String::as_str),
        next: next.map(String::as_str),
    };
    answered(&console, member, going, answer, None)
}

/// Where the person was on the way to.
#[derive(Clone, Copy)]
struct Going<'a> {
    resume: Option<&'a str>,
    next: Option<&'a str>,
}

/// The code that belongs to a right password.
async fn second_factor(State(console): State<Console>, request: Request) -> Response {
    if let Some(reply) = check_post(&console, request.headers()) {
        return reply;
    }
    let headers = request.headers().clone();
    let Some(form) = form(request, 2048, 6).await else {
        return status(StatusCode::BAD_REQUEST);
    };
    let going = Going {
        resume: form.get("resume").map(String::as_str).filter(|v| opaque(v)),
        next: form
            .get("next")
            .map(String::as_str)
            .filter(|v| site_next(v) || (console.desktop && desktop_next(v))),
    };
    let (Some(attempt), Some(member), Some(method), Some(code)) = (
        form.get("attempt").filter(|v| opaque(v)),
        form.get("member"),
        form.get("method"),
        form.get("code"),
    ) else {
        return status(StatusCode::FORBIDDEN);
    };
    if console.portal.is_none() || !matches!(method.as_str(), "totp" | "recovery_code") {
        return status(StatusCode::FORBIDDEN);
    }
    let answer = {
        let (auth, attempt, code) = (console.auth.clone(), attempt.clone(), code.clone());
        let recovery = method == "recovery_code";
        sign_ins::apart(move || {
            let given = if recovery {
                mfa::Given::Recovery(&code)
            } else {
                mfa::Given::Code(&code)
            };
            auth.second_factor(&headers, &attempt, given)
        })
        .await
    };
    answered(&console, member, going, answer, Some(attempt))
}

/// Asks for the code of the attempt.
fn factor_page(
    console: &Console,
    code: StatusCode,
    member: &str,
    attempt: &str,
    going: Going<'_>,
    notice: Option<(&str, &str)>,
) -> Response {
    let mut hidden = resume_field(going.resume);
    for (name, value) in [
        ("next", going.next),
        ("attempt", Some(attempt)),
        ("member", Some(member)),
    ] {
        if let Some(value) = value {
            hidden.push_str(&format!(
                "<input type=\"hidden\" name=\"{name}\" value=\"{}\">",
                escape(value)
            ));
        }
    }
    let mut model = Model::second_factor(member);
    let mut told = String::new();
    if let Some((title, text)) = notice {
        told = format!(
            "<p role=\"alert\"><strong>{}</strong> {}</p>",
            escape(title),
            escape(text)
        );
        model = model.notice("critical", title, text);
    }
    portal::styled(
        console,
        code,
        format!("<h1>Enter your code</h1>{told}<p>The password of <strong>{}</strong> is right. Enter the code your authenticator app shows for DataRelay Reach, or one of your recovery codes.</p><form method=\"post\" action=\"{PREFIX}/session/code\">{hidden}<fieldset><legend>Verification method</legend><label><input type=\"radio\" name=\"method\" value=\"totp\" checked> Authenticator code</label> <label><input type=\"radio\" name=\"method\" value=\"recovery_code\"> Recovery code</label></fieldset><label>Code <input name=\"code\" autocomplete=\"one-time-code\" required></label> <button>Verify</button></form><p><a href=\"{PREFIX}/\">Start again</a></p>", escape(member)),
        false,
        model,
    )
}

/// The page that follows what came of a sign-in. `attempt` names the one a code was given for.
fn answered(
    console: &Console,
    member: &str,
    going: Going<'_>,
    answer: Option<SignIn>,
    attempt: Option<&String>,
) -> Response {
    let refused = |code: StatusCode, title: &str, message: &str| {
        if console.portal.is_none() {
            return status(code);
        }
        sign_in_page(
            console,
            code,
            Some(("critical", title, message)),
            going.resume,
            going.next,
        )
    };
    match answer.unwrap_or(SignIn::Unavailable) {
        SignIn::Accepted(cookie) if console.auth.person_must_change(member) => {
            set_cookie(password_page(going.resume, going.next), cookie)
        }
        SignIn::Accepted(cookie) => {
            let location = going.next.map(onward).unwrap_or_else(|| {
                going
                    .resume
                    .map_or_else(|| format!("{PREFIX}/"), |v| format!("{PREFIX}/?resume={v}"))
            });
            set_cookie(redirect(&location, true), cookie)
        }
        SignIn::SecondFactor(attempt) if console.portal.is_some() => {
            factor_page(console, StatusCode::OK, member, &attempt, going, None)
        }
        SignIn::SecondFactor(_) => status(StatusCode::FORBIDDEN),
        SignIn::Expired => refused(
            StatusCode::FORBIDDEN,
            "Start again",
            "The time to enter a code was over, or your account changed meanwhile. Sign in with your password again.",
        ),
        SignIn::Disabled => refused(
            StatusCode::FORBIDDEN,
            "Account disabled",
            "An administrator disabled this account. Ask your administrator to enable it.",
        ),
        SignIn::Denied => match attempt {
            Some(attempt) => factor_page(
                console,
                StatusCode::FORBIDDEN,
                member,
                attempt,
                going,
                Some((
                    "Not signed in",
                    "This code is not right, or it was used before. Wait for the next one in your app and enter it.",
                )),
            ),
            None => refused(
                StatusCode::FORBIDDEN,
                "Not signed in",
                "The username and the password do not go together. Check both. After several failed tries, signing in with that name pauses for a short time.",
            ),
        },
SignIn::Busy=>{let mut reply=refused(StatusCode::TOO_MANY_REQUESTS,"Busy","Password checks are busy. Try again in 2 seconds.");reply.headers_mut().insert(header::RETRY_AFTER,HeaderValue::from_static("2"));reply}
        SignIn::Locked { retry_after_ms } => {
            let seconds = retry_after_ms.div_ceil(1000).max(1);
            let what = if attempt.is_some() || retry_after_ms > console.auth.config.lockout_ms {
                format!("Several wrong codes were entered for this username. Signing in with it is paused for {seconds} seconds. Browsers that are signed in, AI connections and open Work go on. If you lost your authenticator app and your recovery codes, ask your administrator to reset them.")
            } else {
                format!("Several wrong passwords were entered for this username. Signing in with it is paused for {seconds} seconds. Browsers that are signed in, AI connections and open Work go on. Try again after that. If you do not know your password, ask your administrator to reset it.")
            };
            let mut reply = refused(StatusCode::TOO_MANY_REQUESTS, "Sign-in paused", &what);
            reply
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
            reply
        }
        SignIn::Unavailable => refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "Reach is not ready",
            "Reach is starting or stopping. Nothing is wrong with your password. Try again in a minute.",
        ),
    }
}

/// Ends this browser's own Reach session and nothing else.
async fn logout(State(console): State<Console>, headers: HeaderMap) -> Response {
    if let Some(reply) = check_post(&console, &headers) {
        return reply;
    }
    let auth = console.auth.clone();
    let result = sign_ins::apart(move || auth.logout(&headers)).await;
    sign_ins::ended(
        result.map_or(Err("Unavailable"), |done| done.map(|_| ())),
        &format!("{PREFIX}/"),
    )
}

fn normalized_auth(state: Option<&str>) -> &str {
    match state {
        Some(
            value @ ("ready" | "expired" | "login_required" | "unavailable" | "saved" | "human"
            | "open" | "rejected_by_site" | "unreadable" | "empty" | "corrupt"),
        ) => value,
        None | Some("none") => "none",
        Some("too_old" | "upstream_expired" | "native_expired") => "expired",
        _ => "unavailable",
    }
}

#[test]
fn normalize_site_status() {
    for state in [
        "ready",
        "expired",
        "login_required",
        "unavailable",
        "saved",
        "human",
        "open",
        "none",
    ] {
        assert_eq!(normalized_auth(Some(state)), state);
    }
    assert_eq!(normalized_auth(None), "none");
    assert_eq!(normalized_auth(Some("unknown")), "unavailable");
}

fn render_sites(
    console: &Console,
    member: &str,
    sites: Vec<crate::sites::Site>,
    data: Option<&portal::Summary>,
    model: &mut Model,
) -> String {
    let mut html = "<h2>Registered sites</h2><p>Settings and management. To sign in to a site, open the link your assistant gives you; you do not need this page.</p>".to_owned();
    if console.portal.is_some() {
        html="<h2>Registered sites</h2><p>Check the Reach logo and target origin in the trusted viewer. Sign in on the site and return control. Reach login and AI client grants are separate.</p>".into();
    }
    for site in sites {
        let raw = console
            .workspace
            .site_status(member, &site.site_id.to_string());
        let auth = normalized_auth(raw);
        let label = match auth {
            "ready" => "Signed in",
            "open" => "Not signed in \u{b7} public pages open without a sign-in",
            "saved" => "Saved sign-in · account unverified",
            "human" => "Human control · return control in the trusted viewer",
            "unavailable" => "Unavailable · reconnect",
            "rejected_by_site" => "Sign-in required · the application did not accept the saved one",
            "unreadable" | "empty" | "corrupt" => "Sign-in required · the saved one cannot be used",
            "expired" => "Session expired. Use Start or redo sign-in.",
            "login_required" => {
                "Sign-in in progress. Open the trusted login below, or start again."
            }
            _ => "Not signed in",
        };
        let account = site.account.as_deref().map_or_else(String::new, |account| {
            format!(
                "Requested DP account {} (not identity proof) ",
                escape(account)
            )
        });
        let id = site.site_id;
        let alias = escape(&site.alias);
        let origin = escape(&site.origin);
        let heading = format!(r#"<h3 id="site-{id}">{alias}</h3>"#);
        let engines = if console.portal.is_none() {
            "Registered · Browser enabled · Native API unavailable".to_owned()
        } else if matches!(site.kind, crate::sites::Kind::Dp) {
            "Registered · Browser enabled · Native API per Work".into()
        } else {
            "Registered · Browser enabled".into()
        };
        let form = format!(
            r#"<form method="post" action="{PREFIX}/sites"><input type="hidden" name="site_id" value="{id}">"#
        );
        let fields = format!(
            r#"<label>Alias <input name="alias" maxlength="300" value="{alias}"></label> <label>HTTPS origin <input name="origin" value="{origin}"></label> {account}"#
        );
        let status = format!(r#"<span data-auth="{auth}">{label}</span>"#);
        let save = r#"<button name="action" value="update">Save changes</button>"#;
        let remove = r#"<button name="action" value="remove">Delete</button>"#;
        let login = r#"<button name="action" value="login">Start or redo sign-in</button> <button name="action" value="close">End working session for this app across all Work</button>"#;
        // The standalone console has a byte-for-byte Node contract and no Work authority.
        if console.portal.is_none() {
            html.push_str(&format!(
                "{heading}<p>{engines}</p>{form}{fields}{status} {save} {login} {remove}</form>"
            ));
            continue;
        }
        let actions = r#"<button name="action" value="test">Test destination</button><button name="action" value="disconnect">Disconnect and forget saved sign-in</button>"#;
        let kind = match site.kind {
            crate::sites::Kind::Generic => "Web application",
            crate::sites::Kind::Dp => "DP",
        };
        let (connection, api) = console.connections(&site, raw.unwrap_or("none"), data);
        let projection = connection.html()
            + &api
                .as_ref()
                .map_or_else(String::new, connection::Connection::html);
        let status = format!(
            r#"<span data-auth="{auth}">{}</span>"#,
            connection.state.label()
        );
        let login = format!(
            r#"<button name="action" value="login">{}</button>"#,
            connection.state.sign_in_label()
        );
        let close = r#"<button name="action" value="close">End working session for this app across all Work</button>"#;
        let (_, line) = portal::work_facts(data, &id.to_string(), false);
        model.site(&site, engines.clone(), auth, line.clone(), connection, api);
        let work = format!("<p>{}</p>", escape(&line));
        html.push_str(&format!(
            "<article>{heading}{projection}{form}
<section><h4>Registration</h4><p>{kind} · {engines}</p>{fields}{save} {remove}</section>
<section><h4>Authentication</h4>{status} {actions} {login} {close}</section></form>
<section><h4>Work</h4>{work}</section></article>"
        ));
    }
    html.push_str(&format!("<form method=\"post\" action=\"{PREFIX}/batch\"><label>Web application HTTPS origins (one per line) <textarea name=\"origins\"></textarea></label> <label>DP address and account (one pair per line, separated by a space) <textarea name=\"dp\"></textarea></label> <button>Add sites</button></form>"));
    if let Some(portal) = &console.portal {
        let targets = portal.desktop_targets(member);
        for t in &targets {
            model.desktop_registration(t, data);
        }
        html.push_str(&portal::desktop_section(&targets, data));
    }
    html
}

impl Console {
    fn commit_for<T>(
        &self,
        headers: &HeaderMap,
        member: &str,
        denied: crate::sites::Status,
        action: impl FnOnce() -> Result<T, crate::sites::Status>,
    ) -> Result<T, crate::sites::Status> {
        let token = super::console_token(headers).ok_or(denied)?;
        let _changing = self.auth.changing.lock().unwrap();
        let state = self.auth.state.lock().unwrap();
        if !state.signed_in(&self.auth.config, &digest(token.as_bytes()), member)
            || !state.live_browser(
                &digest(token.as_bytes()),
                state.person_of(member),
                self.auth.clock_ms(),
                &self.auth.config,
            )
        {
            return Err(denied);
        }
        action()
    }

    /// Writes a registration while the browser, the person and the engines the applications need are what they were when it was
    /// asked for. `kinds` is empty when something is only taken away, which needs no engine.
    fn commit_sites<T>(
        &self,
        headers: &HeaderMap,
        member: &str,
        kinds: &[crate::sites::Kind],
        action: impl FnOnce() -> Result<T, crate::sites::Status>,
    ) -> Result<T, crate::sites::Status> {
        use super::team::Engine;
        let _changing = self.auth.changing.lock().unwrap();
        let cookie = digest(
            super::console_token(headers)
                .ok_or("AUTH_REQUIRED")?
                .as_bytes(),
        );
        let state = self.auth.state.lock().unwrap();
        if self
            .caller
            .as_ref()
            .is_some_and(|caller| !state.accepts(caller))
            || !state.signed_in(&self.auth.config, &cookie, member)
            || !state.live_browser(
                &cookie,
                state.person_of(member),
                self.auth.clock_ms(),
                &self.auth.config,
            )
            || !kinds.is_empty()
                && !MemberAuth::allowed(&state, member, Engine::Browser)
                && (kinds.contains(&crate::sites::Kind::Generic)
                    || !MemberAuth::allowed(&state, member, Engine::Api))
        {
            return Err("AUTH_REQUIRED");
        }
        action()
    }
    async fn add(
        &self,
        headers: &HeaderMap,
        member: &str,
        entries: Vec<crate::sites::Entry>,
    ) -> Result<(), crate::sites::Status> {
        let sites = self.sites.as_ref().ok_or("INVALID_INPUT")?;
        let _reservation = sites.reserve(member, None)?;
        let added = sites
            .prepare_entries(member, entries, self.auth.config.clock)
            .await?;
        let kinds: Vec<_> = added.iter().map(|s| s.kind).collect();
        self.commit_sites(headers, member, &kinds, || sites.add(member, added))
    }
}

impl Console {
    /// Changes a registration the caller has reserved, or takes it away. A new address ends what is open under the old one.
    async fn change_site(
        &self,
        headers: &HeaderMap,
        member: &str,
        site: &crate::sites::Site,
        next: Option<crate::sites::Change>,
    ) -> Result<(), crate::sites::Status> {
        let sites = self.sites.as_ref().ok_or("INVALID_INPUT")?;
        let next = match next {
            Some(change) => Some(
                sites
                    .prepare_change(site, change, (self.auth.config.clock)())
                    .await?,
            ),
            None => None,
        };
        let kinds: &[_] = if next.is_some() { &[site.kind] } else { &[] };
        self.commit_sites(headers, member, kinds, || Ok(()))?;
        if next.as_ref().is_none_or(|next| next.origin != site.origin)
            && !self
                .workspace
                .close_site(member, &site.site_id.to_string())
                .await
        {
            return Err("OUTCOME_UNKNOWN");
        }
        self.commit_sites(headers, member, kinds, || sites.change(member, site, next))
    }

    /// The page that says why something about an application was not done.
    fn site_refused(&self, code: StatusCode, title: &str, status: &str, plain: String) -> Response {
        if self.portal.is_none() {
            return html(code, plain, false);
        }
        shown(
            code,
            &format!(
                "<h1>{title}</h1><p>{}</p>{}<p><a href=\"{PREFIX}/\">Applications</a></p>",
                applications::words(match status {
                    "class_full" | "over_share" | "personal_limit" | "memory"
                    | "memory_pressure" | "files" | "cpu" | "usage_unavailable" => "CAPACITY_WAIT",
                    "SITE_BUSY" => "SITE_BUSY",
                    "LIMIT_EXCEEDED" => "LIMIT_EXCEEDED",
                    "AUTH_REQUIRED" => "AUTH_REQUIRED",
                    "VIEWER_UNAVAILABLE" => "VIEWER_UNAVAILABLE",
                    "CONNECT_VIA_ASSISTANT" => "CONNECT_VIA_ASSISTANT",
                    "REAUTH_UNAVAILABLE" => "REAUTH_UNAVAILABLE",
                    "INVALID_INPUT" => "INVALID_INPUT",
                    "SITE_UNAVAILABLE" => "SITE_UNAVAILABLE",
                    _ => "OUTCOME_UNKNOWN",
                }),
                crate::shell::facts(&[("Code", status)])
            ),
        )
    }
}

struct Validation<'a> {
    console: &'a Console,
    member: &'a str,
}

impl Drop for Validation<'_> {
    fn drop(&mut self) {
        self.console.validating.lock().unwrap().remove(self.member);
    }
}

impl Console {
    async fn save_profile(
        &self,
        headers: &HeaderMap,
        member: &str,
        entry: crate::sites::Entry,
    ) -> Result<(), crate::sites::Status> {
        let destination = self.destination.as_ref().ok_or("INVALID_INPUT")?;
        if !self.validating.lock().unwrap().insert(member.to_owned()) {
            return Err("SITE_BUSY");
        }
        let _validation = Validation {
            console: self,
            member,
        };
        let kind = if entry.account.is_some() {
            crate::sites::Kind::Dp
        } else {
            crate::sites::Kind::Generic
        };
        let target = destination.prepare(kind, entry.origin.clone()).await?;
        self.commit_sites(headers, member, &[kind], || {
            self.profiles.lock().unwrap().insert(
                member.to_owned(),
                Profile {
                    address: entry.origin.trim().into(),
                    account: entry.account,
                    target,
                },
            );
            Ok(())
        })
    }
}

async fn target(State(console): State<Console>, request: Request) -> Response {
    if let Some(reply) = check_post(&console, request.headers()) {
        return reply;
    }
    let headers = request.headers().clone();
    let Some(form) = form(request, 2048, 4).await else {
        return status(StatusCode::BAD_REQUEST);
    };
    let Some((member, cookie)) = console
        .auth
        .renew(&headers)
        .filter(|(m, _)| console.auth.signs_in(m))
    else {
        return status(StatusCode::UNAUTHORIZED);
    };
    let resume = form.get("resume").filter(|value| opaque(value));
    let generic = console.generic
        && form.contains_key("genericOrigin")
        && form.len() == 1 + usize::from(resume.is_some());
    let entry = if generic {
        crate::sites::Entry {
            origin: form["genericOrigin"].trim().into(),
            account: None,
            alias: None,
        }
    } else {
        let valid = form.len() == 2 + usize::from(resume.is_some())
            && form
                .get("address")
                .is_some_and(|v| v.encode_utf16().count() <= 300)
            && form
                .get("account")
                .is_some_and(|v| crate::sites::valid_account(v));
        if !valid {
            return set_cookie(
                html(
                    StatusCode::BAD_REQUEST,
                    "<h1>DP target not accepted</h1><p>Check the address and account name.</p>"
                        .into(),
                    false,
                ),
                cookie,
            );
        }
        crate::sites::Entry {
            origin: form["address"].clone(),
            account: Some(form["account"].clone()),
            alias: None,
        }
    };
    let result = if console.sites.is_some() {
        console.add(&headers, &member, vec![entry]).await
    } else {
        console.save_profile(&headers, &member, entry).await
    };
    let reply = match result {
        Ok(()) => {
            let location = resume.map_or_else(|| format!("{PREFIX}/"), |resume| format!("/authorize?resume={resume}"));
            redirect(&location, true)
        }
        Err("SITE_BUSY") => status(StatusCode::TOO_MANY_REQUESTS),
        Err(error) if generic => console.site_refused(StatusCode::BAD_REQUEST, "Web application not accepted", error, "<h1>Web application not accepted</h1><p>Check the HTTPS origin and its certificate.</p>".into()),
        Err(error) => console.site_refused(StatusCode::BAD_REQUEST, "DP target not accepted", error, "<h1>DP target not accepted</h1><p>This DP address cannot be used. Check the address, its HTTPS certificate and your operator's policy.</p>".into()),
    };
    set_cookie(reply, cookie)
}

async fn batch(State(console): State<Console>, request: Request) -> Response {
    if let Some(reply) = check_post(&console, request.headers()) {
        return reply;
    }
    let headers = request.headers().clone();
    let Some(form) = form(request, 32 * 1024, 2).await else {
        return status(StatusCode::BAD_REQUEST);
    };
    let Some((member, cookie)) = console
        .auth
        .renew(&headers)
        .filter(|(m, _)| console.auth.signs_in(m))
    else {
        return status(StatusCode::UNAUTHORIZED);
    };
    let lines = |field| {
        form.get(field)
            .into_iter()
            .flat_map(|value| value.lines().map(str::trim).filter(|line| !line.is_empty()))
    };
    let mut entries = lines("origins")
        .map(|origin| crate::sites::Entry {
            origin: origin.into(),
            account: None,
            alias: None,
        })
        .collect::<Vec<_>>();
    for line in lines("dp") {
        let mut parts = line.split_whitespace();
        let (Some(origin), Some(account), None) = (parts.next(), parts.next(), parts.next()) else {
            return set_cookie(status(StatusCode::BAD_REQUEST), cookie);
        };
        entries.push(crate::sites::Entry {
            origin: origin.into(),
            account: Some(account.into()),
            alias: None,
        });
    }
    let reply = match console.add(&headers, &member, entries).await {
        Ok(()) => redirect(&format!("{PREFIX}/"), false),
        Err(error) => console.site_refused(
            StatusCode::BAD_REQUEST,
            "Nothing was added",
            error,
            format!("<h1>Sites could not be added</h1><p>{error}</p>"),
        ),
    };
    set_cookie(reply, cookie)
}

async fn site_action(State(console): State<Console>, request: Request) -> Response {
    if let Some(reply) = check_post(&console, request.headers()) {
        return reply;
    }
    let headers = request.headers().clone();
    let Some(form) = form(request, 2048, 4).await else {
        return status(StatusCode::BAD_REQUEST);
    };
    let Some((member, cookie)) = console
        .auth
        .renew(&headers)
        .filter(|(m, _)| console.auth.signs_in(m))
    else {
        return status(StatusCode::UNAUTHORIZED);
    };
    let Some(sites) = &console.sites else {
        return status(StatusCode::NOT_FOUND);
    };
    let Ok(records) = sites.list(&member) else {
        return set_cookie(
            secured(status(StatusCode::INTERNAL_SERVER_ERROR), false),
            cookie,
        );
    };
    let Some(site) = records.into_iter().find(|site| {
        form.get("site_id")
            .is_some_and(|id| *id == site.site_id.to_string())
    }) else {
        return set_cookie(status(StatusCode::NOT_FOUND), cookie);
    };
    let id = site.site_id.to_string();
    let action = form.get("action").map(String::as_str);
    let result = async {
        let _reservation = sites.reserve(&member, Some(site.site_id))?;
        console.commit_for(&headers, &member, "SITE_UNAVAILABLE", || Ok(()))?;
        match action {
            Some("update" | "remove") => {
                let next = (action == Some("update")).then(|| crate::sites::Change {
                    alias: form.get("alias").cloned(),
                    origin: form.get("origin").cloned(),
                });
                console.change_site(&headers, &member, &site, next).await?;
            }
            Some("test") if console.portal.is_some() => {
                if sites.prepare(site.kind, site.origin.clone()).await?.origin != site.origin {
                    return Err("SITE_UNAVAILABLE");
                }
                console.commit_for(&headers, &member, "SITE_UNAVAILABLE", || Ok(()))?;
            }
            Some("disconnect") if console.portal.is_some() => {
                if !console.workspace.disconnect(&member, &id).await {
                    return Err("OUTCOME_UNKNOWN");
                }
            }
            Some("close") if console.workspace.close_site(&member, &id).await => {}
            Some("close") => return Err("OUTCOME_UNKNOWN"),
            Some("login") => {
                let result = console.workspace.activate(&member, &id).await;
                match result {
                    SiteActivation::Ready => {
                        console.commit_for(&headers, &member, "SITE_UNAVAILABLE", || Ok(()))?;
                    }
                    SiteActivation::Login(url) => {
                        let url = console
                            .trusted_login_url(&url, true)
                            .ok_or("VIEWER_UNAVAILABLE")?;
                        return console
                            .commit_for(&headers, &member, "SITE_UNAVAILABLE", || Ok(Some(url)));
                    }
                    status => return Err(status.status()),
                }
            }
            _ => return Err("CONNECT_VIA_ASSISTANT"),
        }
        Ok(None)
    }
    .await;
    let reply = match result {
        Ok(Some(url)) => redirect(&url, true),
        Ok(None) if action==Some("test")=>shown(StatusCode::OK,&format!(r#"<h1>Destination verified</h1><p>The destination passed network checks. Account identity remains separate.</p><p><a href="{PREFIX}/">Applications</a></p>"#)),
        // Back to the same application, not to whichever comes first.
        Ok(None) if console.portal.is_some() && action != Some("remove") => redirect(&format!("{PREFIX}/?app={id}"), false),
        Ok(None) => redirect(&format!("{PREFIX}/"), false),
        Err(error) => console.site_refused(StatusCode::CONFLICT, "This was not done", error, format!("<h1>Site action unavailable</h1><p>{error}</p><a href=\"{PREFIX}/\">Return to sites</a>")),
    };
    set_cookie(reply, cookie)
}

#[cfg(test)]
mod desktop_next_tests {
    use super::desktop_next;

    #[test]
    fn signing_in_leads_on_only_to_a_desktop_page_with_an_opaque_token() {
        let token = "A".repeat(43);
        for prefix in ["/native-login/desktop/", "/native-login/desktop-view/"] {
            assert!(desktop_next(&format!("{prefix}{token}")), "{prefix}");
            assert!(
                !desktop_next(&format!("{prefix}{}", "A".repeat(42))),
                "{prefix}"
            );
            assert!(!desktop_next(&format!("{prefix}{token}/frame")), "{prefix}");
            assert!(!desktop_next(&format!("{prefix}{token}?b=1")), "{prefix}");
        }
        for other in [
            "/native-login/desktop-viewer/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "https://evil.example/native-login/desktop-view/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "//evil.example",
            "",
        ] {
            assert!(!desktop_next(other), "{other}");
        }
    }
}
