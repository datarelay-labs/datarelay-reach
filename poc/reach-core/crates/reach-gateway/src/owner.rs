//! Operator-owned console and trusted-login link publication.
use crate::viewer::AuthorizeOwner;
use axum::{
    body::Body,
    extract::{Request, State},
    http::{header, request::Parts, HeaderMap, Method},
    response::Response,
    routing::{get, post},
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use futures_util::future::BoxFuture;
use reach_sync::Mutex;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio_util::sync::CancellationToken;
use url::Url;

const COOKIE: &str = "__Host-isoc_owner";
const PREFIX: &str = "/native-login/owner";
const INVALID: &str = "Trusted owner channel configuration required";

#[derive(Clone)]
pub struct Target {
    pub origin: String,
    pub pin: String,
    pub account: String,
    pub capture_surfaces: Vec<String>,
}

pub struct Config {
    pub origin: String,
    pub secret: String,
    pub target: Target,
    pub owner: String,
    pub login_ttl_ms: u64,
    pub session_ttl_ms: u64,
    pub console_ttl_ms: u64,
    pub lockout_ms: u64,
    pub max_consoles: usize,
    pub max_pending: usize,
    pub max_failures: usize,
}

impl Config {
    pub fn new(
        origin: String,
        secret: String,
        target: Target,
        login_ttl_ms: u64,
        session_ttl_ms: u64,
    ) -> Self {
        Self {
            origin,
            secret,
            target,
            owner: "owner".into(),
            login_ttl_ms,
            session_ttl_ms,
            console_ttl_ms: 900_000,
            lockout_ms: 60_000,
            max_consoles: 4,
            max_pending: 4,
            max_failures: 5,
        }
    }
}

#[derive(Clone)]
pub struct OwnerChannel(Arc<Inner>);

struct Inner {
    config: Config,
    secret: [u8; 32],
    clock: Box<dyn Fn() -> u64 + Send + Sync>,
    state: Mutex<Sessions>,
}

#[derive(Default)]
struct Sessions {
    consoles: HashMap<[u8; 32], u64>,
    pending: Vec<Link>,
    failures: usize,
    locked_until: u64,
    closed: bool,
}

struct Link {
    url: Url,
    expires: u64,
    cancel: CancellationToken,
}

impl Sessions {
    fn sweep(&mut self, now: u64) {
        self.consoles.retain(|_, expires| *expires > now);
        self.pending
            .retain(|link| link.expires > now && !link.cancel.is_cancelled());
    }
}

fn digest(value: &str) -> [u8; 32] {
    Sha256::digest(value.as_bytes()).into()
}

impl OwnerChannel {
    pub fn new(config: Config) -> Result<Self, &'static str> {
        Self::with_clock(config, || {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64
        })
    }

    pub fn with_clock(
        mut config: Config,
        clock: impl Fn() -> u64 + Send + Sync + 'static,
    ) -> Result<Self, &'static str> {
        let gateway = Url::parse(&config.origin).map_err(|_| INVALID)?;
        let target = Url::parse(&config.target.origin).map_err(|_| INVALID)?;
        if gateway.scheme() != "https"
            || gateway.origin().ascii_serialization() != config.origin
            || !target.username().is_empty()
            || target.password().is_some()
            || target.path() != "/"
            || target.query().is_some()
            || target.fragment().is_some()
            || config.target.origin.chars().any(char::is_whitespace)
            || target.scheme() != "https"
            || !config.target.pin.starts_with("sha256//")
            || reach_netproxy::Verifier::new(
                &target.origin().ascii_serialization(),
                &config.target.pin,
            )
            .is_err()
            || !(32..=256).contains(&config.secret.encode_utf16().count())
            || config.secret.bytes().any(|b| b < 32 || b == 127)
            || !(1..=64).contains(&config.owner.len())
            || !config
                .owner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || !crate::sites::valid_account(&config.target.account)
            || config.target.capture_surfaces.len() > 16
            || !config.target.capture_surfaces.iter().all(|s| {
                (1..=32).contains(&s.len())
                    && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            })
            || ![
                config.login_ttl_ms,
                config.session_ttl_ms,
                config.console_ttl_ms,
                config.lockout_ms,
            ]
            .into_iter()
            .all(|n| (1..=2_147_483_647).contains(&n))
            || ![config.max_consoles, config.max_pending, config.max_failures]
                .into_iter()
                .all(|n| (1..=64).contains(&n))
        {
            return Err(INVALID);
        }
        config.target.origin = target.origin().ascii_serialization();
        let secret =
            crate::private_body::PrivateBytes(std::mem::take(&mut config.secret).into_bytes());
        let secret = Sha256::digest(&secret.0).into();
        Ok(Self(Arc::new(Inner {
            config,
            secret,
            clock: Box::new(clock),
            state: Mutex::default(),
        })))
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route("/owner", get(index))
            .route("/owner/", get(index))
            .route("/owner/session", post(sign_in))
            .route("/owner/logout", post(sign_out))
            .route_layer(axum::middleware::from_fn(crate::browser_redirect::no_store))
            .with_state(self.clone())
    }

    pub fn origin(&self) -> &str {
        &self.0.config.origin
    }

    pub fn ready(&self) -> bool {
        !self.0.state.lock().unwrap().closed
    }

    pub fn ttls_ms(&self) -> (u64, u64) {
        (self.0.config.login_ttl_ms, self.0.config.session_ttl_ms)
    }

    pub fn admit(&self) -> Option<(String, Target)> {
        let state = self.sweep();
        (!state.closed && !state.consoles.is_empty())
            .then(|| (self.0.config.owner.clone(), self.0.config.target.clone()))
    }

    pub fn publish_login(&self, owner: &str, url: &str, cancel: CancellationToken) -> bool {
        let Ok(url) = Url::parse(url) else {
            return false;
        };
        let mut state = self.sweep();
        let config = &self.0.config;
        if state.closed
            || owner != config.owner
            || state.consoles.is_empty()
            || cancel.is_cancelled()
            || state.pending.len() >= config.max_pending
            || url.origin().ascii_serialization() != config.origin
            || !url.username().is_empty()
            || url.password().is_some()
            || !url.path().starts_with("/native-login/")
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return false;
        }
        state.pending.push(Link {
            url,
            expires: (self.0.clock)().saturating_add(config.login_ttl_ms),
            cancel,
        });
        true
    }

    pub fn close(&self) {
        let mut state = self.0.state.lock().unwrap();
        state.closed = true;
        state.consoles.clear();
        state.pending.clear();
    }

    fn sweep(&self) -> std::sync::MutexGuard<'_, Sessions> {
        let mut state = self.0.state.lock().unwrap();
        state.sweep((self.0.clock)());
        state
    }
}

fn session_key(headers: &HeaderMap) -> Option<[u8; 32]> {
    let value = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .map(|part| part.trim().split_once('=').unwrap_or((part.trim(), "")))
        .find_map(|(name, value)| (name == COOKIE).then_some(value))?;
    (value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)))
    .then(|| digest(value))
}

impl AuthorizeOwner for OwnerChannel {
    fn authorize_owner<'a>(&'a self, request: &'a Parts) -> BoxFuture<'a, Option<String>> {
        Box::pin(async move {
            let key = session_key(&request.headers)?;
            self.sweep()
                .consoles
                .contains_key(&key)
                .then(|| self.0.config.owner.clone())
        })
    }
}

fn protected(response: &mut Response) {
    for (name, value) in [
        ("cache-control", "no-store"),
        ("referrer-policy", "same-origin"),
        ("x-content-type-options", "nosniff"),
        (
            "content-security-policy",
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        ),
    ] {
        response
            .headers_mut()
            .insert(name, header::HeaderValue::from_static(value));
    }
}

fn escaped(value: &str) -> String {
    crate::member::console::escape(value)
}

async fn index(State(channel): State<OwnerChannel>, request: Request) -> Response {
    let state = channel.sweep();
    if state.closed {
        return crate::viewer::status(503);
    }
    let body = if session_key(request.headers())
        .is_some_and(|key| state.consoles.contains_key(&key))
    {
        let links: String = state
            .pending
            .iter()
            .enumerate()
            .map(|(index, link)| {
                format!(
                    "<li><a href=\"{}\">Open trusted login {}</a> (expires {})</li>",
                    escaped(link.url.as_str()),
                    index + 1,
                    iso_time(link.expires)
                )
            })
            .collect();
        let listing = if links.is_empty() {
            "<p>No pending login. Approve a connection in your assistant, then this page lists the link.</p>".into()
        } else {
            format!("<ul>{links}</ul>")
        };
        let refresh = if links.is_empty() {
            "<meta http-equiv=\"refresh\" content=\"3\">"
        } else {
            ""
        };
        format!("{refresh}<h1>Pending trusted logins</h1>{listing}<form method=\"post\" action=\"{PREFIX}/logout\"><button>Sign out</button></form>")
    } else {
        format!("<h1>Owner sign-in</h1><p>Gateway: <strong>{}</strong></p><form method=\"post\" action=\"{PREFIX}/session\"><label>Owner secret <input name=\"secret\" type=\"password\" autocomplete=\"off\" required></label> <button>Sign in</button></form><p>Use this page only for the owner secret of this deployment. Never enter your product password here.</p>", escaped(&channel.0.config.origin))
    };
    let mut response = crate::viewer::reply(200, "text/html; charset=utf-8", format!("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>DataRelay Reach owner</title>{body}"));
    protected(&mut response);
    if request.method() == Method::HEAD {
        *response.body_mut() = Body::empty();
    }
    response
}

fn check_origin(channel: &OwnerChannel, headers: &HeaderMap) -> Result<(), u16> {
    if !channel.ready() {
        return Err(503);
    }
    let mut values = headers.get_all(header::ORIGIN).iter();
    if values
        .next()
        .is_none_or(|v| v.as_bytes() != channel.0.config.origin.as_bytes())
        || values.next().is_some()
    {
        return Err(403);
    }
    Ok(())
}

async fn secret_form(request: Request) -> Result<Option<[u8; 32]>, u16> {
    let form = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    if !form {
        return Ok(None);
    }
    if request
        .headers()
        .get(header::CONTENT_ENCODING)
        .is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"))
    {
        return Err(400);
    }
    let bytes = crate::private_body::read(request.into_body(), 1024)
        .await
        .map_err(|_| 400u16)?;
    if bytes.0.contains(&b'&') {
        return Err(400);
    }
    Ok(url::form_urlencoded::parse(&bytes.0)
        .next()
        .and_then(|(key, value)| {
            let length = value.encode_utf16().count();
            let hash = digest(&value);
            if let std::borrow::Cow::Owned(decoded) = value {
                drop(crate::private_body::PrivateBytes(decoded.into_bytes()));
            }
            (key == "secret" && length <= 256).then_some(hash)
        }))
}

async fn sign_in(State(channel): State<OwnerChannel>, request: Request) -> Response {
    if let Err(code) = check_origin(&channel, request.headers()) {
        return crate::viewer::status(code);
    }
    let redirect = crate::browser_redirect::see_other(request.headers(), "/native-login/owner/");
    let submitted = match secret_form(request).await {
        Ok(value) => value,
        Err(code) => return crate::viewer::status(code),
    };
    let mut state = channel.sweep();
    let now = (channel.0.clock)();
    let config = &channel.0.config;
    if state.closed {
        return crate::viewer::status(503);
    }
    if now < state.locked_until {
        return crate::viewer::status(429);
    }
    if !submitted.is_some_and(|hash| bool::from(hash.ct_eq(&channel.0.secret))) {
        state.failures += 1;
        if state.failures >= config.max_failures {
            state.failures = 0;
            state.locked_until = now.saturating_add(config.lockout_ms);
        }
        return crate::viewer::status(403);
    }
    state.failures = 0;
    if state.consoles.len() >= config.max_consoles {
        return crate::viewer::status(429);
    }
    let mut random = [0; 32];
    if getrandom::fill(&mut random).is_err() {
        return crate::viewer::status(503);
    }
    let token = URL_SAFE_NO_PAD.encode(random);
    state
        .consoles
        .insert(digest(&token), now.saturating_add(config.console_ttl_ms));
    set_session(redirect, &token, config.console_ttl_ms / 1000)
}

async fn sign_out(State(channel): State<OwnerChannel>, request: Request) -> Response {
    if let Err(code) = check_origin(&channel, request.headers()) {
        return crate::viewer::status(code);
    }
    let mut state = channel.sweep();
    if state.closed {
        return crate::viewer::status(503);
    }
    if let Some(key) = session_key(request.headers()) {
        state.consoles.remove(&key);
    }
    set_session(
        crate::browser_redirect::see_other(request.headers(), "/native-login/owner/"),
        "",
        0,
    )
}

fn set_session(mut response: Response, token: &str, seconds: u64) -> Response {
    let mut cookie = header::HeaderValue::from_str(&format!(
        "{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={seconds}"
    ))
    .expect("fixed cookie alphabet");
    cookie.set_sensitive(true);
    response.headers_mut().insert(header::SET_COOKIE, cookie);
    protected(&mut response);
    response
}

fn iso_time(ms: u64) -> String {
    crate::sites::iso_date(ms)
}
