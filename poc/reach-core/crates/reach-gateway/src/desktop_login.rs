//! One-use, console-bound desktop credential handoff to the trusted worker.
use crate::{
    member::{console::escape, MemberAuth},
    private_body::{self, PrivateBytes},
    viewer::reply,
};
use axum::{
    extract::{OriginalUri, Path, Request, State},
    http::{header, HeaderMap, Method},
    response::Response,
    routing::any,
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use futures_util::future::BoxFuture;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use subtle::ConstantTimeEq;

pub const PREFIX: &str = "/native-login/desktop";
const TTL: u64 = 600_000;
type Hash = [u8; 32];

#[derive(Clone)]
pub struct Target {
    pub id: String,
    pub alias: String,
    pub fingerprint_prefix: String,
}

pub struct Credentials {
    username: PrivateBytes,
    password: PrivateBytes,
    domain: PrivateBytes,
}

impl Credentials {
    /// Only for tests of the crates that consume credentials; the login form is the one real source.
    #[cfg(feature = "testing")]
    pub fn from_parts(username: &[u8], password: &[u8], domain: &[u8]) -> Self {
        Self {
            username: PrivateBytes(username.to_vec()),
            password: PrivateBytes(password.to_vec()),
            domain: PrivateBytes(domain.to_vec()),
        }
    }

    pub fn fields(&self) -> (&[u8], &[u8], &[u8]) {
        (&self.username.0, &self.password.0, &self.domain.0)
    }
}

pub struct Outcome {
    pub status: &'static str,
    pub retry_in_s: Option<u64>,
}

pub enum Issue {
    Login { url: String, expires_in_s: u64 },
    Status(Outcome),
}

/// The implementation owns target authorization, worker state, and credential delivery.
pub trait Backend: Send + Sync {
    fn begin<'a>(&'a self, member: &'a str, target: &'a Target) -> BoxFuture<'a, Outcome>;
    fn awaiting_credentials(&self, member: &str, target: &Target) -> bool;
    fn submit<'a>(
        &'a self,
        member: &'a str,
        target: &'a Target,
        credentials: Credentials,
    ) -> BoxFuture<'a, Outcome>;
    fn close_member<'a>(&'a self, member: &'a str) -> BoxFuture<'a, bool>;
}

struct Ticket {
    member: String,
    member_fingerprint: String,
    target: Target,
    expires: u64,
    proof: Option<(Hash, Hash)>,
}

#[derive(Clone)]
pub struct DesktopLogin {
    auth: MemberAuth,
    backend: Arc<dyn Backend>,
    tickets: Arc<Mutex<HashMap<Hash, Ticket>>>,
}

impl DesktopLogin {
    pub fn new(auth: MemberAuth, backend: Arc<dyn Backend>) -> Self {
        Self {
            auth,
            backend,
            tickets: Arc::default(),
        }
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route(PREFIX, any(invalid_route))
            .route("/native-login/desktop/", any(invalid_route))
            .route("/native-login/desktop/{*rest}", any(dispatch))
            .with_state(self.clone())
    }

    pub async fn issue(&self, member: &str, target: Target) -> Issue {
        let Some(fingerprint) = self.auth.member_fingerprint(member) else {
            return Issue::Status(cancelled());
        };
        let result = self.backend.begin(member, &target).await;
        if result.status != "AUTH_REQUIRED" {
            return Issue::Status(result);
        }
        let mut tickets = self.tickets();
        if self.auth.member_fingerprint(member).as_ref() != Some(&fingerprint)
            || !self.backend.awaiting_credentials(member, &target)
        {
            return Issue::Status(cancelled());
        }
        tickets.retain(|_, ticket| ticket.member != member || ticket.target.id != target.id);
        let Some(token) = random() else {
            return Issue::Status(cancelled());
        };
        tickets.insert(
            digest(&token),
            Ticket {
                member: member.into(),
                member_fingerprint: fingerprint,
                target,
                expires: self.auth.clock_ms().saturating_add(TTL),
                proof: None,
            },
        );
        Issue::Login {
            url: format!("{}{PREFIX}/{token}", self.auth.origin()),
            expires_in_s: TTL / 1000,
        }
    }

    pub fn clear(&self, member: &str, target: Option<&str>) {
        self.tickets.lock().unwrap().retain(|_, ticket| {
            ticket.member != member || target.is_some_and(|id| ticket.target.id != id)
        });
    }

    pub async fn revoke_member(&self, member: &str) -> bool {
        self.clear(member, None);
        self.backend.close_member(member).await
    }

    pub fn close(&self) {
        self.tickets.lock().unwrap().clear();
    }

    fn tickets(&self) -> std::sync::MutexGuard<'_, HashMap<Hash, Ticket>> {
        let now = self.auth.clock_ms();
        let mut tickets = self.tickets.lock().unwrap();
        tickets.retain(|_, ticket| ticket.expires > now);
        tickets
    }
}

fn cancelled() -> Outcome {
    Outcome {
        status: "CANCELLED",
        retry_in_s: None,
    }
}

fn digest(value: &str) -> Hash {
    Sha256::digest(value).into()
}

fn random() -> Option<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).ok()?;
    Some(URL_SAFE_NO_PAD.encode(bytes))
}

pub(crate) fn opaque(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

pub(crate) fn referrerless(method: &Method, path: &str, headers: &HeaderMap) -> bool {
    method == Method::POST
        && path
            .strip_prefix("/native-login/desktop/")
            .is_some_and(opaque)
        && single(headers, "origin") == Some("null")
        && single(headers, "sec-fetch-site") == Some("same-origin")
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn page(code: u16, body: &str) -> Response {
    let mut response = reply(code, "text/html; charset=utf-8", format!("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>DataRelay Reach</title>{body}"));
    for (name, value) in [
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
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
    response
}

fn invalid() -> Response {
    page(400, "<h1>Desktop sign-in unavailable</h1>")
}

async fn invalid_route() -> Response {
    invalid()
}

fn with_cookie(mut response: Response, cookie: header::HeaderValue) -> Response {
    response.headers_mut().append(header::SET_COOKIE, cookie);
    response
}

async fn dispatch(
    State(login): State<DesktopLogin>,
    Path(rest): Path<String>,
    uri: OriginalUri,
    request: Request,
) -> Response {
    let token = rest.strip_suffix('/').unwrap_or(&rest);
    if token.contains('/') {
        return invalid();
    }
    match *request.method() {
        Method::GET | Method::HEAD => form(login, token, request),
        Method::POST => submit(login, token, uri, request).await,
        _ => invalid(),
    }
}

fn form(login: DesktopLogin, token: &str, request: Request) -> Response {
    let session = login.auth.browser_session(request.headers());
    if !opaque(token) {
        return match session {
            Some((_, _, cookie)) => with_cookie(invalid(), cookie),
            None => invalid(),
        };
    }
    let path = format!("{PREFIX}/{token}");
    let Some((member, key, cookie)) = session else {
        let bounced = url::form_urlencoded::parse(request.uri().query().unwrap_or("").as_bytes())
            .filter(|(name, _)| name == "b")
            .map(|(_, value)| value)
            .collect::<Vec<_>>();
        if !matches!(bounced.as_slice(), [value] if value == "1") {
            return page(200, &format!("<meta http-equiv=\"refresh\" content=\"0;url={path}?b=1\"><h1>Opening the sign-in</h1><p><a href=\"{path}?b=1\">Continue</a></p>"));
        }
        return page(200, &format!("<meta name=\"referrer\" content=\"strict-origin\"><h1>Sign in to continue</h1><form method=\"post\" action=\"/native-login/member/session\"><input type=\"hidden\" name=\"next\" value=\"{path}\"><label>Member <input name=\"member\" autocomplete=\"username\" required></label> <label>Invitation code <input name=\"code\" type=\"password\" autocomplete=\"off\" required></label> <button>Sign in</button></form>"));
    };
    let mut tickets = login.tickets();
    let Some(ticket) = tickets.get_mut(&digest(token)).filter(|ticket| {
        ticket.member == member
            && login.auth.member_fingerprint(&member).as_ref() == Some(&ticket.member_fingerprint)
    }) else {
        return with_cookie(invalid(), cookie);
    };
    let Some(csrf) = random() else {
        return with_cookie(invalid(), cookie);
    };
    ticket.proof = Some((key, digest(&csrf)));
    let alias = escape(&ticket.target.alias);
    let prefix = escape(&ticket.target.fingerprint_prefix);
    with_cookie(page(200, &format!("<h1>{alias}</h1><p>Certificate fingerprint prefix {prefix}</p><form method=\"post\" action=\"{path}\" autocomplete=\"off\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><label>Remote username <input name=\"username\" autocomplete=\"off\" required></label> <label>Remote password <input name=\"password\" type=\"password\" autocomplete=\"new-password\" required></label> <label>Domain (optional) <input name=\"domain\" autocomplete=\"off\"></label> <button>Sign in</button></form>")), cookie)
}

fn parse_form(bytes: &[u8]) -> Option<(Hash, Credentials)> {
    let mut fields = HashMap::new();
    for part in std::str::from_utf8(bytes).ok()?.split('&') {
        let (name, value) = part.split_once('=')?;
        if !matches!(name, "csrf" | "username" | "password" | "domain") || fields.contains_key(name)
        {
            return None;
        }
        let raw = value.as_bytes();
        for (index, byte) in raw.iter().enumerate() {
            if *byte == b'%'
                && !raw
                    .get(index + 1..index + 3)
                    .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
            {
                return None;
            }
        }
        let mut decoded = PrivateBytes(Vec::with_capacity(raw.len()));
        let mut bytes = raw.iter().copied();
        while let Some(byte) = bytes.next() {
            decoded.0.push(match byte {
                b'+' => b' ',
                b'%' => {
                    let digit = |b: u8| (b as char).to_digit(16).unwrap_or(0) as u8;
                    digit(bytes.next()?) * 16 + digit(bytes.next()?)
                }
                byte => byte,
            });
        }
        fields.insert(name, decoded);
    }
    let csrf = fields.remove("csrf")?;
    let csrf = std::str::from_utf8(&csrf.0)
        .ok()
        .filter(|token| opaque(token))
        .map(digest)?;
    let credentials = Credentials {
        username: fields.remove("username")?,
        password: fields.remove("password")?,
        domain: fields.remove("domain").unwrap_or_default(),
    };
    let mut frame_size = 6;
    for (value, min, max, name_len) in [
        (&credentials.username.0, 1, 256, 8),
        (&credentials.password.0, 1, 512, 8),
        (&credentials.domain.0, 0, 255, 6),
    ] {
        if !(min..=max).contains(&value.len())
            || std::str::from_utf8(value)
                .ok()?
                .chars()
                .any(char::is_control)
        {
            return None;
        }
        frame_size +=
            name_len + 6 + value.len() + value.iter().filter(|b| matches!(b, b'"' | b'\\')).count();
    }
    (frame_size <= 2048).then_some((csrf, credentials))
}

async fn submit(
    login: DesktopLogin,
    token: &str,
    OriginalUri(uri): OriginalUri,
    request: Request,
) -> Response {
    let headers = request.headers();
    if !opaque(token)
        || (headers.contains_key("sec-fetch-site")
            && single(headers, "sec-fetch-site") != Some("same-origin"))
        || (!login.auth.same_origin(headers)
            && !referrerless(
                request.method(),
                uri.path_and_query().map_or("", |p| p.as_str()),
                headers,
            ))
        || !single(headers, "content-type").is_some_and(|value| {
            value
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        })
        || (headers.contains_key(header::CONTENT_ENCODING)
            && single(headers, "content-encoding") != Some("identity"))
    {
        return invalid();
    }
    let (parts, body) = request.into_parts();
    let Some((member, key, cookie)) = login.auth.browser_session(&parts.headers) else {
        return invalid();
    };
    let mut cookies = vec![cookie];
    let mut response = submit_authenticated(
        &login,
        token,
        &member,
        key,
        &parts.headers,
        body,
        &mut cookies,
    )
    .await;
    for cookie in cookies {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    response
}

async fn submit_authenticated(
    login: &DesktopLogin,
    token: &str,
    member: &str,
    key: Hash,
    headers: &HeaderMap,
    body: axum::body::Body,
    cookies: &mut Vec<header::HeaderValue>,
) -> Response {
    let Ok(bytes) = private_body::read(body, 4096).await else {
        return invalid();
    };
    let form = parse_form(&bytes.0);
    drop(bytes);
    let Some((csrf, credentials)) = form else {
        return invalid();
    };
    let target = {
        let mut tickets = login.tickets();
        let hash = digest(token);
        let Some((expected_key, expected_csrf)) = tickets
            .get(&hash)
            .filter(|ticket| {
                ticket.member == member
                    && login.auth.member_fingerprint(member).as_ref()
                        == Some(&ticket.member_fingerprint)
            })
            .and_then(|ticket| ticket.proof)
        else {
            return invalid();
        };
        if !bool::from(expected_key.ct_eq(&key))
            || !renew(&login.auth, headers, key, cookies)
            || !bool::from(expected_csrf.ct_eq(&csrf))
        {
            return invalid();
        }
        tickets.remove(&hash).unwrap().target
    };
    let mut result = login.backend.begin(member, &target).await;
    if result.status == "AUTH_REQUIRED" {
        if !renew(&login.auth, headers, key, cookies) {
            return invalid();
        }
        result = login.backend.submit(member, &target, credentials).await;
    }
    let code = match result.status {
        "AUTH_REQUIRED"
        | "ACTIVE"
        | "AUTH_FAILED"
        | "ACCOUNT_RESTRICTED"
        | "CERTIFICATE_MISMATCH"
        | "CONNECT_FAILED"
        | "CONNECT_TIMEOUT"
        | "PROTOCOL_REJECTED"
        | "SESSION_LIMIT"
        | "DISCONNECTED_BY_SERVER"
        | "CANCELLED"
        | "ADDRESS_REQUIRED"
        | "BAD_FRAME"
        | "BAD_CONTROL"
        | "NOT_READY"
        | "BAD_SECRET"
        | "NOT_AUTHENTICATING"
        | "NOT_IMPLEMENTED"
        | "SESSION_BUSY"
        | "RETRY_LATER"
        | "CLEANUP_FAILED" => result.status,
        _ => "CONNECT_FAILED",
    };
    let seconds = if code == "RETRY_LATER" {
        result
            .retry_in_s
            .filter(|n| *n <= 9_007_199_254_740_991)
            .map(|n| format!(" {n}"))
            .unwrap_or_default()
    } else {
        String::new()
    };
    page(200, &format!("<h1>{code}{seconds}</h1>"))
}

fn renew(
    auth: &MemberAuth,
    headers: &HeaderMap,
    key: Hash,
    cookies: &mut Vec<header::HeaderValue>,
) -> bool {
    if let Some((_, renewed_key, cookie)) = auth.browser_session(headers) {
        if renewed_key == key {
            cookies.push(cookie);
            return true;
        }
    }
    false
}
