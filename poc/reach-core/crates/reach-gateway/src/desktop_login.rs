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
use reach_sync::Mutex;
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Arc};
use subtle::ConstantTimeEq;
use tokio::sync::watch;

pub const PREFIX: &str = "/native-login/desktop";
const TTL: u64 = 600_000;
/// How long an issued link waits for the person to open it. The person is somewhere else when the AI asks (a phone, a
/// meeting), and a link that died in ten minutes sent the same request round again and again. Once the page is opened the
/// form it gives is good for `TTL`, as before, and a link is still one use.
const LINK_TTL: u64 = 1_800_000;
type Hash = [u8; 32];
/// The person is often on a phone, which otherwise draws the page as wide as a desk's screen and its fields too small.
pub const VIEWPORT: &str =
    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">";

#[derive(Clone)]
pub struct Target {
    pub id: String,
    pub alias: String,
    pub fingerprint_prefix: String,
    /// Only a viewer names an already running session.
    pub session: Option<uuid::Uuid>,
    /// Which place this was when the link was made (its address and certificate, as one digest). The Core signs in there only.
    pub authority: String,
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

/// What is left of an account's allowance of failed attempts, as Reach counts it. It is Reach's own safety limit
/// and not the Windows lockout counter, and the page says so.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    pub left: u32,
    pub of: u32,
    pub window_s: u64,
    /// The account is a domain account, so the allowance is shared by every desktop that uses it.
    pub shared: bool,
}

pub struct Outcome {
    pub capacity: Option<(&'static str, usize)>,
    pub status: &'static str,
    pub retry_in_s: Option<u64>,
    pub budget: Option<Budget>,
}

impl Outcome {
    pub const fn new(status: &'static str) -> Self {
        Self {
            status,
            capacity: None,
            retry_in_s: None,
            budget: None,
        }
    }
}

pub enum Issue {
    Login { url: String, expires_in_s: u64 },
    Status(Outcome),
}

/// The implementation owns target authorization, worker state, and credential delivery.
pub const OFF: &str = "Remote Desktop is turned off by an administrator.";
pub trait Backend: Send + Sync {
    fn enabled(&self) -> bool {
        true
    }
    fn begin<'a>(&'a self, member: &'a str, target: &'a Target) -> BoxFuture<'a, Outcome>;
    /// Whether a sign-in could begin now, answered without starting anything: no worker, no connection and no slot. The
    /// link and the form are given on this answer; the resources are asked for by `begin`, when the person submits.
    fn check<'a>(&'a self, member: &'a str, target: &'a Target) -> BoxFuture<'a, Outcome>;
    /// One line of a sign-in's life for the journal (`what` is a fixed word: `link_issued`, `form_opened`, ...). It
    /// holds no token, no address of the link and nothing the person typed.
    fn note(&self, _member: &str, _target: &Target, _what: &'static str) {}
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
    /// The page was opened (by a GET, not a HEAD): from then on the form is good for `TTL`.
    opened: bool,
    proof: Option<(Hash, Hash)>,
}

/// The answer page of a submitted form, once there is one.
type Answer = watch::Receiver<Option<Arc<str>>>;

/// A form that was submitted: its ticket is spent and nothing can be tried with it again. What is kept is the answer,
/// for the browser that sent it. A second click on the button or a reload makes the browser drop its first request and
/// make another, and that one is told how the attempt ended instead of that the link is not valid.
struct Sent {
    member: String,
    member_fingerprint: String,
    target_id: String,
    key: Hash,
    csrf: Hash,
    expires: u64,
    answer: Answer,
}

#[derive(Clone)]
pub struct DesktopLogin {
    auth: MemberAuth,
    backend: Arc<dyn Backend>,
    tickets: Arc<Mutex<HashMap<Hash, Ticket>>>,
    /// At most one for each member and desktop: the form submitted last. Locked after `tickets`, never before.
    sent: Arc<Mutex<HashMap<Hash, Sent>>>,
}

impl DesktopLogin {
    pub fn new(auth: MemberAuth, backend: Arc<dyn Backend>) -> Self {
        Self {
            auth,
            backend,
            tickets: Arc::default(),
            sent: Arc::default(),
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
        let Some(fingerprint) = self.auth.desktop_access(member) else {
            return Issue::Status(cancelled());
        };
        // Nothing is started for a link: the answer says whether a sign-in could begin, and the person's submit starts it.
        let result = self.backend.check(member, &target).await;
        if result.status != "AUTH_REQUIRED" {
            return Issue::Status(result);
        }
        let mut tickets = self.tickets();
        if self.auth.desktop_access(member).as_ref() != Some(&fingerprint) {
            return Issue::Status(cancelled());
        }
        self.drop_tickets(&mut tickets, member, Some(&target.id), "link_replaced");
        self.forget_sent(member, Some(&target.id));
        let Some(token) = random() else {
            return Issue::Status(cancelled());
        };
        self.backend.note(member, &target, "link_issued");
        tickets.insert(
            digest(&token),
            Ticket {
                member: member.into(),
                member_fingerprint: fingerprint,
                target,
                expires: self.auth.clock_ms().saturating_add(LINK_TTL),
                opened: false,
                proof: None,
            },
        );
        Issue::Login {
            url: format!("{}{PREFIX}/{token}", self.auth.origin()),
            expires_in_s: LINK_TTL / 1000,
        }
    }

    pub fn clear(&self, member: &str, target: Option<&str>) {
        let mut tickets = self.tickets.lock().unwrap();
        self.drop_tickets(&mut tickets, member, target, "link_revoked");
        self.forget_sent(member, target);
    }

    fn forget_sent(&self, member: &str, target: Option<&str>) {
        self.sent.lock().unwrap().retain(|_, sent| {
            sent.member != member || target.is_some_and(|id| sent.target_id != id)
        });
    }

    /// The answer of a form this browser already sent (`csrf` is the form's own proof, when it is sent again).
    fn answer_of(
        &self,
        token: &Hash,
        member: &str,
        key: &Hash,
        csrf: Option<&Hash>,
    ) -> Option<Answer> {
        let sent = self.sent.lock().unwrap();
        let sent = sent.get(token)?;
        (sent.member == member
            && self.auth.desktop_access(member).as_ref() == Some(&sent.member_fingerprint)
            && bool::from(sent.key.ct_eq(key))
            && csrf.is_none_or(|csrf| bool::from(sent.csrf.ct_eq(csrf))))
        .then(|| sent.answer.clone())
    }

    /// Removes the member's tickets (those of one desktop, or all), and says so for each.
    fn drop_tickets(
        &self,
        tickets: &mut HashMap<Hash, Ticket>,
        member: &str,
        target: Option<&str>,
        what: &'static str,
    ) {
        tickets.retain(|_, ticket| {
            let doomed =
                ticket.member == member && !target.is_some_and(|id| ticket.target.id != id);
            if doomed {
                self.backend.note(&ticket.member, &ticket.target, what);
            }
            !doomed
        });
    }

    /// How far a sign-in link has come, for the AI's own look at the desktop: `link_pending` (given, not opened) or
    /// `form_open` (the person is on the page). Nothing else of a ticket is told.
    pub fn progress(&self, member: &str, target: &str) -> Option<&'static str> {
        self.tickets()
            .values()
            .find(|ticket| ticket.member == member && ticket.target.id == target)
            .map(|ticket| {
                if ticket.opened {
                    "form_open"
                } else {
                    "link_pending"
                }
            })
    }

    /// Lets the links and forms that ran out go, and says so for each: the Core's tick calls it, so that an expiry is
    /// in the journal when it happens and not at the next time somebody comes by.
    pub fn sweep(&self) {
        drop(self.tickets());
    }

    pub async fn revoke_member(&self, member: &str) -> bool {
        self.clear(member, None);
        self.backend.close_member(member).await
    }

    pub fn close(&self) {
        self.tickets.lock().unwrap().clear();
        self.sent.lock().unwrap().clear();
    }

    fn tickets(&self) -> std::sync::MutexGuard<'_, HashMap<Hash, Ticket>> {
        let now = self.auth.clock_ms();
        let mut tickets = self.tickets.lock().unwrap();
        tickets.retain(|_, ticket| {
            let live = ticket.expires > now;
            if !live {
                let what = if ticket.opened {
                    "form_expired"
                } else {
                    "link_expired"
                };
                self.backend.note(&ticket.member, &ticket.target, what);
            }
            live
        });
        self.sent
            .lock()
            .unwrap()
            .retain(|_, sent| sent.expires > now);
        tickets
    }
}

fn cancelled() -> Outcome {
    Outcome::new("CANCELLED")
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
    let mut response = reply(
        code,
        "text/html; charset=utf-8",
        crate::shell::document(body),
    );
    for (name, value) in [
        ("cache-control", "no-store"),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
        (
            "content-security-policy",
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; style-src 'self'; img-src 'self'",
        ),
    ] {
        response
            .headers_mut()
            .insert(name, header::HeaderValue::from_static(value));
    }
    response
}

fn invalid() -> Response {
    page(
        400,
        "<h1>Desktop sign-in unavailable</h1><p>This sign-in link is not valid. It may already have been used, it may have expired, or it may belong to another account.</p><p>Ask your AI to request a new desktop sign-in.</p>",
    )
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
    if !login.backend.enabled() {
        return page(403, &format!("<h1>{OFF}</h1>"));
    }
    let token = rest.strip_suffix('/').unwrap_or(&rest);
    if token.contains('/') {
        return invalid();
    }
    match *request.method() {
        Method::GET | Method::HEAD => form(login, token, request).await,
        Method::POST => submit(login, token, uri, request).await,
        _ => invalid(),
    }
}

async fn form(login: DesktopLogin, token: &str, request: Request) -> Response {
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
        if let Some(body) = login.auth.sign_in_for(&path) {
            return page(200, &body);
        }
        return page(200, &format!("<meta name=\"referrer\" content=\"strict-origin\"><h1>Sign in to continue</h1><form method=\"post\" action=\"/native-login/member/session\"><input type=\"hidden\" name=\"next\" value=\"{path}\"><label>Username <input name=\"member\" autocomplete=\"username\" required></label> <label>Invitation code <input name=\"code\" type=\"password\" autocomplete=\"off\" required></label> <button>Sign in</button></form>"));
    };
    let token = digest(token);
    // The page was reloaded after its form was sent.
    let sent = {
        let tickets = login.tickets();
        if tickets.contains_key(&token) {
            None
        } else {
            login.answer_of(&token, &member, &key, None)
        }
    };
    if let Some(answer) = sent {
        let known = answer.borrow().is_some();
        return with_cookie(answered(answer, known).await, cookie);
    }
    // The work that asked for the sign-in may have ended since: said before the person types anything.
    let target = login
        .tickets()
        .get(&token)
        .filter(|ticket| ticket.member == member)
        .map(|ticket| ticket.target.clone());
    if let Some(target) = target {
        if login.backend.check(&member, &target).await.status == "CANCELLED" {
            if login.tickets().remove(&token).is_some() {
                login.backend.note(&member, &target, "link_revoked");
            }
            let body = result_html(&target.alias, "CANCELLED", None, None, false);
            return with_cookie(page(200, &body), cookie);
        }
    }
    let mut tickets = login.tickets();
    let Some(ticket) = tickets.get_mut(&token).filter(|ticket| {
        ticket.member == member
            && login.auth.desktop_access(&member).as_ref() == Some(&ticket.member_fingerprint)
    }) else {
        return with_cookie(invalid(), cookie);
    };
    let Some(csrf) = random() else {
        return with_cookie(invalid(), cookie);
    };
    ticket.proof = Some((key, digest(&csrf)));
    // The form is good for ten minutes from the first time the person opens the page, and not for the rest of the thirty
    // minutes of the link; a HEAD (a preview) is not the person.
    if !ticket.opened && request.method() == Method::GET {
        ticket.opened = true;
        ticket.expires = login.auth.clock_ms().saturating_add(TTL);
        login
            .backend
            .note(&ticket.member, &ticket.target, "form_opened");
    }
    let html = login_form(
        &ticket.target.alias,
        &ticket.target.fingerprint_prefix,
        &path,
        &csrf,
    );
    with_cookie(page(200, &html), cookie)
}

/// The sign-in form of one desktop, posting to the one-use `path`.
fn login_form(alias: &str, fingerprint_prefix: &str, path: &str, csrf: &str) -> String {
    let facts = crate::shell::facts(&[
        ("Desktop", alias),
        ("Certificate starts with", fingerprint_prefix),
        ("State", "Waiting for your Windows sign-in"),
    ]);
    let alias = escape(alias);
    format!("<h1>Sign in to {alias}</h1>{facts}<form method=\"post\" action=\"{path}\" autocomplete=\"off\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><label>Remote username <input name=\"username\" autocomplete=\"off\" required></label> <label>Remote password <input name=\"password\" type=\"password\" autocomplete=\"new-password\" required></label> <label>Domain (optional) <input name=\"domain\" autocomplete=\"off\"></label> <button>Sign in</button></form><p class=\"quiet\">What you type goes to this desktop only. Reach does not keep it and your AI client never sees it.</p>")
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
    let (answer, known) = {
        let mut tickets = login.tickets();
        let hash = digest(token);
        if let Some(ticket) = tickets.get(&hash) {
            let Some((expected_key, expected_csrf)) = ticket.proof.filter(|_| {
                ticket.member == member
                    && login.auth.desktop_access(member).as_ref()
                        == Some(&ticket.member_fingerprint)
            }) else {
                return invalid();
            };
            if !bool::from(expected_key.ct_eq(&key))
                || !renew(&login.auth, headers, key, cookies)
                || !bool::from(expected_csrf.ct_eq(&csrf))
            {
                return invalid();
            }
            let ticket = tickets.remove(&hash).unwrap();
            login
                .backend
                .note(&ticket.member, &ticket.target, "form_submitted");
            // From here the attempt is Reach's to finish, whether or not the browser stays for the answer: Windows may
            // already have counted it, so its result must be recorded and the person must be able to get it.
            let (tell, answer) = watch::channel(None);
            login.forget_sent(member, Some(&ticket.target.id));
            login.sent.lock().unwrap().insert(
                hash,
                Sent {
                    member: member.into(),
                    member_fingerprint: ticket.member_fingerprint,
                    target_id: ticket.target.id.clone(),
                    key,
                    csrf,
                    expires: login.auth.clock_ms().saturating_add(TTL),
                    answer: answer.clone(),
                },
            );
            let (login, member, headers) = (login.clone(), member.to_owned(), headers.clone());
            tokio::spawn(async move {
                let body =
                    attempt(&login, &member, ticket.target, key, &headers, credentials).await;
                tell.send_replace(Some(body.into()));
            });
            (answer, false)
        } else {
            // The same form sent again: what was typed is dropped here and the first one's answer is given.
            drop(credentials);
            let Some(answer) = login.answer_of(&hash, member, &key, Some(&csrf)) else {
                return invalid();
            };
            let known = answer.borrow().is_some();
            (answer, known)
        }
    };
    let response = answered(answer, known).await;
    // A person who was signed out meanwhile gets no form.
    if !renew(&login.auth, headers, key, cookies) {
        return invalid();
    }
    response
}

/// The page that answers a submitted form, when the attempt has ended. `known`: it had ended before this request came.
async fn answered(mut answer: Answer, known: bool) -> Response {
    let body = match answer.wait_for(Option::is_some).await {
        Ok(body) => body.as_deref().unwrap_or_default().to_owned(),
        Err(_) => result_html("", "AUTH_RESULT_UNKNOWN", None, None, false),
    };
    let note = if known {
        "<p>This form was already sent, so nothing was sent again. This is the answer it got.</p>"
    } else {
        ""
    };
    page(200, &format!("{note}{body}"))
}

/// Makes the one attempt of a submitted form and writes the page that tells its result.
async fn attempt(
    login: &DesktopLogin,
    member: &str,
    target: Target,
    key: Hash,
    headers: &HeaderMap,
    credentials: Credentials,
) -> String {
    let mut result = login.backend.begin(member, &target).await;
    if result.status == "AUTH_REQUIRED" {
        if !renew(&login.auth, headers, key, &mut Vec::new()) {
            return result_html(&target.alias, "CANCELLED", None, None, false);
        }
        result = login.backend.submit(member, &target, credentials).await;
    }
    let code = match result.status {
        "AUTH_REQUIRED"
        | "ACTIVE"
        | "AUTH_FAILED"
        | "ACCOUNT_LOCKED"
        | "ACCOUNT_DISABLED"
        | "PASSWORD_EXPIRED"
        | "AUTH_RESULT_UNKNOWN"
        | "ACCOUNT_RESTRICTED"
        | "CERTIFICATE_MISMATCH"
        | "CONNECT_FAILED"
        | "CONNECT_TIMEOUT"
        | "PROTOCOL_REJECTED"
        | "CAPACITY_WAIT"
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
        | "DESKTOP_OFF"
        | "RETRY_LATER"
        | "CLEANUP_FAILED" => result.status,
        _ => "CONNECT_FAILED",
    };
    // A wrong password with allowance left may be corrected on the spot: a new one-use form for the same person
    // and desktop. Nothing is sent until the person submits it, so the AI has no part in the retry.
    let again = if code == "AUTH_FAILED" && result.budget.is_some_and(|budget| budget.left > 0) {
        reopen(login, member, &target, key).await
    } else {
        None
    };
    let mut body = result_html(
        &target.alias,
        code,
        result.retry_in_s.filter(|n| *n <= 9_007_199_254_740_991),
        result.budget,
        again.is_some(),
    );
    if let Some((reason, place)) = result.capacity {
        body.push_str(&crate::shell::facts(&[
            ("Reason", reason),
            ("Place", &place.to_string()),
        ]));
    }
    if code == "ACTIVE" {
        // The person goes on to look at the desktop they signed in to, without a second sign-in.
        let place = crate::member::console::escape(&format!(
            "{}/watch/{}",
            crate::desktop_viewer::PREFIX,
            target.id
        ));
        body = format!("<meta http-equiv=\"refresh\" content=\"3;url={place}\">{body}<p><a class=\"main\" href=\"{place}\">Watch the desktop</a></p>");
    }
    if let Some((path, csrf)) = &again {
        body.push_str(&login_form(
            &target.alias,
            &target.fingerprint_prefix,
            path,
            csrf,
        ));
    }
    body
}

/// A new one-use ticket for the same member, desktop and browser session, once the desktop is waiting for
/// credentials again (a connection with no credentials is not an attempt).
async fn reopen(
    login: &DesktopLogin,
    member: &str,
    target: &Target,
    key: Hash,
) -> Option<(String, String)> {
    let fingerprint = login.auth.desktop_access(member)?;
    // The new form holds no connection either: the desktop is reached when the person submits it.
    if login.backend.check(member, target).await.status != "AUTH_REQUIRED" {
        return None;
    }
    let (token, csrf) = (random()?, random()?);
    let mut tickets = login.tickets();
    if login.auth.desktop_access(member).as_ref() != Some(&fingerprint) {
        return None;
    }
    login.drop_tickets(&mut tickets, member, Some(&target.id), "link_replaced");
    login.backend.note(member, target, "form_reopened");
    tickets.insert(
        digest(&token),
        Ticket {
            member: member.into(),
            member_fingerprint: fingerprint,
            target: target.clone(),
            expires: login.auth.clock_ms().saturating_add(TTL),
            opened: true,
            proof: Some((key, digest(&csrf))),
        },
    );
    Some((format!("{PREFIX}/{token}"), csrf))
}

/// What the person is told after an attempt: the result, why, whether Reach allows another try and when, what is
/// left of Reach's own allowance, whether the account is known to be locked, who must act, and that the link is
/// spent. Every sentence is fixed text, so nothing a desktop or a person typed reaches the page.
fn result_html(
    alias: &str,
    code: &str,
    seconds: Option<u64>,
    budget: Option<Budget>,
    form_below: bool,
) -> String {
    if code == "ACTIVE" {
        return format!(
            "<h1>Connected</h1>{}{}<p class=\"quiet\">The desktop stays open for that work when you close this tab.</p>",
            crate::shell::facts(&[
                ("Desktop", alias),
                ("State", "Connected"),
                ("Who has control", "Your AI client"),
            ]),
            crate::shell::next("go back to your AI client and go on. Here you can watch it work, and take control whenever you want."),
        );
    }
    let cause = match code {
        "AUTH_FAILED" => "The desktop did not accept the username or password. It did not say whether the account is locked.",
        "ACCOUNT_LOCKED" => "Windows reported that this account is locked out. This comes from the desktop's own answer.",
        "ACCOUNT_DISABLED" => "Windows reported that this account is disabled.",
        "PASSWORD_EXPIRED" => "Windows reported that this password has expired or must be changed before signing in.",
        "ACCOUNT_RESTRICTED" => "The desktop refused this account (for example its sign-in hours, the workstation, or remote desktop permission).",
        "AUTH_RESULT_UNKNOWN" => "The credentials were sent but the desktop's answer did not arrive, so it is not known whether they were accepted. Reach counted this as a possible failed attempt.",
        "CERTIFICATE_MISMATCH" => "The desktop's certificate is not the one Reach has pinned for it. No password was tried.",
        "CONNECT_FAILED" | "CONNECT_TIMEOUT" => "Reach could not reach the desktop in time. No password was tried.",
        "PROTOCOL_REJECTED" => "The desktop did not accept the way Reach connects to it. No password was tried.",
        "CAPACITY_WAIT"=>"Worker capacity is busy. No password was tried.",
        "SESSION_LIMIT" => "There is no free session for this sign-in right now.",
        "CANCELLED" => "This sign-in is no longer open: the work that asked for it has ended, or the desktop was closed.",
        "DESKTOP_OFF" => OFF,
        "RETRY_LATER" => "Reach is waiting for earlier attempts to expire. After recovery or a damaged record, Reach waits because Windows may have locked the account. No password was tried.",
        _ => "The sign-in did not complete.",
    };
    let title = match code {
        "AUTH_FAILED" => "Username or password not accepted",
        "ACCOUNT_LOCKED" => "This account is locked",
        "ACCOUNT_DISABLED" => "This account is disabled",
        "PASSWORD_EXPIRED" => "The password must be changed first",
        "ACCOUNT_RESTRICTED" => "This account may not sign in here",
        "AUTH_RESULT_UNKNOWN" => "The answer did not arrive",
        "CERTIFICATE_MISMATCH" => "This is not the desktop Reach knows",
        "CONNECT_FAILED" | "CONNECT_TIMEOUT" => "The desktop could not be reached",
        "PROTOCOL_REJECTED" => "The desktop refused the connection",
        "CAPACITY_WAIT" => "Wait for capacity",
        "SESSION_LIMIT" => "No free session right now",
        "CANCELLED" => "This sign-in is over",
        "RETRY_LATER" => "Not now",
        _ => "The sign-in did not complete",
    };
    let mut html = format!(
        "<h1>{title}</h1>{}<p>{cause}</p>",
        crate::shell::facts(&[
            ("Desktop", alias),
            ("State", "Not connected"),
            ("Code", code)
        ])
    );
    if matches!(
        code,
        "ACCOUNT_LOCKED" | "ACCOUNT_DISABLED" | "PASSWORD_EXPIRED" | "ACCOUNT_RESTRICTED"
    ) {
        html.push_str("<p>Someone with authority over the account must act before it can sign in: unlock it, re-enable it, change the password, or allow this sign-in. Trying again will not help.</p>");
    }
    if code == "ACCOUNT_LOCKED" {
        html.push_str("<p>Reach pauses attempts for this account while the lockout may last.</p>");
    }
    if code != "ACTIVE" {
        if let Some(budget) = budget {
            let minutes = budget.window_s.div_ceil(60);
            let scope = if budget.shared {
                "shared by every desktop that uses this domain account"
            } else {
                "for this desktop's local account"
            };
            html.push_str(&format!("<p>Reach's own safety limit: {} of {} failed attempts left in {minutes} minutes, {scope}. This is not the Windows lockout counter.</p>", budget.left, budget.of));
        }
    }
    if let Some(seconds) = seconds {
        let minutes = seconds.div_ceil(60);
        let wait = if minutes <= 1 {
            "less than a minute".to_owned()
        } else {
            format!("about {minutes} minutes")
        };
        html.push_str(&format!("<p>Reach will allow another attempt in {wait}. Ask your AI to request a new sign-in then.</p>"));
    }
    if code != "ACTIVE" {
        if form_below {
            html.push_str("<p>This sign-in link has been used. You can try again with the new form below; check the username, domain and password first.</p>");
        } else if code == "CANCELLED" {
            html.push_str(
                "<p>Ask your AI to request a new desktop sign-in when you are ready.</p>",
            );
        } else {
            html.push_str("<p>This sign-in link has been used. Ask your AI to request a new desktop sign-in when you are ready.</p>");
        }
    }
    html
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
