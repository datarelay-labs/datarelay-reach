//! Browser-only approval, with a bounded, browser-bound handoff to native login.
use super::*;
use crate::member::console::{escape, Console, PREFIX};
use axum::{
    extract::Request,
    http::{HeaderValue, Method},
    response::IntoResponse,
};
use std::sync::Arc;

const COOKIE: &str = "__Host-isoc_oauth_return";
const APPROVAL_TTL: u64 = 120_000;
const RETURN_TTL: u64 = 600_000;
const FLIGHT_TTL: u64 = 330_000;
const REFRESH: &str = "<meta http-equiv=\"refresh\" content=\"1\">";
const KNOWN: [&str; 8] = [
    "client_id",
    "redirect_uri",
    "response_type",
    "code_challenge",
    "code_challenge_method",
    "resource",
    "scope",
    "state",
];

#[derive(Clone)]
pub(super) struct Browser {
    pub(super) console: Console,
    state: Arc<Mutex<State>>,
}

#[derive(Default)]
struct State {
    closed: bool,
    pending: HashMap<Hash, Timed<(Fields, Identity)>>,
    returns: HashMap<Hash, Timed<(Fields, Hash)>>,
    /// Per person and browser: approving a second connection from another device leaves the first one alone.
    flights: HashMap<(String, Hash, String), Flight>,
}

fn make_room<T>(pool: &mut HashMap<Hash, Timed<T>>, source: &str, total: usize) {
    let local = pool.values().filter(|v| v.source == source).count() >= 8;
    if local || pool.len() >= total {
        let oldest = pool
            .iter()
            .filter(|(_, v)| !local || v.source == source)
            .min_by_key(|(_, v)| v.order)
            .map(|(k, _)| k.clone());
        if let Some(key) = oldest {
            pool.remove(&key);
        }
    }
}
struct Timed<T> {
    source: String,
    order: std::time::Instant,
    value: T,
    expires: u64,
}
type Identity = (String, String);
struct Flight {
    fingerprint: String,
    id: Uuid,
    expires: u64,
    cancel: CancellationToken,
    location: Option<HeaderValue>,
    ended: bool,
}

impl Drop for Flight {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl State {
    fn sweep(&mut self, now: u64) {
        self.pending.retain(|_, entry| entry.expires > now);
        self.returns.retain(|_, entry| entry.expires > now);
        self.flights.retain(|_, flight| flight.expires > now);
    }
}

impl Browser {
    pub(super) fn new(console: Console) -> Self {
        Self {
            console,
            state: Default::default(),
        }
    }

    pub(super) fn sweep(&self, now: u64) {
        self.state.lock().unwrap().sweep(now);
    }

    pub(super) fn close(&self) {
        *self.state.lock().unwrap() = State {
            closed: true,
            ..State::default()
        };
    }

    fn identity(&self, headers: &HeaderMap) -> Option<(Identity, HeaderValue)> {
        self.console.auth().renew_identity(headers)
    }
}

pub(super) async fn authorize(provider: &Enrollment, request: Request) -> Response {
    let Some(browser) = provider.browser.as_ref() else {
        return reject(StatusCode::SERVICE_UNAVAILABLE);
    };
    let (parts, body) = request.into_parts();
    if browser.console.auth().is_closed() || browser.state.lock().unwrap().closed {
        return reject(StatusCode::SERVICE_UNAVAILABLE);
    }
    let waits = parts.method == Method::GET
        && parts.uri.query().is_some_and(|query| {
            url::form_urlencoded::parse(query.as_bytes()).any(|(name, _)| name == "continue")
        });
    if !waits {
        let member = browser.console.auth().identify(&parts.headers);
        let rate = provider.authorize_rate(member.as_deref());
        if rate.exceeded() {
            return rate.apply(tell(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many requests to connect",
                &format!("Reach was asked to connect AI clients many times in a short while. Nothing is wrong with your sign-in, and the connections you have go on. Try again in {} minutes.", rate.seconds.div_ceil(60)),
            ));
        }
    }
    match parts.method {
        Method::GET => {
            let identity = browser.identity(&parts.headers);
            let cookie = identity.as_ref().map(|(_, cookie)| cookie.clone());
            let reply = get(
                provider,
                browser,
                &parts,
                identity.map(|(identity, _)| identity),
            )
            .await;
            member_cookie(reply, cookie)
        }
        Method::POST if !browser.console.auth().same_origin(&parts.headers) => {
            reject(StatusCode::FORBIDDEN)
        }
        Method::POST => match super::routes::form_parts(&parts.headers, body, 1024).await {
            Ok(fields) => post(provider, browser, parts, fields).await,
            Err(_) => reject(StatusCode::BAD_REQUEST),
        },
        _ => reject(StatusCode::METHOD_NOT_ALLOWED),
    }
}

async fn get(
    provider: &Enrollment,
    browser: &Browser,
    parts: &Parts,
    identity: Option<Identity>,
) -> Response {
    let raw = parts.uri.query().unwrap_or_default();
    let mut fields = Fields::new();
    let mut ignored = std::collections::HashSet::new();
    for (name, value) in url::form_urlencoded::parse(raw.as_bytes()) {
        if KNOWN.contains(&name.as_ref())
            || matches!(name.as_ref(), "resume" | "continue" | "returned")
        {
            if value.encode_utf16().count() > 2048
                || fields
                    .insert(name.into_owned(), value.into_owned())
                    .is_some()
            {
                return reject(StatusCode::BAD_REQUEST);
            }
        } else if ignored.insert(name) && ignored.len() > 32 {
            return reject(StatusCode::BAD_REQUEST);
        }
    }
    if fields.contains_key("continue") {
        return continue_flight(
            provider,
            browser,
            &parts.headers,
            identity,
            &fields,
            ignored.len(),
        );
    }
    fields.remove("returned");
    let now = (provider.config.clock)();
    let resume = {
        let mut state = browser.state.lock().unwrap();
        if state.closed {
            return reject(StatusCode::SERVICE_UNAVAILABLE);
        }
        state.sweep(now);
        if let Some(token) = fields.get("resume") {
            if identity.is_none() || fields.len() + ignored.len() != 1 || !opaque(token) {
                return reject(StatusCode::FORBIDDEN);
            }
            let key = digest(token);
            let Some(entry) = state.returns.get(&key) else {
                return reject(StatusCode::FORBIDDEN);
            };
            if browser_key(&parts.headers).map(digest).as_ref() != Some(&entry.value.1) {
                return reject(StatusCode::FORBIDDEN);
            }
            fields = entry.value.0.clone();
            Some(key)
        } else {
            None
        }
    };
    let Some(client_id) = fields.get("client_id").filter(|id| !id.is_empty()) else {
        return reject(StatusCode::BAD_REQUEST);
    };
    if fields.get("response_type").is_none_or(|v| v != "code")
        || fields
            .get("code_challenge_method")
            .is_none_or(|v| v != "S256")
        || !fields.get("code_challenge").is_some_and(|v| opaque(v))
        || !provider.resource_matches(&fields)
        || fields
            .get("state")
            .is_some_and(|v| v.encode_utf16().count() > 512)
        || fields
            .get("scope")
            .is_some_and(|v| v.split_whitespace().any(|scope| scope != SCOPE))
    {
        return reject(StatusCode::BAD_REQUEST);
    }
    let Some(client) = provider.client(client_id).await else {
        return reject(StatusCode::BAD_REQUEST);
    };
    if let Some(scope) = fields.get_mut("scope") {
        *scope = SCOPE.into();
    }
    let Some(redirect) = fields
        .get("redirect_uri")
        .cloned()
        .or_else(|| (client.redirect_uris.len() == 1).then(|| client.redirect_uris[0].clone()))
        .filter(|uri| {
            provider
                .config
                .callbacks
                .registered(&client.redirect_uris, uri)
        })
    else {
        return reject(StatusCode::BAD_REQUEST);
    };
    let Ok(callback) = Url::parse(&redirect) else {
        return reject(StatusCode::BAD_REQUEST);
    };
    fields.insert("redirect_uri".into(), redirect);
    match identity.as_ref().and_then(|(member, _)| provider.full(member)) {
        Some(Full::Member(held)) => {
            return tell(
                StatusCode::CONFLICT,
                "You have as many AI connections as one member may have",
                &format!("That is {held} here. Your sign-in is fine. Revoke a connection you no longer use, then start connecting again from your AI client. <a href=\"{PREFIX}/portal/clients\">AI clients</a>"),
            )
        }
        Some(Full::Everybody) => {
            return tell(
                StatusCode::CONFLICT,
                "This Reach has no room for another AI connection",
                "All members together have as many as it holds. Your sign-in and the connections you have are fine. Ask your Reach operator.",
            )
        }
        None => (),
    }
    let Ok(token) = secret() else {
        return reject(StatusCode::SERVICE_UNAVAILABLE);
    };
    let now = (provider.config.clock)();
    let mut state = browser.state.lock().unwrap();
    if state.closed {
        return reject(StatusCode::SERVICE_UNAVAILABLE);
    }
    state.sweep(now);
    if let Some(identity) = identity {
        if browser
            .identity(&parts.headers)
            .is_none_or(|(current, _)| current != identity)
            || resume.is_some_and(|key| state.returns.remove(&key).is_none())
        {
            return reject(StatusCode::FORBIDDEN);
        }
        let member = escape(&identity.0);
        let source = provider.runtime.account_key(&identity.0);
        make_room(
            &mut state.pending,
            &source,
            provider.connection_limit().max(128),
        );
        state.pending.insert(
            digest(&token),
            Timed {
                source,
                order: std::time::Instant::now(),
                value: (fields, identity),
                expires: now.saturating_add(APPROVAL_TTL),
            },
        );
        let callback = callback.origin().ascii_serialization();
        let person = browser.console.auth().display_member(&member);
        let facts = crate::shell::facts(&[
            ("Reach", &provider.config.discovery.issuer),
            ("Signed in as", &person),
            ("AI client", &callback),
        ]);
        html(StatusCode::OK, Some(&callback), format!("<h1>Connect an AI client to your Reach account</h1>{facts}<p>It will work in Reach as you: with your applications and desktops, and with nothing your account does not have. It gets no password of yours, and it grants no Stellar Cyber permission.</p><form method=\"post\" action=\"/authorize\"><input type=\"hidden\" name=\"request\" value=\"{token}\"><button class=\"main\" type=\"submit\" name=\"decision\" value=\"approve\">Continue</button> <button type=\"submit\" name=\"decision\" value=\"deny\">Cancel</button></form><p class=\"quiet\">Never enter a password or a verification code on this page. You can end the connection at any time under AI clients.</p>"))
    } else {
        let Some(key) = browser_key(&parts.headers)
            .map(str::to_owned)
            .or_else(|| secret().ok())
        else {
            return reject(StatusCode::SERVICE_UNAVAILABLE);
        };
        let source = digest(fields.get("client_id").map_or("", String::as_str));
        make_room(&mut state.returns, &source, 256);
        state.returns.insert(
            digest(&token),
            Timed {
                source,
                order: std::time::Instant::now(),
                value: (fields, digest(&key)),
                expires: now.saturating_add(RETURN_TTL),
            },
        );
        // A browser that comes here from an AI client's page does not send the cookie of its sign-in along. The step to
        // the team page is Reach's own, so there it does: a person who is signed in goes straight on, and only somebody
        // who is not sees the form.
        let reply = html(StatusCode::UNAUTHORIZED, None, format!("<meta http-equiv=\"refresh\" content=\"0;url={PREFIX}/?resume={token}\"><h1>Continuing with your Reach sign-in</h1><p>If this page stays, open <a href=\"{PREFIX}/?resume={token}\">the Reach sign-in page</a>. If you are not signed in there yet, sign in with your own account to continue this connection.</p>"));
        set_browser_cookie(reply, &key, RETURN_TTL)
    }
}

async fn post(provider: &Enrollment, browser: &Browser, parts: Parts, fields: Fields) -> Response {
    let Some(token) = fields.get("request").filter(|token| opaque(token)) else {
        return reject(StatusCode::BAD_REQUEST);
    };
    let Some(decision) = fields
        .get("decision")
        .filter(|value| matches!(value.as_str(), "approve" | "deny") && fields.len() == 2)
    else {
        return reject(StatusCode::BAD_REQUEST);
    };
    let entry = {
        let mut state = browser.state.lock().unwrap();
        if state.closed {
            return reject(StatusCode::SERVICE_UNAVAILABLE);
        }
        state.sweep((provider.config.clock)());
        state.pending.remove(&digest(token))
    };
    let Some(entry) = entry else {
        return reject(StatusCode::FORBIDDEN);
    };
    let (params, bound) = entry.value;
    let Some((identity, cookie)) = browser.identity(&parts.headers) else {
        return reject(StatusCode::FORBIDDEN);
    };
    if identity != bound {
        return member_cookie(reject(StatusCode::FORBIDDEN), Some(cookie));
    }
    let Some(binding) = browser
        .console
        .auth()
        .consent_binding(&bound.0)
        .filter(|b| b.0 == bound.1)
    else {
        return reject(StatusCode::FORBIDDEN);
    };
    let mut parts = parts;
    parts.extensions.insert(Consent {
        owner: bound.0.clone(),
        binding,
    });
    member_cookie(
        finish(provider, browser, parts, params, bound, decision).await,
        Some(cookie),
    )
}

async fn finish(
    provider: &Enrollment,
    browser: &Browser,
    parts: Parts,
    params: Fields,
    bound: Identity,
    decision: &str,
) -> Response {
    let Ok(mut callback) = Url::parse(&params["redirect_uri"]) else {
        return reject(StatusCode::BAD_REQUEST);
    };
    let origin = callback.origin().ascii_serialization();
    if decision == "deny" {
        callback
            .query_pairs_mut()
            .append_pair("error", "access_denied");
        if let Some(state) = params.get("state") {
            callback.query_pairs_mut().append_pair("state", state);
        }
        callback
            .query_pairs_mut()
            .append_pair("iss", &provider.config.discovery.issuer);
        return redirect(StatusCode::FOUND, callback.as_str(), Some(&origin));
    }
    let Some(client) = provider.client(&params["client_id"]).await else {
        return reject(StatusCode::BAD_REQUEST);
    };
    if !provider
        .config
        .callbacks
        .registered(&client.redirect_uris, &params["redirect_uri"])
    {
        return reject(StatusCode::BAD_REQUEST);
    }
    if browser
        .identity(&parts.headers)
        .is_none_or(|(identity, _)| identity != bound)
    {
        return reject(StatusCode::FORBIDDEN);
    }
    let Some(key) = browser_key(&parts.headers)
        .map(str::to_owned)
        .or_else(|| secret().ok())
    else {
        return reject(StatusCode::SERVICE_UNAVAILABLE);
    };
    let Some(session_cancel) = browser.console.auth().cancellation(&parts.headers) else {
        return reject(StatusCode::FORBIDDEN);
    };
    let (member, fingerprint) = bound;
    let id = Uuid::new_v4();
    let cancel = CancellationToken::new();
    let mut place = (member, digest(&key), "1".to_owned());
    {
        let mut state = browser.state.lock().unwrap();
        if state.closed {
            return reject(StatusCode::SERVICE_UNAVAILABLE);
        }
        state.sweep((provider.config.clock)());
        if state.flights.contains_key(&place) {
            place.2 = id.to_string();
        }
        if state.flights.len() >= provider.connection_limit().max(64)
            || state.flights.keys().filter(|k| k.0 == place.0).count() >= 8
        {
            let mut reply = reject(StatusCode::TOO_MANY_REQUESTS);
            reply
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            return reply;
        }
        state.flights.insert(
            place.clone(),
            Flight {
                fingerprint,
                id,
                expires: (provider.config.clock)().saturating_add(FLIGHT_TTL),
                cancel: cancel.clone(),
                location: None,
                ended: false,
            },
        );
    }
    let continuation = format!("/authorize?continue={}", place.2);
    let provider = provider.clone();
    let browser = browser.clone();
    tokio::spawn(async move {
        let reply = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            _ = session_cancel.cancelled() => None,
            reply = tokio::time::timeout(Duration::from_millis(FLIGHT_TTL), provider.begin(&parts, params)) => reply.ok(),
        };
        let mut state = browser.state.lock().unwrap();
        if let Some(flight) = state
            .flights
            .get_mut(&place)
            .filter(|flight| flight.id == id)
        {
            flight.location = reply
                .and_then(Result::ok)
                .and_then(|reply| reply.headers().get(header::LOCATION).cloned());
            flight.ended = flight.location.is_none();
            flight.expires = flight
                .expires
                .min((provider.config.clock)().saturating_add(APPROVAL_TTL));
        }
    });
    set_browser_cookie(
        redirect(StatusCode::SEE_OTHER, &continuation, Some(&origin)),
        &key,
        FLIGHT_TTL,
    )
}

fn continue_flight(
    provider: &Enrollment,
    browser: &Browser,
    headers: &HeaderMap,
    identity: Option<Identity>,
    fields: &Fields,
    ignored: usize,
) -> Response {
    let returned = fields.get("returned").is_some_and(|value| value == "1");
    let Some((member, fingerprint)) = identity.filter(|_| {
        ignored == 0
            && fields.len() == 1 + usize::from(returned)
            && fields
                .get("continue")
                .is_some_and(|value| value == "1" || Uuid::parse_str(value).is_ok())
    }) else {
        return reject(StatusCode::FORBIDDEN);
    };
    let Some(key) = browser_key(headers).map(digest) else {
        return reject(StatusCode::FORBIDDEN);
    };
    let place = (member, key, fields["continue"].clone());
    let mut state = browser.state.lock().unwrap();
    state.sweep((provider.config.clock)());
    let Some(flight) = state
        .flights
        .get(&place)
        .filter(|flight| flight.fingerprint == fingerprint)
    else {
        return reject(StatusCode::FORBIDDEN);
    };
    if let Some(location) = flight
        .location
        .as_ref()
        .and_then(|value| value.to_str().ok())
    {
        let response = redirect(StatusCode::FOUND, location, None);
        state.flights.remove(&place);
        return response;
    }
    if flight.ended {
        state.flights.remove(&place);
        return reject(StatusCode::CONFLICT);
    }
    if let Some(url) = (!returned)
        .then(|| browser.console.login_link(&place.0))
        .flatten()
    {
        return redirect(StatusCode::FOUND, &url, None);
    }
    continuation_page(returned)
}

fn continuation_page(returned: bool) -> Response {
    let body = if returned {
        "<h1>Approval sent</h1><p>Your AI client finishes connecting. This page continues automatically; keep this tab open.</p>"
    } else {
        "<h1>Preparing your DP sign-in</h1><p>This page continues automatically to your DP sign-in. Keep this tab open.</p>"
    };
    html(StatusCode::OK, None, format!("{REFRESH}{body}"))
}

fn member_cookie(mut reply: Response, cookie: Option<HeaderValue>) -> Response {
    if let Some(cookie) = cookie {
        let other = reply
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        reply.headers_mut().insert(header::SET_COOKIE, cookie);
        for value in other {
            reply.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    reply
}

fn browser_key(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|part| part.trim().strip_prefix("__Host-isoc_oauth_return="))
        .filter(|key| opaque(key))
}

fn set_browser_cookie(mut reply: Response, key: &str, ttl: u64) -> Response {
    let mut value = HeaderValue::from_str(&format!(
        "{COOKIE}={key}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}",
        ttl.div_ceil(1000)
    ))
    .unwrap();
    value.set_sensitive(true);
    reply.headers_mut().append(header::SET_COOKIE, value);
    reply
}

fn secure(mut reply: Response, callback: Option<&str>) -> Response {
    let headers = reply.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("referrer-policy", HeaderValue::from_static("same-origin"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    let mut csp = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        .to_owned();
    if let Some(callback) = callback {
        csp.push(' ');
        csp.push_str(callback);
    }
    csp.push_str(crate::shell::LOOK);
    headers.insert(
        "content-security-policy",
        HeaderValue::from_str(&csp).unwrap(),
    );
    reply
}

/// Why the connection was not made, and what helps. `text` is Reach's own.
fn tell(status: StatusCode, title: &str, text: &str) -> Response {
    html(status, None, format!("<h1>{title}</h1><p>{text}</p>"))
}

fn reject(status: StatusCode) -> Response {
    let (title, text) = match status {
        StatusCode::BAD_REQUEST => (
            "The request to connect is not valid",
            "Start connecting again from your AI client. If this comes back, tell your Reach operator which client it is.",
        ),
        StatusCode::FORBIDDEN => (
            "This request to connect is over",
            "It ran out, was answered already, or belongs to another sign-in or browser. Start connecting again from your AI client. The connections you have go on.",
        ),
        StatusCode::CONFLICT => (
            "The target sign-in was not finished",
            "It was refused or took too long. Your Reach sign-in is fine. Start connecting again from your AI client.",
        ),
        StatusCode::TOO_MANY_REQUESTS => (
            "Too many connections are being made right now",
            "Your sign-in and the connections you have are fine. Try again in two minutes.",
        ),
        StatusCode::METHOD_NOT_ALLOWED => (
            "Not a request to connect",
            "Start connecting from your AI client.",
        ),
        _ => (
            "Reach is not ready",
            "It is starting or stopping. Try again in a minute from your AI client.",
        ),
    };
    tell(status, title, text)
}

fn html(status: StatusCode, callback: Option<&str>, body: String) -> Response {
    secure(
        (
            status,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            crate::shell::document(&body),
        )
            .into_response(),
        callback,
    )
}

fn redirect(status: StatusCode, location: &str, callback: Option<&str>) -> Response {
    let Ok(mut location) = HeaderValue::from_str(location) else {
        return reject(StatusCode::BAD_REQUEST);
    };
    location.set_sensitive(true);
    secure(
        (status, [(header::LOCATION, location)]).into_response(),
        callback,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn oauth_returned_page_keeps_refresh_and_finishing_text() {
        let page = continuation_page(true);
        assert!(page.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .ends_with(crate::shell::LOOK));
        let body = String::from_utf8(
            axum::body::to_bytes(page.into_body(), 16384)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(body.contains(REFRESH) && body.contains("rel=\"icon\""));
        assert!(body.contains("DataRelay Reach logo"));
        assert!(body.contains("<h1>Approval sent</h1><p>Your AI client finishes connecting."));
    }
}

#[cfg(test)]
#[path = "../../../tests/support/capacity_load.rs"]
mod capacity_load;
