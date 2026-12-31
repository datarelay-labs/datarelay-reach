//! Registered-site browser entry points and legacy direct-link form posts.
use crate::{
    member::{
        console::{escape, set_cookie, shown},
        MemberAuth,
    },
    sites::{Registry, Site},
    viewer::{site_reason, status, warning},
};
use axum::{
    body::to_bytes,
    extract::{Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    response::Response,
    routing::get,
    Router,
};
use futures_util::future::BoxFuture;
use std::{collections::HashMap, sync::Arc};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub const PATH: &str = "/native-login/site-add";

#[derive(Clone, Copy)]
pub enum Failure {
    AddressUnresolved,
    AddressRefused,
    TlsUnreachable,
    TlsUntrusted,
    AllocatorConfig,
    BrowserLaunch,
    NavigationCertificate,
    NavigationDns,
    NavigationNetwork,
    NavigationTimeout,
    RestoreFailed,
    Other,
}

impl Failure {
    fn message(self) -> (&'static str, bool) {
        match self {
            Self::AddressUnresolved => ("The site's address could not be found. Check that the address is spelled correctly.", false),
            Self::AddressRefused => ("This address is not allowed for a registered site. Check the registered address.", false),
            Self::TlsUnreachable => ("The server could not reach the site. It may be down or blocked from here; try again shortly.", true),
            Self::TlsUntrusted => ("The site's certificate is not trusted. Check the HTTPS origin and certificate.", false),
            Self::AllocatorConfig => ("The browser service is not set up correctly. This is a Reach problem, not the site's; please report it.", false),
            Self::BrowserLaunch => ("The browser could not be started. This is a Reach problem, not the site's; please report it.", false),
            Self::NavigationCertificate => ("The site's certificate was refused when the page loaded. Check the HTTPS origin and certificate.", false),
            Self::NavigationDns => ("The site's address could not be found when the page loaded. Try again shortly.", true),
            Self::NavigationNetwork => ("The connection to the site failed while the page loaded. Try again shortly.", true),
            Self::NavigationTimeout => ("The site did not answer in time. It may be slow or briefly down. Your saved sign-in is kept; try again shortly.", true),
            Self::RestoreFailed => ("Your saved sign-in could not be applied. Sign in to the site again.", false),
            Self::Other => ("The site could not be opened. The failure was recorded for the operator; try again shortly.", true),
        }
    }
}

pub enum Open {
    Ready,
    Viewer(Uuid),
    Ticket(Uuid),
    Refused(&'static str),
    Failed(Failure),
}

pub enum Begun {
    Launch(Launch),
    Failed(Failure),
    Consumed,
}

pub struct Launch {
    /// Resolves when the binding exists. A viewer may appear during restoration.
    pub binding: BoxFuture<'static, Result<bool, Failure>>,
    pub restoration: BoxFuture<'static, Result<Restoration, Failure>>,
}

pub enum Restoration {
    Ready,
    Viewer(Uuid),
    Unavailable,
}

pub struct Ticket {
    pub site_id: Uuid,
    pub origin: String,
    pub lifetime: CancellationToken,
}

/// A trusted adapter selects the member's live connection (and the exact
/// workspace when scoped), prepares the profile, and atomically claims requests.
/// A view ID refers to a member-owned lease already attached to the shared Viewer.
pub trait Workspace: Send + Sync {
    fn activate<'a>(
        &'a self,
        member: &'a str,
        site: &'a Site,
        scope: Option<Uuid>,
    ) -> BoxFuture<'a, Open>;
    fn ticket(&self, member: &str, request: Uuid) -> Option<Ticket>;
    fn prepare<'a>(
        &'a self,
        member: &'a str,
        site: &'a Site,
        request: Uuid,
    ) -> BoxFuture<'a, Result<(), Failure>>;
    /// Check the request is still owned by this member and matches this
    /// prepared registration before consuming it. Observe cancellation while
    /// waiting for the binding and restoration.
    fn begin<'a>(
        &'a self,
        member: &'a str,
        site: &'a Site,
        request: Uuid,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Begun>;
}

#[derive(Clone)]
pub struct SiteTickets {
    auth: MemberAuth,
    registry: Registry,
    workspace: Arc<dyn Workspace>,
}

impl SiteTickets {
    pub fn new(auth: MemberAuth, registry: Registry, workspace: Arc<dyn Workspace>) -> Self {
        Self {
            auth,
            registry,
            workspace,
        }
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route(PATH, get(handle).post(handle))
            .route("/native-login/site-add/", get(handle).post(handle))
            .route_layer(axum::middleware::from_fn(crate::browser_redirect::no_store))
            .with_state(self.clone())
    }

    fn site(&self, member: &str, id: Uuid) -> Option<Site> {
        self.registry
            .list(member)
            .ok()?
            .into_iter()
            .find(|site| site.site_id == id)
    }
}

#[derive(Clone, Copy)]
enum Selection {
    Site(Uuid, Option<Uuid>),
    Ticket(Uuid),
}

impl Selection {
    fn path(self) -> String {
        match self {
            Self::Site(id, Some(scope)) => format!("{PATH}?site_id={id}&workspace={scope}"),
            Self::Site(id, None) => format!("{PATH}?site_id={id}"),
            Self::Ticket(id) => format!("{PATH}?request={id}"),
        }
    }
}

fn token(value: &str) -> Option<Uuid> {
    if value.len() != 36 {
        return None;
    }
    let id = Uuid::parse_str(value).ok()?;
    (id.to_string() == value).then_some(id)
}

fn values(bytes: &[u8]) -> HashMap<String, Option<String>> {
    let mut fields = HashMap::new();
    for (name, value) in url::form_urlencoded::parse(bytes) {
        fields
            .entry(name.into_owned())
            .and_modify(|value| *value = None)
            .or_insert_with(|| Some(value.into_owned()));
    }
    fields
}

fn query_selection(query: &HashMap<String, Option<String>>) -> Option<Selection> {
    let id = |key| query.get(key)?.as_deref().and_then(token);
    if let Some(site) = id("site_id") {
        return Some(Selection::Site(
            site,
            if query.contains_key("workspace") {
                Some(id("workspace")?)
            } else {
                None
            },
        ));
    }
    if query.contains_key("workspace") {
        return None;
    }
    Some(Selection::Ticket(id("request")?))
}

fn link_page(code: StatusCode, body: String) -> Response {
    shown(code, &body)
}

fn bounce(auth: &MemberAuth, selection: Selection, bounced: bool) -> Response {
    if let Some(body) = bounced
        .then(|| auth.sign_in_for(&selection.path()))
        .flatten()
    {
        return link_page(StatusCode::OK, body);
    }
    let target = escape(&selection.path());
    let body = if bounced {
        format!("<h1>Sign in to continue</h1><p>Sign in to Reach with your own account.</p><form method=\"post\" action=\"/native-login/member/session\"><input type=\"hidden\" name=\"next\" value=\"{target}\"><label>Username <input name=\"member\" autocomplete=\"username\" required></label> <label>Invitation code <input name=\"code\" type=\"password\" autocomplete=\"off\" required></label> <button>Sign in</button></form><p>Use your own invitation code here. Never enter the target site's password on this page.</p>")
    } else {
        format!("<meta http-equiv=\"refresh\" content=\"0;url={target}&amp;b=1\"><h1>Opening the sign-in</h1><p><a href=\"{target}&amp;b=1\">Continue</a></p>")
    };
    link_page(StatusCode::OK, body)
}

async fn handle(State(tickets): State<SiteTickets>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let (selection, session) = if parts.method == Method::POST {
        if !tickets.auth.same_origin(&parts.headers) {
            return status(403);
        }
        if parts
            .headers
            .get(header::CONTENT_ENCODING)
            .is_some_and(|v| v != "identity")
        {
            return status(400);
        }
        let form = parts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            });
        let fields = if form {
            let Ok(bytes) = to_bytes(body, 10 * 1024).await else {
                return status(400);
            };
            if bytes.split(|b| *b == b'&').count() > 5 {
                return status(400);
            }
            values(&bytes)
        } else {
            HashMap::new()
        };
        let Some(session) = tickets.auth.browser_session(&parts.headers) else {
            return link_page(StatusCode::UNAUTHORIZED, format!("<h1>Sign in to Reach first</h1><p><a href=\"/native-login/member/\">Sign in</a>, then reopen the site request.</p>{}", warning(tickets.auth.origin())));
        };
        let selection = match fields.get("action").and_then(Option::as_deref) {
            Some("activate") => fields
                .get("site_id")
                .and_then(Option::as_deref)
                .and_then(token)
                .map(|id| Selection::Site(id, None)),
            Some("open") => fields
                .get("request")
                .and_then(Option::as_deref)
                .and_then(token)
                .map(Selection::Ticket),
            _ => None,
        };
        let Some(selection) = selection.filter(|_| fields.len() == 2) else {
            return set_cookie(status(400), session.2);
        };
        (selection, session)
    } else {
        let fields = values(parts.uri.query().unwrap_or("").as_bytes());
        let Some(selection) = query_selection(&fields) else {
            return status(404);
        };
        let Some(session) = tickets.auth.browser_session(&parts.headers) else {
            return bounce(
                &tickets.auth,
                selection,
                fields.get("b").and_then(Option::as_deref) == Some("1"),
            );
        };
        (selection, session)
    };
    let (member, key, cookie) = session;
    if !tickets.auth.signs_in(&member) {
        return link_page(
            StatusCode::FORBIDDEN,
            "Browser and Native API are off for your account".into(),
        );
    }
    let mut current = RequestOwner {
        tickets: &tickets,
        member: &member,
        key,
        headers: &parts.headers,
        cookies: vec![cookie],
    };
    let reply = match selection {
        Selection::Site(id, scope) => current.open_site(id, scope).await,
        Selection::Ticket(request) => current.open_ticket(request, None).await,
    };
    current.cookies.into_iter().fold(reply, set_cookie)
}

struct RequestOwner<'a> {
    tickets: &'a SiteTickets,
    member: &'a str,
    key: [u8; 32],
    headers: &'a HeaderMap,
    cookies: Vec<header::HeaderValue>,
}

impl RequestOwner<'_> {
    fn current(&mut self) -> bool {
        if let Some((_, key, cookie)) = self.tickets.auth.browser_session(self.headers) {
            if key == self.key {
                self.cookies.push(cookie);
                return true;
            }
        }
        false
    }

    async fn open_site(&mut self, id: Uuid, scope: Option<Uuid>) -> Response {
        let Some(site) = self.tickets.site(self.member, id) else {
            return status(404);
        };
        let result = self
            .tickets
            .workspace
            .activate(self.member, &site, scope)
            .await;
        if !self.current() {
            return status(401);
        }
        match result {
            Open::Ticket(request) => self.open_ticket(request, Some((site, scope))).await,
            other => render(
                self.headers,
                self.tickets.auth.origin(),
                other,
                &site,
                Some(Selection::Site(id, scope)),
                "CONNECT_VIA_ASSISTANT",
            ),
        }
    }

    async fn open_ticket(
        &mut self,
        request: Uuid,
        direct: Option<(Site, Option<Uuid>)>,
    ) -> Response {
        let origin = self.tickets.auth.origin();
        let workspace = &self.tickets.workspace;
        let retry = direct
            .as_ref()
            .map(|(site, scope)| Selection::Site(site.site_id, *scope));
        let Some(ticket) = workspace.ticket(self.member, request) else {
            return match direct {
                Some((site, scope)) => self.show_current(&site, scope).await,
                None => status(404),
            };
        };
        let Some(site) = self
            .tickets
            .site(self.member, ticket.site_id)
            .filter(|site| {
                site.origin == ticket.origin
                    && direct
                        .as_ref()
                        .is_none_or(|(known, _)| known.site_id == site.site_id)
            })
        else {
            return status(404);
        };
        let prepared = workspace.prepare(self.member, &site, request).await;
        if let Err(cause) = prepared {
            return failed(origin, cause, retry);
        }
        if !self.current() {
            return status(401);
        }
        if self
            .tickets
            .site(self.member, site.site_id)
            .is_none_or(|current| current.origin != site.origin)
        {
            return status(404);
        }
        let cancel = CancellationToken::new();
        let guard = cancel.clone().drop_guard();
        let Some(session) = self.tickets.auth.cancellation(self.headers) else {
            return status(401);
        };
        let result = tokio::select! {
            biased;
            _ = session.cancelled() => return status(401),
            _ = ticket.lifetime.cancelled() => return unavailable(origin, "VIEWER_UNAVAILABLE", "VIEWER_UNAVAILABLE"),
            result = self.tickets.workspace.begin(self.member, &site, request, cancel) => result,
        };
        let launch = match result {
            Begun::Launch(launch) => launch,
            Begun::Failed(cause) => return failed(origin, cause, retry),
            Begun::Consumed => {
                return self
                    .show_current(&site, direct.and_then(|(_, scope)| scope))
                    .await
            }
        };
        let binding = tokio::select! {
            biased;
            _ = session.cancelled() => return status(401),
            _ = ticket.lifetime.cancelled() => return unavailable(origin, "VIEWER_UNAVAILABLE", "VIEWER_UNAVAILABLE"),
            binding = launch.binding => binding,
        };
        if !self.current() {
            return status(401);
        }
        let bound = match binding {
            Ok(bound) => bound,
            Err(cause) => return failed(origin, cause, retry),
        };
        let restoration = tokio::select! {
            biased;
            _ = session.cancelled() => return status(401),
            _ = ticket.lifetime.cancelled() => return unavailable(origin, "VIEWER_UNAVAILABLE", "VIEWER_UNAVAILABLE"),
            restoration = launch.restoration => restoration,
        };
        if !self.current() {
            return status(401);
        }
        let outcome = match restoration {
            Ok(Restoration::Ready) => Open::Ready,
            Ok(Restoration::Viewer(id)) if bound => Open::Viewer(id),
            Err(cause) => return failed(origin, cause, retry),
            _ => return unavailable(origin, "VIEWER_UNAVAILABLE", "VIEWER_UNAVAILABLE"),
        };
        guard.disarm();
        render(
            self.headers,
            self.tickets.auth.origin(),
            outcome,
            &site,
            retry,
            "VIEWER_UNAVAILABLE",
        )
    }

    async fn show_current(&mut self, site: &Site, scope: Option<Uuid>) -> Response {
        if !self.current() {
            return status(401);
        }
        let result = self
            .tickets
            .workspace
            .activate(self.member, site, scope)
            .await;
        if !self.current() {
            return status(401);
        }
        render(
            self.headers,
            self.tickets.auth.origin(),
            result,
            site,
            Some(Selection::Site(site.site_id, scope)),
            "VIEWER_UNAVAILABLE",
        )
    }
}

fn unavailable(origin: &str, reason: &str, fallback: &str) -> Response {
    let reason = match reason {
        "AUTH_REQUIRED" | "LIMIT_EXCEEDED" | "OUTCOME_UNKNOWN" | "SITE_BUSY"
        | "SITE_UNAVAILABLE" | "VIEWER_UNAVAILABLE" => reason,
        _ => fallback,
    };
    link_page(
        StatusCode::CONFLICT,
        format!(
            r#"<h1>Site unavailable</h1><p>{} ({reason})</p><p>Start the sign-in again from Applications in Reach, or ask your AI client for a new link.</p>{}"#,
            site_reason(reason),
            warning(origin)
        ),
    )
}

fn failed(origin: &str, cause: Failure, retry: Option<Selection>) -> Response {
    let (message, transient) = cause.message();
    let mut detail = escape(message);
    if let Some(link) = retry.filter(|_| transient) {
        let reason = message
            .trim_end_matches("; try again shortly.")
            .trim_end_matches(". Try again shortly.");
        detail = format!(
            r#"{}. <a href="{}">Try again</a>."#,
            escape(reason),
            escape(&link.path())
        );
    }
    link_page(
        if transient {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::BAD_REQUEST
        },
        format!(
            "<h1>Site could not be opened</h1><p>{detail}</p>{}",
            warning(origin)
        ),
    )
}

fn render(
    headers: &HeaderMap,
    origin: &str,
    outcome: Open,
    site: &Site,
    retry: Option<Selection>,
    fallback: &str,
) -> Response {
    match outcome {
        Open::Viewer(id) => {
            crate::browser_redirect::see_other(headers, &format!("{origin}/native-login/{id}/"))
        }
        Open::Ready => link_page(
            StatusCode::OK,
            format!(
                "<h1>{} is ready</h1>{}{}<p class=\"quiet\">You can close this tab.</p>",
                escape(&site.alias),
                crate::shell::facts(&[
                    ("Application", &site.origin),
                    ("State", "Signed in or open without a sign-in"),
                    ("Who has control", "Your AI client")
                ]),
                crate::shell::next("go back to your AI client and go on.")
            ),
        ),
        Open::Failed(cause) => failed(origin, cause, retry),
        Open::Refused("OK") | Open::Ticket(_) => {
            unavailable(origin, "VIEWER_UNAVAILABLE", fallback)
        }
        Open::Refused(reason) => unavailable(origin, reason, fallback),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn site_ticket_link_pages() {
        let origin = "https://reach.example:8443";
        for response in [
            unavailable(origin, "SITE_BUSY", "SITE_UNAVAILABLE"),
            failed(
                origin,
                Failure::NavigationTimeout,
                Some(Selection::Ticket(Uuid::nil())),
            ),
            failed(origin, Failure::AddressRefused, None),
        ] {
            assert!(response.headers()["content-security-policy"]
                .to_str()
                .unwrap()
                .ends_with(crate::shell::LOOK));
            let body = String::from_utf8(
                to_bytes(response.into_body(), 16384)
                    .await
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
            assert!(body.contains("DataRelay Reach logo") && body.contains(crate::shell::CSS_PATH));
            assert!(body.contains("DataRelay Reach address (reach.example:8443)"));
            assert!(body.contains("logo alone"));
            assert!(!body.contains("try again shortly"));
        }
        let site = Site {
            site_id: Uuid::nil(),
            alias: "Example <app>".into(),
            origin: "https://app.example".into(),
            kind: crate::sites::Kind::Generic,
            account: None,
            created: String::new(),
            updated: String::new(),
        };
        let ready = render(
            &HeaderMap::new(),
            origin,
            Open::Ready,
            &site,
            None,
            "SITE_UNAVAILABLE",
        );
        let body =
            String::from_utf8(to_bytes(ready.into_body(), 16384).await.unwrap().to_vec()).unwrap();
        assert!(body.contains("DataRelay Reach logo") && body.contains(crate::shell::CSS_PATH));
        assert!(body.contains("Example &lt;app&gt; is ready"));
        assert!(warning("https://a<b").contains("a&lt;b"));
    }
}
