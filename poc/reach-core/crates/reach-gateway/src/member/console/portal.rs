//! Reach-owned views in the existing trusted console. Foundation presentation remains gated.
use super::*;
use axum::extract::Path;
use futures_util::stream;

#[derive(Clone)]
pub struct Actor {
    pub member: String,
    pub fingerprint: String,
    pub cancelled: CancellationToken,
}

#[derive(Default)]
pub struct Summary {
    pub grants: Vec<(String, String, u64)>,
    pub works: Vec<Work>,
    pub desktops: Vec<Desktop>,
    pub limit: usize,
}

pub struct Work {
    pub id: String,
    pub label: String,
    pub generation: u64,
    pub created: u64,
    pub last_used: u64,
    pub browsers: Vec<Browser>,
}
pub struct Browser {
    pub site: String,
    pub ready: bool,
    pub control: &'static str,
    /// What the Core itself holds about the Native capability of this browser: `unavailable`, `off`, `candidate` or
    /// `tenant verified`. A DP label never raises it.
    pub native: &'static str,
}
/// One desktop target as seen from one Work: the session, its sign-in and its control belong to that Work only.
pub struct Desktop {
    pub id: String,
    pub alias: String,
    pub work: String,
    pub work_label: String,
    pub generation: u64,
    pub state: String,
    pub login: Option<&'static str>,
    pub control: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Scope {
    pub work: String,
    pub generation: u64,
    pub site: String,
    pub id: String,
    /// The file belongs to the Work's desktop session for target `site` (not to its browser for site `site`).
    pub desktop: bool,
}
pub struct File {
    /// The Work the file was made in, as recorded with it. `None` when the record carries none (never inferred).
    pub origin: Option<String>,
    pub scope: Scope,
    pub kind: String,
    pub sha: String,
    pub bytes: u64,
    pub expires: String,
}
pub struct Chunk {
    pub bytes: Vec<u8>,
    pub total: u64,
}
pub enum Action {
    Revoke(String),
    End(String, u64),
    EndDesktop(Scope),
    LoginDesktop(Scope),
    Delete(Scope),
    Retain(Scope),
}

pub type ResultOf<T> = Result<T, &'static str>;
pub trait Portal: Send + Sync {
    fn summary<'a>(&'a self, actor: &'a Actor) -> BoxFuture<'a, ResultOf<Summary>>;
    fn files<'a>(&'a self, actor: &'a Actor) -> BoxFuture<'a, ResultOf<Vec<File>>>;
    fn act<'a>(&'a self, actor: &'a Actor, action: Action) -> BoxFuture<'a, ResultOf<()>>;
    fn desktop_login<'a>(
        &'a self,
        actor: &'a Actor,
        scope: &'a Scope,
    ) -> BoxFuture<'a, ResultOf<String>>;
    fn acquire<'a>(
        &'a self,
        actor: &'a Actor,
        scope: &'a Scope,
        offset: u64,
    ) -> BoxFuture<'a, ResultOf<Chunk>>;
    // No native capability is inferred from a DP registration or saved state.
    fn native_state(&self, _member: &str, _site: uuid::Uuid) -> &'static str {
        "unavailable"
    }
}

pub(super) fn routes() -> Router<Console> {
    Router::new()
        .route("/reach", get(public))
        .route("/reach/docs", get(public))
        .route("/native-login/member/portal/{page}", get(page))
        .route("/native-login/member/portal", post(action))
        .route(
            "/native-login/member/reach.css",
            get(|| async {
                secured(
                    response(
                        StatusCode::OK,
                        "text/css; charset=utf-8",
                        include_str!("reach.css"),
                    ),
                    false,
                )
            }),
        )
}

const PUBLIC: &str = r#"<main><h1>DataRelay Reach</h1>
<p>Connect an AI client to applications you can access. Sign in to each target yourself and decide when to return control.</p>
<h2>Setup guide</h2><ol><li>Ask your administrator for a member invitation.</li>
<li>Sign in to Reach and register an HTTPS application. Use a separate registration for each account.</li>
<li>Complete target sign-in in the trusted viewer. A desktop requires a separate one-use sign-in.</li>
<li>In ChatGPT, create an MCP app. In Claude, add a custom connector. Copy the endpoint from AI clients and approve the requested connection.</li>
<li>Review your Work and download evidence before expiry.</li></ol>
<h2>Support and license</h2><p>Browser and desktop availability depends on deployment. Contact your Reach operator for access, license terms and support.</p>
<a href="/native-login/member">Member sign-in</a></main>"#;
pub(super) fn styled(c: &Console, code: StatusCode, body: String, poll: bool) -> Response {
    if c.portal.is_some() {
        view(code, body, poll)
    } else {
        html(code, body, poll)
    }
}
fn view(code: StatusCode, body: String, poll: bool) -> Response {
    let mut reply = html(
        code,
        format!(r#"<link rel="stylesheet" href="{PREFIX}/reach.css">{body}"#),
        poll,
    );
    let policy = if poll { POLL_CSP } else { CSP };
    reply.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&format!("{policy}; style-src 'self'")).unwrap(),
    );
    reply
}
async fn public() -> Response {
    view(StatusCode::OK, PUBLIC.into(), false)
}

pub(super) fn links() -> String {
    let mut out = String::from("<nav aria-label=\"Member pages\">");
    for (path, label) in [
        ("overview", "Overview"),
        ("applications", "Applications"),
        ("clients", "AI clients"),
        ("sessions", "Sessions"),
        ("files", "Evidence"),
        ("administration", "Administration"),
        ("target", "Target login"),
    ] {
        let href = if path == "applications" {
            format!("{PREFIX}/")
        } else {
            format!("{PREFIX}/portal/{path}")
        };
        out.push_str(&format!(r#"<a href="{href}">{label}</a> "#));
    }
    out + "</nav>"
}

fn failure(error: &str) -> Response {
    let (code, message) = match error {
        "DENIED" => (
            StatusCode::FORBIDDEN,
            "Access denied or item no longer available.",
        ),
        "EXPIRED" => (StatusCode::UNAUTHORIZED, "Session expired. Sign in again."),
        "INVALID" => (StatusCode::BAD_REQUEST, "Invalid request."),
        "OUTCOME_UNKNOWN" => (
            StatusCode::CONFLICT,
            "Outcome unknown. Check current state before taking another action.",
        ),
        _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Temporarily unavailable. Reconnect to check current state.",
        ),
    };
    view(
        code,
        format!(r#"<h1>{message}</h1><a href="{PREFIX}/">Return to Reach</a>"#),
        false,
    )
}

fn actor(console: &Console, headers: &HeaderMap) -> Option<(Actor, HeaderValue)> {
    let ((member, fingerprint), cookie) = console.auth.renew_identity(headers)?;
    Some((
        Actor {
            member,
            fingerprint,
            cancelled: console.auth.cancellation(headers)?,
        },
        cookie,
    ))
}

fn controls(
    action: &str,
    label: &str,
    id: &str,
    generation: u64,
    work: &str,
    site: &str,
) -> String {
    controls_on(action, label, id, generation, work, site, false)
}

fn controls_on(
    action: &str,
    label: &str,
    id: &str,
    generation: u64,
    work: &str,
    site: &str,
    desktop: bool,
) -> String {
    let surface = if desktop {
        r#"<input type="hidden" name="surface" value="desktop">"#
    } else {
        ""
    };
    let confirm = if matches!(action, "revoke" | "delete" | "end" | "desktop" | "login") {
        r#"<label><input required type="checkbox" name="confirm" value="yes">Confirm this item only</label>"#
    } else {
        ""
    };
    format!(
        r#"<form method="post" action="{PREFIX}/portal"><input type="hidden" name="id" value="{}"><input type="hidden" name="generation" value="{generation}"><input type="hidden" name="work" value="{}"><input type="hidden" name="site" value="{}">{surface}{confirm}<button name="action" value="{action}">{label}</button></form>"#,
        escape(id),
        escape(work),
        escape(site)
    )
}

fn files(rows: Vec<File>) -> String {
    let mut out=String::from("<h1>Evidence and files</h1><p>Coverage and freshness are unverified. Keeping a capture does not prevent expiry or sign-out cleanup.</p>");
    if rows.is_empty() {
        out.push_str("<p>No available evidence.</p>")
    }
    for file in rows {
        let s = file.scope;
        let origin = match file.origin.as_deref() {
            Some(work) => format!("Original Work {}", escape(work)),
            None => "Original Work not recorded".to_owned(),
        };
        let surface = if s.desktop {
            "Desktop target"
        } else {
            "Application"
        };
        out.push_str(&format!("<article><h2>{} · {}</h2><p>{} {} · Scope {} · {} · {} bytes</p><p>SHA-256 {} · Expires {}</p>",escape(&file.kind),escape(&s.id),surface,escape(&s.site),escape(&s.work),origin,file.bytes,escape(&file.sha),escape(&file.expires)));
        for (op, label) in [
            ("acquire", "Download"),
            ("retain", "Keep as member evidence"),
            ("delete", "Delete file"),
        ] {
            if op == "retain" && (s.work == "member" || file.kind != "capture") {
                continue;
            }
            out.push_str(&controls_on(
                op,
                label,
                &s.id,
                s.generation,
                &s.work,
                &s.site,
                s.desktop,
            ));
        }
        out.push_str("</article>");
    }
    out
}

async fn page(State(c): State<Console>, Path(page): Path<String>, headers: HeaderMap) -> Response {
    let Some((a, cookie)) = actor(&c, &headers) else {
        return failure("EXPIRED");
    };
    let Some(api) = &c.portal else {
        return failure("DENIED");
    };
    let result = match page.as_str() {
        "files" => api.files(&a).await.map(files),
        "overview" | "clients" | "sessions" | "administration" | "target" => api
            .summary(&a)
            .await
            .and_then(|data| summary(&c, &a, &page, data)),
        _ => Err("INVALID"),
    };
    if a.cancelled.is_cancelled() || c.auth.identify(&headers).as_ref() != Some(&a.member) {
        return failure("EXPIRED");
    }
    match result {
        Ok(content) => set_cookie(
            view(
                StatusCode::OK,
                format!("{}<main>{content}</main>", links()),
                page == "target",
            ),
            cookie,
        ),
        Err(e) => failure(e),
    }
}

fn summary(c: &Console, a: &Actor, page: &str, data: Summary) -> ResultOf<String> {
    let mut out = String::new();
    match page {
        "target"=>{
            out.push_str("<h1>Target login and control</h1><p>Check the target and account in the trusted viewer. Sign in there. When you own input, explicitly return control in the viewer. Signing in alone does not hand back control.</p>");
            out.push_str(&format!(r#"<div id="pending-logins">{}</div><script defer src="{PREFIX}/pending.js"></script>"#,c.pending_html(&a.member)));
            for site in c.sites.as_ref().ok_or("UNAVAILABLE")?.list(&a.member)?{
                let id=site.site_id.to_string();
                let state=c.workspace.site_status(&a.member,&id).unwrap_or("unverified");
                out.push_str(&format!(r#"<article><h2>{}</h2><p>{} · {}</p><form method="post" action="{PREFIX}/sites"><input type="hidden" name="site_id" value="{id}"><button name="action" value="login">Open or reconnect</button></form></article>"#,escape(&site.alias),escape(&site.origin),escape(state)));
            }
            for d in data.desktops{
                out.push_str(&format!("<article><h2>IronRDP · {}</h2><p>Work {} ({}) · {} · Control {} · {}</p>",escape(&d.alias),escape(&d.work_label),escape(&d.work),escape(&d.state),escape(&d.control),escape(d.login.unwrap_or("No pending login"))));
                if matches!(d.state.as_str(),"none"|"disconnected"){
                    out.push_str("<p>One-use desktop sign-in for this Work replaces any earlier link for this target in this Work.</p>");
                    out.push_str(&controls_on("login","Start desktop login",&d.id,d.generation,&d.work,"",true));
                }
                out.push_str("</article>");
            }
        }
        "clients"=>{
            out.push_str(&format!("<h1>AI clients</h1><p>Common MCP endpoint <code>{}/mcp</code></p>",escape(&c.auth.config.origin)));
            out.push_str("<p>ChatGPT · Create an MCP app. Claude · Add a custom connector. Use OAuth and approve your own connection.</p><p>Revoking a grant stops only that connection. Your Reach and target sign-ins stay separate.</p>");
            if data.grants.is_empty(){out.push_str("<p>No active grants.</p>")}
            for (id,client,expires) in data.grants{
                out.push_str(&format!("<article><h2>Client {}</h2><p>Grant {} · Scope mcp:tools</p><p>Expires {}</p>",escape(&client),escape(&id),crate::sites::iso_date(expires)));
                out.push_str(&controls("revoke","Revoke grant",&id,0,"",""));
                out.push_str("</article>");
            }
        }
        "sessions"=>{
            out.push_str("<h1>Sessions</h1><p>Ending Work closes only its browsers. The application remains registered.</p>");
            if data.works.is_empty(){out.push_str("<p>No open Work.</p>")}
            for w in data.works{
                let elapsed=(c.auth.config.clock)().saturating_sub(w.created)/60000;
                out.push_str(&format!("<article><h2>{}</h2><p>{} · Generation {} · Open {elapsed} min · Last used {}</p>",escape(&w.label),escape(&w.id),w.generation,crate::sites::iso_date(w.last_used)));
                for browser in w.browsers{
                    out.push_str(&format!("<p>Browser {} · {} · Native API {}</p>",escape(&browser.site),escape(browser.control),escape(browser.native)))
                }
                out.push_str(&controls("end","End Work",&w.id,w.generation,"",""));
                out.push_str("</article>");
            }
            for d in data.desktops.iter().filter(|d| d.state != "none"){
                out.push_str(&format!("<article><h2>IronRDP · {}</h2><p>Work {} ({}) · {} · Control {}</p>",escape(&d.alias),escape(&d.work_label),escape(&d.work),escape(&d.state),escape(&d.control)));
                if d.state != "disconnected"{out.push_str(&controls_on("desktop","End desktop",&d.id,d.generation,&d.work,"",true))}
                out.push_str("</article>");
            }
        }
        "administration"=>out.push_str(&format!("<h1>Administration</h1><p>Read-only member view</p><h2>Access &amp; Security</h2><p>Signed in as {}</p><h2>Platform &amp; Network</h2><p>MCP · OAuth · {} connected grants</p><h2>Lifecycle &amp; Recovery</h2><p>Unavailable</p><h2>Operations &amp; Audit</h2><p>{} of {} Work slots in use · {} desktop targets · Operator audit unavailable</p>",escape(&a.member),data.grants.len(),data.works.len(),data.limit,data.desktops.len())),
        _=>{
            let sites=c.sites.as_ref().ok_or("UNAVAILABLE")?.list(&a.member)?;
            let mut attention=String::new();
            let mut ready=0;
            for site in sites{
                let state=c.workspace.site_status(&a.member,&site.site_id.to_string());
                if state==Some("ready"){ready+=1}else{
                    attention.push_str(&format!(r#"<li><a href="{PREFIX}/#site-{}">{}</a> · {}</li>"#,site.site_id,escape(&site.alias),escape(state.unwrap_or("unverified"))))
                }
            }
            out.push_str(&format!(r#"<h1>Overview</h1><p>{ready} ready applications · {} active grants · {} open Work sessions</p><h2>Needs attention</h2><ul>{attention}</ul>"#,data.grants.len(),data.works.len()));
        }
    }
    Ok(out)
}

fn parse(fields: &HashMap<String, String>) -> ResultOf<(Option<Action>, Scope, &'static str)> {
    let get = |key: &str| fields.get(key).cloned().ok_or("INVALID");
    let scope = Scope {
        work: get("work")?,
        generation: get("generation")?.parse().map_err(|_| "INVALID")?,
        site: get("site")?,
        id: get("id")?,
        desktop: fields.get("surface").is_some_and(|v| v == "desktop"),
    };
    let confirmed = fields.get("confirm").is_some_and(|v| v == "yes");
    let (action, back) = match get("action")?.as_str() {
        "revoke" if confirmed => (Some(Action::Revoke(scope.id.clone())), "clients"),
        "end" if confirmed => (
            Some(Action::End(scope.id.clone(), scope.generation)),
            "sessions",
        ),
        "login" if confirmed && scope.desktop => {
            (Some(Action::LoginDesktop(scope.clone())), "target")
        }
        "desktop" if confirmed && scope.desktop => {
            (Some(Action::EndDesktop(scope.clone())), "sessions")
        }
        "delete" if confirmed => (Some(Action::Delete(scope.clone())), "files"),
        "retain" => (Some(Action::Retain(scope.clone())), "files"),
        "acquire" => (None, "files"),
        _ => return Err("INVALID"),
    };
    Ok((action, scope, back))
}

async fn action(State(c): State<Console>, request: Request) -> Response {
    if let Some(reply) = check_post(&c, request.headers()) {
        return reply;
    }
    let headers = request.headers().clone();
    let Some(fields) = form(request, 2048, 7).await else {
        return failure("INVALID");
    };
    let Some((a, cookie)) = actor(&c, &headers) else {
        return failure("EXPIRED");
    };
    let Some(api) = c.portal.clone() else {
        return failure("DENIED");
    };
    let Ok((op, scope, back)) = parse(&fields) else {
        return failure("INVALID");
    };
    if let Some(op) = op {
        if let Action::LoginDesktop(target) = op {
            let url = match api.desktop_login(&a, &target).await {
                Ok(url) => url,
                Err(e) => return failure(e),
            };
            let Some(url) = c.trusted_login_url(&url, false) else {
                return failure("DENIED");
            };
            let Some(path) = url
                .strip_prefix(c.auth.origin())
                .filter(|path| desktop_next(path))
            else {
                return failure("DENIED");
            };
            if c.auth.identify(&headers).as_ref() != Some(&a.member) {
                return failure("EXPIRED");
            }
            return set_cookie(redirect(path, true), cookie);
        }
        return match api.act(&a, op).await {
            Ok(()) if !a.cancelled.is_cancelled() => {
                set_cookie(redirect(&format!("{PREFIX}/portal/{back}"), true), cookie)
            }
            Ok(()) => failure("OUTCOME_UNKNOWN"),
            Err(e) => failure(e),
        };
    }
    let first = match api.acquire(&a, &scope, 0).await {
        Ok(chunk) => chunk,
        Err(e) => return failure(e),
    };
    let total = first.total;
    let auth = c.auth;
    let chunks = stream::try_unfold((0, Some(first)), move |(offset, first)| {
        let (api, a, scope, auth, headers) = (
            api.clone(),
            a.clone(),
            scope.clone(),
            auth.clone(),
            headers.clone(),
        );
        async move {
            if offset == total && first.is_none() {
                return Ok(None);
            }
            let chunk = match first {
                Some(chunk) => chunk,
                None => api
                    .acquire(&a, &scope, offset)
                    .await
                    .map_err(std::io::Error::other)?,
            };
            let next = offset + chunk.bytes.len() as u64;
            if chunk.total != total
                || next > total
                || next == offset && offset < total
                || a.cancelled.is_cancelled()
                || auth.identify(&headers).as_ref() != Some(&a.member)
            {
                return Err(std::io::Error::other("Download expired"));
            }
            Ok(Some((chunk.bytes, (next, None))))
        }
    });
    let mut reply = secured(
        response(
            StatusCode::OK,
            "application/octet-stream",
            Body::from_stream(chunks),
        ),
        false,
    );
    reply.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=reach-artifact.bin"),
    );
    reply
        .headers_mut()
        .insert(header::CONTENT_LENGTH, HeaderValue::from(total));
    set_cookie(reply, cookie)
}

#[test]
fn portal_projection_safety() {
    for private in [
        "session_id",
        "/mcp",
        "?resume",
        "token=",
        "login_url",
        "site_id",
    ] {
        assert!(!PUBLIC.contains(private))
    }
    let mut fields = HashMap::from([
        ("action".into(), "revoke".into()),
        ("id".into(), "opaque".into()),
        ("generation".into(), "0".into()),
        ("work".into(), String::new()),
        ("site".into(), String::new()),
    ]);
    assert!(parse(&fields).is_err());
    fields.insert("confirm".into(), "yes".into());
    assert!(matches!(
        parse(&fields),
        Ok((Some(Action::Revoke(_)), _, "clients"))
    ));
    assert!(!controls("delete", "Delete", "\"><script>", 0, "member", "x").contains("<script>"));
}

#[tokio::test]
async fn portal_public_and_private_route_boundary() {
    use crate::member::{hash_invitation, Config};
    use tower::ServiceExt;
    struct NoWorkspace;
    impl Workspace for NoWorkspace {
        fn revoke<'a>(&'a self, _: &'a str) -> BoxFuture<'a, bool> {
            panic!("unexpected mutation")
        }
    }
    let member = MemberRecord {
        id: "synthetic-member".into(),
        code_hash: hash_invitation(&"fixture".repeat(8)).unwrap(),
    };
    let auth = MemberAuth::new(Config::new("https://fixture.invalid".into()), &[member]).unwrap();
    let c = Console::new(auth, Arc::new(NoWorkspace), 1000, 1, 1).unwrap();
    let app = routes().with_state(c);
    for (method, path, status) in [
        ("GET", "/reach/docs", 200),
        ("GET", "/native-login/member/portal/clients", 401),
        ("GET", "/native-login/member/portal/files", 401),
        ("GET", "/native-login/member/portal/sessions", 401),
        ("POST", "/native-login/member/portal", 403),
    ] {
        let req = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .header(header::ORIGIN, "https://other.invalid")
            .body(Body::empty())
            .unwrap();
        let reply = app.clone().oneshot(req).await.unwrap();
        assert_eq!(reply.status().as_u16(), status);
        assert!(!reply.headers().contains_key(header::SET_COOKIE));
        let body = to_bytes(reply.into_body(), 16384).await.unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        for value in ["synthetic-member", "fixture.invalid", "/mcp", "login_url"] {
            assert!(!body.contains(value))
        }
    }
}
