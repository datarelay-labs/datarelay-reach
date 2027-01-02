//! Reach-owned views in the existing trusted console. Foundation mounts over the server fallback.
mod guide;
use super::access::{
    AccessChange, AccessDone, AccessImpact, AccessRefusal, AccessState, ShownCertificate,
};
use super::*;
use crate::member::accounts::RULES;
use crate::oauth::PortalGrant;
use axum::{extract::Path, http::Uri};
use futures_util::stream;

#[derive(Clone)]
pub struct Actor {
    pub member: String,
    pub fingerprint: String,
    pub cancelled: CancellationToken,
}

#[derive(Default)]
pub struct Summary {
    pub console_browsers: Vec<Browser>,
    pub grants: Vec<PortalGrant>,
    pub works: Vec<Work>,
    pub desktops: Vec<Desktop>,
    /// The member's registered IronRDP targets, whether or not any Work has opened a session on them.
    pub desktop_targets: Vec<DesktopTarget>,
    /// Which engines this deployment runs: IronRDP desktop service and Native API reads. Browser is always the base engine.
    pub browser_disabled: bool,
    pub desktop_deployed: bool,
    pub native_deployed: bool,
    pub limit: usize,
}

pub struct DesktopTarget {
    pub id: String,
    pub alias: String,
}

/// A desktop as whoever administers the server sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopSetting {
    /// Empty for one that is not registered yet.
    pub id: String,
    pub alias: String,
    pub host: String,
    pub port: u16,
    pub certificate: String,
    /// Registered in the portal and changed there; the others are set in the file of the operator.
    pub managed: bool,
}

/// The certificate a desktop shows before anybody signs in to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopCertificate {
    pub sha256: String,
    pub subject: String,
    pub not_after: u64,
}

/// Why a desktop is not registered, changed or reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DesktopRefusal {
    Address,
    Name,
    /// Not in a network Remote Desktop is allowed in.
    Outside,
    /// This server itself, or an address no desktop has. No setting allows it.
    Never,
    Unresolved,
    Unreachable,
    /// What answers is no Remote Desktop with TLS.
    NoDesktop,
    Certificate,
    Taken,
    Full,
    Same,
    Gone,
    /// It is in the file of the operator.
    Fixed,
    Unavailable,
    Storage,
}

/// A network Remote Desktop is allowed in, with the names of the desktops that lie in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopNetwork {
    pub network: String,
    pub desktops: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopNetworks {
    /// Whether the state they are kept in can be read. If not, `networks` is what stays in force, and nothing can be changed.
    pub readable: bool,
    /// Counts the changes made in the portal; `None` while the networks are those of the file.
    pub generation: Option<u64>,
    pub networks: Vec<DesktopNetwork>,
    /// Desktops that are registered and lie in none of them: Reach does not connect to these.
    pub outside: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkChange {
    Add(String),
    Change { from: String, to: String },
    Remove(String),
}

/// What a change takes away: the desktops that are out of reach after it, and how many sessions are open on them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkImpact {
    pub desktops: Vec<String>,
    pub sessions: usize,
    /// Stands for all of this and for the networks it was found with. A change that is made on it holds only while it is so.
    pub review: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkDone {
    /// The network as it is written now.
    pub network: String,
    pub impact: NetworkImpact,
    /// Whether every session that had to end is closed.
    pub clean: bool,
}

/// Why the networks stay as they were.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetworkRefusal {
    /// Neither an address nor a network.
    Text,
    /// An address inside a network where a network was meant, or the other way round: this is the network.
    Loose(String),
    /// Every address there is.
    Everything,
    /// This server itself, or addresses no desktop has.
    Never,
    Taken,
    Same,
    Gone,
    Full,
    /// What it takes away is not what was agreed to any more.
    Changed,
    Unavailable,
}

/// The name of an AI connection as the person sees it everywhere.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(transparent)]
pub struct ClientLabel(String);

impl Summary {
    /// Only match the active grants already scoped to this member and fingerprint.
    pub fn work_client(&self, principal: &str) -> Option<ClientLabel> {
        crate::oauth::client_names(&self.grants)
            .remove(principal)
            .map(ClientLabel)
    }
}

pub struct Work {
    pub client: Option<ClientLabel>,
    /// The connection that opened it. Never serialized.
    pub client_id: String,
    pub id: String,
    pub label: String,
    pub generation: u64,
    pub created: u64,
    pub last_used: u64,
    pub browsers: Vec<Browser>,
}
pub struct Browser {
    pub phase: &'static str,
    // Only for a same-origin fallback anchor. Never serialize this capability.
    pub viewer: String,
    pub site: String,
    pub ready: bool,
    pub control: &'static str,
    /// What the Core itself holds about the Native capability of this browser: `tenant verified`, `candidate`, `sign_in`,
    /// `refused`, `unverified_build`, `unsupported`, `off` or `unavailable`. A DP label never raises it.
    pub native: &'static str,
    /// How many kinds of change Native API may make there now, for its tenant and the DP's build. `None` while either is not known.
    pub native_writes: Option<usize>,
}
/// One desktop target as seen from one Work: the session, its sign-in and its control belong to that Work only.
pub struct Desktop {
    pub result: Option<&'static str>,
    pub id: String,
    pub alias: String,
    pub work: String,
    pub work_label: String,
    pub generation: u64,
    pub state: String,
    pub login: Option<&'static str>,
    pub control: String,
    /// Where the person looks at it while it is open. Never serialized, like a browser's.
    pub viewer: String,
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
    pub client: String,
    pub label: String,
    pub page: String,
    pub connection_ref: String,
    /// The Work the file was made in, as recorded with it. `None` when the record carries none (never inferred).
    pub origin: Option<String>,
    /// The address the file is from, when the record says it. A page of the open Web has none.
    pub address: Option<String>,
    /// The name the file came with, or the one Reach gave it.
    pub name: String,
    pub at: String,
    pub scope: Scope,
    pub kind: String,
    pub sha: String,
    pub bytes: u64,
    pub mime: String,
    pub expires: String,
    pub quota: Option<(usize, usize, u64, u64)>,
}
pub struct Chunk {
    pub name: String,
    pub kind: String,
    pub sha: String,
    pub mime: String,
    pub bytes: Vec<u8>,
    pub total: u64,
}
pub enum Action {
    Revoke(String),
    /// Another name for one of the person's own AI connections.
    Name(String, String),
    End(String, u64),
    EndDesktop(Scope),
    LoginDesktop(Scope),
    Delete(Scope),
    Retain(Scope),
}

pub type ResultOf<T> = Result<T, &'static str>;
pub trait Portal: Send + Sync {
    /// Return only the current actor's grants, Work generations, console browsers and scoped desktop observations.
    /// Browser viewer capabilities are HTML-only and must never enter the serialized model.
    fn team_resources(&self, _actor: &Actor, _owner: &str) -> ResultOf<TeamResources> {
        Err("DENIED")
    }
    /// What a person of a group the actor administers has open, under the access key `owner` of that group.
    fn person<'a>(
        &'a self,
        _actor: &'a Actor,
        _owner: &'a str,
    ) -> BoxFuture<'a, ResultOf<Summary>> {
        Box::pin(async { Err("DENIED") })
    }
    fn manage<'a>(
        &'a self,
        _actor: &'a Actor,
        _owner: &'a str,
        _action: Action,
    ) -> BoxFuture<'a, ResultOf<()>> {
        Box::pin(async { Err("DENIED") })
    }
    fn disable_engine<'a>(
        &'a self,
        _owner: &'a str,
        _engine: crate::member::team::Engine,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async { false })
    }
    fn end_scope<'a>(&'a self, _owner: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async { false })
    }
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
    /// Opens a Work of one of the person's own AI connections, for signing in to a desktop before the AI client has opened any.
    fn work_for_desktop<'a>(
        &'a self,
        _actor: &'a Actor,
        _desktop: &'a str,
        _connection: &'a str,
    ) -> BoxFuture<'a, ResultOf<Scope>> {
        Box::pin(async { Err("DENIED") })
    }
    /// The member's registered desktop targets (operator roster rows for this member). Empty when the deployment has none.
    /// Every desktop this server knows, for whoever chooses who may use them.
    fn desktop_catalog(&self) -> Vec<DesktopTarget> {
        vec![]
    }
    /// Which applications may be opened, with the registered ones each entry is for.
    fn access_state(&self) -> BoxFuture<'_, Option<AccessState>> {
        Box::pin(async { None })
    }
    /// What a change would take away. Nothing is changed.
    fn access_impact(
        &self,
        _change: AccessChange,
    ) -> BoxFuture<'_, Result<AccessImpact, AccessRefusal>> {
        Box::pin(async { Err(AccessRefusal::Unavailable) })
    }
    /// Changes it at once, for everybody, and ends what is open on what is not allowed any more.
    fn change_access<'a>(
        &'a self,
        _actor: &'a crate::member::Caller,
        _now: u64,
        _change: AccessChange,
        _reviewed: Option<String>,
    ) -> BoxFuture<'a, Result<AccessDone, AccessRefusal>> {
        Box::pin(async { Err(AccessRefusal::Unavailable) })
    }
    /// The certificate the server at an allowed address shows now.
    fn look_at_certificate<'a>(
        &'a self,
        _origin: &'a str,
    ) -> BoxFuture<'a, Result<ShownCertificate, AccessRefusal>> {
        Box::pin(async { Err(AccessRefusal::Unavailable) })
    }
    /// Which part of what is allowed an address does not meet: its name or its network.
    fn access_outside<'a>(&'a self, _origin: &'a str) -> BoxFuture<'a, Option<AccessRefusal>> {
        Box::pin(async { None })
    }
    /// Every desktop with its address, for whoever administers the server. `None` where this server opens no desktops.
    fn desktop_settings(&self) -> Option<Vec<DesktopSetting>> {
        None
    }
    /// The networks a desktop may lie in.
    fn desktop_networks(&self) -> Vec<String> {
        vec![]
    }
    /// Whether an address lies in one of them. `None` for a name, which leads somewhere only when it is looked up.
    fn desktop_inside(&self, _host: &str) -> Option<bool> {
        None
    }
    /// The addresses of `host` that lie in none of them.
    fn desktop_outside<'a>(&'a self, _host: &'a str) -> BoxFuture<'a, Vec<String>> {
        Box::pin(async { vec![] })
    }
    /// The networks with the desktops in them. `None` where this server opens no desktops.
    fn desktop_network_state(&self) -> BoxFuture<'_, Option<DesktopNetworks>> {
        Box::pin(async { None })
    }
    /// What a change would take away. Nothing is changed.
    fn desktop_network_impact(
        &self,
        _change: NetworkChange,
    ) -> BoxFuture<'_, Result<NetworkImpact, NetworkRefusal>> {
        Box::pin(async { Err(NetworkRefusal::Unavailable) })
    }
    /// Changes the networks at once, for everybody, and ends what is open on a desktop that is out of reach now.
    fn change_desktop_networks<'a>(
        &'a self,
        _actor: &'a crate::member::Caller,
        _now: u64,
        _change: NetworkChange,
        _reviewed: Option<String>,
    ) -> BoxFuture<'a, Result<NetworkDone, NetworkRefusal>> {
        Box::pin(async { Err(NetworkRefusal::Unavailable) })
    }
    fn desktop_certificate<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
    ) -> BoxFuture<'a, Result<DesktopCertificate, DesktopRefusal>> {
        Box::pin(async { Err(DesktopRefusal::Unavailable) })
    }
    /// Registers a desktop or changes one. Returns its id and whether what was open on it is closed.
    fn keep_desktop<'a>(
        &'a self,
        _actor: &'a crate::member::Caller,
        _now: u64,
        _wanted: DesktopSetting,
    ) -> BoxFuture<'a, Result<(String, bool), DesktopRefusal>> {
        Box::pin(async { Err(DesktopRefusal::Unavailable) })
    }
    fn forget_desktop<'a>(
        &'a self,
        _actor: &'a crate::member::Caller,
        _now: u64,
        _id: &'a str,
    ) -> BoxFuture<'a, Result<bool, DesktopRefusal>> {
        Box::pin(async { Err(DesktopRefusal::Unavailable) })
    }
    /// The desktops the roster file gives a person nobody chose any for.
    fn default_desktops(&self, _person: &str) -> Vec<String> {
        vec![]
    }
    fn desktop_targets(&self, _member: &str) -> Vec<DesktopTarget> {
        Vec::new()
    }
    // No native capability is inferred from a DP registration or saved state.
}

pub(super) fn routes() -> Router<Console> {
    Router::new()
        .route(
            "/native-login/member/assets/portal.js",
            get(|| async { model::asset("portal.js") }),
        )
        .route(
            "/native-login/member/assets/portal.css",
            get(|| async { model::asset("portal.css") }),
        )
        .route(
            "/native-login/member/assets/reach-favicon.svg",
            get(|| async { model::asset("reach-favicon.svg") }),
        )
        .route(
            crate::shell::CSS_PATH,
            get(|| async {
                secured(
                    response(StatusCode::OK, "text/css; charset=utf-8", crate::shell::CSS),
                    false,
                )
            }),
        )
        .route("/reach", get(public))
        .route("/reach/docs", get(documentation))
        .route("/reach/connect/{client}", get(guide::page))
        .route("/native-login/member/portal/password", get(password))
        .route("/native-login/member/password", post(set_password))
        .route("/native-login/member/portal/{page}", get(page))
        .route(
            "/native-login/member/portal/administration/{task}",
            get(administration_task),
        )
        .route("/native-login/member/portal", get(home).post(action))
        .route("/native-login/member/portal/", get(home))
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
<p>Reach lets the people of a team use an AI client with applications they can access. You sign in to each target and decide when to return control.</p>
<h2>Get started</h2>
<ol>
<li>Sign in to Reach with your account and register an application.</li>
<li>Sign in to the target in the trusted viewer.</li>
<li>Connect your AI client and review its Work in Reach.</li>
</ol>
<p><a href="/reach/docs">Setup and client guides</a></p>
<a href="/native-login/member">Reach sign-in</a></main>"#;

const DOCUMENTATION: &str = r#"<main><h1>Reach documentation</h1>
<h2>Setup guide</h2>
<ol>
<li>Ask your Reach administrator for an account.</li>
<li>Sign in at <a href="/native-login/member">Reach sign-in</a> with the username and the initial password you were given, and choose a password of your own.</li>
<li>In Applications, register an HTTPS application. Create a separate registration for each account.</li>
<li>Open the trusted viewer and sign in to the target application.</li>
<li>Open AI clients and follow the guide below for your client.</li>
<li>After your client starts a job, review its Work in Sessions and its files in Evidence.</li>
</ol>
<h2>Client guides</h2>
<p>Your Reach sign-in identifies you to the portal. Your target sign-in gives you access to the application. An OAuth grant authorizes an AI client connection. Revoking a grant in AI clients stops only that connection.</p>
<h3>ChatGPT</h3>
<p>Copy the endpoint from AI clients in Reach. In ChatGPT, create an MCP app, paste the endpoint and choose OAuth. Sign in to Reach with your own account and approve the connection.</p>
<h3>Claude</h3>
<p>In Claude, add a custom connector. Paste the endpoint you copied from AI clients in Reach. Connect with OAuth, sign in to Reach with your own account and approve the connection.</p>
<h2>Work and evidence</h2>
<p>A Work is one job opened by your AI client. The console cannot start Work. Ending a Work closes only that job’s browsers and removes its temporary files. Other Work and saved sign-ins stay intact.</p>
<p>Reach keeps live evidence separate for each member and Work. Before ending Work, open Evidence and choose Keep as member evidence for supported captures. You can delete your own evidence. Even retained evidence expires, so download what you need before expiry.</p>
<h2>Safety</h2>
<p>Never type a target password or one-time code into an AI chat. Sign in to the target only in the trusted viewer. Check the application and account before you decide to return control. Desktop targets require a separate one-use sign-in.</p>
<h2>Availability and support</h2>
<p>Browser, IronRDP desktop and Native API availability depends on the deployment. Check Workspace status to see which are available. Contact your Reach administrator for access, license terms and support.</p>
<a href="/reach">About Reach</a></main>"#;

pub(super) fn styled(
    c: &Console,
    code: StatusCode,
    body: String,
    poll: bool,
    model: Model,
) -> Response {
    if c.portal.is_some() {
        model.render(code, body)
    } else {
        html(code, body, poll)
    }
}
async fn public() -> Response {
    Model::public("public", "DataRelay Reach", PUBLIC).render(StatusCode::OK, PUBLIC.into())
}

async fn documentation() -> Response {
    Model::public("docs", "Reach documentation", DOCUMENTATION)
        .render(StatusCode::OK, DOCUMENTATION.into())
}

pub(super) fn links(admin: bool) -> String {
    let mut out = String::from("<nav aria-label=\"Member pages\">");
    for (path, label, _, _) in model::NAV {
        let href = model::path(path);
        out.push_str(&format!(r#"<a href="{href}">{label}</a> "#));
    }
    if admin {
        out.push_str(r#"<a href="/native-login/member/portal/administration/groups">Groups</a>"#)
    }
    out + "</nav>"
}

fn failure(error: &str) -> Response {
    let (code, message) = match error {
        "DENIED" => (
            StatusCode::FORBIDDEN,
            "Access denied or item no longer available.",
        ),
        "EXPIRED" => (
            StatusCode::UNAUTHORIZED,
            Standing::Unknown.message().unwrap(),
        ),
        "INVALID" => (StatusCode::BAD_REQUEST, "Invalid request."),
        "FULL" => (
            StatusCode::CONFLICT,
            "You have as many open Works as this Reach allows. End one under Sessions, then try again.",
        ),
        "OUTCOME_UNKNOWN" => (
            StatusCode::CONFLICT,
            "Outcome unknown. Check current state before taking another action.",
        ),
        _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Temporarily unavailable. Reconnect to check current state.",
        ),
    };
    // The page of somebody who may not see what they asked for says so in the look of the rest, and leads back.
    shown(
        code,
        &format!(
            r#"<h1>{message}</h1>{}<p><a href="{PREFIX}/">Return to Reach</a></p>"#,
            match error {
                "DENIED" => "<p>Your account does not open this page, or what it showed is gone. Your sign-in is fine.</p>",
                "EXPIRED" => "<p>Sign in again. What is open for your AI clients goes on.</p>",
                _ => "",
            }
        ),
    )
}

pub(super) fn actor(console: &Console, headers: &HeaderMap) -> Option<(Actor, HeaderValue)> {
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

pub(super) fn controls_on(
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
    let note = match action {
        "desktop" => connection::DESKTOP,
        "revoke" => connection::REVOKE,
        _ => "",
    };
    let confirm = if model::confirm(action) {
        r#"<label><input required type="checkbox" name="confirm" value="yes">Confirm this item only</label>"#
    } else {
        ""
    };
    format!(
        r#"<form method="post" action="{PREFIX}/portal"><input type="hidden" name="id" value="{}"><input type="hidden" name="generation" value="{generation}"><input type="hidden" name="work" value="{}"><input type="hidden" name="site" value="{}">{surface}{note}{confirm}<button name="action" value="{action}">{label}</button></form>"#,
        escape(id),
        escape(work),
        escape(site)
    )
}

fn files(rows: Vec<File>, names: &HashMap<String, String>, model: &mut Model) -> String {
    let mut out=String::from("<h1>Evidence and files</h1><p>This list shows what was collected. It does not show whether a page or a case was collected completely. Kept files remain until expiry, deletion or full cleanup.</p>");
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
        out.push_str(&format!("<article><h2>{} · {}</h2><p>{} {} · Scope {} · {} · {} bytes</p><p>SHA-256 {} · Expires {}</p>",escape(&file.kind),escape(&s.id),surface,named(names,&s.site),escape(&s.work),origin,file.bytes,escape(&file.sha),escape(&file.expires)));
        let public = "Public web".to_owned();
        let name = names
            .get(&s.site)
            .or(file.address.as_ref())
            .unwrap_or(if s.desktop { &s.site } else { &public });
        let source = file.origin.as_ref().map_or_else(
            || "Original Work not recorded".into(),
            |w| format!("Original Work {w}"),
        );
        let mut block = Block::new(
            surface,
            vec![
                format!(
                    "{name} · Scope {} · {source} · {} bytes",
                    s.work, file.bytes
                ),
                format!("SHA-256 {} · Expires {}", file.sha, file.expires),
            ],
            vec![],
        );
        let mut evidence = serde_json::json!({
            "filename": filename(&file.name, &file.kind, &file.sha, &file.mime), "at": file.at,
            "kind": file.kind, "sha": file.sha, "bytes": file.bytes.to_string(),
            "source": format!("{surface} {name}"), "work": source, "expires": file.expires,
            "retention": if s.work == "member" { "Kept" } else { "Temporary" }
        });
        for (key, value) in [
            ("client", file.client),
            ("label", file.label),
            ("page", file.page),
        ] {
            if !value.is_empty() {
                evidence[key] = serde_json::json!(value);
            }
        }
        if let Some(quota) = file.quota {
            evidence["quota"] = serde_json::json!(quota);
        }
        block.evidence = Some(evidence);
        for (op, label) in [
            ("acquire", "Download"),
            ("retain", "Keep as member evidence"),
            ("delete", "Delete file"),
        ] {
            if op == "retain" && (s.work == "member" || file.kind != "capture") {
                continue;
            }
            block.forms.push(Post::control(op, label, &s));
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
        model.card(None, format!("{} · {}", file.kind, s.id), vec![block]);
        out.push_str("</article>");
    }
    out
}

/// What the member has done so far, read only from what Reach actually holds. It names the next step; it never starts one:
/// Work belongs to the AI client connection that opens it, so the console cannot open Work for the member.
pub(super) fn flow(
    applications: usize,
    ready: usize,
    desktops: usize,
    grants: usize,
    works: usize,
) -> String {
    let plural = |n: usize, one: &str, many: &str| {
        if n == 1 {
            one.to_owned()
        } else {
            many.to_owned()
        }
    };
    let mut out = String::from("<h2>Your path</h2><ol><li>Reach sign-in · signed in</li>");
    if applications == 0 {
        out.push_str(&format!(
            r#"<li><a href="{PREFIX}/">Register an application</a></li>"#
        ));
    } else {
        out.push_str(&format!(r#"<li><a href="{PREFIX}/">Applications</a> · {applications} registered · {ready} ready</li>"#));
    }
    if desktops > 0 {
        out.push_str(&format!(
            "<li>{desktops} {} (IronRDP)</li>",
            plural(desktops, "desktop target", "desktop targets")
        ));
    }
    if grants > 0 {
        out.push_str(&format!(
            r#"<li><a href="{PREFIX}/portal/clients">AI clients</a> · {grants} {}</li>"#,
            plural(grants, "active grant", "active grants")
        ));
    } else if applications > 0 {
        out.push_str(&format!(
            r#"<li><a href="{PREFIX}/portal/clients">Connect an AI client</a></li>"#
        ));
    }
    if works > 0 {
        out.push_str(&format!(
            r#"<li><a href="{PREFIX}/portal/sessions">Sessions</a> · {works} open Work</li>"#
        ));
    } else if grants > 0 {
        out.push_str(
            "<li>No open Work. Your AI client starts Work; Reach does not open it for you.</li>",
        );
    }
    out.push_str(&format!(
        r#"<li><a href="{PREFIX}/portal/files">Evidence</a></li></ol>"#
    ));
    out
}

/// Match stable registration IDs. Desktop state also requires the exact open Work generation.
#[cfg(test)]
pub(super) fn work_line(data: Option<&Summary>, site: &str, desktop: bool) -> String {
    let (state, work) = work_facts(data, site, desktop);
    let work = format!("<p>{}</p>", escape(&work));
    if desktop {
        format!(
            "<h3>Authentication</h3><p>{}</p><h3>Work</h3>{work}",
            escape(&state)
        )
    } else {
        work
    }
}
pub(super) fn work_facts(data: Option<&Summary>, site: &str, desktop: bool) -> (String, String) {
    let Some(data) = data else {
        return ("Unavailable".into(), "Work state unavailable".into());
    };
    let mut names = Vec::new();
    let mut states = Vec::new();
    for w in &data.works {
        if desktop {
            let Some(d) = data
                .desktops
                .iter()
                .find(|d| d.id == site && d.work == w.id && d.generation == w.generation)
            else {
                continue;
            };
            states.push(format!(
                "{} · {} · Control {}",
                w.label.clone(),
                d.state,
                d.control
            ));
        } else if !w.browsers.iter().any(|b| b.site == site) {
            continue;
        }
        names.push(w.label.clone());
    }
    let work = if names.is_empty() {
        "No open Work".into()
    } else {
        format!("{} open Work · {}", names.len(), names.join(", "))
    };
    let state = if states.is_empty() {
        "No desktop session".into()
    } else {
        states.join(", ")
    };
    (state, work)
}

pub(super) fn desktop_section(targets: &[DesktopTarget], data: Option<&Summary>) -> String {
    if targets.is_empty() {
        return String::new();
    }
    let mut out = String::from("<h2>Desktop applications (IronRDP)</h2><p>Independent of Browser. Sign in to a desktop target from a Work that your AI client opened.</p><ul>");
    for target in targets {
        out.push_str(&format!(
            "<li><h3>Registration</h3><p>{}</p><h3>Authentication</h3>{}<h3>Work</h3><p>{}</p></li>",
            escape(&target.alias),
            connection::Connection::rdp(target, data).html(),
            escape(&work_facts(data,&target.id,true).1)
        ));
        for (label, place) in data
            .map(|data| model::desktop_choices(target, data))
            .unwrap_or_default()
        {
            out.push_str(&controls_on(
                "login",
                &format!("Sign in · {}", escape(&label)),
                &place.id,
                place.generation,
                &place.work,
                &place.site,
                true,
            ));
        }
    }
    out.push_str("</ul>");
    out
}

/// An application or desktop target as the member named it. An id the member has no registration for stays as it is: nothing is guessed.
pub(super) fn named(names: &HashMap<String, String>, id: &str) -> String {
    escape(names.get(id).map_or(id, String::as_str))
}

/// The member's own names for registered applications and desktop targets, keyed by the id the Core holds.
fn app_names(c: &Console, a: &Actor, api: &dyn Portal) -> HashMap<String, String> {
    let mut names: HashMap<String, String> = api
        .desktop_targets(&a.member)
        .into_iter()
        .map(|target| (target.id, target.alias))
        .collect();
    if let Some(sites) = &c.sites {
        for site in sites.list(&a.member).unwrap_or_default() {
            names.insert(site.site_id.to_string(), site.alias);
        }
    }
    names
}

/// The member's read-only administration view. Counts come from what the Core holds: a desktop target exists apart from any Work.
enum Capability {
    ReadOnly(String),
    Unavailable(&'static str),
}
#[cfg(test)]
fn administration(member: &str, data: &Summary) -> String {
    admin_view(member, data, &mut Model::member("administration", member))
}
fn admin_view(member: &str, data: &Summary, model: &mut Model) -> String {
    use Capability::*;
    let groups = [
        (
            "Access & Security",
            ReadOnly(format!(
                "Signed in as {} · {} connected grants",
                member,
                data.grants.len()
            )),
        ),
        (
            "Platform & Network",
            ReadOnly(format!(
                "MCP · OAuth · Engines: Browser {} · {} · {}",
                if data.browser_disabled {
                    "disabled"
                } else {
                    "enabled"
                },
                if data.desktop_deployed {
                    "IronRDP deployed"
                } else {
                    "IronRDP not deployed"
                },
                if data.native_deployed {
                    "Native API deployed"
                } else {
                    "Native API off"
                }
            )),
        ),
        (
            "Lifecycle & Recovery",
            Unavailable("Operator-only recovery"),
        ),
        (
            "Operations & Audit",
            ReadOnly(format!(
                "{} of {} Work slots in use · {} desktop targets",
                data.works.len(),
                data.limit,
                data.desktop_targets.len()
            )),
        ),
        (
            "Operations & Audit",
            Unavailable("Operator audit is process-wide and cannot be scoped to a member"),
        ),
    ];
    let mut html = String::from("<h1>Workspace status</h1><p>Read-only member view</p>");
    let mut tasks = vec![];
    for ((group, capability), label) in groups.into_iter().zip([
        "Membership",
        "Engines",
        "Recovery",
        "Capacity",
        "Operator audit",
    ]) {
        let (availability, description) = match capability {
            ReadOnly(v) => ("read_only", v),
            Unavailable(v) => ("unavailable", v.into()),
        };
        if label != "Operator audit" {
            html.push_str(&format!("<h2>{}</h2>", escape(group)))
        }
        html.push_str(&format!("<p>{availability} · {}</p>", escape(&description)));
        tasks.push(serde_json::json!({"group":group,"label":label,"id":tasks.len().to_string(),"availability":availability,"description":description}));
    }
    model.tasks = Some(tasks);
    html
}

/// Open Work that waits for the person: a browser under human control and a desktop sign-in that is pending. Read from the
/// Core's own state; nothing here is a request to act on the member's behalf.
pub(super) fn session_attention(names: &HashMap<String, String>, data: &Summary) -> String {
    let mut out = String::new();
    for work in &data.works {
        for browser in work
            .browsers
            .iter()
            .filter(|b| b.control.starts_with("Human"))
        {
            out.push_str(&format!(
                r#"<li><a href="{PREFIX}/portal/target">{}</a> · {} · {}</li>"#,
                escape(&work.label),
                named(names, &browser.site),
                escape(browser.control)
            ));
        }
    }
    for desktop in data.desktops.iter().filter(|d| d.login.is_some()) {
        out.push_str(&format!(
            r#"<li><a href="{PREFIX}/portal/target">{}</a> · IronRDP {} · desktop sign-in {}</li>"#,
            escape(&desktop.work_label),
            named(names, &desktop.id),
            escape(desktop.login.unwrap_or_default())
        ));
    }
    out
}

/// The pages under Administration. Who may do what is asked again by every call they make.
const TASKS: [(&str, &str, &str); 16] = [
    ("https", "HTTPS", "server"),
    ("users", "User Management", "admin"),
    ("groups", "Groups", "admin"),
    ("password", "Password Management", "all"),
    ("mfa", "Multi-Factor Authentication", "all"),
    ("sessions", "Sessions", "all"),
    ("timezone", "Display timezone", "all"),
    ("network", "Network", "server"),
    ("application-access", "Application access", "server"),
    ("desktop-networks", "Remote Desktop networks", "server"),
    ("retention", "Retention", "server"),
    ("backup", "Backup & Restore", "server"),
    ("audit", "Audit", "admin"),
    ("health", "System Health", "server"),
    ("capacity", "Capacity", "server"),
    ("operating", "Operation", "server"),
];

pub(super) fn is_task(id: &str) -> bool {
    TASKS.iter().any(|(task, ..)| *task == id)
}

async fn administration_task(
    State(c): State<Console>,
    Path(task): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Some((a, cookie)) = actor(&c, &headers) else {
        let next = format!("{PREFIX}/portal/administration/{task}");
        return signed_out_on(&c, &headers, Some(next.as_str()).filter(|v| admin_next(v)));
    };
    let Some((_, _, who)) = TASKS.iter().find(|(id, ..)| *id == task) else {
        return failure("INVALID");
    };
    if !permitted(&c, &a.member, who) {
        return failure("DENIED");
    }
    set_cookie(administered(&c, &a, &headers, &task), cookie)
}

fn permitted(c: &Console, member: &str, who: &str) -> bool {
    match who {
        "server" => c.auth.server_admin(member),
        "admin" => c.auth.admin(member),
        _ => true,
    }
}

/// Whether a page somebody was on the way to is one this person has. Only administration pages differ between people.
pub(super) fn may_open(c: &Console, member: &str, path: &str) -> bool {
    path.strip_prefix("/native-login/member/portal/administration/")
        .and_then(|task| TASKS.iter().find(|(id, ..)| *id == task))
        .is_none_or(|(_, _, who)| permitted(c, member, who))
}

/// The page of a team had an address of its own before it became a page of the administration.
pub(super) async fn teams_before(OriginalUri(uri): OriginalUri) -> Response {
    let query = super::fields(uri.query().unwrap_or_default().as_bytes(), 1).unwrap_or_default();
    let mut to = format!("{PREFIX}/portal/administration/groups");
    if let Some(group) = query.get("team").filter(|t| crate::member::team::valid(t)) {
        to.push_str(&format!("?group={group}"));
    }
    redirect(&to, false)
}

fn administered(c: &Console, a: &Actor, headers: &HeaderMap, task: &str) -> Response {
    let mut model = Model::member("admin", &c.auth.display_member(&a.member));
    model.scope_drafts(&a.member, headers);
    model.zone(&api::zone(c, &a.member));
    if c.auth.admin(&a.member) {
        model.team_menu(task == "groups")
    }
    let title = TASKS
        .iter()
        .find(|(id, ..)| *id == task)
        .map_or("Administration", |(_, title, _)| title);
    model.administer(title, api::facts(c, a, task));
    model.render(
        StatusCode::OK,
        format!(
            "{}<main><h1>{}</h1><p>This page needs JavaScript.</p></main>",
            links(c.auth.admin(&a.member)),
            escape(title)
        ),
    )
}

/// The page to choose a password, the only one that is open before it was chosen.
async fn password(
    State(c): State<Console>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let query = super::fields(uri.query().unwrap_or_default().as_bytes(), 2).unwrap_or_default();
    choose_password(&c, &headers, StatusCode::OK, &query, None)
}

fn choose_password(
    c: &Console,
    headers: &HeaderMap,
    code: StatusCode,
    going: &HashMap<String, String>,
    notice: Option<&str>,
) -> Response {
    let Some((key, _, cookie)) = c.auth.session_any(headers, true) else {
        return signed_out(c, headers);
    };
    if !c.auth.must_change(&key) {
        return set_cookie(
            redirect(&format!("{PREFIX}/portal/administration/password"), true),
            cookie,
        );
    }
    let mut hidden = resume_field(
        going
            .get("resume")
            .map(String::as_str)
            .filter(|v| opaque(v)),
    );
    if let Some(next) = going
        .get("next")
        .filter(|v| site_next(v) || (c.desktop && desktop_next(v)))
    {
        hidden.push_str(&format!(
            r#"<input type="hidden" name="next" value="{}">"#,
            escape(next)
        ));
    }
    let person = c.auth.display_member(&key);
    let mut model = Model::choose_password(&person);
    let mut told = String::new();
    if let Some(text) = notice {
        told = format!(r#"<p role="alert">{}</p>"#, escape(text));
        model = model.notice("critical", "Nothing was changed", text);
    }
    set_cookie(
        model.render(
            code,
            format!(
                r#"<h1>Choose your password</h1>{told}<p>You signed in as <strong>{}</strong> with a password that somebody gave you. Choose one that only you know. {RULES}</p><form method="post" action="{PREFIX}/password">{hidden}<label>Current password <input name="current" type="password" autocomplete="current-password" required></label> <label>New password <input name="new" type="password" autocomplete="new-password" required></label> <label>New password again <input name="again" type="password" autocomplete="new-password" required></label> <button>Save password</button></form><form method="post" action="{PREFIX}/logout"><button>Sign out</button></form>"#,
                escape(&person)
            ),
        ),
        cookie,
    )
}

async fn set_password(State(c): State<Console>, request: Request) -> Response {
    if let Some(reply) = check_post(&c, request.headers()) {
        return reply;
    }
    let headers = request.headers().clone();
    let Some(fields) = form(request, 4096, 5).await else {
        return failure("INVALID");
    };
    let (Some(current), Some(new), Some(again)) = (
        fields.get("current"),
        fields.get("new"),
        fields.get("again"),
    ) else {
        return failure("INVALID");
    };
    if new != again {
        return choose_password(
            &c,
            &headers,
            StatusCode::BAD_REQUEST,
            &fields,
            Some("The new password was typed differently the second time."),
        );
    }
    match api::password_changed(&c, &headers, current.clone(), new.clone()).await {
        Ok(_) => {
            let location = fields
                .get("next")
                .filter(|v| site_next(v) || (c.desktop && desktop_next(v)))
                .map(|next| onward(next))
                .or_else(|| {
                    fields
                        .get("resume")
                        .filter(|v| opaque(v))
                        .map(|v| format!("{PREFIX}/?resume={v}"))
                })
                .unwrap_or_else(|| format!("{PREFIX}/"));
            redirect(&location, true)
        }
        Err(why) => choose_password(&c, &headers, why.status, &fields, Some(&why.message)),
    }
}

/// The address every ending of a viewer leads back to: the applications, with the one it was about, or the sign-in first.
async fn home(State(c): State<Console>, uri: Uri, headers: HeaderMap) -> Response {
    let app = uri
        .query()
        .and_then(|query| {
            url::form_urlencoded::parse(query.as_bytes())
                .find(|(key, _)| key == "app")
                .map(|(_, app)| app.into_owned())
        })
        .filter(|app| {
            !app.is_empty()
                && app.len() <= 128
                && app.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        .map_or_else(String::new, |app| format!("?app={app}"));
    let reply = redirect(&format!("{PREFIX}/{app}"), true);
    match actor(&c, &headers) {
        Some((_, cookie)) => set_cookie(reply, cookie),
        None => reply,
    }
}

async fn page(State(c): State<Console>, Path(page): Path<String>, headers: HeaderMap) -> Response {
    // Signing in to a target stands at the application itself now. Links to the former page still lead there.
    if page == "target" {
        return redirect(&format!("{PREFIX}/"), true);
    }
    let Some((a, cookie)) = actor(&c, &headers) else {
        return signed_out(&c, &headers);
    };
    if page == "administration" {
        return set_cookie(administered(&c, &a, &headers, "hub"), cookie);
    }
    let page = if page == "workspace-status" {
        "administration".to_owned()
    } else {
        page
    };
    let Some(api) = &c.portal else {
        return failure("DENIED");
    };
    let mut model = Model::member(&page, &c.auth.display_member(&a.member));
    model.scope_drafts(&a.member, &headers);
    model.zone(&api::zone(&c, &a.member));
    if c.auth.admin(&a.member) {
        model.team_menu(false)
    }
    let result = match page.as_str() {
        "files" => api
            .files(&a)
            .await
            .map(|rows| files(rows, &app_names(&c, &a, api.as_ref()), &mut model)),
        sign_ins::PAGE => sign_ins::page(&c, &headers, &mut model),
        "overview" | "clients" | "sessions" | "administration" => api
            .summary(&a)
            .await
            .and_then(|data| summary(&c, &a, api.as_ref(), &page, data, &mut model)),
        _ => Err("INVALID"),
    };
    if a.cancelled.is_cancelled() || c.auth.identify(&headers).as_ref() != Some(&a.member) {
        return signed_out(&c, &headers);
    }
    match result {
        Ok(content) => set_cookie(
            model.render(
                StatusCode::OK,
                format!("{}<main>{content}</main>", links(c.auth.admin(&a.member))),
            ),
            cookie,
        ),
        Err(e) => failure(e),
    }
}

fn summary(
    c: &Console,
    a: &Actor,
    api: &dyn Portal,
    page: &str,
    data: Summary,
    model: &mut Model,
) -> ResultOf<String> {
    let mut out = String::new();
    match page {
        "clients" => {
            model.address = Some(format!("{}/mcp", c.auth.config.origin));
            out.push_str(&format!(
                r#"<h1>AI clients</h1><p>Common MCP endpoint <code id="mcp-address">{}/mcp</code>
<button type="button" id="copy-mcp" hidden>Copy MCP address</button>
<span id="copy-status" role="status"></span></p>
<script defer src="{PREFIX}/copy.js"></script>
<p>Client names are self-registered and not verified by Reach. Labels reflect registered callback hosts.</p>"#,
                escape(&c.auth.config.origin)
            ));
            out.push_str("<p>ChatGPT · Create an MCP app. Claude · Add a custom connector. Use OAuth and approve your own connection.</p><p>Revoking a grant stops only that connection. Your Reach and target sign-ins stay separate.</p>");
            if data.grants.is_empty() {
                out.push_str("<p>No active grants. Authorize again from your AI client.</p>")
            }
            let names = crate::oauth::client_names(&data.grants);
            for PortalGrant {
                id,
                client,
                expires,
                host,
                created,
                last_used,
                name,
            } in data.grants
            {
                let label = names[&id].as_str();
                let callback = if host.is_empty() {
                    "Unavailable"
                } else {
                    &host
                };
                let mut block = Block::new(
                    "Grant",
                    vec![
                        format!("Registered callback host · {callback}"),
                        format!("Client {client}"),
                        format!("Grant {id} · Scope mcp:tools"),
                        format!("Expires {}", crate::sites::iso_date(expires)),
                    ],
                    vec![],
                );
                let own = Scope {
                    id: id.clone(),
                    generation: 0,
                    work: String::new(),
                    site: String::new(),
                    desktop: false,
                };
                block.forms = vec![
                    Post::control("name", "Save name", &own).input(
                        "name",
                        "Name",
                        Some(name.as_str())
                            .filter(|name| !name.is_empty())
                            .or(Some(label)),
                        false,
                    ),
                    Post::control("revoke", "Revoke grant", &own),
                ];
                let standing = format!(
                    "Connected · grant active until {}. {}",
                    crate::sites::iso_date(expires),
                    connection::GRANT
                );
                block.lines.push(standing.clone());
                out.push_str(&format!("<p>{standing}</p>"));
                let mut grant = serde_json::json!({
                    "client": client, "id": id, "callback": callback, "kind": model::client_label(&host),
                    "scope": "mcp:tools", "expires": crate::sites::iso_date(expires)
                });
                let mut dates = String::new();
                for (key, name, seconds) in [
                    ("created", "Connected", created),
                    ("last_used", "Last used", last_used),
                ] {
                    if let Some(seconds) = seconds {
                        let date = crate::sites::iso_date(seconds.saturating_mul(1000));
                        dates.push_str(&format!("<p>{name} {date}</p>"));
                        grant[key] = date.into();
                    }
                }
                block.grant = Some(grant);
                model.card(None, label, vec![block]);
                let host = if host.is_empty() {
                    "Unavailable".into()
                } else {
                    escape(&host)
                };
                out.push_str(&format!(
                    "<article><h2>{}</h2>{dates}<p>Registered callback host · {host}</p><p>Client {}</p><p>Grant {} · Scope mcp:tools</p><p>Expires {}</p>",
                    escape(label),
                    escape(&client),
                    escape(&id),
                    crate::sites::iso_date(expires)
                ));
                out.push_str(&format!(
                    r#"<form method="post" action="{PREFIX}/portal"><input type="hidden" name="id" value="{}"><input type="hidden" name="generation" value="0"><input type="hidden" name="work" value=""><input type="hidden" name="site" value=""><label>Name <input name="name" maxlength="{}" value="{}"></label><button name="action" value="name">Save name</button></form>"#,
                    escape(&id),
                    crate::oauth::NAME_CHARS,
                    escape(label)
                ));
                out.push_str(&controls("revoke", "Revoke grant", &id, 0, "", ""));
                out.push_str("</article>");
            }
        }
        "sessions" => {
            let names = app_names(c, a, api);
            out.push_str("<h1>Sessions</h1><p>Ending Work closes its browsers and ends its desktop sessions later.</p>");
            if data.works.is_empty() {
                out.push_str("<p>No open Work.</p>")
            }
            for w in &data.works {
                let elapsed = (c.auth.config.clock)().saturating_sub(w.created) / 60000;
                out.push_str(&format!("<article><h2>{}</h2><p>{} · Generation {} · Open {elapsed} min · Last used {}</p>",escape(&w.label),escape(&w.id),w.generation,crate::sites::iso_date(w.last_used)));
                let mut block = Block::new(
                    "Work",
                    vec![],
                    vec![Post::control(
                        "end",
                        "End Work",
                        &Scope {
                            id: w.id.clone(),
                            generation: w.generation,
                            work: String::new(),
                            site: String::new(),
                            desktop: false,
                        },
                    )],
                );
                let impact = connection::end(&data, w);
                out.push_str(&format!("<p>{impact}</p>"));
                block.forms[0].note = Some(impact);
                block.set_work(w);
                for browser in &w.browsers {
                    block.add_browser(names.get(&browser.site).unwrap_or(&browser.site), browser);
                    out.push_str(&format!(
                        "<p>Browser {} · {} · Native API {}</p>",
                        named(&names, &browser.site),
                        escape(browser.control),
                        escape(browser.native)
                    ))
                }
                model.card(None, &w.label, vec![block]);
                out.push_str(&controls("end", "End Work", &w.id, w.generation, "", ""));
                out.push_str("</article>");
            }
            for d in data.desktops.iter().filter(|d| d.state != "none") {
                model.desktop(d, false, &data.works);
                out.push_str(&format!(
                    "<article><h2>IronRDP · {}</h2><p>Work {} ({}) · {} · Control {}</p>",
                    escape(&d.alias),
                    escape(&d.work_label),
                    escape(&d.work),
                    escape(&d.state),
                    escape(&d.control)
                ));
                if d.state != "disconnected" {
                    out.push_str(&controls_on(
                        "desktop",
                        "End desktop",
                        &d.id,
                        d.generation,
                        &d.work,
                        "",
                        true,
                    ))
                }
                out.push_str("</article>");
            }
        }
        "administration" => {
            out.push_str(&admin_view(&c.auth.display_member(&a.member), &data, model))
        }
        _ => {
            let sites = c.sites.as_ref().ok_or("UNAVAILABLE")?.list(&a.member)?;
            let mut attention = String::new();
            let mut readiness = vec![];
            let mut ready = 0;
            let names = app_names(c, a, api);
            let registered = sites.len();
            for site in sites {
                let state = c
                    .workspace
                    .site_status(&a.member, &site.site_id.to_string());
                let (connection, _) = c.connections(&site, state.unwrap_or("none"), Some(&data));
                readiness.push(
                    Block::readiness(&site, super::normalized_auth(state)).stands(connection),
                );
                if matches!(state, Some("ready" | "saved")) {
                    ready += 1
                } else {
                    attention.push_str(&format!(
                        r#"<li><a href="{PREFIX}/#site-{}">{}</a> · {}</li>"#,
                        site.site_id,
                        escape(&site.alias),
                        escape(state.unwrap_or("unverified"))
                    ))
                }
            }
            model.overview(registered, ready, &data, readiness);
            attention.push_str(&session_attention(&names, &data));
            out.push_str(&format!(r#"<h1>Overview</h1><p>{ready} ready applications · {} active grants · {} open Work sessions</p>{}<h2>Needs attention</h2><ul>{attention}</ul>"#,data.grants.len(),data.works.len(),flow(registered,ready,data.desktop_targets.len(),data.grants.len(),data.works.len())));
        }
    }
    Ok(out)
}

fn parse(fields: &HashMap<String, String>) -> ResultOf<(Option<Action>, Scope, &'static str)> {
    if fields.keys().any(|key| {
        !matches!(
            key.as_str(),
            "action" | "work" | "generation" | "site" | "id" | "surface" | "confirm" | "name"
        )
    }) {
        return Err("INVALID");
    }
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
        "name" => (
            Some(Action::Name(scope.id.clone(), get("name")?)),
            "clients",
        ),
        "end" if confirmed => (
            Some(Action::End(scope.id.clone(), scope.generation)),
            "sessions",
        ),
        "login" if scope.desktop => (Some(Action::LoginDesktop(scope.clone())), "sessions"),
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

fn disposition(chunk: &Chunk) -> HeaderValue {
    let name = filename(&chunk.name, &chunk.kind, &chunk.sha, &chunk.mime);
    // A name in any script goes as RFC 5987 says; what does not know that gets the letters it can.
    let plain: String = name
        .chars()
        .map(|c| if c.is_ascii() { c } else { '_' })
        .collect();
    let full: String = name
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    let value = if plain == name {
        format!("attachment; filename=\"{plain}\"")
    } else {
        format!("attachment; filename=\"{plain}\"; filename*=UTF-8''{full}")
    };
    HeaderValue::from_str(&value).expect("only letters a header may hold")
}

/// The name the person sees and gets: the file's own, without what a system would take for a path or a command.
fn filename(own: &str, kind: &str, sha: &str, mime: &str) -> String {
    let own: String = own
        .chars()
        .filter(|c| {
            !c.is_control()
                && !"/\\\"<>:|?*%;".contains(*c)
                // What would show the name's letters in another order.
                && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(120)
        .collect();
    let own = own.trim().trim_start_matches('.');
    if !own.is_empty() && own != "unknown" {
        return own.to_owned();
    }
    let kind = match kind {
        "capture" => "capture",
        "download" => "download",
        "upload" => "upload",
        _ => "artifact",
    };
    let ext = if kind == "capture" && mime == "image/png" {
        "png"
    } else {
        "bin"
    };
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return "reach-artifact.bin".into();
    }
    format!("reach-{kind}-{}.{ext}", &sha[..12])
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
        return signed_out(&c, &headers);
    };
    let Some(api) = c.portal.clone() else {
        return failure("DENIED");
    };
    if fields.get("action").is_some_and(|x| {
        matches!(
            x.as_str(),
            "signin_end" | "signin_end_all" | "workspace_erase"
        )
    }) {
        return sign_ins::write(&c, &headers, &a, cookie, &fields).await;
    }
    let Ok((op, scope, back)) = parse(&fields) else {
        return failure("INVALID");
    };
    if let Some(op) = op {
        if let Action::LoginDesktop(mut target) = op {
            let new = target.work.is_empty();
            // Without a Work the sign-in is for a new one of the AI connection the person named. A Work that is there is never
            // taken for it, and never one of somebody else.
            if new {
                target = match api.work_for_desktop(&a, &target.id, &target.site).await {
                    Ok(scope) => scope,
                    Err(e) => return failure(e),
                };
            }
            let url = match api.desktop_login(&a, &target).await {
                Ok(url) => url,
                Err(e) => {
                    // Nothing was opened in it, so it does not stay behind.
                    if new {
                        let _ = api
                            .act(&a, Action::End(target.work, target.generation))
                            .await;
                    }
                    return failure(e);
                }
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
                return signed_out(&c, &headers);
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
    let filename = disposition(&first);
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
    reply
        .headers_mut()
        .insert(header::CONTENT_DISPOSITION, filename);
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
        assert!(!PUBLIC.contains(private));
        assert!(!DOCUMENTATION.contains(private));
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
    let mut pages = HashMap::new();
    for (method, path, status) in [
        ("GET", "/reach", 200),
        ("GET", "/native-login/member/portal", 303),
        ("GET", "/native-login/member/portal/?app=desk", 303),
        ("GET", "/native-login/member/portal/target", 303),
        ("GET", "/reach/docs", 200),
        ("HEAD", "/reach", 200),
        ("HEAD", "/reach/docs", 200),
        ("POST", "/reach", 405),
        ("POST", "/reach/docs", 405),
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
        if status == 200 {
            assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(
                reply.headers()[header::CONTENT_SECURITY_POLICY],
                model::POLICY.as_str()
            );
        }
        let body = to_bytes(reply.into_body(), 16384).await.unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        for value in ["synthetic-member", "fixture.invalid", "/mcp", "login_url"] {
            // The page to sign in names the gateway it signs in to.
            assert!(!body.contains(value) || (status == 401 && value == "fixture.invalid"))
        }
        if method == "HEAD" {
            assert!(body.is_empty());
        } else if status == 200 {
            for marker in [
                "http://",
                "https://",
                "session_id",
                "?resume",
                "token=",
                "site_id",
                "fixture",
                "<script>",
            ] {
                assert!(!body.contains(marker), "{path} contains {marker}");
            }
            assert!(body.contains(&format!(r#"href="{PREFIX}/reach.css""#)));
            assert!(body.contains(r#"href="/native-login/member""#));
            pages.insert(path, body.to_owned());
        }
    }
    let product = &pages["/reach"];
    let docs = &pages["/reach/docs"];
    assert_ne!(product, docs);
    assert!(product.contains(r#"href="/reach/docs""#));
    for heading in [
        "<h2>Setup guide</h2>",
        "<h3>ChatGPT</h3>",
        "<h3>Claude</h3>",
        "<h2>Work and evidence</h2>",
        "<h2>Safety</h2>",
        "<h2>Availability and support</h2>",
    ] {
        assert!(docs.contains(heading), "missing {heading}");
    }
}

#[test]
fn overview_flow_names_the_next_real_step() {
    let none = flow(0, 0, 0, 0, 0);
    assert!(none.contains("Register an application"), "{none}");
    assert!(!none.contains("Connect an AI client"), "{none}");
    let apps = flow(2, 1, 0, 0, 0);
    assert!(
        apps.contains("2 registered") && apps.contains("1 ready"),
        "{apps}"
    );
    assert!(apps.contains("Connect an AI client"), "{apps}");
    let granted = flow(2, 1, 0, 1, 0);
    assert!(granted.contains("1 active grant"), "{granted}");
    assert!(granted.contains("Your AI client starts Work"), "{granted}");
    assert!(!granted.contains("Connect an AI client"), "{granted}");
    let working = flow(1, 1, 3, 2, 4);
    assert!(working.contains("4 open Work"), "{working}");
    assert!(working.contains("3 desktop targets"), "{working}");
    assert!(working.contains("Evidence"), "{working}");
    // Only a registered desktop target counts; with none registered the flow never mentions IronRDP.
    assert!(!flow(1, 1, 0, 1, 1).contains("desktop"));
}

#[test]
fn desktop_targets_are_listed_without_any_work_and_escaped() {
    assert_eq!(desktop_section(&[], None), "");
    let html = desktop_section(
        &[DesktopTarget {
            id: "t1".into(),
            alias: "<b>win</b>".into(),
        }],
        Some(&Summary::default()),
    );
    assert!(html.contains("IronRDP"), "{html}");
    assert!(html.contains("No open Work"));
    assert!(html.contains("&lt;b&gt;win&lt;/b&gt;"), "{html}");
    assert!(!html.contains("<b>win"), "{html}");
    assert!(
        html.contains("Work"),
        "a target is signed in to from a Work: {html}"
    );
    assert!(!html.contains("t1"), "the target id is not shown: {html}");
}

#[test]
fn applications_and_targets_are_shown_by_the_name_the_member_gave() {
    let names = HashMap::from([("site-1".to_owned(), "Sales <DP>".to_owned())]);
    assert_eq!(named(&names, "site-1"), "Sales &lt;DP&gt;");
    assert_eq!(named(&names, "unregistered"), "unregistered");
    assert_eq!(named(&names, "<x>"), "&lt;x&gt;");
}

#[test]
fn administration_counts_targets_not_work_rows_and_names_the_deployed_engines() {
    let target = |n: &str| DesktopTarget {
        id: n.into(),
        alias: n.into(),
    };
    let data = Summary {
        desktop_targets: vec![target("a"), target("b"), target("c")],
        desktop_deployed: true,
        native_deployed: false,
        limit: 4,
        // Two Work sessions each see all three targets: six rows, still three targets.
        desktops: (0..6)
            .map(|i| Desktop {
                viewer: String::new(),
                result: None,
                id: format!("t{i}"),
                alias: "x".into(),
                work: "w".into(),
                work_label: "w".into(),
                generation: 1,
                state: "none".into(),
                login: None,
                control: "none".into(),
            })
            .collect(),
        ..Default::default()
    };
    let html = administration("rick<>", &data);
    for (group, state) in [
        ("Access &amp; Security", "read_only"),
        ("Platform &amp; Network", "read_only"),
        ("Lifecycle &amp; Recovery", "unavailable"),
        ("Operations &amp; Audit", "read_only"),
    ] {
        assert!(html.contains(&format!("<h2>{group}</h2><p>{state}")));
    }
    assert_eq!(html.matches("read_only").count(), 3);
    assert_eq!(html.matches("unavailable").count(), 2);
    for forbidden in ["<form", "<button", "<input", "bob"] {
        assert!(!html.contains(forbidden));
    }
    assert!(html.contains("3 desktop targets"), "{html}");
    assert!(!html.contains("6 desktop"), "{html}");
    assert!(html.contains("IronRDP deployed"), "{html}");
    assert!(html.contains("Native API off"), "{html}");
    assert!(html.contains("rick&lt;&gt;"), "{html}");
    for group in [
        "Access &amp; Security",
        "Platform &amp; Network",
        "Lifecycle &amp; Recovery",
        "Operations &amp; Audit",
    ] {
        assert!(html.contains(group), "{group}");
    }
    let off = administration("m", &Summary::default());
    assert!(off.contains("IronRDP not deployed"), "{off}");
    let native = administration(
        "m",
        &Summary {
            native_deployed: true,
            ..Default::default()
        },
    );
    assert!(native.contains("Native API deployed"), "{native}");
}

#[test]
fn work_waiting_for_the_person_is_listed_with_names_and_only_then() {
    let names = HashMap::from([
        ("s1".to_owned(), "Sales".to_owned()),
        ("t1".to_owned(), "Lab <PC>".to_owned()),
    ]);
    let browser = |site: &str, control: &'static str| Browser {
        phase: "login_required",
        viewer: String::new(),
        site: site.into(),
        ready: control.starts_with("AI"),
        control,
        native: "off",
        native_writes: None,
    };
    let mut data = Summary::default();
    data.works.push(Work {
        client_id: String::new(),
        id: "w1".into(),
        label: "Report".into(),
        generation: 1,
        client: None,
        created: 0,
        last_used: 0,
        browsers: vec![
            browser("s1", "Human · awaiting return"),
            browser("s2", "AI · signed in"),
        ],
    });
    data.desktops.push(Desktop {
        viewer: String::new(),
        result: None,
        id: "t1".into(),
        alias: "Lab <PC>".into(),
        work: "w1".into(),
        work_label: "Report".into(),
        generation: 1,
        state: "none".into(),
        login: Some("link_pending"),
        control: "none".into(),
    });
    data.desktops.push(Desktop {
        viewer: String::new(),
        result: None,
        id: "t2".into(),
        alias: "Idle".into(),
        work: "w1".into(),
        work_label: "Report".into(),
        generation: 1,
        state: "none".into(),
        login: None,
        control: "none".into(),
    });
    assert!(work_line(None, "s1", false).contains("Work state unavailable"));
    assert!(work_line(Some(&data), "s1", false).contains("1 open Work · Report"));
    assert!(work_line(Some(&data), "s3", false).contains("No open Work"));
    assert!(work_line(Some(&data), "t1", true).contains("Report · none · Control none"));
    let desktop = desktop_section(
        &[DesktopTarget {
            id: "t1".into(),
            alias: "Lab".into(),
        }],
        Some(&data),
    );
    let (reg, rest) = desktop.split_once("<h3>Authentication</h3>").unwrap();
    let (auth, work) = rest.split_once("<h3>Work</h3>").unwrap();
    assert!(reg.contains("Lab") && !rest.contains("Lab"));
    assert!(
        auth.contains("Control none")
            && !reg.contains("Control none")
            && !work.contains("Control none")
    );
    assert!(work.contains("1 open Work · Report") && !auth.contains("open Work"));
    data.works[0].label = "<unsafe>".into();
    assert!(work_line(Some(&data), "s1", false).contains("&lt;unsafe&gt;"));
    data.desktops[0].generation += 1;
    assert!(work_line(Some(&data), "t1", true).contains("No open Work"));
    data.desktops[0].generation -= 1;
    data.works[0].label = "Report".into();
    let html = session_attention(&names, &data);
    assert!(
        html.contains("Sales") && html.contains("Human · awaiting return"),
        "{html}"
    );
    assert!(
        html.contains("Lab &lt;PC&gt;") && html.contains("link_pending"),
        "{html}"
    );
    assert!(html.contains("Report"), "{html}");
    assert!(
        !html.contains("AI · signed in") && !html.contains("Idle") && !html.contains("s2"),
        "{html}"
    );
    assert_eq!(session_attention(&names, &Summary::default()), "");
}

#[test]
fn portal_rejects_extra_fields() {
    let f = HashMap::from_iter(
        ["work", "generation", "site", "id", "action", "unexpected"].map(|k| {
            (
                k.to_owned(),
                match k {
                    "generation" => "1",
                    "action" => "acquire",
                    _ => "x",
                }
                .to_owned(),
            )
        }),
    );
    assert!(parse(&f).is_err());
}

#[tokio::test]
async fn portal_http_permissions_and_stream_integrity() {
    use crate::member::{hash_invitation, Config, SignIn};
    use tower::ServiceExt;
    struct Fixture(Option<&'static str>);
    impl Workspace for Fixture {
        fn revoke<'a>(&'a self, _: &'a str) -> BoxFuture<'a, bool> {
            panic!("unexpected revoke")
        }
    }
    impl Portal for Fixture {
        fn summary<'a>(&'a self, a: &'a Actor) -> BoxFuture<'a, ResultOf<Summary>> {
            if a.member == "bob" {
                return Box::pin(async { Ok(Summary::default()) });
            }
            assert_eq!(a.member, "alice");
            Box::pin(async move {
                match self.0 {
                    Some(error) => Err(error),
                    None => Ok(Summary {
                        works: vec![Work {
                            client_id: String::new(),
                            id: "work-alice".into(),
                            label: "Report <own>".into(),
                            generation: 7,
                            client: Some(ClientLabel("Claude".into())),
                            created: 0,
                            last_used: 0,
                            browsers: vec![Browser {
                                phase: "login_required",
                                viewer: String::new(),
                                site: "app-alice".into(),
                                ready: false,
                                control: "Human control",
                                native: "off",
                                native_writes: None,
                            }],
                        }],
                        desktop_targets: self.desktop_targets(&a.member),
                        desktops: vec![Desktop {
                            viewer: String::new(),
                            result: None,
                            id: "desk-alice".into(),
                            alias: "Office <own>".into(),
                            work: "work-alice".into(),
                            work_label: "Report <own>".into(),
                            generation: 7,
                            state: "disconnected".into(),
                            login: Some("link_pending"),
                            control: "none".into(),
                        }],
                        grants: ["claude.ai", "chatgpt.com", "chatgpt.com.invalid"]
                            .into_iter()
                            .enumerate()
                            .map(|(i, h)| PortalGrant {
                                name: String::new(),
                                id: format!("grant-{i}"),
                                client: "abcdef123456".into(),
                                expires: 1_800_000_000_000,
                                host: h.into(),
                                created: Some(1_700_000_000),
                                last_used: (i == 0).then_some(1_700_086_400),
                            })
                            .collect(),
                        ..Default::default()
                    }),
                }
            })
        }
        fn desktop_targets(&self, member: &str) -> Vec<DesktopTarget> {
            if member == "alice" {
                vec![DesktopTarget {
                    id: "desk-alice".into(),
                    alias: "Office <own>".into(),
                }]
            } else {
                vec![]
            }
        }
        fn files<'a>(&'a self, a: &'a Actor) -> BoxFuture<'a, ResultOf<Vec<File>>> {
            Box::pin(async move {
                if a.member == "bob" {
                    return Ok(vec![]);
                }
                Ok(["member", "work-alice"]
                    .into_iter()
                    .map(|work| File {
                        client: String::new(),
                        label: String::new(),
                        page: String::new(),
                        connection_ref: String::new(),
                        origin: Some("work-alice".into()),
                        address: None,
                        name: "unknown".into(),
                        at: "2026-12-28T00:00:00.000Z".into(),
                        scope: Scope {
                            work: work.into(),
                            id: format!("capture-alice-{work}"),
                            site: "app-alice".into(),
                            generation: 7,
                            desktop: false,
                        },
                        kind: "capture".into(),
                        sha: "a".repeat(64),
                        bytes: 123,
                        mime: "image/png".into(),
                        expires: "2027-01-01".into(),
                        quota: Some((3, 200, 123, 1 << 30)),
                    })
                    .collect())
            })
        }
        fn act<'a>(&'a self, _: &'a Actor, _: Action) -> BoxFuture<'a, ResultOf<()>> {
            panic!("unexpected act")
        }
        fn desktop_login<'a>(
            &'a self,
            _: &'a Actor,
            _: &'a Scope,
        ) -> BoxFuture<'a, ResultOf<String>> {
            panic!("unexpected login")
        }
        fn acquire<'a>(
            &'a self,
            _: &'a Actor,
            s: &'a Scope,
            offset: u64,
        ) -> BoxFuture<'a, ResultOf<Chunk>> {
            Box::pin(async move {
                Ok(Chunk {
                    name: String::new(),
                    kind: "capture".into(),
                    sha: "a".repeat(64),
                    mime: "image/png".into(),
                    bytes: vec![42],
                    total: if s.id == "changing" && offset > 0 {
                        3
                    } else {
                        2
                    },
                })
            })
        }
    }
    let origin = "https://fixture.invalid";
    let code = "fixture".repeat(8);
    let auth = MemberAuth::new(
        Config::new(origin.into()),
        &[
            MemberRecord {
                id: "alice".into(),
                code_hash: hash_invitation(&code).unwrap(),
            },
            MemberRecord {
                id: "bob".into(),
                code_hash: hash_invitation(&"another".repeat(8)).unwrap(),
            },
        ],
    )
    .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(header::ORIGIN, HeaderValue::from_static(origin));
    let SignIn::Accepted(cookie) = auth.sign_in(&headers, "alice", &code) else {
        panic!("fixture sign in")
    };
    let cookie = cookie.to_str().unwrap().split(';').next().unwrap();
    let SignIn::Accepted(bob) = auth.sign_in(&headers, "bob", &"another".repeat(8)) else {
        panic!("fixture sign in")
    };
    let bob = bob.to_str().unwrap().split(';').next().unwrap();
    use reach_netproxy::{DpPolicy, Observed, PolicyConfig, Prober, Resolver, Unavailable};
    impl Resolver for Fixture {
        fn resolve(&self, _: &str) -> Result<Vec<String>, Unavailable> {
            panic!("unexpected resolution")
        }
    }
    impl Prober for Fixture {
        fn probe(&self, _: &str, _: &str, _: u16, _: u64) -> Result<Observed, Unavailable> {
            panic!("unexpected probe")
        }
    }
    let root = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    let sites = crate::sites::Registry::new(
        reach_state::StateStore::open(&root).unwrap(),
        Arc::new(
            DpPolicy::new(&PolicyConfig {
                timeout_ms: 1000,
                ..Default::default()
            })
            .unwrap(),
        ),
        Arc::new(Fixture(None)),
        Arc::new(Fixture(None)),
    );
    let console = Console::new(auth, Arc::new(Fixture(None)), 1000, 1, 1)
        .unwrap()
        .with_sites(sites)
        .with_portal(Arc::new(Fixture(None)));
    let rows: Vec<_> = ["one", "two"]
        .into_iter()
        .map(|account| crate::sites::Site {
            site_id: uuid::Uuid::new_v4(),
            alias: account.into(),
            origin: "https://same.example".into(),
            kind: crate::sites::Kind::Dp,
            account: Some(account.into()),
            created: String::new(),
            updated: String::new(),
        })
        .collect();
    console
        .sites
        .as_ref()
        .unwrap()
        .add("alice", rows.clone())
        .unwrap();
    let mut data = Summary {
        works: vec![Work {
            client_id: String::new(),
            id: "w".into(),
            label: "<own>".into(),
            generation: 1,
            client: None,
            created: 0,
            last_used: 0,
            browsers: vec![Browser {
                phase: "saved",
                viewer: String::new(),
                site: rows[1].site_id.to_string(),
                ready: true,
                control: "AI",
                native: "off",
                native_writes: None,
            }],
        }],
        ..Default::default()
    };
    // A saved sign-in is sealed for the registered destination and remains there after a rename.
    use reach_state::legacy;
    let store = reach_state::StateStore::open(&root).unwrap();
    let registry = console.sites.as_ref().unwrap();
    let saved = &rows[0];
    let path = |site: &crate::sites::Site| {
        format!("{}/{}.enc", legacy::member_hash("alice"), site.site_id)
    };
    let aad = |site: &crate::sites::Site| {
        legacy::saved_sign_in_aad("alice", &site.site_id.to_string(), &site.origin).unwrap()
    };
    let mut tx = store.begin().unwrap();
    let sealed = legacy::seal_envelope(
        &[42; 32],
        &aad(saved),
        &serde_json::json!({"savedAt": 1, "state": {}}),
    )
    .unwrap();
    tx.put("session-state", &path(saved), sealed).unwrap();
    tx.commit().unwrap();
    let renamed = registry
        .prepare_change(
            saved,
            crate::sites::Change {
                alias: Some("New name".into()),
                origin: None,
            },
            1000,
        )
        .await
        .unwrap();
    registry.change("alice", saved, Some(renamed)).unwrap();
    let renamed = registry
        .list("alice")
        .unwrap()
        .into_iter()
        .find(|s| s.alias == "New name")
        .unwrap();
    assert_eq!(renamed.updated, saved.updated);
    {
        let tx = store.begin_read().unwrap();
        let bytes = tx.get("session-state", &path(&renamed)).unwrap().unwrap();
        assert_eq!(
            legacy::open_envelope(&[42; 32], &aad(&renamed), bytes).unwrap()["savedAt"],
            1
        );
    }
    registry
        .change("alice", &renamed, Some(saved.clone()))
        .unwrap();
    // Same display names cannot join unrelated registrations or Work generations.
    let mut aliases = rows.clone();
    aliases[0].alias = aliases[1].alias.clone();
    data.works.push(Work {
        client_id: String::new(),
        id: "waiting-work".into(),
        label: "<own>".into(),
        generation: 2,
        client: None,
        created: 0,
        last_used: 0,
        browsers: vec![Browser {
            phase: "login_required",
            viewer: "https://fixture.invalid/native-login/private-view/".into(),
            site: aliases[1].site_id.to_string(),
            ready: false,
            control: "Human",
            native: "candidate",
            native_writes: None,
        }],
    });
    for other in [None, Some(0), Some(1)] {
        data.works[0].browsers[0].native_writes = Some(2);
        data.works[1].browsers[0].native_writes = other;
        let (_, api) = console.connections(&aliases[1], "ready", Some(&data));
        let message = api.unwrap().impacts["writes"].clone();
        assert!(message.contains("varies by Work"), "{message}");
        assert!(!message.contains("2 kinds"));
    }
    for work in &mut data.works {
        work.browsers[0].native_writes = None;
    }
    // A site can ask for a sign-in while the AI client still has the page: nobody is told that they have it before they took it.
    for (control, owner) in [
        ("AI · the site asks for a sign-in", "AI"),
        ("Human · sign-in required", "Human"),
    ] {
        data.works[1].browsers[0].control = control;
        let (asked, _) = console.connections(&aliases[1], "login_required", Some(&data));
        let told = serde_json::to_value(&asked.works[1]).unwrap();
        assert_eq!(told["target_auth"]["control_owner"], owner, "{told}");
    }
    let (ready, native) = console.connections(&aliases[1], "ready", Some(&data));
    let (other, _) = console.connections(&aliases[0], "none", Some(&data));
    assert_eq!(ready.state.status, "connected");
    assert!(ready.state.reason.contains("1 Work(s) waiting for sign-in"));
    assert_eq!(ready.works.len(), 2);
    assert_ne!(ready.works[0].label, ready.works[1].label);
    assert!(ready.html().contains("private-view"));
    assert!(!other.html().contains("private-view"));
    assert!(other.works.is_empty());
    let mut projected = Model::member("applications", "alice");
    let fallback = ready.html();
    for op in ["disconnect", "remove", "close"] {
        assert!(ready.impacts[op].contains("2 open Work"));
        assert!(fallback.contains(&ready.impacts[op]));
    }
    projected.site(
        &aliases[1],
        "Browser".into(),
        "ready",
        String::new(),
        ready,
        native,
    );
    let encoded = serde_json::to_string(&projected).unwrap();
    for text in [encoded.as_str(), fallback.as_str()] {
        assert!(
            text.contains("You returned control; Reach has not verified the account on the site")
        );
        assert!(!text.to_lowercase().contains("login complete"));
        assert!(!text.replace("has not verified", "").contains("verified"));
    }
    assert!(!encoded.contains("private-view"));
    data.works.pop();
    let ids = rows.iter().map(|r| r.site_id).collect::<Vec<_>>();
    let html = render_sites(
        &console,
        "alice",
        rows,
        Some(&data),
        &mut Model::member("applications", "alice"),
    );
    for (id, account) in ids.iter().zip(["one", "two"]) {
        let row = html
            .split_once(&format!(r#"id="site-{id}""#))
            .unwrap()
            .1
            .split_once("</article>")
            .unwrap()
            .0;
        assert!(row.contains(&format!(r#"<form method="post" action="{PREFIX}/sites"><input type="hidden" name="site_id" value="{id}">"#)));
        for field in ["alias", "origin"] {
            assert_eq!(row.matches(&format!(r#"name="{field}""#)).count(), 1);
        }
        for action in ["test", "disconnect", "update", "remove", "login", "close"] {
            assert_eq!(
                row.matches(&format!(r#"name="action" value="{action}""#))
                    .count(),
                1
            );
        }
        assert!(row.contains(r#"<span data-auth="none">Sign-in required</span>"#));
        let (projection, row) = row.split_once("<form").unwrap();
        assert!(projection.contains("Not signed in yet"));
        let (registration, rest) = row.split_once("<h4>Authentication</h4>").unwrap();
        let (authentication, work) = rest.split_once("<h4>Work</h4>").unwrap();
        for key in [
            "<h4>Registration</h4>",
            "/sites",
            "site_id",
            "alias",
            "origin",
            "https://same.example",
            "Native API",
            "Browser enabled",
            "update",
            "remove",
            &format!("Requested DP account {account} (not identity proof)"),
        ] {
            assert!(
                registration.contains(key) && !authentication.contains(key) && !work.contains(key),
                "{key}"
            );
        }
        for key in [
            "data-auth",
            "Sign-in required",
            "test",
            "disconnect",
            r#"name="action" value="login""#,
            "close",
        ] {
            assert!(
                authentication.contains(key) && !registration.contains(key) && !work.contains(key),
                "{key}"
            );
        }
        assert!(
            work.contains("open Work")
                && !registration.contains("open Work")
                && !authentication.contains("open Work")
        );
    }
    let (first, second) = html.split_once(">two</h3>").unwrap();
    assert!(first.contains("No open Work") && !first.contains("&lt;own&gt;"));
    assert!(second.contains("1 open Work · &lt;own&gt;"));
    for error in ["EXPIRED", "UNAVAILABLE"] {
        let r = console
            .clone()
            .with_portal(Arc::new(Fixture(Some(error))))
            .router()
            .oneshot(
                Request::builder()
                    .uri(PREFIX)
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let body =
            String::from_utf8(to_bytes(r.into_body(), 65536).await.unwrap().to_vec()).unwrap();
        let (fallback, encoded) = body.split_once("</div><script type=").unwrap();
        let (sites, desktops) = fallback
            .split_once("<h2>Desktop applications (IronRDP)</h2>")
            .unwrap();
        assert_eq!(desktops.matches("Work state unavailable").count(), 3);
        assert_eq!(encoded.matches("Work state unavailable").count(), 5);
        for label in [
            "Registered · Browser enabled",
            r#"data-auth="none">Sign-in required"#,
            "Work state unavailable",
        ] {
            assert_eq!(sites.matches(label).count(), 2);
        }
        assert!(!body.contains("No open Work"));
    }
    let app = console.router();
    model::check_assets(&app).await;
    for (who, session) in [("alice", cookie), ("bob", bob)] {
        for (page, _, _, _) in model::NAV.into_iter().chain([
            ("public", "", "", ""),
            ("docs", "", "", ""),
            ("login", "", "", ""),
            ("administration", "", "", ""),
        ]) {
            let uri = match page {
                "public" => "/reach".into(),
                "docs" => "/reach/docs".into(),
                "administration" => format!("{PREFIX}/portal/workspace-status"),
                "login" => format!("{PREFIX}/?resume={}", "x".repeat(43)),
                _ => model::path(page),
            };
            let reply = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .header(header::COOKIE, if page == "login" { "" } else { session })
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(reply.status(), StatusCode::OK);
            let m = model::check_page(reply, page, who).await;
            let raw = m.to_string();
            assert!(!raw.contains(&"x".repeat(43)));
            assert!(!raw.contains(session.split_once('=').unwrap().1));
            if who == "bob" || matches!(page, "public" | "docs" | "login") {
                for private in [
                    "alice",
                    "Office <own>",
                    "Report <own>",
                    "grant-0",
                    "same.example",
                    &ids[0].to_string(),
                    &ids[1].to_string(),
                ] {
                    assert!(!raw.contains(private), "{page}")
                }
                continue;
            }
            match page {
                "applications" => {
                    assert_eq!(m["cards"][0]["title"], "one");
                    assert_eq!(m["cards"][2]["title"], "IronRDP · Office <own>");
                    assert_eq!(
                        m["cards"][2]["sections"][1]["sessions"][0]["login"],
                        "link_pending"
                    );
                    for i in 0..3 {
                        assert_eq!(m["cards"][i]["sections"].as_array().unwrap().len(), 3)
                    }
                }
                "overview" => {
                    assert!(
                        raw.contains("2 registered")
                            && raw.contains("3 active grants")
                            && !raw.contains("Human control")
                            && !raw.contains("desktop sign-in")
                            && m["readiness"].as_array().unwrap().len() == 3
                            && m["readiness"][0]["auth"] == "none"
                    )
                }
                "clients" => {
                    assert_eq!(m["address"], "https://fixture.invalid/mcp");
                    for (i, label) in ["Claude", "ChatGPT", "Unrecognized client"]
                        .iter()
                        .enumerate()
                    {
                        assert_eq!(m["cards"][i]["title"], *label);
                        let grant = &m["cards"][i]["sections"][0]["grant"];
                        assert_eq!(grant["id"], format!("grant-{i}"));
                        assert_eq!(grant["client"], "abcdef123456");
                        assert_eq!(grant["scope"], "mcp:tools");
                        assert_eq!(grant["created"], "2023-11-14T22:13:20.000Z");
                        assert_eq!(
                            grant.get("last_used").and_then(|v| v.as_str()),
                            (i == 0).then_some("2023-11-15T22:13:20.000Z")
                        );
                        assert!(raw.contains(connection::GRANT));
                        assert!(raw.contains(&format!(
                            "grant active until {}",
                            grant["expires"].as_str().unwrap()
                        )));
                        assert_eq!(
                            m["cards"][i]["sections"][0]["forms"][1]["note"],
                            connection::REVOKE
                        );
                        assert_eq!(
                            m["cards"][i]["sections"][0]["forms"][1]["confirm"]["name"],
                            "confirm"
                        );
                        assert_eq!(
                            m["cards"][i]["sections"][0]["forms"][0]["inputs"][0]["value"],
                            *label
                        )
                    }
                }
                "files" => {
                    assert!(raw.contains("2027-01-01"));
                    for (i, n) in [2, 3].into_iter().enumerate() {
                        let evidence = &m["cards"][i]["sections"][0]["evidence"];
                        assert_eq!(evidence["filename"], "reach-capture-aaaaaaaaaaaa.png");
                        assert_eq!(evidence["sha"], "a".repeat(64));
                        assert_eq!(evidence["retention"], ["Kept", "Temporary"][i]);
                        assert_eq!(evidence["work"], "Original Work work-alice");
                        assert_eq!(
                            m["cards"][i]["sections"][0]["forms"]
                                .as_array()
                                .unwrap()
                                .len(),
                            n
                        )
                    }
                }
                "sessions" => {
                    assert!(raw.contains("Report <own>") && raw.contains("Human control"));
                    let work = &m["cards"][0]["sections"][0]["work"];
                    assert_eq!(
                        work,
                        &serde_json::json!({"id":"work-alice","label":"Report <own>","generation":7,"client":"Claude","created_ms":0,"last_used_ms":0})
                    );
                    assert!(!raw.contains("grant-") && !raw.contains("work_principal"));
                    assert_eq!(m["cards"][1]["sections"][0]["sessions"][0]["created_ms"], 0);
                }
                "admin" => {
                    // Who administers nothing gets the pages about themselves, and is told no more.
                    assert_eq!(m["admin"]["task"], "hub");
                    assert_eq!(m["admin"]["authority"], "none");
                    assert_eq!(m["admin"]["offers"], serde_json::json!([]))
                }
                "administration" => {
                    assert_eq!(m["tasks"].as_array().unwrap().len(), 5);
                    assert_eq!(m["tasks"][2]["availability"], "unavailable");
                    assert_eq!(m["tasks"][0]["availability"], "read_only")
                }
                "sign-ins" => {
                    // Their own only: each of the two is signed in on one browser.
                    let marks = m["cards"].as_array().unwrap().iter();
                    let here = marks.filter(|card| card["sections"][0].get("auth").is_some());
                    assert_eq!(here.count(), 1);
                    assert!(!raw.contains("signin_end\""))
                }
                _ => unreachable!(),
            }
        }
    }
    let denied = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("{PREFIX}/session"))
                .header(header::ORIGIN, origin)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("member=unknown&password=wrong"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    let error = model::check_page(denied, "login", "denied").await;
    assert_eq!(error["notice"]["tone"], "critical");
    assert!(!error.to_string().contains("wrong"));
    let send = |method: &str, path: &str, origin: &str, cookie: &str, body: String| {
        app.clone().oneshot(
            Request::builder()
                .method(method)
                .uri(format!("{PREFIX}/portal{path}"))
                .header(header::ORIGIN, origin)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .unwrap(),
        )
    };
    let secure = |r: &Response| {
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(r.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert!(r.headers().contains_key(header::CONTENT_SECURITY_POLICY));
    };
    let clean = |b: &[u8]| {
        let body = String::from_utf8_lossy(b);
        for secret in [
            cookie.split_once('=').unwrap().1,
            "fixture-token",
            "/private/storage",
            &code,
        ] {
            assert!(!body.contains(secret));
        }
    };
    let script = console
        .clone()
        .router()
        .oneshot(
            Request::builder()
                .uri(format!("{PREFIX}/copy.js"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    secure(&script);
    assert_eq!(
        script.headers()[header::CONTENT_TYPE],
        "text/javascript; charset=utf-8"
    );
    let bytes = to_bytes(script.into_body(), 65536).await.unwrap();
    clean(&bytes);
    assert_eq!(bytes.as_ref(), COPY_SCRIPT.as_bytes());
    for key in [
        "navigator.clipboard.writeText(endpoint.textContent)",
        "selectAllChildren",
        "execCommand",
        "Copied",
        "Press Ctrl+C to copy the selected address",
    ] {
        assert!(COPY_SCRIPT.contains(key));
    }
    assert!(!COPY_SCRIPT.contains("fetch("));
    let base = "work=w&generation=1&site=s&id=fixture-token%2Fprivate%2Fstorage&action=";
    // What every ending of a viewer links to leads somewhere, also for somebody who is not signed in any more.
    for path in ["", "/", "/target"] {
        let r = send("GET", path, origin, "", String::new()).await.unwrap();
        assert_eq!(r.status(), StatusCode::SEE_OTHER, "{path}");
        assert_eq!(r.headers()[header::LOCATION], "/native-login/member/");
    }
    for path in [
        "",
        "/overview",
        "/clients",
        "/files",
        "/sessions",
        "/administration",
    ] {
        for method in ["GET", "POST"] {
            if (method, path) == ("GET", "") {
                continue;
            }
            let r = send(method, path, origin, "", format!("{base}acquire"))
                .await
                .unwrap();
            assert_eq!(
                r.status(),
                if method == "POST" && !path.is_empty() {
                    StatusCode::METHOD_NOT_ALLOWED
                } else {
                    StatusCode::UNAUTHORIZED
                }
            );
            let b = to_bytes(r.into_body(), 65536).await.unwrap();
            clean(&b);
            assert!(!String::from_utf8_lossy(&b).contains("alice"));
            // Nothing but the page to sign in.
            for own in ["\"principal\"", "\"cards\"", "\"logout\""] {
                assert!(!String::from_utf8_lossy(&b).contains(own));
            }
        }
        if !path.is_empty() {
            let r = send("GET", path, origin, cookie, String::new())
                .await
                .unwrap();
            secure(&r);
            if path == "/clients" {
                let policy = r.headers()[header::CONTENT_SECURITY_POLICY]
                    .to_str()
                    .unwrap();
                assert!(
                    policy.contains("script-src 'self'")
                        && !policy.contains("unsafe-inline")
                        && policy.contains("connect-src 'none'")
                );
            }
            let bytes = to_bytes(r.into_body(), 65536).await.unwrap();
            clean(&bytes);
            if path == "/clients" {
                let body = String::from_utf8_lossy(&bytes);
                for key in [
                    r#"<code id="mcp-address">https://fixture.invalid/mcp</code>"#,
                    r#"<button type="button" id="copy-mcp" hidden>Copy MCP address</button>"#,
                    r#"role="status""#,
                    r#"<script defer src="/native-login/member/copy.js"></script>"#,
                    "<h2>Claude</h2>",
                    "<h2>ChatGPT</h2>",
                    "<h2>Unrecognized client</h2>",
                    "chatgpt.com.invalid",
                    "Client abcdef123456",
                    "Grant grant-2",
                    "Revoke grant",
                ] {
                    assert!(body.contains(key), "{key}");
                }
            }
        }
    }
    assert_eq!(
        send(
            "POST",
            "",
            "https://other.invalid",
            cookie,
            format!("{base}acquire")
        )
        .await
        .unwrap()
        .status(),
        StatusCode::FORBIDDEN
    );
    for suffix in [
        "revoke",
        "end",
        "desktop&surface=desktop",
        "delete",
        "acquire&id=x",
        "acquire&extra=x",
        &format!("acquire&confirm={}", "x".repeat(2049)),
    ] {
        assert_eq!(
            send("POST", "", origin, cookie, format!("{base}{suffix}"))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    let r = send("POST", "", origin, cookie, format!("{base}acquire"))
        .await
        .unwrap();
    secure(&r);
    assert_eq!(
        r.headers()[header::CONTENT_TYPE],
        "application/octet-stream"
    );
    assert_eq!(
        r.headers()[header::CONTENT_DISPOSITION],
        "attachment; filename=\"reach-capture-aaaaaaaaaaaa.png\""
    );
    let b = to_bytes(r.into_body(), 16).await.unwrap();
    clean(&b);
    assert_eq!(&b[..], &[42, 42]);
    let r = send(
        "POST",
        "",
        origin,
        cookie,
        "work=w&generation=1&site=s&id=changing&action=acquire".into(),
    )
    .await
    .unwrap();
    secure(&r);
    assert!(to_bytes(r.into_body(), 16).await.is_err());
    drop(app);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn portal_filename_allowlist() {
    let mut chunk = Chunk {
        name: String::new(),
        kind: "capture".into(),
        sha: "b".repeat(64),
        mime: "image/png\r\n".into(),
        bytes: vec![],
        total: 0,
    };
    assert_eq!(
        disposition(&chunk),
        "attachment; filename=\"reach-capture-bbbbbbbbbbbb.bin\""
    );
    chunk.kind = "../evil".into();
    assert_eq!(
        disposition(&chunk),
        "attachment; filename=\"reach-artifact-bbbbbbbbbbbb.bin\""
    );
    chunk.sha = "bad".into();
    assert_eq!(
        disposition(&chunk),
        "attachment; filename=\"reach-artifact.bin\""
    );
    // A file keeps its own name, and never a path, a header or a hidden name.
    for (own, sent) in [
        ("rfc9293.pdf", "attachment; filename=\"rfc9293.pdf\""),
        ("../../etc/pass\"wd\r\n.csv", "attachment; filename=\"etcpasswd.csv\""),
        (
            "보고서 1.csv",
            "attachment; filename=\"___ 1.csv\"; filename*=UTF-8''%EB%B3%B4%EA%B3%A0%EC%84%9C%201.csv",
        ),
    ] {
        chunk.name = own.into();
        assert_eq!(disposition(&chunk), sent);
    }
}

pub struct TeamResources {
    pub grants: Vec<PortalGrant>,
    pub works: Vec<(String, u64)>,
}
