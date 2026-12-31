//! Display-only projections. Never serialize an Actor, registry record or session.
use super::*;
use serde::Serialize;
use serde_json::{json, Value};
use std::sync::LazyLock;

pub(super) static POLICY: LazyLock<String> = LazyLock::new(|| {
    serde_json::from_str::<Value>(include_str!("../../../../../portal-ui/csp.json")).unwrap()
        ["portal"]
        .as_str()
        .unwrap()
        .to_owned()
});
static TARGET: LazyLock<String> =
    LazyLock::new(|| POLICY.replace("connect-src 'none'", "connect-src 'self'"));
static MANIFEST: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../../../portal-ui/dist/manifest.json")).unwrap()
});
pub(super) fn asset(name: &'static str) -> Response {
    let (mime, bytes): (_, &'static [u8]) = match name {
        "portal.js" => (
            "text/javascript; charset=utf-8",
            include_bytes!("../../../../../portal-ui/dist/portal.js"),
        ),
        "portal.css" => (
            "text/css; charset=utf-8",
            include_bytes!("../../../../../portal-ui/dist/portal.css"),
        ),
        "reach-favicon.svg" => (
            "image/svg+xml",
            include_bytes!("../../../../../portal-ui/dist/reach-favicon.svg"),
        ),
        _ => unreachable!("unknown portal asset"),
    };
    let mut reply = secured(response(StatusCode::OK, mime, bytes), false);
    reply
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    reply.headers_mut().insert(
        header::ETAG,
        HeaderValue::from_str(&MANIFEST["files"][name]["sha256"].to_string()).unwrap(),
    );
    reply
}
pub(super) const NAV: [(&str, &str, &str, &str); 6] = [
    ("overview", "Overview", "WORKSPACE", "home"),
    ("applications", "Applications", "WORKSPACE", "check"),
    ("clients", "AI clients", "WORKSPACE", "key"),
    ("sessions", "Sessions", "WORKSPACE", "activity"),
    ("files", "Evidence", "WORKSPACE", "download"),
    ("admin", "Administration", "SYSTEM", "settings"),
];
pub(super) fn path(id: &str) -> String {
    if id == "admin" {
        return format!("{PREFIX}/portal/administration");
    }
    if id == "applications" {
        format!("{PREFIX}/")
    } else {
        format!("{PREFIX}/portal/{id}")
    }
}
#[derive(Serialize)]
pub(super) struct Post {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    method: &'static str,
    action: String,
    fields: Vec<Value>,
    submit: Value,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    inputs: Vec<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    confirm: Option<Value>,
}
impl Post {
    pub fn new(endpoint: &str, label: &str) -> Self {
        Self {
            note: None,
            method: "post",
            action: format!("{PREFIX}/{endpoint}"),
            fields: vec![],
            submit: json!({"label":label,"variant":"primary"}),
            inputs: vec![],
            confirm: None,
        }
    }
    pub(super) fn field(mut self, name: &str, value: &str) -> Self {
        self.fields.push(json!({ "name":name,"value":value}));
        self
    }
    pub(super) fn input(
        mut self,
        name: &str,
        label: &str,
        value: Option<&str>,
        required: bool,
    ) -> Self {
        let mut x = json!({"name":name,"label":label,"required":required});
        if let Some(v) = value {
            x["value"] = json!(v)
        }
        self.inputs.push(x);
        self
    }
    /// Asks for a word of confirmation, which the endpoint requires too.
    pub(super) fn confirmed(mut self, label: &str) -> Self {
        self.confirm = Some(json!({"name":"confirm","label":label}));
        self
    }
    pub(super) fn danger(&mut self) {
        self.submit["variant"] = json!("danger");
    }
    pub fn site(id: &str, op: &str, label: &str) -> Self {
        Self::new("sites", label)
            .field("site_id", id)
            .field("action", op)
    }
    pub fn control(op: &str, label: &str, s: &portal::Scope) -> Self {
        let mut p = Self::new("portal", label)
            .field("id", &s.id)
            .field("generation", &s.generation.to_string())
            .field("work", &s.work)
            .field("site", &s.site)
            .field("action", op);
        if s.desktop {
            p = p.field("surface", "desktop")
        }
        p.note = match op {
            "desktop" => Some(connection::DESKTOP.into()),
            "revoke" => Some(connection::REVOKE.into()),
            _ => None,
        };
        if confirm(op) {
            p = p.confirmed("Confirm this item only");
            p.submit["variant"] = json!("danger")
        }
        p
    }
}
pub(super) fn confirm(op: &str) -> bool {
    matches!(op, "revoke" | "delete" | "end" | "desktop")
}
fn desktop_scope(d: &portal::Desktop) -> portal::Scope {
    portal::Scope {
        id: d.id.clone(),
        work: d.work.clone(),
        generation: d.generation,
        site: String::new(),
        desktop: true,
    }
}

/// Where a person may sign in to a desktop that is not a part of any Work yet: in each of their open Works, or in a new one of
/// one of their AI connections. A Work that has the desktop already has its own way in.
pub(super) fn desktop_choices(
    target: &portal::DesktopTarget,
    data: &portal::Summary,
) -> Vec<(String, portal::Scope)> {
    let at = |work: &str, generation: u64, site: &str| portal::Scope {
        id: target.id.clone(),
        work: work.into(),
        generation,
        site: site.into(),
        desktop: true,
    };
    let taken = |w: &portal::Work| {
        data.desktops
            .iter()
            .any(|d| d.id == target.id && d.work == w.id && d.generation == w.generation)
    };
    let names = crate::oauth::client_names(&data.grants);
    let mut out: Vec<_> = data
        .works
        .iter()
        .filter(|w| !taken(w))
        .map(|w| {
            let label = match names.get(w.client_id.as_str()) {
                Some(client) => format!("{} · {client}", w.label),
                None => w.label.clone(),
            };
            (label, at(&w.id, w.generation, ""))
        })
        .collect();
    let mut grants: Vec<_> = data.grants.iter().collect();
    grants.sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
    out.extend(
        grants
            .iter()
            .map(|g| (format!("New Work · {}", names[&g.id]), at("", 0, &g.id))),
    );
    out
}

#[derive(Serialize)]
struct DesktopSession {
    // Only Applications login rows need an independent key for matching the POST.
    #[serde(skip_serializing_if = "Option::is_none")]
    login_generation: Option<String>,
    created_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    client: Option<portal::ClientLabel>,
    work_label: String,
    work_id: String,
    state: String,
    control: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    login: Option<&'static str>,
}
impl DesktopSession {
    fn new(d: &portal::Desktop, w: &portal::Work) -> Self {
        Self {
            login_generation: None,
            created_ms: w.created,
            client: w.client.clone(),
            work_label: d.work_label.clone(),
            work_id: d.work.clone(),
            state: d.state.clone(),
            control: d.control.clone(),
            login: d.login,
        }
    }
}
impl DesktopSession {
    fn sign_in(&self) -> String {
        let state = match self.state.as_str() {
            "none" => "Not signed in",
            "disconnected" => "Disconnected",
            "connecting" => "Connecting",
            other => other,
        };
        let progress = match self.login {
            Some("link_pending") => " · Sign-in link issued, not opened yet",
            Some("form_open") => " · Sign-in page is open",
            _ => "",
        };
        format!("{}: {state}{progress}", self.work_label)
    }
    fn controller(&self) -> &str {
        match self.control.as_str() {
            "none" => "No one has control",
            "human" => "Human has control",
            "ai" => "AI has control",
            other => other,
        }
    }
}

#[derive(Serialize)]
struct WorkFacts {
    id: String,
    label: String,
    generation: u64,
    created_ms: u64,
    last_used_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    client: Option<portal::ClientLabel>,
}
#[derive(Serialize)]
struct BrowserFacts {
    site: String,
    control: &'static str,
    native: &'static str,
}
impl Block {
    pub fn set_work(&mut self, w: &portal::Work) {
        self.work = Some(WorkFacts {
            id: w.id.clone(),
            label: w.label.clone(),
            generation: w.generation,
            created_ms: w.created,
            last_used_ms: w.last_used,
            client: w.client.clone(),
        });
    }
    pub fn add_browser(&mut self, site: &str, b: &portal::Browser) {
        self.browsers.push(BrowserFacts {
            site: site.into(),
            control: b.control,
            native: b.native,
        });
    }
}
#[derive(Serialize, Default)]
pub(super) struct Block {
    #[serde(skip_serializing_if = "Option::is_none")]
    connection: Option<connection::Connection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    work: Option<WorkFacts>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    browsers: Vec<BrowserFacts>,
    pub title: String,
    pub lines: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub forms: Vec<Post>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    account: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sessions: Option<Vec<DesktopSession>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    engines: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    badge: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Value>,
}
impl Block {
    pub fn new(title: &str, lines: Vec<String>, forms: Vec<Post>) -> Self {
        Self {
            title: title.into(),
            lines,
            forms,
            ..Default::default()
        }
    }
    fn site_kind(site: &crate::sites::Site) -> &'static str {
        match site.kind {
            crate::sites::Kind::Generic => "Web application",
            crate::sites::Kind::Dp => "DP",
        }
    }
    pub fn stands(mut self, connection: connection::Connection) -> Self {
        self.connection = Some(connection);
        self
    }
    pub fn readiness(site: &crate::sites::Site, state: &str) -> Self {
        let mut row = Self::new(&site.alias, vec![state.into()], vec![]);
        row.kind = Some(Self::site_kind(site));
        row.auth = Some(state.into());
        row.account = site.account.clone();
        row.link(&site.alias, format!("{PREFIX}/?app={}", site.site_id));
        row
    }
    pub fn link(&mut self, label: &str, path: String) {
        self.links.push(json!({"label":label,"path":path}))
    }
}
#[derive(Serialize)]
pub(super) struct Card {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    title: String,
    sections: Vec<Block>,
}
#[derive(Serialize, Default)]
pub(super) struct Model {
    #[serde(skip)]
    draft_scope: String,
    version: u8,
    page: String,
    title: String,
    nav: Vec<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    principal: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    logout: Option<Post>,
    #[serde(skip_serializing_if = "Option::is_none")]
    login: Option<Post>,
    #[serde(skip_serializing_if = "Option::is_none")]
    notice: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    html: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    empty: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cards: Option<Vec<Card>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub readiness: Option<Vec<Block>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stats: Option<[Value; 3]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attention: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tasks: Option<Vec<Value>>,
    /// What the Administration page may show and offer this person.
    #[serde(skip_serializing_if = "Option::is_none")]
    admin: Option<Value>,
}
pub(super) use crate::oauth::client_label;

/// The names of the connections in the order they were made.
fn client_list(grants: &[crate::oauth::PortalGrant]) -> Vec<String> {
    let names = crate::oauth::client_names(grants);
    let mut order: Vec<_> = grants.iter().collect();
    order.sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
    order.iter().map(|g| names[&g.id].clone()).collect()
}

// Leave room for the guidance in attention.text. Never split a UTF-8 code point.
fn labels<'a>(items: impl Iterator<Item = &'a str>) -> String {
    let mut result = String::new();
    for item in items.filter(|s| !s.is_empty()) {
        let separator = if result.is_empty() { "" } else { " · " };
        if result.len() + separator.len() + item.len() > 1021 {
            result.push('…');
            break;
        }
        result.push_str(separator);
        result.push_str(item);
    }
    result
}

fn stat(label: &str, count: usize, detail: String) -> Value {
    let mut entry = json!({"label":label, "value":count.to_string()});
    if !detail.is_empty() {
        entry["detail"] = Value::String(detail);
    }
    entry
}

impl Model {
    fn new(page: &str, title: &str) -> Self {
        Self {
            version: 1,
            page: page.into(),
            title: title.into(),
            ..Default::default()
        }
    }
    pub fn public(page: &str, title: &str, html: &str) -> Self {
        Self {
            html: Some(html.to_owned()),
            ..Self::new(page, title)
        }
    }
    pub fn login(origin: &str) -> Self {
        Self {
            address: Some(origin.into()),
            login: Some(
                Post::new("session", "Sign in")
                    .input("member", "Username", None, true)
                    .input("password", "Password", None, true),
            ),
            ..Self::new("login", "Welcome to DataRelay Reach")
        }
    }
    /// The page between a right password and the sign-in, for an account with a second factor.
    pub fn second_factor(person: &str) -> Self {
        Self {
            principal: Some(json!({"displayName": person})),
            ..Self::new("factor", "Enter your code")
        }
    }
    /// The page that is open before a password was chosen.
    pub fn choose_password(person: &str) -> Self {
        Self {
            principal: Some(json!({"displayName": person})),
            logout: Some(Post::new("logout", "Sign out")),
            ..Self::new("password", "Choose your password")
        }
    }
    pub fn administer(&mut self, title: &str, facts: Value) {
        self.title = title.into();
        self.admin = Some(facts);
    }
    pub fn notice(mut self, tone: &str, title: &str, text: &str) -> Self {
        self.notice = Some(json!({"tone":tone,"title":title,"text":text}));
        self
    }
    /// The time zone the person reads times in.
    // A new sign-in in the same tab must not pick up the previous form, even under the same name.
    pub fn scope_drafts(&mut self, member: &str, headers: &HeaderMap) {
        use sha2::{Digest, Sha256};
        if let Some(token) = crate::member::console_token(headers) {
            self.draft_scope =
                format!("{:x}", Sha256::digest(format!("drafts\0{member}\0{token}")));
        }
    }

    pub fn zone(&mut self, zone: &str) {
        if let Some(principal) = &mut self.principal {
            principal["timezone"] = json!(zone);
        }
    }
    pub fn member(page: &str, member: &str) -> Self {
        let mut m = Self::new(page, "");
        for (id, label, group, icon) in NAV {
            if id == page {
                m.title = label.into()
            }
            // What is reached through Administration keeps it marked.
            let current =
                id == page || id == "admin" && matches!(page, "administration" | "sign-ins");
            m.nav.push(json!({"id":id,"label":label,"group":group,"icon":icon,"path":path(id),"current":current}));
        }
        if m.title.is_empty() {
            m.title = match page {
                "administration" => "Workspace status",
                "sign-ins" => "Sign-ins",
                _ => "",
            }
            .into();
        }
        m.principal = Some(json!({"displayName":member}));
        let mut logout = Post::new("logout", "Sign out");
        logout.note = Some(connection::LOGOUT.into());
        m.logout = Some(logout);
        if !matches!(page, "administration" | "admin") {
            m.cards = Some(vec![]);
            m.empty = Some(match page {
                "files" => "No available evidence.",
                "clients" => "No active grants. Authorize again from your AI client.",
                "sessions" => "No open Work.",
                _ => "No items available.",
            });
        }
        m
    }
    pub fn card(&mut self, id: Option<String>, title: impl Into<String>, sections: Vec<Block>) {
        self.cards.as_mut().unwrap().push(Card {
            id,
            title: title.into(),
            sections,
        })
    }
    pub fn pending(&mut self) {
        self.card(
            Some("pending-logins".into()),
            "Pending trusted logins",
            vec![],
        )
    }
    pub fn register(&mut self, generic: bool, dp: &str, web: &str, desktops: bool) {
        let mut sections = vec![];
        sections.push(Block::new(
            "DP",
            vec![],
            vec![Post::new("target", dp)
                .input("address", "DP address", None, true)
                .input("account", "DP account", None, true)],
        ));
        if generic {
            sections.push(Block::new(
                "Web application",
                vec![],
                vec![Post::new("target", web).input(
                    "genericOrigin",
                    "Web application HTTPS origin",
                    None,
                    true,
                )],
            ))
        }
        if desktops {
            sections.push(Block::new(
                "Remote Desktop",
                vec!["A Platform Administrator registers a desktop and gives it to you. What you were given is listed here.".into()],
                vec![],
            ))
        }
        self.card(None, "Register applications", sections);
        self.pending()
    }
    pub fn site(
        &mut self,
        site: &crate::sites::Site,
        engines: String,
        auth: &str,
        work: String,
        connection: connection::Connection,
        native: Option<connection::Connection>,
    ) {
        let id = site.site_id.to_string();
        let post = |op, label| {
            let mut p = Post::site(&id, op, label);
            p.note = connection.impacts.get(op).cloned();
            p
        };
        let mut lines = vec![format!("{} · {engines}", Block::site_kind(site))];
        if let Some(account) = &site.account {
            lines.push(format!(
                "Requested DP account {account} (identity not confirmed)"
            ))
        }
        let mut registration = Block::new(
            "Registration",
            lines,
            vec![
                post("update", "Save changes")
                    .input("alias", "Alias", Some(&site.alias), false)
                    .input("origin", "HTTPS origin", Some(&site.origin), false),
                post("test", "Test destination"),
                post("remove", "Delete"),
            ],
        );
        registration.kind = Some(Block::site_kind(site));
        registration.engines = Some(engines);
        registration.account = site.account.clone();
        let mut forms = vec![post("disconnect", "Disconnect and forget saved sign-in")];
        // The person can always sign in, also over a sign-in that is there.
        let mut login = post("login", connection.state.sign_in_label());
        if auth == "ready" {
            login.note = Some(connection::REUSE.into());
        }
        forms.insert(0, login);
        let mut authentication = Block::new("Authentication", vec![], forms);
        authentication.auth = Some(auth.into());
        authentication.badge = Some(
            json!({"label":connection.state.label(),"tone":if connection.state.status=="connected"{"success"}else{"warning"}}),
        );
        let mut work = Block::new(
            "Work",
            vec![work],
            vec![post(
                "close",
                "End working session for this app across all Work",
            )],
        );
        work.connection = native;
        authentication.connection = Some(connection);
        self.card(
            Some(format!("site-{id}")),
            &site.alias,
            vec![registration, authentication, work],
        )
    }
    fn encoded(&self) -> String {
        serde_json::to_string(self)
            .unwrap()
            .replace('<', "\\u003c")
            .replace('>', "\\u003e")
            .replace('&', "\\u0026")
            .replace('\u{2028}', "\\u2028")
            .replace('\u{2029}', "\\u2029")
    }
    pub fn render(self, code: StatusCode, body: String) -> Response {
        let mut r = html(
            code,
            format!(
                r#"<link rel="icon" type="image/svg+xml" href="{PREFIX}/assets/reach-favicon.svg"><link rel="stylesheet" href="{PREFIX}/reach.css"><link rel="stylesheet" href="{PREFIX}/assets/portal.css"><meta name="reach-drafts" content="{}"><div id="reach-root">{body}</div><script type="application/json" id="reach-model">{}</script><script defer src="{PREFIX}/assets/portal.js"></script>"#,
                self.draft_scope,
                self.encoded()
            ),
            false,
        );
        r.headers_mut().insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_str(
                if matches!(self.page.as_str(), "admin" | "password" | "applications") {
                    &TARGET
                } else {
                    &POLICY
                },
            )
            .unwrap(),
        );
        r
    }
}
impl Model {
    pub fn desktop(&mut self, d: &portal::Desktop, target: bool, works: &[portal::Work]) {
        let Some(w) = works
            .iter()
            .find(|w| w.id == d.work && w.generation == d.generation)
        else {
            return;
        };
        let session = DesktopSession::new(d, w);
        let line = format!("{} · {}", session.sign_in(), session.controller());
        let mut b = Block::new("Work", vec![line], vec![]);
        b.sessions = Some(vec![session]);
        let scope = desktop_scope(d);
        if target && matches!(d.state.as_str(), "none" | "disconnected") {
            b.lines.push("One-use desktop sign-in for this Work replaces any earlier link for this target in this Work.".into());
            b.forms
                .push(Post::control("login", "Start desktop login", &scope))
        } else if !target && d.state != "disconnected" {
            b.forms
                .push(Post::control("desktop", "End desktop", &scope))
        }
        self.card(None, format!("IronRDP · {}", d.alias), vec![b]);
    }
    pub fn desktop_registration(
        &mut self,
        target: &portal::DesktopTarget,
        data: Option<&portal::Summary>,
    ) {
        let mut forms = Vec::new();
        let sessions = data.map(|data| {
            data.works
                .iter()
                .filter_map(|w| {
                    data.desktops
                        .iter()
                        .find(|d| {
                            d.id == target.id && d.work == w.id && d.generation == w.generation
                        })
                        .map(|d| {
                            let mut session = DesktopSession::new(d, w);
                            if matches!(d.state.as_str(), "none" | "disconnected") {
                                session.login_generation = Some(w.generation.to_string());
                                forms.push(Post::control("login", "Sign in", &desktop_scope(d)));
                            }
                            session
                        })
                })
                .collect::<Vec<_>>()
        });
        let lines = match sessions.as_deref() {
            None => vec!["Status unavailable right now".into()],
            Some([]) => vec!["No desktop session".into()],
            Some(rows) => rows.iter().map(DesktopSession::sign_in).collect(),
        };
        let work = match sessions.as_deref() {
            None => vec!["Work state unavailable".into()],
            Some([]) => vec!["No open Work".into()],
            Some(rows) => rows
                .iter()
                .map(|row| format!("{}: {}", row.work_label, row.controller()))
                .collect(),
        };
        let mut authentication = Block::new("Authentication", lines, forms);
        authentication.sessions = sessions;
        authentication.connection = Some(connection::Connection::rdp(target, data));
        let mut registration = Block::new(
            "Registration",
            vec![target.alias.clone(), "Independent of Browser. Sign in to a desktop target from a Work that your AI client opened.".into()],
            vec![],
        );
        registration.kind = Some("Desktop target");
        registration.forms = data
            .map(|data| desktop_choices(target, data))
            .unwrap_or_default()
            .iter()
            .map(|(label, scope)| Post::control("login", label, scope))
            .collect();
        self.card(
            Some(format!("desktop-{}", target.id)),
            format!("IronRDP · {}", target.alias),
            vec![
                registration,
                authentication,
                Block::new("Work", work, vec![]),
            ],
        );
    }
    pub fn overview(
        &mut self,
        registered: usize,
        ready: usize,
        data: &portal::Summary,
        mut readiness: Vec<Block>,
    ) {
        let grants = data.grants.len();
        let works = data.works.len();
        let ready_names = labels(
            readiness
                .iter()
                .filter(|b| matches!(b.auth.as_deref(), Some("ready" | "saved")))
                .map(|b| b.title.as_str()),
        );
        self.stats = Some([
            stat("Applications signed in", ready, ready_names),
            stat(
                "Connected AI clients",
                grants,
                labels(client_list(&data.grants).iter().map(String::as_str)),
            ),
            stat("Open Work sessions", works, String::new()),
        ]);
        let required = readiness
            .iter()
            .filter(|b| {
                matches!(
                    b.auth.as_deref(),
                    Some(
                        "login_required"
                            | "expired"
                            | "rejected_by_site"
                            | "unreadable"
                            | "empty"
                            | "corrupt"
                    )
                )
            })
            .map(|b| b.title.as_str());
        let count = required.clone().count();
        self.attention = (count > 0).then(|| {
            let suffix = if count == 1 { "" } else { "s" };
            json!({
                "title": format!("Sign-in needed for {count} application{suffix}"),
                "text": format!("{}. Start sign-in from Applications.", labels(required)),
                "path": path("applications"),
            })
        });
        let desktops = data.desktop_targets.len();
        let counts = format!("{registered} registered · {ready} ready applications · {grants} active grants · {works} open Work sessions");
        let mut b = Block::new(
            "Your path",
            vec!["Reach sign-in · signed in".into(), counts],
            vec![],
        );
        b.link(
            if registered == 0 {
                "Register an application"
            } else {
                "Applications"
            },
            path("applications"),
        );
        if desktops > 0 {
            let label = if desktops == 1 {
                "desktop target"
            } else {
                "desktop targets"
            };
            b.lines.push(format!("{desktops} {label} (IronRDP)"))
        }
        if grants > 0 || registered > 0 {
            b.link(
                if grants == 0 {
                    "Connect an AI client"
                } else {
                    "AI clients"
                },
                path("clients"),
            )
        }
        if works > 0 {
            b.link("Sessions", path("sessions"))
        } else if grants > 0 {
            b.lines.push(
                "No open Work. Your AI client starts Work; Reach does not open it for you.".into(),
            )
        }
        b.link("Evidence", path("files"));
        self.card(None, "Overview", vec![b]);
        for target in &data.desktop_targets {
            let mut row = Block::new(&target.alias, vec![], vec![]);
            row.kind = Some("Desktop target");
            row.connection = Some(connection::Connection::rdp(target, Some(data)));
            row.link(
                &target.alias,
                format!("{PREFIX}/?app=desktop-{}", target.id),
            );
            readiness.push(row);
        }
        self.readiness = Some(readiness)
    }
}

#[cfg(test)]
#[test]
fn overview_member_details_and_attention() {
    let mut m = Model::member("overview", "alice");
    let mut data = portal::Summary::default();
    m.overview(0, 0, &data, vec![]);
    let empty = serde_json::to_value(&m).unwrap();
    assert!(empty.get("attention").is_none());
    for stat in empty["stats"].as_array().unwrap() {
        assert_eq!(stat["value"], "0");
        assert!(stat.get("detail").is_none());
    }
    data.grants.push(crate::oauth::PortalGrant {
        id: "secret-id".into(),
        client: "private".into(),
        host: "claude.ai".into(),
        ..Default::default()
    });
    data.works.push(portal::Work {
        client_id: String::new(),
        id: "private".into(),
        label: "Report".into(),
        generation: 1,
        client: None,
        created: 0,
        last_used: 0,
        browsers: vec![],
    });
    let registration = |name, state: &str| {
        let mut row = Block::new(name, vec![], vec![]);
        row.auth = Some(state.into());
        row
    };
    let mut ready = Block::new("Analytics", vec!["ready".into()], vec![]);
    ready.auth = Some("ready".into());
    m.overview(
        4,
        1,
        &data,
        vec![
            ready,
            registration("A", "login_required"),
            registration("B", "expired"),
            registration("C", "none"),
        ],
    );
    data.desktop_targets.push(portal::DesktopTarget {
        id: "office".into(),
        alias: "Office".into(),
    });
    data.desktops.push(portal::Desktop {
        viewer: String::new(),
        result: None,
        id: "office".into(),
        alias: "Office".into(),
        work: "private".into(),
        work_label: "Report".into(),
        generation: 1,
        state: "none".into(),
        control: "none".into(),
        login: Some("link_pending"),
    });
    let mut desktop = Model::member("applications", "alice");
    desktop.desktop_registration(&data.desktop_targets[0], Some(&data));
    desktop.desktop(&data.desktops[0], true, &data.works);
    let mut cards = serde_json::to_value(desktop).unwrap();
    assert_eq!(
        cards["cards"][0]["sections"][1]["sessions"][0]
            .as_object_mut()
            .unwrap()
            .remove("login_generation"),
        Some(json!("1"))
    );
    for block in [
        &cards["cards"][0]["sections"][1],
        &cards["cards"][1]["sections"][0],
    ] {
        assert_eq!(
            block["sessions"],
            json!([{"created_ms":0,"work_label":"Report","work_id":"private","state":"none","control":"none","login":"link_pending"}])
        );
        assert!(!block["lines"].to_string().contains("private"));
    }
    data.desktops[0].generation += 1;
    let mut stale = Model::member("applications", "alice");
    stale.desktop_registration(&data.desktop_targets[0], Some(&data));
    stale.desktop_registration(&data.desktop_targets[0], None);
    let stale = serde_json::to_value(stale).unwrap();
    let empty = &stale["cards"][0]["sections"][1];
    assert_eq!(empty["sessions"], json!([]));
    assert_eq!(empty["lines"], json!(["No desktop session"]));
    let missing = &stale["cards"][1]["sections"][1];
    assert!(missing.get("sessions").is_none());
    assert_eq!(missing["lines"], json!(["Status unavailable right now"]));
    data.desktops[0].generation -= 1;
    let mut overview = Model::member("overview", "alice");
    overview.overview(0, 0, &data, vec![]);
    let rows = serde_json::to_value(overview).unwrap();
    assert_eq!(rows["readiness"].as_array().unwrap().len(), 1);
    assert_eq!(rows["readiness"][0]["lines"], json!([]));
    assert_eq!(rows["readiness"][0]["title"], "Office");
    let rich = serde_json::to_value(&m).unwrap();
    assert_eq!(rich["stats"][0]["detail"], "Analytics");
    assert_eq!(rich["stats"][1]["detail"], "Claude");
    assert!(rich["stats"][2].get("detail").is_none());
    assert_eq!(
        rich["attention"]["title"],
        "Sign-in needed for 2 applications"
    );
    assert_eq!(
        rich["attention"]["text"],
        "A · B. Start sign-in from Applications."
    );
    assert_eq!(rich["attention"]["path"], path("applications"));
    for excluded in ["Other member", "secret-id", "private"] {
        assert!(!m.encoded().contains(excluded));
    }
}

#[cfg(test)]
#[test]
fn hostile_display_values_round_trip() {
    let alias = format!(
        "</script><img onerror> & \" ' 한글 \u{2028}\u{2029}{}",
        "界".repeat(32000)
    );
    let mut m = Model::member("applications", &alias);
    m.card(None, &alias, vec![]);
    let encoded = m.encoded();
    assert!(!encoded.contains(['<', '>', '&', '\u{2028}', '\u{2029}']));
    let parsed: Value = serde_json::from_str(&encoded).unwrap();
    assert_eq!(parsed["cards"][0]["title"], alias);
    assert_eq!(parsed["principal"]["displayName"], alias);
}

/// The rules of `portal-ui/src/model.ts`, except for patterns.
#[cfg(test)]
fn conforms(schema: &Value, rule: &Value, value: &Value) -> bool {
    if let Some(name) = rule["$ref"].as_str() {
        let name = name.strip_prefix("#/definitions/").unwrap();
        return conforms(schema, &schema["definitions"][name], value);
    }
    if let Some(rules) = rule["oneOf"].as_array() {
        return rules.iter().filter(|r| conforms(schema, r, value)).count() == 1;
    }
    if let Some(wanted) = rule.get("const") {
        return value == wanted;
    }
    let within = |count: usize, least: &str, most: &str| {
        let bound = |name| rule[name].as_u64().map(|n| n as usize);
        bound(least).is_none_or(|n| count >= n) && bound(most).is_none_or(|n| count <= n)
    };
    match rule["type"].as_str() {
        Some("array") => value.as_array().is_some_and(|rows| {
            within(rows.len(), "minItems", "maxItems")
                && rows.iter().all(|row| conforms(schema, &rule["items"], row))
        }),
        Some("object") => value.as_object().is_some_and(|fields| {
            rule["required"]
                .as_array()
                .into_iter()
                .flatten()
                .all(|name| fields.contains_key(name.as_str().unwrap()))
                && fields.iter().all(|(name, field)| {
                    rule["properties"]
                        .get(name)
                        .is_some_and(|rule| conforms(schema, rule, field))
                })
        }),
        Some("integer") => value.is_u64(),
        Some("boolean") => value.is_boolean(),
        Some("string") => value.as_str().is_some_and(|text| {
            within(text.chars().count(), "minLength", "maxLength")
                && rule["enum"]
                    .as_array()
                    .is_none_or(|all| all.contains(value))
        }),
        other => panic!("unknown rule {other:?}"),
    }
}

#[cfg(test)]
pub(super) async fn check_assets(app: &Router) {
    use sha2::{Digest, Sha256};
    use tower::ServiceExt;
    for (name, mime) in [
        ("portal.js", "text/javascript; charset=utf-8"),
        ("portal.css", "text/css; charset=utf-8"),
        ("reach-favicon.svg", "image/svg+xml"),
    ] {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("{PREFIX}/assets/{name}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()[header::CONTENT_TYPE], mime);
        assert_eq!(r.headers()[header::CACHE_CONTROL], "no-cache");
        assert_eq!(r.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        let file = &MANIFEST["files"][name];
        assert_eq!(r.headers()[header::ETAG], file["sha256"].to_string());
        let bytes = to_bytes(r.into_body(), usize::MAX).await.unwrap();
        assert_eq!(file["bytes"], bytes.len());
        assert_eq!(file["sha256"], format!("{:x}", Sha256::digest(&bytes)));
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../portal-ui/dist")
            .join(name);
        assert!(std::fs::read(path).unwrap() == bytes.as_ref());
        let source = std::str::from_utf8(&bytes).unwrap();
        assert!(!source.contains("eval(") && !source.contains("new Function"));
    }
}
#[cfg(test)]
pub(super) async fn check_page(response: Response, page: &str, who: &str) -> Value {
    let policy =
        serde_json::from_str::<Value>(include_str!("../../../../../portal-ui/csp.json")).unwrap();
    let mut expected = policy["portal"].as_str().unwrap().to_owned();
    if matches!(page, "admin" | "password" | "applications") {
        expected = expected.replace("connect-src 'none'", "connect-src 'self'")
    }
    assert_eq!(
        response.headers()[header::CONTENT_SECURITY_POLICY],
        expected
    );
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let html = std::str::from_utf8(&bytes).unwrap();
    for tag in [
        r#"id="reach-root""#,
        r#"id="reach-model""#,
        r#"<link rel="icon" type="image/svg+xml" href="/native-login/member/assets/reach-favicon.svg">"#,
        r#"href="/native-login/member/assets/portal.css""#,
        r#"<script defer src="/native-login/member/assets/portal.js"></script>"#,
    ] {
        assert_eq!(html.matches(tag).count(), 1)
    }
    assert!(!html.contains("<style") && !html.contains(" style="));
    for script in html.split("<script").skip(1) {
        assert!(
            script.starts_with(" defer src=\"/native-login/member/")
                || script.starts_with(" type=\"application/json\" id=\"reach-model\">")
        )
    }
    let (fallback, encoded) = html
        .split_once(r#"<div id="reach-root">"#)
        .unwrap()
        .1
        .split_once(r#"</div><script type="application/json" id="reach-model">"#)
        .unwrap();
    assert_eq!(
        fallback.contains(r#"src="/native-login/member/pending.js""#),
        page == "applications"
    );
    let encoded = encoded.split_once("</script>").unwrap().0;
    assert!(!encoded.contains(['<', '>', '&']));
    let m: Value = serde_json::from_str(encoded).unwrap();
    // The page draws nothing of a model it does not know: it keeps the plain fallback instead.
    let schema: Value =
        serde_json::from_str(include_str!("../../../../../portal-ui/model.schema.json")).unwrap();
    assert!(conforms(&schema, &schema, &m), "{m}");
    assert_eq!(m["page"], page);
    assert_eq!(m["version"], 1);
    if page == "overview" {
        if who == "alice" {
            assert!(
                fallback.contains("Human control")
                    && fallback.contains("desktop sign-in link_pending")
            );
        }
        let rows = m["readiness"].as_array().unwrap();
        assert_eq!(
            rows.iter()
                .filter(|row| ["ready", "saved", "open"]
                    .iter()
                    .any(|state| row["auth"] == *state))
                .count()
                .to_string(),
            m["stats"][0]["value"]
        );
        assert!(rows.iter().all(|r| r["kind"].is_string()
            && r.get("work").is_none()
            && r.get("sessions").is_none()
            && (r["kind"] != "Desktop target"
                || (r["lines"] == json!([]) && r.get("sessions").is_none()))));
        let stats = &m["stats"];
        assert_eq!(stats.as_array().unwrap().len(), 3);
        let [ready, grants, works] = [0, 1, 2].map(|i: usize| stats[i]["value"].as_str().unwrap());
        assert!(fallback.contains(&format!(
            "<p>{ready} ready applications · {grants} active grants · {works} open Work sessions</p>"
        )));
    }
    if let Some(member) = m["principal"]["displayName"].as_str() {
        assert_eq!(member, who);
        let nav = m["nav"].as_array().unwrap();
        assert_eq!(nav.len(), NAV.len());
        assert_eq!(nav.iter().filter(|n| n["current"] == true).count(), 1);
        for n in nav {
            assert!(fallback.contains(n["path"].as_str().unwrap()))
        }
        assert_eq!(m["logout"]["action"], format!("{PREFIX}/logout"));
    } else {
        assert!(m["nav"].as_array().unwrap().is_empty())
    }
    if let Some(raw) = m["html"].as_str() {
        assert_eq!(fallback, raw)
    }
    fn forms(x: &Value, html: &str) {
        match x {
            Value::Object(o) if o.contains_key("method") => {
                assert_eq!(x["method"], "post");
                assert!(html.contains(&format!("action=\"{}\"", x["action"].as_str().unwrap())));
                assert!(html.contains(x["submit"]["label"].as_str().unwrap()));
                for f in x["fields"].as_array().unwrap() {
                    assert!(html.contains(&format!(
                        "name=\"{}\" value=\"{}\"",
                        f["name"].as_str().unwrap(),
                        escape(f["value"].as_str().unwrap())
                    )));
                }
                if let Some(inputs) = x["inputs"].as_array() {
                    for i in inputs {
                        assert!(html.contains(&format!("name=\"{}\"", i["name"].as_str().unwrap())));
                        if let Some(value) = i["value"].as_str() {
                            assert!(html.contains(&format!("value=\"{}\"", escape(value))))
                        }
                    }
                }
                if let Some(note) = x["note"].as_str() {
                    assert!(html.contains(&escape(note)), "{note}");
                }
                if x["confirm"].is_object() {
                    assert!(html.contains(r#"required type="checkbox" name="confirm" value="yes""#))
                }
            }
            Value::Object(o) => {
                for child in o.values() {
                    forms(child, html)
                }
            }
            Value::Array(a) => {
                for child in a {
                    forms(child, html)
                }
            }
            _ => {}
        }
    }
    // Only Applications has a fallback sign-out form. ProductShell shares that
    // exact POST across all member routes.
    if m["principal"].is_object() {
        assert_eq!(
            m["logout"],
            json!({
                "method":"post", "action":format!("{PREFIX}/logout"), "fields":[],
                "note":connection::LOGOUT,"submit":{"label":"Sign out","variant":"primary"}
            })
        );
        if page == "applications" {
            forms(&m["logout"], fallback);
            forms(&m["logoutEverywhere"], fallback);
        }
    }
    // Check every projected status and impact, including Work-scoped rows, against fallback HTML.
    if page == "applications" {
        for block in m["cards"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|c| c["sections"].as_array().unwrap())
        {
            if let Some(c) = block.get("connection") {
                for state in std::iter::once(c).chain(c["works"].as_array().unwrap()) {
                    // A connection carries its state's words itself, a Work's row beside its own name.
                    let label = state["state_label"]
                        .as_str()
                        .or(state["label"].as_str())
                        .unwrap();
                    assert!(fallback.contains(label), "{label}");
                    for key in ["reason", "next_action", "progress"] {
                        if let Some(text) = state[key].as_str() {
                            assert!(fallback.contains(&escape(text)), "{text}");
                        }
                    }
                }
                for text in c["impacts"].as_object().unwrap().values() {
                    assert!(fallback.contains(&escape(text.as_str().unwrap())));
                }
            }
        }
    }
    // Verify desktop generation binding independently, including replacement forms.
    let mut cards = m["cards"].clone();
    if page == "applications" {
        for card in cards.as_array_mut().unwrap() {
            if card["sections"][0]["kind"] != "Desktop target" {
                continue;
            }
            let id = card["id"]
                .as_str()
                .unwrap()
                .strip_prefix("desktop-")
                .unwrap()
                .to_owned();
            let auth = &mut card["sections"][1];
            let mut expected = Vec::new();
            for row in auth["sessions"].as_array().into_iter().flatten() {
                if matches!(row["state"].as_str(), Some("none" | "disconnected")) {
                    let scope = portal::Scope {
                        id: id.clone(),
                        site: String::new(),
                        desktop: true,
                        work: row["work_id"].as_str().unwrap().to_owned(),
                        generation: row["login_generation"].as_str().unwrap().parse().unwrap(),
                    };
                    expected.push(Post::control("login", "Sign in", &scope));
                }
            }
            if !expected.is_empty() {
                assert_eq!(
                    auth.as_object_mut().unwrap().remove("forms"),
                    Some(json!(expected))
                );
            }
        }
    }
    forms(&m["login"], fallback);
    forms(&cards, fallback);
    forms(&m["readiness"], fallback);
    if let Some(dir) = std::env::var_os("REACH_PORTAL_MODEL_DUMP") {
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            std::path::Path::new(&dir).join(format!("{page}-{who}.json")),
            encoded,
        )
        .unwrap();
    }
    m
}

#[test]
fn desktop_registration_binds_logins_to_current_member_works() {
    let mut data = portal::Summary::default();
    let target = portal::DesktopTarget {
        id: "office".into(),
        alias: "Office".into(),
    };
    for (i, state) in [
        "none",
        "disconnected",
        "connecting",
        "connected",
        "none",
        "none",
        "none",
    ]
    .iter()
    .enumerate()
    {
        let generation = i as u64 + 1;
        let work = format!("work-{i}");
        // A desktop outside the member's Work list must never join.
        if i != 4 {
            data.works.push(portal::Work {
                client_id: String::new(),
                id: work.clone(),
                label: "Report".into(),
                generation,
                client: None,
                created: 0,
                last_used: 0,
                browsers: vec![],
            });
        }
        data.desktops.push(portal::Desktop {
            viewer: String::new(),
            result: None,
            id: if i == 5 { "other" } else { "office" }.into(),
            alias: "Office".into(),
            work,
            work_label: "Report".into(),
            generation: generation + u64::from(i == 6),
            state: (*state).into(),
            control: "none".into(),
            login: None,
        });
    }
    // Same label and target, both waiting. Desktop order must not select the Work.
    data.desktops.swap(0, 1);
    let mut model = Model::member("applications", "alice");
    model.desktop_registration(&target, Some(&data));
    let value = serde_json::to_value(model).unwrap();
    let auth = &value["cards"][0]["sections"][1];
    assert_eq!(auth["sessions"].as_array().unwrap().len(), 4);
    assert_eq!(auth["forms"].as_array().unwrap().len(), 2);
    for i in 0..4 {
        let session = &auth["sessions"][i];
        assert_eq!(session["work_label"], "Report");
        assert_eq!(session["work_id"], format!("work-{i}"));
        if i >= 2 {
            assert!(session.get("login_generation").is_none());
            continue;
        }
        let generation = (i + 1).to_string();
        assert_eq!(session["login_generation"], generation);
        let form = &auth["forms"][i];
        assert_eq!(form["submit"]["label"], "Sign in");
        assert!(!form.to_string().contains(&format!("work-{}", 1 - i)));
        assert_eq!(form["action"], format!("{PREFIX}/portal"));
        assert_eq!(form["method"], "post");
        assert_eq!(
            form["fields"],
            json!([
                {"name":"id","value":"office"}, {"name":"generation","value":generation},
                {"name":"work","value":format!("work-{i}")}, {"name":"site","value":""},
                {"name":"action","value":"login"}, {"name":"surface","value":"desktop"}
            ])
        );
    }
}

/// Each administrator's navigation and every Administration page fit the schema: a page that does not is not drawn.
#[test]
fn administration_pages_fit_the_schema() {
    let schema: Value =
        serde_json::from_str(include_str!("../../../../../portal-ui/model.schema.json")).unwrap();
    for task in [
        "hub",
        "https",
        "groups",
        "users",
        "password",
        "mfa",
        "sessions",
        "timezone",
        "network",
        "retention",
        "backup",
        "audit",
        "health",
    ] {
        let mut m = Model::member("admin", "root");
        m.team_menu(false);
        m.administer("Administration", json!({"task": task, "authority": "server", "role": "Platform Administrator",
            "team": "lab", "timezone": "UTC", "offers": ["network", "retention", "backup", "health", "support", "alerts"]}));
        let m: Value = serde_json::from_str(&m.encoded()).unwrap();
        assert!(conforms(&schema, &schema, &m), "{m}");
    }
    for m in [
        Model::choose_password("root"),
        Model::second_factor("root").notice("critical", "Not signed in", "Wrong code."),
    ] {
        let m: Value = serde_json::from_str(&m.encoded()).unwrap();
        assert!(conforms(&schema, &schema, &m), "{m}");
    }
}

impl Model {
    pub(super) fn team_menu(&mut self, current: bool) {
        if current {
            self.title = "Groups".into();
            for n in &mut self.nav {
                n["current"] = json!(false)
            }
        }
        self.nav.push(json!({"id":"team","label":"Groups","group":"SYSTEM","icon":"users","path":format!("{PREFIX}/portal/administration/groups"),"current":current}));
    }
}
impl Post {
    pub(super) fn team_html(&self) -> String {
        let mut s = format!(r#"<form method="post" action="{}">"#, escape(&self.action));
        for f in &self.fields {
            s.push_str(&format!(
                r#"<input type="hidden" name="{}" value="{}">"#,
                escape(f["name"].as_str().unwrap()),
                escape(f["value"].as_str().unwrap())
            ))
        }
        if !self.inputs.is_empty() {
            s.push_str(r#"<label>Member ID <input required name="member"></label>"#)
        }
        if let Some(note) = &self.note {
            s.push_str(&format!("<p>{}</p>", escape(note)))
        }
        if let Some(label) = self.confirm.as_ref().and_then(|c| c["label"].as_str()) {
            s.push_str(&format!(
                r#"<label><input required type="checkbox" name="confirm" value="yes">{}</label>"#,
                escape(label)
            ))
        }
        format!(
            "{s}<button>{}</button></form>",
            escape(self.submit["label"].as_str().unwrap())
        )
    }
}
