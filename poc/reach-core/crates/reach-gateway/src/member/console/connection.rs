//! Display projections only. All operations still use the existing scoped POSTs.
use super::{escape, portal::*, Console, PREFIX};
use serde::Serialize;
use std::collections::BTreeMap;

pub(super) const LOGOUT: &str = "Sign out ends the Reach sign-in of this browser only. Open Work, saved target sign-ins, kept files and AI connections stay.";
pub(super) const REVOKE: &str = "Revoking ends this connection, the calls it is making and the Work it opened. Other connections and saved sign-ins stay.";
pub(super) const DESKTOP: &str = "Ends one desktop and its login and viewer links in this Work. Work, browsers, registrations, grants and other desktops stay.";
pub(super) const REUSE: &str =
    "Reach may reuse the open browser without asking for new credentials.";
pub(super) const REPLACE: &str = "Sign in replaces any earlier link for this target in this Work.";
pub(super) const GRANT: &str = "Reach cannot see whether the client is connected right now.";
pub(super) fn end(data: &Summary, w: &Work) -> String {
    let count = data
        .desktops
        .iter()
        .filter(|d| {
            d.work == w.id
                && d.generation == w.generation
                && !matches!(d.state.as_str(), "none" | "disconnected")
        })
        .count();
    let browsers = w.browsers.len();
    format!("End Work closes browsers for every app in this Work ({browsers} open). Desktop sessions in it ({count}) end later. Other Works, registrations and grants stay.")
}
#[derive(Serialize, Clone)]
pub(super) struct State {
    pub status: &'static str,
    /// What the person reads for it. A sign-in, a remote desktop and a set of functions are not in the same states.
    #[serde(skip)]
    pub label: &'static str,
    pub reason: String,
    pub next_action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress: Option<&'static str>,
    pub target_auth: Auth,
    #[serde(skip)]
    viewer: Option<String>,
    #[serde(skip)]
    browser_phase: Option<&'static str>,
}
#[derive(Serialize, Clone)]
pub(super) struct Auth {
    evidence: String,
    control_owner: String,
    save_phase: &'static str,
    scope: String,
}
#[derive(Serialize)]
pub(super) struct Row {
    pub id: String,
    pub label: String,
    /// What the person calls the AI client whose Work it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<ClientLabel>,
    /// When it last asked for anything. A Work that waits for its AI client is idle, not broken.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_ms: Option<u64>,
    pub state_label: &'static str,
    #[serde(serialize_with = "serialize_generation")]
    pub generation: u64,
    #[serde(flatten)]
    pub state: State,
}
fn serialize_generation<S: serde::Serializer>(
    generation: &u64,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_str(generation)
}
#[derive(Serialize)]
struct Registration {
    id: String,
    alias: String,
    reference: String,
}
#[derive(Serialize)]
pub(super) struct Connection {
    kind: &'static str,
    label: &'static str,
    registration: Registration,
    ai_access: String,
    #[serde(flatten)]
    pub state: State,
    pub works: Vec<Row>,
    pub impacts: BTreeMap<&'static str, String>,
}
const REQUIRED: &str = "action_required";
const CONNECTED: &str = "connected";
/// Usable as it is, with nothing for the person to do.
const READY: &str = "ready";
const UNAVAILABLE: &str = "unavailable";
const CHECK: &str = "Check status";
const AGAIN: &str = "Sign in again";
const START: &str = "Sign in";
const VIEW: &str = "Open trusted viewer";
/// A look at what the AI does. It takes nothing from it.
const WATCH: &str = "Watch AI";
fn state(status: &'static str, reason: &str, next_action: &'static str) -> State {
    State {
        status,
        label: match status {
            CONNECTED => "Connected",
            READY => "Ready",
            REQUIRED => "Action required",
            "expired" => "Session expired",
            _ => "Unavailable",
        },
        reason: reason.into(),
        next_action,
        progress: None,
        viewer: None,
        browser_phase: None,
        target_auth: Auth {
            evidence: reason.into(),
            control_owner: "No one".into(),
            save_phase: "Not applicable",
            scope: "Registration".into(),
        },
    }
}
impl State {
    fn progress(mut self, p: &'static str) -> Self {
        self.progress = Some(p);
        self
    }
    fn called(mut self, label: &'static str) -> Self {
        self.label = label;
        self
    }
    pub fn label(&self) -> &'static str {
        self.label
    }
    pub fn login(&self) -> bool {
        matches!(self.next_action, START | AGAIN)
    }
    pub fn sign_in_label(&self) -> &'static str {
        if self.login() {
            self.next_action
        } else {
            AGAIN
        }
    }
    fn html(&self, key: &str, work: Option<&str>) -> String {
        let a = &self.target_auth;
        let viewer = |url: &str, label: &str| {
            format!(
                r#"<a data-viewer="{}" href="{}" target="_blank" rel="noopener">{label}</a>"#,
                escape(&work.map_or_else(|| key.to_owned(), |id| format!("{key}:{id}"))),
                escape(url),
            )
        };
        let watch = self
            .viewer
            .as_deref()
            .filter(|_| self.next_action != VIEW)
            .map_or_else(String::new, |url| format!("<p>{}</p>", viewer(url, WATCH)));
        let action = if let Some(url) = self.viewer.as_deref().filter(|_| watch.is_empty()) {
            viewer(url, VIEW)
        } else if matches!(self.next_action, CHECK | "Refresh") {
            format!(
                r#"<a href="{PREFIX}/?app={}">{}</a>"#,
                escape(key),
                self.next_action
            )
        } else {
            escape(self.next_action)
        };
        format!(
            "<p>{} · {} · {} · {action}</p>{watch}<p>{} · Control {} · Save {} · {}</p>",
            self.label(),
            escape(&self.reason),
            self.progress.unwrap_or(""),
            escape(&a.evidence),
            escape(&a.control_owner),
            a.save_phase,
            escape(&a.scope)
        )
    }
}
fn browser(phase: &'static str, viewer: Option<String>) -> State {
    let mut s = match phase {
        "ready" | "saved_live" => state(CONNECTED, "Browser control returned", CHECK),
        "saving" => state(CONNECTED, "Browser control returned", CHECK).progress("Saving sign-in"),
        "incomplete" => state(
            REQUIRED,
            "Connected now but the sign-in was not saved",
            AGAIN,
        ),
        "restored" => state(
            CONNECTED,
            "Opened with your saved sign-in. The site has not confirmed it yet",
            CHECK,
        ),
        "saved" => state(
            CONNECTED,
            "Used the next time your AI client opens it. Nothing is open now",
            CHECK,
        ),
        "login_required" => state(
            REQUIRED,
            "Finish signing in",
            if viewer.is_some() { VIEW } else { START },
        ),
        "human" => state(
            REQUIRED,
            "Return control in the viewer",
            if viewer.is_some() {
                VIEW
            } else {
                "Return control in the viewer"
            },
        ),
        "expired" | "too_old" | "native_expired" | "upstream_expired" => {
            state("expired", &format!("Sign-in expired ({phase})"), AGAIN)
        }
        "rejected_by_site" => state(
            REQUIRED,
            "The application did not accept the saved sign-in",
            AGAIN,
        ),
        "unreadable" | "empty" | "corrupt" => {
            state(REQUIRED, "The saved sign-in cannot be used any more", AGAIN)
        }
        // Nothing is known to be missing: the site says so itself when it wants a sign-in.
        "open" => state(
            READY,
            "Public pages open without a sign-in. Sign in if you need your account",
            START,
        ),
        "none" => state(REQUIRED, "Not signed in yet", START),
        _ => state(
            UNAVAILABLE,
            "Reach could not read the state. This says nothing about the application",
            "Refresh",
        ),
    };
    s.label = match phase {
        "ready" | "saved_live" | "saving" => "Signed in",
        "restored" => "Sign-in saved - not checked yet",
        "saved" => "Sign-in saved",
        "human" => "You have control",
        "open" => "Not signed in",
        "incomplete" | "login_required" | "none" | "rejected_by_site" | "unreadable" | "empty"
        | "corrupt" => "Sign-in required",
        _ => s.label,
    };
    s.browser_phase = Some(phase);
    if matches!(
        phase,
        "ready" | "saved_live" | "saving" | "incomplete" | "restored"
    ) {
        s.target_auth.control_owner = "AI".into();
    }
    if matches!(phase, "login_required" | "human") {
        s.target_auth.control_owner = "Human".into();
    }
    // Whoever has control, the person may look: the way in is there for as long as the browser is.
    s.viewer = viewer;
    if matches!(phase, "ready" | "saved_live" | "saving" | "incomplete") {
        s.target_auth.evidence =
            "You returned control; Reach has not verified the account on the site".into();
    }
    if phase == "saved" {
        s.target_auth.evidence = "Saved sign-in, not yet used".into();
    }
    s.target_auth.save_phase = match phase {
        "saved_live" | "saved" => "Saved",
        "saving" => "SavePending",
        "incomplete" => "SaveIncomplete",
        "restored" => "Restored",
        "open" | "none" => "Not applicable",
        _ => "Unknown",
    };
    s
}
/// Browser and Native API use one sign-in to the DP. What can differ is told apart: a sign-in that is missing or was refused,
/// a DP version or a registration Native API does not serve, a function that is off, and one that nobody has used yet.
/// What Native API may do on the DP besides reading, and what that does not say.
fn writes(mut counts: impl Iterator<Item = Option<usize>>) -> String {
    let first = counts.next();
    let here = match first {
        Some(n) if counts.any(|other| n.is_none() || other != n) =>
            "Whether Native API can make a change varies by Work. Check in the Work where you want the change.".to_owned(),
        None | Some(None) => "Native API write access is unknown.".to_owned(),
        Some(Some(0)) => "No Native API changes are configured for this tenant and DP build.".to_owned(),
        Some(Some(n)) => format!("{n} {} configured for this tenant and DP build. Whether a change can be made is unknown until Reach checks the target, approval and write history.", if n == 1 { "kind of Native API change is" } else { "kinds of Native API change are" }),
    };
    format!("{here} In the browser your AI client may do on the DP's pages what your DP account may do and you ask for.")
}

fn native(value: &str) -> State {
    const BROWSER: &str = "Sign in under Browser. One sign-in serves both";
    match value {
        "tenant verified" => state(
            CONNECTED,
            "The DP answered for the tenant of this Work",
            CHECK,
        )
        .called("Verified"),
        "candidate" => state(
            READY,
            "Signed in. The DP and the tenant are checked with the first question your AI client asks",
            CHECK,
        ),
        "idle" => state(
            READY,
            "Uses the sign-in of the browser. The DP and the tenant are checked with the first question your AI client asks",
            CHECK,
        ),
        "sign_in" => state(REQUIRED, "Waits for the sign-in to the DP", BROWSER)
            .called("Sign-in required"),
        "refused" => state(
            "expired",
            "The DP did not accept this sign-in for the last question",
            BROWSER,
        )
        .called("Sign-in refused"),
        "unverified_build" => state(
            UNAVAILABLE,
            "This DP version is not verified for Native API yet. The browser works as usual",
            "Contact your Reach administrator",
        )
        .called("Version not verified"),
        "unsupported" => state(
            UNAVAILABLE,
            "No DP account is registered for this application. The browser works as usual",
            "Add the DP account under Registration",
        )
        .called("Not set up"),
        "off" => state(
            UNAVAILABLE,
            "Native API is off on this Reach",
            "Contact your Reach administrator",
        )
        .called("Off"),
        _ => state(
            UNAVAILABLE,
            "The state cannot be read right now. This says nothing about the sign-in",
            "Refresh",
        )
        .called("Try again"),
    }
}
/// The state of an application over several Works. Where they differ, what is wrong comes first and is counted: a Work that is
/// refused used to disappear behind another one that is verified.
fn over_works(states: &[&State]) -> Option<State> {
    let gravity = |s: &State| match s.status {
        REQUIRED => 0,
        "expired" => 1,
        UNAVAILABLE => 2,
        READY => 3,
        _ => 4,
    };
    let worst = *states.iter().min_by_key(|s| gravity(s))?;
    let mut out = worst.clone();
    let alike =
        |s: &&&State| (s.status, s.label, &s.reason) == (worst.status, worst.label, &worst.reason);
    let same = states.iter().filter(alike).count();
    if same < states.len() {
        let mut others = std::collections::BTreeMap::<&str, usize>::new();
        for s in states.iter().filter(|s| !alike(s)) {
            *others.entry(s.label).or_default() += 1;
        }
        let others = others
            .iter()
            .map(|(label, count)| format!("{count} {label}"))
            .collect::<Vec<_>>()
            .join(", ");
        out.reason = format!(
            "In {same} of {} Works: {}. The others: {others}. Each Work below has its own state",
            states.len(),
            worst.reason
        );
    }
    Some(out)
}
fn desktop(d: &Desktop) -> State {
    let mut s = match d.state.as_str() {
        "active" | "connected" => state(CONNECTED, "Desktop connected", CHECK),
        "connecting" | "authenticating" => state(REQUIRED, "Windows connection in progress", CHECK)
            .called("Connecting")
            .progress(if d.state == "connecting" {
                "Connecting"
            } else {
                "Authenticating"
            }),
        "none" | "disconnected" | "auth_required" => {
            let mut result = match d.result {
                Some("AUTH_FAILED") => {
                    state(REQUIRED, "Check username, domain and password", "Sign in").called("Sign-in required")
                }
                Some(
                    "ACCOUNT_LOCKED" | "ACCOUNT_DISABLED" | "PASSWORD_EXPIRED"
                    | "ACCOUNT_RESTRICTED",
                ) => state(
                    REQUIRED,
                    "A Windows administrator must fix the account",
                    "Contact your Windows administrator",
                ),
                Some("CERTIFICATE_MISMATCH" | "PROTOCOL_REJECTED") => state(
                    REQUIRED,
                    "Desktop certificate pin or protocol rejected",
                    "Ask your administrator to check the pin and protocol",
                ),
                Some(code) if code.starts_with("CONNECT_") => state(
                    REQUIRED,
                    // It may have been off, or its network not allowed yet, so the way in stays open.
                    "The last try did not reach the desktop. If it happens again, test the desktop below or ask your administrator",
                    "Sign in",
                ),
                _ => state(REQUIRED, "Windows sign-in required", "Sign in").called("Sign-in required"),
            };
            if let Some(p @ ("link_pending" | "form_open")) = d.login {
                result.next_action = "Finish the sign-in page you opened";
                result.progress = Some(if p == "link_pending" {
                    "Link issued"
                } else {
                    "Form open"
                });
            } else if d.state == "auth_required" && result.next_action == "Sign in" {
                result.next_action = "Sign in on the credential page";
            }
            result
        }
        _ => state(UNAVAILABLE, "Desktop status unavailable", "Refresh"),
    };
    s.target_auth.control_owner = d.control.clone();
    s
}
fn row(data: &Summary, w: &Work, mut state: State) -> Row {
    let label = if data
        .works
        .iter()
        .filter(|other| other.label == w.label)
        .count()
        > 1
    {
        let suffix = &w.id[w.id.char_indices().rev().nth(5).map_or(0, |(i, _)| i)..];
        format!("{} · {suffix}", w.label)
    } else {
        w.label.clone()
    };
    state.target_auth.scope = label.clone();
    Row {
        id: w.id.clone(),
        label,
        client: w.client.clone(),
        last_used_ms: Some(w.last_used),
        state_label: state.label,
        generation: w.generation,
        state,
    }
}
impl Connection {
    fn new(
        kind: &'static str,
        id: &str,
        alias: &str,
        reference: &str,
        data: Option<&Summary>,
        state: State,
        works: Vec<Row>,
    ) -> Self {
        Self {
            kind,
            label: state.label,
            registration: Registration {
                id: id.into(),
                alias: alias.into(),
                reference: reference.into(),
            },
            ai_access: data.map_or_else(
                || "Grant count unavailable".into(),
                |d| format!("{} active grants across your account", d.grants.len()),
            ),
            state,
            works,
            impacts: BTreeMap::new(),
        }
    }
    pub fn rdp(t: &DesktopTarget, data: Option<&Summary>) -> Self {
        let mut works = vec![];
        if let Some(data) = data {
            for w in &data.works {
                if let Some(d) = data
                    .desktops
                    .iter()
                    .find(|d| d.id == t.id && d.work == w.id && d.generation == w.generation)
                {
                    let mut s = desktop(d);
                    s.viewer = Some(&d.viewer)
                        .filter(|path| path.starts_with(crate::desktop_viewer::PREFIX))
                        .cloned();
                    works.push(row(data, w, s));
                }
            }
        }
        let mut s = works
            .iter()
            .min_by_key(|r| r.state.status == CONNECTED)
            .map_or_else(
                || {
                    match data {
                        // What is not open is known to be so, whatever other Works there are.
                        Some(d) if !d.grants.is_empty() => {
                            state(REQUIRED, "Windows is not signed in", "Sign in")
                                .called("Not connected")
                        }
                        Some(_) => state(
                            REQUIRED,
                            "Connect an AI client first. Its Work holds the desktop",
                            "Connect an AI client",
                        )
                        .called("Not connected"),
                        None => state(UNAVAILABLE, "Work state unavailable", "Refresh"),
                    }
                },
                |r| r.state.clone(),
            );
        if s.next_action == "Sign in" && works.len() > 1 {
            s.next_action = "Choose a Work to sign in";
        }
        let mut c = Self::new("rdp", &t.id, &t.alias, &t.id, data, s, works);
        c.impacts.insert("login", REPLACE.into());
        c.impacts.insert("desktop", DESKTOP.into());
        c
    }
    pub fn html(&self) -> String {
        let key = if self.kind == "rdp" {
            format!("desktop-{}", self.registration.id)
        } else {
            self.registration.id.clone()
        };
        let mut out = format!(
            "<h4>{}</h4>{}<p>{} · <a href=\"{PREFIX}/portal/clients\">AI clients</a></p>",
            match self.kind {
                "rdp" => "Desktop",
                "native_api" => "Native API",
                _ => "Browser",
            },
            self.state.html(&key, None),
            escape(&self.ai_access)
        );
        for r in &self.works {
            out.push_str(&format!(
                "<p>{}</p>{}",
                escape(&r.label),
                r.state.html(&key, Some(&r.id))
            ));
            if self.kind == "rdp" && r.state.next_action == "Sign in" {
                out.push_str(REPLACE);
                out.push_str(&controls_on(
                    "login",
                    "Sign in",
                    &self.registration.id,
                    r.generation,
                    &r.id,
                    "",
                    true,
                ));
            }
        }
        if self.state.browser_phase == Some("incomplete") {
            out.push_str(REUSE);
        }
        for impact in self.impacts.values() {
            out.push_str(&format!("<p>{}</p>", escape(impact)));
        }
        out
    }
}
impl Console {
    pub(super) fn connections(
        &self,
        site: &crate::sites::Site,
        raw: &'static str,
        data: Option<&Summary>,
    ) -> (Connection, Option<Connection>) {
        let id = site.site_id.to_string();
        let mut rows = vec![];
        let mut natives = vec![];
        let mut live = vec![];
        let project = |b: &Browser| {
            let mut state = browser(
                if b.phase == "saved" {
                    "saved_live"
                } else {
                    b.phase
                },
                self.login_url(&b.viewer),
            );
            // Who has the browser is what the Core says, and not what the sign-in waits for: a site can ask for one while the AI
            // client still has the page.
            for owner in ["AI", "Human"] {
                if b.control.starts_with(owner) {
                    state.target_auth.control_owner = owner.into();
                }
            }
            state
        };
        if let Some(d) = data {
            for w in &d.works {
                if let Some(b) = w.browsers.iter().find(|b| b.site == id) {
                    rows.push(row(d, w, project(b)));
                    natives.push(row(d, w, native(b.native)));
                }
            }
            for b in d.console_browsers.iter().filter(|b| b.site == id) {
                let mut s = project(b);
                s.target_auth.scope = "Portal".into();
                live.push(s);
            }
        }
        let mut s = rows
            .iter()
            .map(|r| &r.state)
            .chain(&live)
            .filter(|s| {
                matches!(
                    (raw, s.browser_phase),
                    ("ready", Some("saved_live" | "saving" | "incomplete"))
                        | ("saved", Some("restored"))
                        | ("human", Some("human"))
                        | ("open", Some("open"))
                        | ("login_required", Some("login_required"))
                )
            })
            .min_by_key(|s| match s.browser_phase {
                Some("incomplete") => 0,
                Some("saving") => 1,
                _ => 2,
            })
            .cloned()
            .unwrap_or_else(|| {
                browser(
                    if data.is_none() && raw == "saved" {
                        "unavailable"
                    } else {
                        raw
                    },
                    None,
                )
            });
        let waiting = rows
            .iter()
            .filter(|r| matches!(r.state.browser_phase, Some("human" | "login_required")))
            .count();
        if waiting > 0 {
            s.reason += &format!(" · {waiting} Work(s) waiting for sign-in");
        }
        let count = data.map_or(String::new(), |_| {
            format!(" ({} open Work with browsers)", rows.len())
        });
        let mut c = Connection::new("browser", &id, &site.alias, &site.origin, data, s, rows);
        c.impacts.insert("disconnect", format!("Disconnect closes this app’s browsers in all your Works{count} and deletes its saved sign-in. Registration and Work records stay."));
        c.impacts.insert("remove", format!("Delete application closes it everywhere{count} and deletes its registration and saved sign-in. Work records, AI client access and other apps stay. Remote logout is not guaranteed."));
        c.impacts.insert("close", format!("End app sessions closes this app’s browsers in all your Works{count} and saves sign-in where possible."));
        let api = matches!(site.kind, crate::sites::Kind::Dp).then(|| {
            let mut s = over_works(&natives.iter().map(|r| &r.state).collect::<Vec<_>>())
                .unwrap_or_else(|| {
                    native(match (data, c.state.browser_phase) {
                        (None, _) => "unavailable",
                        (Some(d), _) if !d.native_deployed => "off",
                        _ if site.account.as_deref().is_none_or(str::is_empty) => "unsupported",
                        (_, Some("ready" | "saved_live" | "saving" | "restored" | "saved")) => {
                            "idle"
                        }
                        (_, Some("unavailable")) => "unavailable",
                        _ => "sign_in",
                    })
                });
            if s.status == CONNECTED {
                s.reason = format!("{} · {}", s.reason, s.target_auth.scope);
            }
            let mut api = Connection::new(
                "native_api",
                &id,
                &site.alias,
                &site.origin,
                data,
                s,
                natives,
            );
            let open = data
                .into_iter()
                .flat_map(|data| &data.works)
                .flat_map(|work| &work.browsers)
                .filter(|browser| browser.site == id)
                .map(|browser| browser.native_writes);
            api.impacts.insert("writes", writes(open));
            api
        });
        (c, api)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn configured_changes_do_not_prove_write_access() {
        // The summary counts policy and build matches even when the write history cannot be read.
        let message = writes([Some(2)].into_iter());
        assert!(
            message.contains("unknown") && message.contains("write history"),
            "{message}"
        );
        assert!(!message.contains("may make"));
    }

    fn assert_parity(s: &State) {
        let html = s.html("example", None);
        let value = json!(s);
        for key in ["reason", "next_action", "progress"] {
            if let Some(text) = value[key].as_str() {
                assert!(html.contains(&escape(text)), "{key}");
            }
        }
        assert!(html.contains(s.label()));
        assert!(html.contains(&escape(&s.target_auth.evidence)));
    }
    macro_rules! browser_cases {
 ($($test:ident:$phase:literal,$status:expr,$action:expr,$save:literal);+ $(;)?)=>{$(
 #[test]fn $test(){
 let s=browser($phase,None);
 assert_eq!((s.status,s.next_action,s.target_auth.save_phase),($status,$action,$save));
 if s.status=="expired"{assert!(s.reason.contains($phase));}
 if $phase=="saving"{assert_eq!(s.progress,Some("Saving sign-in"));}
 assert_parity(&s);
 }
 )+}
 }
    browser_cases! {
    returned_saved:"saved_live",CONNECTED,CHECK,"Saved";
    pending_save:"saving",CONNECTED,CHECK,"SavePending";
    incomplete_save:"incomplete",REQUIRED,AGAIN,"SaveIncomplete";
    restored:"restored",CONNECTED,CHECK,"Restored";
    dormant:"saved",CONNECTED,CHECK,"Saved";
    login_wait:"login_required",REQUIRED,START,"Unknown";
    handoff:"human",REQUIRED,"Return control in the viewer","Unknown";
    expired:"expired","expired",AGAIN,"Unknown";
    upstream:"upstream_expired","expired",AGAIN,"Unknown";
    age:"too_old","expired",AGAIN,"Unknown";
    native_window:"native_expired","expired",AGAIN,"Unknown";
    unreadable:"unreadable",REQUIRED,AGAIN,"Unknown";
    corrupt:"corrupt",REQUIRED,AGAIN,"Unknown";
    empty:"empty",REQUIRED,AGAIN,"Unknown";
    absent:"none",REQUIRED,START,"Not applicable";
    unknown:"future",UNAVAILABLE,"Refresh","Unknown";
    busy:"unavailable",UNAVAILABLE,"Refresh","Unknown";
    }
    #[test]
    fn return_is_not_identity_proof() {
        for phase in ["ready", "saved_live", "saving", "incomplete"] {
            let s = browser(phase, None);
            for text in [
                s.target_auth.evidence.clone(),
                json!(s).to_string(),
                s.html("app", None),
            ] {
                assert!(text.contains(
                    "You returned control; Reach has not verified the account on the site"
                ));
                let positive = text.to_lowercase().replace("has not verified", "");
                assert!(!positive.contains("verified") && !positive.contains("login complete"));
            }
        }
        assert_eq!(
            browser("restored", None).target_auth.evidence,
            "Opened with your saved sign-in. The site has not confirmed it yet"
        );
        assert_eq!(
            browser("saved", None).target_auth.evidence,
            "Saved sign-in, not yet used"
        );
    }
    #[test]
    fn viewer_is_html_only() {
        for phase in ["human", "login_required"] {
            let s = browser(phase, Some("/native-login/private-test-viewer/".into()));
            assert_eq!(s.next_action, VIEW);
            assert_parity(&s);
            assert!(!json!(s).to_string().contains("private-test-viewer"));
            assert!(s.html("app", None).contains("private-test-viewer"));
        }
    }
    #[test]
    fn what_the_ai_has_open_can_be_watched_and_only_that() {
        let url = "/native-login/private-test-viewer/";
        for phase in ["saved_live", "saving", "restored", "open"] {
            let html = browser(phase, Some(url.into())).html("app", Some("ws"));
            assert!(html.contains(&format!(
                r#"<a data-viewer="app:ws" href="{url}" target="_blank" rel="noopener">Watch AI</a>"#
            )));
            // What is asked of the person stays what it was.
            assert!(!html.contains(VIEW), "{phase}");
        }
        for phase in ["human", "login_required"] {
            let html = browser(phase, Some(url.into())).html("app", None);
            assert!(html.contains(VIEW) && !html.contains(WATCH), "{phase}");
        }
        assert!(!browser("saved", None).html("app", None).contains(WATCH));
    }

    fn desk(value: &str) -> Desktop {
        Desktop {
            viewer: String::new(),
            id: "d".into(),
            alias: "Desk".into(),
            work: "work".into(),
            work_label: "Report".into(),
            generation: 7,
            state: value.into(),
            result: None,
            login: None,
            control: "human".into(),
        }
    }
    macro_rules! desktop_cases{
 ($($test:ident:$state:literal,$login:expr,$status:expr,$progress:expr,$action:expr);+ $(;)?)=>{$(
 #[test]fn $test(){
 let mut d=desk($state);d.login=$login;let s=desktop(&d);
 assert_eq!((s.status,s.progress,s.next_action),($status,$progress,$action));
 assert_eq!(s.target_auth.control_owner,"human");assert_parity(&s);
 }
 )+}
 }
    desktop_cases! {
    rdp_none:"none",None,REQUIRED,None,"Sign in";
    disconnected:"disconnected",None,REQUIRED,None,"Sign in";
    link:"none",Some("link_pending"),REQUIRED,Some("Link issued"),"Finish the sign-in page you opened";
    form:"disconnected",Some("form_open"),REQUIRED,Some("Form open"),"Finish the sign-in page you opened";
    connecting:"connecting",None,REQUIRED,Some("Connecting"),CHECK;
    authenticating:"authenticating",None,REQUIRED,Some("Authenticating"),CHECK;
    auth_required:"auth_required",None,REQUIRED,None,"Sign in on the credential page";
    active:"active",None,CONNECTED,None,CHECK;
    connected:"connected",None,CONNECTED,None,CHECK;
    }
    #[test]
    fn no_work() {
        let t = DesktopTarget {
            id: "d".into(),
            alias: "Desk".into(),
        };
        let c = Connection::rdp(&t, Some(&Summary::default()));
        assert_eq!(c.state.next_action, "Connect an AI client");
        assert_eq!((c.state.status, c.label), (REQUIRED, "Not connected"));
        let connected = Summary {
            grants: vec![crate::oauth::PortalGrant::default()],
            ..Default::default()
        };
        let c = Connection::rdp(&t, Some(&connected));
        assert_eq!((c.label, c.state.next_action), ("Not connected", "Sign in"));
        assert!(!c.html().contains("Disconnected"));
        assert_eq!(Connection::rdp(&t, None).state.status, UNAVAILABLE);
    }
    #[test]
    fn guidance_only_from_allowed_codes() {
        let mut d = desk("disconnected");
        for (code, message) in [
            ("AUTH_FAILED", "Check username, domain and password"),
            ("ACCOUNT_LOCKED", "Windows administrator"),
            ("ACCOUNT_DISABLED", "Windows administrator"),
            ("PASSWORD_EXPIRED", "Windows administrator"),
            ("ACCOUNT_RESTRICTED", "Windows administrator"),
            ("CERTIFICATE_MISMATCH", "pin"),
            ("PROTOCOL_REJECTED", "protocol"),
            ("CONNECT_TIMEOUT", "did not reach the desktop"),
            ("CONNECT_FAILED", "did not reach the desktop"),
            ("private-remote-text", "Windows sign-in required"),
        ] {
            d.result = Some(code);
            let s = desktop(&d);
            assert!(s.reason.contains(message));
            assert!(!json!(s).to_string().contains(code));
            assert_parity(&s);
        }
    }
    #[test]
    fn work_impacts_exclude_stale_desktops_and_other_works() {
        let mut stale = desk("active");
        stale.generation += 1;
        let mut other = desk("active");
        other.work = "other".into();
        let d = Summary {
            desktops: vec![stale, other, desk("active"), desk("disconnected")],
            ..Default::default()
        };
        let work = Work {
            client_id: String::new(),
            id: "work".into(),
            label: "Report".into(),
            generation: 7,
            created: 0,
            last_used: 0,
            client: None,
            browsers: vec![],
        };
        let impact = end(&d, &work);
        assert!(impact.contains("(0 open)") && impact.contains("(1) end later"));
        assert!(impact.contains("Other Works, registrations and grants stay"));
    }
    #[test]
    fn native_states_say_what_is_the_matter_and_never_the_same_for_two_things() {
        let mut seen = std::collections::BTreeSet::new();
        for (value, status, label) in [
            ("tenant verified", CONNECTED, "Verified"),
            ("candidate", READY, "Ready"),
            ("idle", READY, "Ready"),
            ("sign_in", REQUIRED, "Sign-in required"),
            ("refused", "expired", "Sign-in refused"),
            ("unverified_build", UNAVAILABLE, "Version not verified"),
            ("unsupported", UNAVAILABLE, "Not set up"),
            ("off", UNAVAILABLE, "Off"),
            ("unavailable", UNAVAILABLE, "Try again"),
        ] {
            let s = native(value);
            assert_eq!((s.status, s.label), (status, label), "{value}");
            assert!(seen.insert(s.reason.clone()), "{value}");
            assert_parity(&s);
        }
    }
    #[test]
    fn a_work_that_is_refused_does_not_disappear_behind_one_that_is_verified() {
        let (good, ready, refused, old, due) = (
            native("tenant verified"),
            native("candidate"),
            native("refused"),
            native("unverified_build"),
            native("sign_in"),
        );
        let over = |states: &[&State]| over_works(states).unwrap();
        for bad in [&refused, &old, &due] {
            let s = over(&[&good, bad, &good]);
            assert_eq!((s.status, s.label), (bad.status, bad.label));
            assert!(
                s.reason.starts_with("In 1 of 3 Works: ") && s.reason.contains("2 Verified"),
                "{}",
                s.reason
            );
            assert_parity(&s);
        }
        assert_eq!(over(&[&good, &due, &refused]).status, REQUIRED);
        assert_eq!(over(&[&good, &ready]).status, READY);
        // Nothing is added where there is nothing to tell apart.
        assert_eq!(over(&[&good, &good]).reason, good.reason);
        assert!(over_works(&[]).is_none());
    }
    #[test]
    fn a_site_that_opens_without_a_sign_in_asks_for_nothing() {
        let s = browser("open", None);
        assert_eq!((s.status, s.label), (READY, "Not signed in"));
        assert_eq!(s.target_auth.save_phase, "Not applicable");
        assert!(s.login(), "the person may still sign in");
        assert_parity(&s);
    }
}

#[test]
fn every_restore_failure_has_a_way_back() {
    let source = include_str!("../../../../reach-core/src/workers.rs");
    let judge = source
        .split_once("fn judge_reason(")
        .unwrap()
        .1
        .split_once("\n}")
        .unwrap()
        .0;
    for word in judge.split('"').skip(1).step_by(2).chain(["corrupt"]) {
        if matches!(
            word,
            "ended"
                | "savedAt"
                | "state"
                | "upstreamExpiresAt"
                | "nativeExpiresAt"
                | "cookies"
                | "expires"
                | "origins"
        ) {
            continue;
        }
        let phase = super::normalized_auth(Some(word));
        let s = browser(phase, None);
        assert_eq!(s.next_action, AGAIN, "{word}");
        if phase != "expired" {
            assert_eq!(s.label, "Sign-in required");
        }
    }
}
#[test]
fn public_and_restored_are_not_confirmed() {
    assert_eq!(browser("open", None).label, "Not signed in");
    assert_eq!(
        browser("restored", None).label,
        "Sign-in saved - not checked yet"
    );
}
#[test]
fn known_empty_desktop_is_not_missing_data() {
    let t = DesktopTarget {
        id: "pc".into(),
        alias: "Office".into(),
    };
    let mut data = Summary::default();
    data.works.push(Work {
        client_id: String::new(),
        id: "w".into(),
        generation: 1,
        label: "Review".into(),
        created: 0,
        last_used: 0,
        client: None,
        browsers: vec![],
    });
    assert_eq!(
        Connection::rdp(&t, Some(&data)).state.label,
        "Not connected"
    );
}
