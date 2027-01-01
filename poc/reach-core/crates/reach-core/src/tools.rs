//! The member's site tools: what a connector may do with its registered sites.
//!
//! This is the Rust form of the registered-site management tools of `poc/mcp/browser_mcp_server.mjs`
//! (`site_list`, `site_add`, `site_update`, `site_remove`, `site_close`, `site_login`, `auth_status`,
//! `authenticate`, `logout`). The tools see the world only through [`Plane`], so every outcome can be exercised
//! without a browser. A person who still has to sign in is always given the one stable link of the member's
//! sign-in route, never a viewer address or an internal ticket.
use crate::workers::{LiveState, Saved, Takeover, Workers};
use futures_util::future::BoxFuture;
use reach_artifact::{ReadOptions, ReadOutcome, Reply, Ticket};
use reach_compose::{Lending, Lent};
use reach_gateway::{
    member::console::{SiteActivation, Workspace},
    sites::{Change, Entry, Kind, Registry, Site, Status},
};
use reach_netproxy::canonical_site_origin;
use serde_json::{json, Map, Value};
use std::sync::Arc;

const SITE_LIMIT: usize = 50;
pub(crate) const ALIAS_LIMIT: usize = 300;
const RESTORED_NOTE: &str = "Saved sign-in state was restored and no sign-in form appeared, but the application's acceptance is not confirmed. If the page shows a sign-in screen, call site_login with force.";

const REFUSED_NOTE: &str = "The site refused this sign-in for the last product operation, although the browser is still open. Observe the page once. If it shows a sign-in screen or the operation is refused again, call site_login with force.";

/// The tools this module answers; any other name is not a site tool.
pub(crate) fn is_site_tool(name: &str) -> bool {
    matches!(
        name,
        "site_list"
            | "site_add"
            | "site_update"
            | "site_remove"
            | "site_close"
            | "site_login"
            | "site_request_control"
            | "auth_status"
            | "authenticate"
            | "logout"
    )
}

/// What the site tools need from the Core, for one member at a time.
pub(crate) trait Plane: Send + Sync {
    fn sites(&self, member: &str) -> Result<Vec<Site>, Status>;
    /// Every browser the member has open, the one used most recently first.
    fn lives<'a>(&'a self, member: &'a str) -> BoxFuture<'a, Vec<LiveState>>;
    /// The member's current browser: the one used most recently.
    fn live<'a>(&'a self, member: &'a str) -> BoxFuture<'a, Option<LiveState>> {
        Box::pin(async move { self.lives(member).await.into_iter().next() })
    }
    /// The member's open browser for one site.
    fn live_site<'a>(&'a self, member: &'a str, id: &'a str) -> BoxFuture<'a, Option<LiveState>> {
        Box::pin(async move {
            self.lives(member)
                .await
                .into_iter()
                .find(|state| state.site == id)
        })
    }
    /// The locale and time zone of the member's open browser for the site or of its public context.
    fn browser_settings<'a>(
        &'a self,
        _member: &'a str,
        _id: &'a str,
    ) -> BoxFuture<'a, Option<Value>> {
        Box::pin(async { None })
    }
    /// Whether the site was closed to make room for another, and kept its sign-in; `None` when it was not.
    fn closed_for_room(&self, _member: &str, _id: &str) -> Option<bool> {
        None
    }
    /// Why the site ended on its own and whether its sign-in is kept; `None` when it did not.
    fn ended(&self, _member: &str, _id: &str) -> Option<(String, bool)> {
        None
    }
    /// What is saved for the site while no browser is open for it: a saved sign-in is not a running browser.
    fn saved_standing(&self, _member: &str, _id: &str) -> Saved {
        Saved::Absent
    }
    /// What the member's latest opening closed to make room, reported once: the site and whether its sign-in was saved.
    fn take_made_room(&self, _member: &str) -> Vec<(String, bool)> {
        Vec::new()
    }
    /// Asks the person to take over the member's signed-in browser for the site: the same browser, page and sign-in.
    fn take_control<'a>(&'a self, member: &'a str, id: &'a str) -> BoxFuture<'a, Takeover>;
    /// The caller wants the person's own account on the site: a browser that is open without a sign-in waits for it.
    fn want_sign_in<'a>(&'a self, _member: &'a str, _id: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
    /// Another work session of the member waits for this site's sign-in, and this one has no browser for the site.
    fn sign_in_wanted_elsewhere<'a>(
        &'a self,
        _member: &'a str,
        _id: &'a str,
        _replace: bool,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async { false })
    }
    fn register<'a>(
        &'a self,
        member: &'a str,
        entries: Vec<Entry>,
    ) -> BoxFuture<'a, Result<Vec<Site>, Status>>;
    /// Changes the site (`Some`) or deletes it (`None`); returns the site as changed.
    fn amend<'a>(
        &'a self,
        member: &'a str,
        site: Site,
        change: Option<Change>,
    ) -> BoxFuture<'a, Result<Option<Site>, Status>>;
    /// Opens the site; `fresh` first drops the saved sign-in so the person signs in again.
    fn open<'a>(
        &'a self,
        member: &'a str,
        id: &'a str,
        fresh: bool,
    ) -> BoxFuture<'a, SiteActivation>;
    /// Ends this work session's browser for the site; the saved sign-in stays. Other work sessions' browsers stay open.
    fn close<'a>(&'a self, member: &'a str, id: &'a str) -> BoxFuture<'a, bool>;
    /// The member signs out of the site (`logout` with `all_work_sessions`): the site's browsers end in every work
    /// session and the saved sign-in is forgotten. Nothing a single work session reports or closes goes through here.
    fn close_everywhere<'a>(&'a self, member: &'a str, id: &'a str) -> BoxFuture<'a, bool> {
        self.close(member, id)
    }
    /// Ends everything of one work session: its browsers, public context, pages and artifacts. Saved sign-ins stay.
    fn close_work<'a>(&'a self, _member: &'a str, _work: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async { true })
    }
    /// The same plane for one work session: its browsers, pages, references and artifacts, nobody else's. A plane that
    /// has no work sessions (a test's stand-in) answers `None` and serves every call itself.
    fn scoped(&self, _work: &str) -> Option<Arc<dyn Plane>> {
        None
    }
    fn forget_saved_sign_in(&self, member: &str, id: &str) -> bool;
    fn link(&self, id: &str) -> String;
    /// The pages the member's open browser for the site has now; `None` when that site is not open.
    fn pages<'a>(&'a self, member: &'a str, id: &'a str) -> BoxFuture<'a, Option<Vec<String>>>;
    fn public_soc<'a>(
        &'a self,
        scope: &'a reach_lease::work::Scope,
        args: &'a Value,
        input: Value,
        bounds: crate::pages::Bounds,
    ) -> BoxFuture<'a, Value> {
        let _ = (scope, args, input, bounds);
        Box::pin(async { status("ROUTE_UNAVAILABLE") })
    }
    fn native_page_call<'a>(
        &'a self,
        scope: &'a reach_lease::work::Scope,
        id: &'a str,
        call: PageCall,
    ) -> BoxFuture<'a, PageOutcome> {
        self.page_call(&scope.member, id, call)
    }
    /// The digest of the product build the site was seen running, once its worker said so.
    fn native_build<'a>(
        &'a self,
        _scope: &'a reach_lease::work::Scope,
        _id: &'a str,
    ) -> BoxFuture<'a, Option<String>> {
        Box::pin(async { None })
    }
    /// The tenant this work session has at the site, once one was asked for there.
    fn native_tenant<'a>(
        &'a self,
        _scope: &'a reach_lease::work::Scope,
        _id: &'a str,
    ) -> BoxFuture<'a, Option<String>> {
        Box::pin(async { None })
    }
    /// Runs one page operation in the member's open browser for the site.
    fn page_call<'a>(
        &'a self,
        member: &'a str,
        id: &'a str,
        call: PageCall,
    ) -> BoxFuture<'a, PageOutcome>;
    /// The identifier of the member's public Web context while its browser is open.
    fn public_context<'a>(&'a self, member: &'a str) -> BoxFuture<'a, Option<String>>;
    /// Opens the member's public context if it is not open; its identifier, or the status that refused it.
    fn open_public<'a>(&'a self, member: &'a str) -> BoxFuture<'a, Result<String, &'static str>>;
    /// Ends the member's public context; `true` when nothing of it remains.
    fn close_public<'a>(&'a self, member: &'a str) -> BoxFuture<'a, bool>;
    /// One operation on the artifact store of the member's open browser for the site; `None` when that site is not open.
    fn artifact<'a>(
        &'a self,
        member: &'a str,
        id: &'a str,
        operation: ArtifactOp,
    ) -> BoxFuture<'a, Option<ArtifactAnswer>>;
}

/// Where the artifact tools read from: the artifact store of one place (a member's open browser, or a desktop session).
pub(crate) trait ArtifactSource: Send + Sync {
    /// One operation on the store of `site`; `None` when nothing is open there.
    fn artifact_op<'a>(
        &'a self,
        member: &'a str,
        site: &'a str,
        operation: ArtifactOp,
    ) -> BoxFuture<'a, Option<ArtifactAnswer>>;
}

impl<T: Plane + ?Sized> ArtifactSource for T {
    fn artifact_op<'a>(
        &'a self,
        member: &'a str,
        site: &'a str,
        operation: ArtifactOp,
    ) -> BoxFuture<'a, Option<ArtifactAnswer>> {
        Plane::artifact(self, member, site, operation)
    }
}

/// What a connector can ask of the member's artifact store.
pub(crate) enum ArtifactOp {
    List,
    Read {
        id: String,
        options: ReadOptions,
    },
    /// The client confirmed receipt of `length` bytes from `start` of a deferred read.
    Acknowledge {
        ticket: Ticket,
        start: i64,
        length: i64,
    },
    /// Take over an artifact the worker holds, as a verified file.
    Adopt {
        worker_artifact: String,
    },
    /// Stage one chunk of a file the client is uploading.
    Put {
        input: Value,
    },
    /// Lend files the Core holds to the browser as its own uploads (all or nothing).
    Lend {
        ids: Vec<String>,
    },
    /// Let go of what was lent once the browser is done with it.
    Return {
        lent: Lent,
    },
    /// Keep a picture beyond the session it was taken in (`artifact_retain`).
    Retain {
        id: String,
    },
}

pub(crate) enum ArtifactAnswer {
    Reply(Reply),
    Read(ReadOutcome),
    Lending(Lending),
    Returned,
    Done,
}

/// One page operation for the worker: the operation, the page it acts on and its input.
pub(crate) struct PageCall {
    pub(crate) operation: String,
    pub(crate) page: String,
    pub(crate) input: Value,
    pub(crate) deadline_ms: u64,
    pub(crate) cancellation: tokio_util::sync::CancellationToken,
}

/// How a page operation ended.
#[derive(Debug, PartialEq)]
pub(crate) enum PageOutcome {
    /// The tool's own result body, and the pages the browser has now.
    Done { body: Value, pages: Vec<String> },
    /// The worker answered with a bare status: no browser, no such page, no such operation.
    Bare(Value),
    /// The operation did not finish within its deadline.
    Timeout,
    /// The operation was cancelled.
    Cancelled,
    /// The browser is busy with another operation.
    Busy,
    /// The browser is gone.
    Gone,
    /// A native effect that never left the Core: refused before the browser was asked, which is proof that nothing was sent.
    NotSent,
}

pub(crate) fn invalid() -> Value {
    json!({"status": "INVALID_INPUT"})
}

pub(crate) fn status(status: &str) -> Value {
    json!({"status": status})
}

pub(crate) fn alias_length(value: &str) -> usize {
    value.encode_utf16().count()
}

impl LiveState {
    pub(crate) fn human_link(&self, plane: &dyn Plane) -> String {
        let link = plane.link(&self.site);
        match self.handoff_scope {
            Some(scope) => format!("{link}&workspace={scope}"),
            None => link,
        }
    }
}

/// The status record of one registered site: its sign-in, session and control state.
fn site_status(plane: &dyn Plane, member: &str, site: &Site, live: Option<&LiveState>) -> Value {
    let live = live.filter(|state| state.site == site.site_id.to_string());
    // The sign-in and the browser are different things: a site with no browser open can still have a sign-in saved.
    let saved = match live {
        Some(_) => Saved::Absent,
        None => plane.saved_standing(member, &site.site_id.to_string()),
    };
    // A sign-in the person is completing in another work session's browser is not a browser of this one: the site is
    // told as waiting for that sign-in, with its link, and as having no browser, page or controller here.
    let elsewhere = live.is_some_and(|state| state.elsewhere);
    let (auth_state, session_state, control) = match live {
        Some(state) if state.ready && state.wanted => ("login_required", "open", "ai"),
        Some(state) if state.ready && state.anonymous => ("not_signed_in", "open", "ai"),
        Some(state) if state.ready => ("ready", "open", "ai"),
        Some(_) if elsewhere => ("login_required", "none", "none"),
        Some(_) => ("login_required", "open", "human"),
        None => match saved {
            Saved::Usable => ("saved", "none", "none"),
            Saved::Ended(_) => ("expired", "none", "none"),
            Saved::Absent => ("none", "none", "none"),
        },
    };
    // A web application is opened as it is. Only its own sign-in page, or a sign-in that has ended, needs the person.
    let web = site.kind == reach_gateway::sites::Kind::Generic;
    let opens = auth_state == "not_signed_in" || web && live.is_none() && saved == Saved::Absent;
    let mut record = json!({
        "site_id": site.site_id,
        "alias": site.alias,
        "origin": site.origin,
        "kind": site.kind,
        "auth_state": auth_state,
        "session_state": session_state,
        "control": control,
        "active": live.is_some() && !elsewhere,
        "state": auth_state,
        // Whether the person has to sign in again: not while a browser is signed in or a saved sign-in can be offered.
        "reauth_required": !(auth_state == "ready" || saved == Saved::Usable || opens),
        "page_ids": [],
    });
    if opens {
        record["auth_note"] = json!(OPENS_NOTE);
    }
    match live {
        Some(state) if state.ready && state.wanted => {
            record["login_url"] = json!(plane.link(&state.site));
        }
        Some(state) if state.ready && state.anonymous => {}
        Some(state) if state.ready && state.refused => {
            record["auth_evidence"] = json!("refused_by_site");
            record["auth_note"] = json!(REFUSED_NOTE);
        }
        Some(state) if state.ready && state.restored => {
            record["auth_evidence"] = json!("restored_unverified");
            record["auth_note"] = json!(RESTORED_NOTE);
        }
        Some(state) if state.ready => record["auth_evidence"] = json!("signed_in_by_user"),
        Some(state) => {
            record["login_url"] = json!(state.human_link(plane));
            if elsewhere {
                record["sign_in_pending"] = json!("other_work_session");
            }
            if let Some((reason, kept)) = &state.restore_failure {
                // A saved sign-in was offered and the site did not take it back: say why, and whether it is kept.
                record["restore_failed"] = json!(reason);
                record["saved_sign_in"] = json!(kept);
            }
        }
        None => {
            record["restorable"] = json!(saved == Saved::Usable);
            record["saved_sign_in"] = json!(saved != Saved::Absent);
            match saved {
                Saved::Usable => record["auth_evidence"] = json!("saved_unverified"),
                Saved::Ended(reason) => record["sign_in_ended"] = json!(reason),
                Saved::Absent => {}
            }
            // Closed to make room for another site: the sign-in is saved, and using the site again restores it.
            if let Some(saved) = plane.closed_for_room(member, &site.site_id.to_string()) {
                record["closed_reason"] = json!("capacity");
                record["saved_sign_in"] = json!(saved);
            } else if let Some((reason, saved)) = plane.ended(member, &site.site_id.to_string()) {
                record["closed_reason"] = json!(reason);
                record["saved_sign_in"] = json!(saved);
            }
        }
    }
    record
}

const OPENS_NOTE: &str = "No sign-in is known to be needed. Use the browser tools; if the site shows its sign-in page, the call says so with a login link for the person. If the job needs the person's own account on the site, call site_login.";

/// Whether the site can be worked in as it is, with nobody signed in.
fn opens(record: &Map<String, Value>) -> bool {
    record.get("auth_note") == Some(&json!(OPENS_NOTE))
}

/// The sign-in state handed to the person-facing caller: a signed-in site carries no link, any other state carries
/// the stable link, and a site under human control also names where to return control.
pub(crate) fn sign_in_state(plane: &dyn Plane, mut record: Value) -> Value {
    let id = record["site_id"].as_str().unwrap_or_default().to_owned();
    let object = record.as_object_mut().expect("a status record");
    let link = object
        .remove("login_url")
        .unwrap_or_else(|| json!(plane.link(&id)));
    if object.get("control") == Some(&json!("human")) {
        object.insert("control_url".into(), link.clone());
    }
    if object.get("auth_state") != Some(&json!("ready")) && !opens(object) {
        object.insert("login_url".into(), link);
    }
    record
}

pub(crate) async fn current_status(plane: &dyn Plane, member: &str, site: &Site) -> Value {
    let id = site.site_id.to_string();
    let live = plane.live_site(member, &id).await;
    let mut record = site_status(plane, member, site, live.as_ref());
    if record["active"] == true {
        with_pages(plane, member, &id, &mut record).await;
    }
    if live.as_ref().is_some_and(|state| state.ready) {
        with_browser_settings(plane, member, &id, &mut record).await;
    }
    record
}

/// Adds the pages of the site's open browser to its status record. A browser that cannot say which pages it has (the worker
/// did not answer in time) is told as such with `page_ids_known: false`, never as a browser with no pages.
async fn with_pages(plane: &dyn Plane, member: &str, id: &str, record: &mut Value) {
    match plane.pages(member, id).await {
        Some(pages) => record["page_ids"] = json!(pages),
        None => record["page_ids_known"] = json!(false),
    }
}

/// Adds the browser's own locale and time zone to a status record, as the Node gateway's status carries them.
async fn with_browser_settings(plane: &dyn Plane, member: &str, id: &str, record: &mut Value) {
    if let (Some(Value::Object(settings)), Some(record)) = (
        plane.browser_settings(member, id).await,
        record.as_object_mut(),
    ) {
        for (key, value) in settings {
            record.entry(key).or_insert(value);
        }
    }
}

/// Picks a registered site: by identifier, by alias (case-insensitive, when unique), or the only one there is.
pub(crate) fn select(sites: &[Site], selector: Option<&str>) -> Result<Site, Value> {
    let Some(value) = selector else {
        return match sites {
            [only] => Ok(only.clone()),
            _ => Err(status("SITE_REQUIRED")),
        };
    };
    if let Some(site) = sites.iter().find(|site| site.site_id.to_string() == value) {
        return Ok(site.clone());
    }
    let matches: Vec<&Site> = sites
        .iter()
        .filter(|site| site.alias.to_lowercase() == value.to_lowercase())
        .collect();
    match matches.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(status("SITE_UNAVAILABLE")),
        many => Err(ambiguous(many)),
    }
}

/// Several registrations fit, and which one is meant is not for Reach to guess.
pub(crate) fn ambiguous(sites: &[&Site]) -> Value {
    json!({
        "status": "AMBIGUOUS_SITE",
        "candidates": sites.iter().map(|site| {
            let mut one = json!({
                "site_id": site.site_id,
                "alias": site.alias,
                "origin": site.origin,
            });
            if let Some(account) = &site.account {
                one["account"] = json!(account);
            }
            one
        }).collect::<Vec<_>>(),
    })
}

pub(crate) fn activation_status(activation: &SiteActivation) -> &'static str {
    match activation {
        SiteActivation::Ready | SiteActivation::Login(_) => "OK",
        SiteActivation::AuthRequired => "AUTH_REQUIRED",
        SiteActivation::ConnectViaAssistant => "CONNECT_VIA_ASSISTANT",
        SiteActivation::InvalidInput => "INVALID_INPUT",
        SiteActivation::LimitExceeded => "LIMIT_EXCEEDED",
        SiteActivation::OutcomeUnknown => "OUTCOME_UNKNOWN",
        SiteActivation::ReauthUnavailable => "REAUTH_UNAVAILABLE",
        SiteActivation::Capacity(_) => "CAPACITY_WAIT",
        SiteActivation::SiteBusy => "SITE_BUSY",
        SiteActivation::SiteUnavailable | SiteActivation::Unconfirmed => "SITE_UNAVAILABLE",
        SiteActivation::ViewerUnavailable => "VIEWER_UNAVAILABLE",
    }
}

/// The site gave no answer to go by while its saved sign-in was tried. Nothing is known against the sign-in, so no link is given.
pub(crate) fn unconfirmed(site: &str) -> Value {
    json!({
        "status": "SITE_UNAVAILABLE", "site_id": site,
        "data": {
            "effect": "none", "reason": "sign_in_not_confirmed", "saved_sign_in": true,
            "next": "The site did not answer well enough to try the saved sign-in. It is kept, and nobody has to sign in. Make the same call again in about ten seconds. If this goes on, tell the person that the site does not answer. Use site_login with force only when the person wants to sign in anew: it discards the saved sign-in.",
        },
    })
}

/// The outcome of opening a site: its status record when it is open, otherwise the refusal.
pub(crate) async fn opened(
    plane: &dyn Plane,
    member: &str,
    site: &Site,
    activation: SiteActivation,
) -> Value {
    let code = activation_status(&activation);
    if code == "OK" {
        let mut record = current_status(plane, member, site).await;
        record["status"] = json!("OK");
        let made_room = plane.take_made_room(member);
        if !made_room.is_empty() {
            record["closed_to_make_room"] = json!(made_room
                .into_iter()
                .map(|(site, saved)| json!({"site_id": site, "saved_sign_in": saved}))
                .collect::<Vec<_>>());
        }
        return record;
    }
    if matches!(activation, SiteActivation::Unconfirmed) {
        return unconfirmed(&site.site_id.to_string());
    }
    let mut refusal = status(code);
    if matches!(
        activation,
        SiteActivation::SiteBusy
            | SiteActivation::OutcomeUnknown
            | SiteActivation::ViewerUnavailable
    ) {
        refusal["site_id"] = json!(site.site_id);
    }
    refusal
}

fn text<'a>(object: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    object.get(key).and_then(Value::as_str)
}

/// A registration request: only an origin (and optionally an alias or a DP account) is accepted.
fn parse_entry(value: &Value) -> Option<(Entry, Option<Kind>)> {
    let object = value.as_object()?;
    if object
        .keys()
        .any(|key| !matches!(key.as_str(), "kind" | "origin" | "alias" | "account"))
    {
        return None;
    }
    let origin = text(object, "origin")?.to_owned();
    let string_field = |key: &str| match object.get(key) {
        None => Some(None),
        Some(Value::String(value)) => Some(Some(value.clone())),
        Some(_) => None,
    };
    let alias = string_field("alias")?;
    let account = string_field("account")?;
    let kind = match object.get("kind") {
        None => None,
        Some(Value::String(kind)) if kind == "generic" => Some(Kind::Generic),
        Some(Value::String(kind)) if kind == "dp" => Some(Kind::Dp),
        Some(_) => return None,
    };
    // The kind follows the account: a DP site names its account, an ordinary web application has none.
    match (kind, account.is_some()) {
        (Some(Kind::Dp), false) | (Some(Kind::Generic), true) => return None,
        _ => {}
    }
    Some((
        Entry {
            origin,
            account,
            alias,
        },
        kind,
    ))
}

/// The site already registered for this request, so naming it again never creates a second registration.
/// The same address with several accounts and none of them named is refused: each is somebody else there.
fn find_registered(
    sites: &[Site],
    entry: &Entry,
    kind: Option<Kind>,
) -> Result<Option<Site>, Value> {
    let kind = if entry.account.is_some() {
        Some(Kind::Dp)
    } else {
        kind
    };
    let origin = if kind == Some(Kind::Dp) && is_bare_address(&entry.origin) {
        format!("https://{}", entry.origin)
    } else {
        entry.origin.clone()
    };
    let Ok(origin) = canonical_site_origin(&origin) else {
        return Ok(None);
    };
    let matches = sites.iter().filter(|site| {
        site.origin == origin
            && kind.is_none_or(|kind| {
                site.kind == kind && (kind == Kind::Generic || site.account == entry.account)
            })
            && entry
                .alias
                .as_ref()
                .is_none_or(|alias| &site.alias == alias)
    });
    let matches: Vec<&Site> = matches.collect();
    // Without a stated kind an ordinary web application is the registration meant.
    let web = matches.iter().find(|site| site.kind == Kind::Generic);
    match (web, matches.as_slice()) {
        (Some(site), _) | (None, [site]) => Ok(Some((*site).clone())),
        (None, []) => Ok(None),
        (None, many) => Err(ambiguous(many)),
    }
}

fn is_bare_address(value: &str) -> bool {
    let (host, port) = value.split_once(':').unwrap_or((value, ""));
    !host.is_empty()
        && !host.contains(['/', '?', '#', '@', '\\'])
        && !host.chars().any(char::is_whitespace)
        && (port.is_empty() || (port.len() <= 5 && port.chars().all(|c| c.is_ascii_digit())))
}

fn registration_failure(code: Status) -> Value {
    if code == "LIMIT_EXCEEDED" {
        json!({"status": code, "limit": SITE_LIMIT})
    } else {
        status(code)
    }
}

/// Opens a freshly registered site so its stored sign-in is restored or its sign-in link is ready.
async fn prepared(plane: &dyn Plane, member: &str, site: &Site) -> Value {
    let activation = plane.open(member, &site.site_id.to_string(), false).await;
    let code = activation_status(&activation);
    let record = sign_in_state(plane, current_status(plane, member, site).await);
    if code == "OK" || code == "AUTH_REQUIRED" {
        record
    } else {
        let mut record = record;
        record["prepare_status"] = json!(code);
        record
    }
}

/// Answers a site tool for the member, or `None` when `name` is not one of them.
pub(crate) async fn site_tool(
    plane: &dyn Plane,
    member: &str,
    name: &str,
    arguments: Value,
) -> Option<Value> {
    if !is_site_tool(name) {
        return None;
    }
    let Value::Object(mut args) = arguments else {
        return Some(invalid());
    };
    Some(match name {
        "site_list" => list(plane, member, &args).await,
        "site_add" => add(plane, member, &args).await,
        "site_login" if args.contains_key("origin") => login_origin(plane, member, args).await,
        _ => {
            // A page handle names a page of a site, which site management has none of.
            if args.contains_key("page_id") {
                return Some(invalid());
            }
            let selector = match args.remove("site_id") {
                None => None,
                Some(Value::String(id)) if alias_length(&id) <= ALIAS_LIMIT => Some(id),
                Some(_) => return Some(invalid()),
            };
            if matches!(name, "site_close" | "logout") {
                if let Some(answer) = ending(plane, member, name, &selector, &args).await {
                    return Some(answer);
                }
            }
            managed(plane, member, name, selector, args).await
        }
    })
}

async fn list(plane: &dyn Plane, member: &str, args: &Map<String, Value>) -> Value {
    if !args.is_empty() {
        return invalid();
    }
    let sites = match plane.sites(member) {
        Ok(sites) => sites,
        Err(code) => return status(code),
    };
    let lives = plane.lives(member).await;
    let mut records: Vec<Value> = Vec::new();
    for site in &sites {
        let id = site.site_id.to_string();
        let live = lives.iter().find(|state| state.site == id);
        let mut record = site_status(plane, member, site, live);
        if record["active"] == true {
            with_pages(plane, member, &site.site_id.to_string(), &mut record).await;
            if record["auth_state"] == "ready" {
                with_browser_settings(plane, member, &site.site_id.to_string(), &mut record).await;
            }
        }
        records.push(if record.get("login_url").is_some() {
            sign_in_state(plane, record)
        } else {
            record
        });
    }
    // The public Web context, and every page of every browser the member has open.
    let context = plane.public_context(member).await;
    let public_pages = match &context {
        Some(context) => plane.pages(member, context).await.unwrap_or_default(),
        None => Vec::new(),
    };
    let public = match &context {
        Some(context) => {
            let mut record = json!({
                "context_id": context,
                "state": if public_pages.is_empty() { "unavailable" } else { "ready" },
                "page_ids": public_pages,
            });
            with_browser_settings(plane, member, context, &mut record).await;
            record
        }
        None => json!({"state": "idle", "page_ids": []}),
    };
    let mut pages: Vec<Value> = Vec::new();
    for record in &records {
        for page in record["page_ids"].as_array().into_iter().flatten() {
            pages.push(json!({"page_id": page, "site_id": record["site_id"]}));
        }
    }
    for page in &public_pages {
        pages.push(json!({"page_id": page, "context_id": context}));
    }
    json!({"status": "OK", "sites": records, "public_context": public, "pages": pages})
}

async fn add(plane: &dyn Plane, member: &str, args: &Map<String, Value>) -> Value {
    let batch = args.contains_key("sites");
    if batch && args.len() != 1 {
        return invalid();
    }
    let known_sites = match plane.sites(member) {
        Ok(sites) => sites,
        Err(code) => return status(code),
    };
    let requests: Vec<Value> = if batch {
        match args["sites"].as_array() {
            Some(entries) if !entries.is_empty() && entries.len() <= SITE_LIMIT => entries.clone(),
            _ => return invalid(),
        }
    } else {
        vec![Value::Object(args.clone())]
    };
    let Some(parsed) = requests.iter().map(parse_entry).collect::<Option<Vec<_>>>() else {
        return invalid();
    };
    let known = if batch {
        None
    } else {
        match find_registered(&known_sites, &parsed[0].0, parsed[0].1) {
            Ok(known) => known,
            Err(refusal) => return refusal,
        }
    };
    let added = match known {
        Some(site) => vec![site],
        None => {
            let entries = parsed.into_iter().map(|(entry, _)| entry).collect();
            match plane.register(member, entries).await {
                Ok(added) => added,
                Err(code) => return registration_failure(code),
            }
        }
    };
    if batch {
        // A batch stays lazy: each link prepares its own site when the person opens it.
        let mut sites = Vec::with_capacity(added.len());
        for site in &added {
            sites.push(sign_in_state(
                plane,
                current_status(plane, member, site).await,
            ));
        }
        return json!({"status": "OK", "sites": sites});
    }
    let mut record = prepared(plane, member, &added[0]).await;
    record["status"] = json!("OK");
    record
}

async fn login_origin(plane: &dyn Plane, member: &str, mut args: Map<String, Value>) -> Value {
    let force = args.remove("force");
    if args.contains_key("site_id") || force.as_ref().is_some_and(|force| !force.is_boolean()) {
        return invalid();
    }
    let known_sites = match plane.sites(member) {
        Ok(sites) => sites,
        Err(code) => return status(code),
    };
    let Some((entry, kind)) = parse_entry(&Value::Object(args)) else {
        return invalid();
    };
    let site = match find_registered(&known_sites, &entry, kind) {
        Err(refusal) => return refusal,
        Ok(Some(site)) => site,
        Ok(None) => match plane.register(member, vec![entry]).await {
            Ok(mut added) if added.len() == 1 => added.remove(0),
            Ok(_) => return status("OUTCOME_UNKNOWN"),
            Err(code) => return registration_failure(code),
        },
    };
    let fresh = force == Some(json!(true));
    let activation = plane.open(member, &site.site_id.to_string(), fresh).await;
    plane.want_sign_in(member, &site.site_id.to_string()).await;
    let result = opened(plane, member, &site, activation).await;
    if result["status"] == "OK" {
        sign_in_state(plane, result)
    } else {
        let mut result = result;
        result["site_id"] = json!(site.site_id);
        result
    }
}

/// Ending the public Web context: `site_close` of its identifier, `logout` that names no site (which also ends the
/// registered site the call selects, if any). `None` leaves the call to the registered sites.
async fn ending(
    plane: &dyn Plane,
    member: &str,
    name: &str,
    selector: &Option<String>,
    args: &Map<String, Value>,
) -> Option<Value> {
    let context = plane.public_context(member).await;
    let outcome = |clean: bool| if clean { "OK" } else { "OUTCOME_UNKNOWN" };
    match (name, selector) {
        ("site_close", Some(id)) if context.as_deref() == Some(id.as_str()) => {
            if !args.is_empty() {
                return Some(invalid());
            }
            let clean = plane.close_public(member).await;
            Some(json!({"status": outcome(clean), "site_id": id}))
        }
        ("logout", None) => {
            // Said wrongly, it ends nothing: neither the site's browser nor the public one.
            if args
                .iter()
                .any(|(key, value)| key != "all_work_sessions" || *value != json!(true))
            {
                return Some(invalid());
            }
            let sites = match plane.sites(member) {
                Ok(sites) => sites,
                Err(code) => return Some(status(code)),
            };
            if select(&sites, None).is_ok() {
                // The selected site's logout runs, and the connection's whole browser state goes with it.
                let mut answer = managed(plane, member, name, None, args.clone()).await;
                let ended = answer["status"] == "OK" || answer["status"] == "OUTCOME_UNKNOWN";
                if ended && !plane.close_public(member).await {
                    answer["status"] = json!("OUTCOME_UNKNOWN");
                }
                return Some(answer);
            }
            if plane.live(member).await.is_some() {
                return None;
            }
            // No site is open to say which one: the connection's public context is what there is to end.
            // Nothing public to end: the registered sites' own answer (none, or which one) stands.
            context.as_ref()?;
            if !args.is_empty() {
                return Some(invalid());
            }
            Some(status(outcome(plane.close_public(member).await)))
        }
        _ => None,
    }
}

async fn managed(
    plane: &dyn Plane,
    member: &str,
    name: &str,
    selector: Option<String>,
    mut input: Map<String, Value>,
) -> Value {
    let sites = match plane.sites(member) {
        Ok(sites) => sites,
        Err(code) => return status(code),
    };
    let named = selector.is_some();
    if matches!(name, "site_update" | "site_remove") && !named {
        return invalid();
    }
    if name == "site_remove" && !input.is_empty() {
        return invalid();
    }
    let site = match select(&sites, selector.as_deref()) {
        Ok(site) => site,
        Err(refusal) => return refusal,
    };
    let id = site.site_id.to_string();
    match name {
        "site_request_control" => {
            if !named || !input.is_empty() {
                return invalid();
            }
            let live = plane.live_site(member, &id).await;
            match live {
                Some(live) if !live.ready => {
                    // The person already has the browser: the answer is the sign-in state they are to continue from.
                    let mut record = current_status(plane, member, &site).await;
                    record["status"] = json!("OK");
                    sign_in_state(plane, record)
                }
                // The AI has a signed-in browser: the worker hands the same session to the person.
                Some(_) => match plane.take_control(member, &id).await {
                    Takeover::Taken => {
                        let mut record = current_status(plane, member, &site).await;
                        record["status"] = json!("OK");
                        sign_in_state(plane, record)
                    }
                    Takeover::Busy => json!({"status": "BUSY", "site_id": id}),
                    Takeover::Unavailable => {
                        json!({"status": "CONTROL_UNAVAILABLE", "site_id": id})
                    }
                    Takeover::Required => json!({"status": "SESSION_REQUIRED", "site_id": id}),
                },
                _ => json!({"status": "SESSION_REQUIRED", "site_id": id}),
            }
        }
        "site_update" => update(plane, member, site, &input).await,
        "site_remove" => match plane.amend(member, site, None).await {
            Ok(_) => json!({"status": "OK", "site_id": id}),
            Err(code) => status(code),
        },
        "site_close" | "logout" => {
            // Both end this work session's browser for the site and nothing of another work session; the saved sign-in
            // stays. Only a logout that says `all_work_sessions` signs the member out of the site: every work session's
            // browser for it ends and the saved sign-in is forgotten.
            let everywhere = match input.remove("all_work_sessions") {
                None => false,
                Some(Value::Bool(true)) if name == "logout" => true,
                Some(_) => return invalid(),
            };
            if !input.is_empty() {
                return invalid();
            }
            let clean = if everywhere {
                let closed = plane.close_everywhere(member, &id).await;
                plane.forget_saved_sign_in(member, &id) && closed
            } else {
                plane.close(member, &id).await
            };
            let mut answer =
                json!({"status": if clean { "OK" } else { "OUTCOME_UNKNOWN" }, "site_id": id});
            if name == "logout" {
                answer["scope"] = json!(if everywhere { "member" } else { "work_session" });
            }
            answer
        }
        "auth_status" => {
            if !input.is_empty() {
                return invalid();
            }
            let mut record = current_status(plane, member, &site).await;
            record["status"] = json!("OK");
            // Whether the site has the person signed in is one thing, a browser that takes calls another. Only a sign-in the person
            // made here is known to hold; one that was put back has not been answered by the site yet.
            record["authenticated"] = match record["auth_evidence"].as_str() {
                Some("signed_in_by_user") => json!(true),
                Some("restored_unverified" | "saved_unverified") => Value::Null,
                _ => json!(false),
            };
            record
        }
        "authenticate" => {
            let signed_out = input.remove("signed_out");
            if !input.is_empty()
                || signed_out
                    .as_ref()
                    .is_some_and(|value| *value != json!(true))
            {
                return invalid();
            }
            // A sign-out the AI reports is what this work session's browser shows: only that browser is replaced (the
            // opening below ends it first). Another work session's browser for the site keeps its pages, and finds out
            // on its own, from the site, whether its sign-in still holds.
            let activation = plane.open(member, &id, signed_out.is_some()).await;
            plane.want_sign_in(member, &id).await;
            let mut result = opened(plane, member, &site, activation).await;
            if result.get("login_url").is_none()
                && result["status"] == "OK"
                && result["auth_state"] != "ready"
            {
                result["login_url"] = json!(plane.link(&id));
            }
            result
        }
        _ => {
            // site_login for a registered site.
            let force = input.remove("force");
            if force.as_ref().is_some_and(|force| !force.is_boolean()) || !input.is_empty() {
                return invalid();
            }
            // The person signs in once for all the work sessions that wait for it. No second browser is started for that.
            let force = force == Some(json!(true));
            if plane.sign_in_wanted_elsewhere(member, &id, force).await {
                let mut record = current_status(plane, member, &site).await;
                for (key, value) in [
                    ("status", json!("OK")),
                    ("auth_state", json!("login_required")),
                    ("state", json!("login_required")),
                    ("reauth_required", json!(true)),
                    ("login_url", json!(plane.link(&id))),
                ] {
                    record[key] = value;
                }
                return record;
            }
            let activation = plane.open(member, &id, force).await;
            plane.want_sign_in(member, &id).await;
            let result = opened(plane, member, &site, activation).await;
            if result["status"] == "OK" {
                sign_in_state(plane, result)
            } else {
                result
            }
        }
    }
}

async fn update(plane: &dyn Plane, member: &str, site: Site, patch: &Map<String, Value>) -> Value {
    if patch.is_empty()
        || patch
            .keys()
            .any(|key| !matches!(key.as_str(), "alias" | "origin"))
    {
        return invalid();
    }
    let field = |key: &str| match patch.get(key) {
        None => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err(()),
    };
    let (Ok(alias), Ok(origin)) = (field("alias"), field("origin")) else {
        return invalid();
    };
    match plane
        .amend(member, site, Some(Change { alias, origin }))
        .await
    {
        Ok(Some(changed)) => {
            let mut record = current_status(plane, member, &changed).await;
            record["status"] = json!("OK");
            record
        }
        Ok(None) => status("OUTCOME_UNKNOWN"),
        Err(code) => status(code),
    }
}

/// The Core's site plane: the member's registered sites and the one worker that may be open for them.
pub(crate) struct CorePlane {
    pub(crate) registry: Registry,
    pub(crate) workers: Arc<Workers>,
    /// The work session this plane serves. Empty for the plane the runtime holds: that one has no browsers, only
    /// the member's registered sites, and hands out a plane per work session (`scoped`).
    pub(crate) work: String,
}

impl Plane for CorePlane {
    fn sites(&self, member: &str) -> Result<Vec<Site>, Status> {
        // Without the browser a web application is of no use, and is not offered.
        let mut sites = self.registry.list(member)?;
        sites.retain(|site| self.workers.signs_in_to(member, site.kind));
        Ok(sites)
    }

    fn scoped(&self, work: &str) -> Option<Arc<dyn Plane>> {
        Some(Arc::new(CorePlane {
            registry: self.registry.clone(),
            workers: self.workers.clone(),
            work: work.to_owned(),
        }))
    }

    fn lives<'a>(&'a self, member: &'a str) -> BoxFuture<'a, Vec<LiveState>> {
        Box::pin(self.workers.live_states(member, &self.work))
    }

    fn closed_for_room(&self, member: &str, id: &str) -> Option<bool> {
        self.workers.evicted(member, &self.work, id)
    }
    fn ended(&self, member: &str, id: &str) -> Option<(String, bool)> {
        self.workers.ended(member, &self.work, id)
    }
    fn saved_standing(&self, member: &str, id: &str) -> Saved {
        self.workers.saved_standing(member, id)
    }

    fn browser_settings<'a>(
        &'a self,
        member: &'a str,
        id: &'a str,
    ) -> BoxFuture<'a, Option<Value>> {
        Box::pin(self.workers.settings_of(member, &self.work, id))
    }

    fn take_made_room(&self, member: &str) -> Vec<(String, bool)> {
        self.workers.take_made_room(member, &self.work)
    }

    fn want_sign_in<'a>(&'a self, member: &'a str, id: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(self.workers.want_sign_in(member, &self.work, id))
    }
    fn sign_in_wanted_elsewhere<'a>(
        &'a self,
        member: &'a str,
        id: &'a str,
        replace: bool,
    ) -> BoxFuture<'a, bool> {
        Box::pin(
            self.workers
                .sign_in_wanted_elsewhere(member, &self.work, id, replace),
        )
    }
    fn take_control<'a>(&'a self, member: &'a str, id: &'a str) -> BoxFuture<'a, Takeover> {
        Box::pin(self.workers.take_control(member, &self.work, id))
    }

    fn register<'a>(
        &'a self,
        member: &'a str,
        entries: Vec<Entry>,
    ) -> BoxFuture<'a, Result<Vec<Site>, Status>> {
        Box::pin(async move {
            let _reservation = self.registry.reserve(member, None)?;
            let added = self
                .registry
                .prepare_entries(member, entries, crate::now)
                .await?;
            // The destination checks take time; the member and the connection must still stand afterwards.
            if !self.workers.connection_current(member) {
                return Err("AUTH_REQUIRED");
            }
            if added
                .iter()
                .any(|site| !self.workers.signs_in_to(member, site.kind))
            {
                return Err("ROUTE_UNAVAILABLE");
            }
            self.registry.add(member, added.clone())?;
            Ok(added)
        })
    }

    fn amend<'a>(
        &'a self,
        member: &'a str,
        site: Site,
        change: Option<Change>,
    ) -> BoxFuture<'a, Result<Option<Site>, Status>> {
        Box::pin(async move {
            let _reservation = self.registry.reserve(member, Some(site.site_id))?;
            let next = match change {
                Some(change) => Some(
                    self.registry
                        .prepare_change(&site, change, crate::now())
                        .await?,
                ),
                None => None,
            };
            if !self.workers.connection_current(member) {
                return Err("SITE_UNAVAILABLE");
            }
            // A new destination or a deletion ends the browser first: nothing may keep a session to the old one.
            if next.as_ref().is_none_or(|next| next.origin != site.origin)
                && !self
                    .workers
                    .close_site(member, &site.site_id.to_string())
                    .await
            {
                return Err("OUTCOME_UNKNOWN");
            }
            if !self.workers.connection_current(member) {
                return Err("SITE_UNAVAILABLE");
            }
            self.registry.change(member, &site, next.clone())?;
            Ok(next)
        })
    }

    fn open<'a>(
        &'a self,
        member: &'a str,
        id: &'a str,
        fresh: bool,
    ) -> BoxFuture<'a, SiteActivation> {
        Box::pin(async move {
            if fresh {
                return self.workers.fresh_login(member, &self.work, id).await;
            }
            self.workers
                .open_for_connection(member, &self.work, id)
                .await
        })
    }

    fn close<'a>(&'a self, member: &'a str, id: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(self.workers.close_work_site(member, &self.work, id))
    }

    fn close_everywhere<'a>(&'a self, member: &'a str, id: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(self.workers.close_site_everywhere(member, id))
    }

    fn close_work<'a>(&'a self, member: &'a str, work: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(self.workers.close_work(member, work))
    }

    fn forget_saved_sign_in(&self, member: &str, id: &str) -> bool {
        self.workers.forget_saved_sign_in(member, id)
    }

    fn link(&self, id: &str) -> String {
        self.workers.login_link(id)
    }

    fn pages<'a>(&'a self, member: &'a str, id: &'a str) -> BoxFuture<'a, Option<Vec<String>>> {
        Box::pin(self.workers.pages(member, &self.work, id))
    }

    fn public_context<'a>(&'a self, member: &'a str) -> BoxFuture<'a, Option<String>> {
        Box::pin(self.workers.public_context(member, &self.work))
    }

    fn open_public<'a>(&'a self, member: &'a str) -> BoxFuture<'a, Result<String, &'static str>> {
        Box::pin(self.workers.open_public(member, &self.work))
    }

    fn close_public<'a>(&'a self, member: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(self.workers.close_public(member, &self.work))
    }

    fn public_soc<'a>(
        &'a self,
        scope: &'a reach_lease::work::Scope,
        args: &'a Value,
        input: Value,
        bounds: crate::pages::Bounds,
    ) -> BoxFuture<'a, Value> {
        if scope.work != self.work {
            return Box::pin(async { status("ROUTE_UNAVAILABLE") });
        }
        Box::pin(self.workers.public_soc(scope, args, input, bounds))
    }
    fn native_page_call<'a>(
        &'a self,
        scope: &'a reach_lease::work::Scope,
        id: &'a str,
        call: PageCall,
    ) -> BoxFuture<'a, PageOutcome> {
        if scope.work != self.work {
            return Box::pin(async { PageOutcome::Gone });
        }
        Box::pin(self.workers.native_page_read(scope, id, call))
    }
    fn native_build<'a>(
        &'a self,
        scope: &'a reach_lease::work::Scope,
        id: &'a str,
    ) -> BoxFuture<'a, Option<String>> {
        Box::pin(self.workers.native_build(scope, id))
    }
    fn native_tenant<'a>(
        &'a self,
        scope: &'a reach_lease::work::Scope,
        id: &'a str,
    ) -> BoxFuture<'a, Option<String>> {
        Box::pin(self.workers.native_tenant(scope, id))
    }
    fn page_call<'a>(
        &'a self,
        member: &'a str,
        id: &'a str,
        call: PageCall,
    ) -> BoxFuture<'a, PageOutcome> {
        Box::pin(self.workers.page_call(member, &self.work, id, call))
    }

    fn artifact<'a>(
        &'a self,
        member: &'a str,
        id: &'a str,
        operation: ArtifactOp,
    ) -> BoxFuture<'a, Option<ArtifactAnswer>> {
        Box::pin(self.workers.artifact(member, &self.work, id, operation))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use reach_artifact::{ArtifactStore, Env, Limits, SharedUsage, Spool, StoreConfig};
    use sha2::{Digest, Sha256};
    use std::{
        collections::HashMap,
        io::Cursor,
        sync::{
            atomic::{AtomicI64, AtomicU64, Ordering},
            Mutex,
        },
    };
    use uuid::Uuid;

    pub(crate) struct TestEnv(AtomicU64, std::sync::Arc<AtomicI64>);

    impl Env for TestEnv {
        fn now_ms(&self) -> i64 {
            self.1.load(Ordering::SeqCst)
        }
        fn new_id(&self) -> String {
            format!(
                "cccccccc-2222-4222-8222-{:012x}",
                self.0.fetch_add(1, Ordering::SeqCst) + 1
            )
        }
        fn authenticated(&self) -> bool {
            true
        }
    }

    /// A real artifact store over a temporary spool, as the Core's own, for the artifact tools.
    pub(crate) struct TestStore {
        pub(crate) store: ArtifactStore<TestEnv>,
        _directory: tempfile::TempDir,
    }

    pub(crate) fn hex(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// A PNG the store accepts: signature and header of the stated size, then filler.
    pub(crate) fn png(width: u32, height: u32, size: usize) -> Vec<u8> {
        let mut out = vec![7u8; size.max(33)];
        out[..8].copy_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
        out[8..12].copy_from_slice(&13u32.to_be_bytes());
        out[12..16].copy_from_slice(b"IHDR");
        out[16..20].copy_from_slice(&width.to_be_bytes());
        out[20..24].copy_from_slice(&height.to_be_bytes());
        out
    }

    #[derive(Default)]
    pub(crate) struct World {
        pub(crate) sites: Vec<Site>,
        pub(crate) live: Option<LiveState>,
        /// Further open browsers, older than `live`.
        pub(crate) also_live: Vec<LiveState>,
        /// Sites closed to make room, with whether their sign-in was saved.
        pub(crate) room_closed: HashMap<String, bool>,
        /// What is saved for a site that has no browser open.
        pub(crate) saved: HashMap<String, Saved>,
        /// The locale and time zone the open browsers report.
        pub(crate) settings: Option<Value>,
        /// What the latest opening closed to make room, until it is reported.
        pub(crate) made_room: Vec<(String, bool)>,
        pub(crate) opened: Vec<(String, bool)>,
        pub(crate) closed: Vec<String>,
        /// How many times the person was asked to take the AI's browser.
        pub(crate) takeovers: u32,
        pub(crate) forgotten: Vec<String>,
        /// The work sessions whose browsers were ended.
        pub(crate) closed_works: Vec<String>,
        /// Something of them is left behind.
        pub(crate) works_unclean: bool,
        pub(crate) registered: Vec<Entry>,
        pub(crate) amended: Vec<(Uuid, Option<Change>)>,
        pub(crate) pages: Option<Vec<String>>,
        pub(crate) outcomes: Vec<PageOutcome>,
        pub(crate) page_calls: Vec<(String, String, Value, u64)>,
        /// The browser ends while a page operation runs.
        pub(crate) end_on_call: bool,
        /// The member's public context, once it is open, and its pages.
        pub(crate) public: Option<String>,
        pub(crate) public_pages: Vec<String>,
        /// What opening the public context answers instead of opening it.
        pub(crate) public_refusal: Option<&'static str>,
        pub(crate) public_opened: u32,
        pub(crate) public_closed: u32,
        /// Ending the public context leaves something behind.
        pub(crate) public_unclean: bool,
    }

    pub(crate) const PUBLIC: &str = "99999999-9999-4999-8999-999999999999";

    pub(crate) const STORE_ORIGIN: &str = "https://docs.example";

    pub(crate) struct Fake {
        pub(crate) world: Mutex<World>,
        pub(crate) activation: Mutex<Option<SiteActivation>>,
        pub(crate) close_clean: bool,
        pub(crate) register_error: Option<Status>,
        pub(crate) forget_clean: bool,
        /// The member's artifact store, once the test gives the browser one.
        pub(crate) store: Mutex<Option<TestStore>>,
        /// What the worker holds: its own description of each artifact and the bytes.
        pub(crate) worker_files: Mutex<HashMap<String, (Value, Vec<u8>)>>,
        /// What the store was last asked to do: operation names, in order.
        pub(crate) store_calls: Mutex<Vec<String>>,
        pub(crate) pause_read: tokio::sync::OnceCell<tokio::sync::Notify>,
        /// The store's clock, in milliseconds.
        pub(crate) clock: std::sync::Arc<AtomicI64>,
        /// The browser refuses to take lent files (its status).
        pub(crate) lend_refused: Mutex<Option<String>>,
        /// How many files the stand-in browser has been lent.
        pub(crate) lent_serial: AtomicU64,
        /// What asking the person to take over the AI's browser comes to (nothing, unless the test says so).
        pub(crate) takeover: Mutex<Option<Takeover>>,
        /// The stand-in for each work session a test scopes it to: its own world, nobody else's.
        pub(crate) scopes: Mutex<HashMap<String, std::sync::Arc<Fake>>>,
    }

    /// The browser as the receiver of lent files: records what it is given and keeps nothing.
    struct StandIn<'a> {
        events: std::cell::RefCell<Vec<String>>,
        serial: &'a AtomicU64,
        refuse: Option<String>,
    }

    impl reach_compose::ArtifactSink for StandIn<'_> {
        fn put(
            &self,
            name: &str,
            mime_type: &str,
            source: &mut dyn std::io::Read,
            size: u64,
            sha256: &str,
        ) -> Result<Value, String> {
            match self.refuse.as_deref() {
                // A browser that takes the file and names nothing the page could attach.
                Some("NO_ID") => return Ok(json!({"name": name})),
                Some(status) => return Err(status.to_owned()),
                None => {}
            }
            let mut bytes = Vec::new();
            source.read_to_end(&mut bytes).unwrap();
            assert_eq!((bytes.len() as u64, hex(&bytes).as_str()), (size, sha256));
            let id = lent_id(self.serial.fetch_add(1, Ordering::SeqCst) + 1);
            self.events.borrow_mut().push(format!("put {id}"));
            Ok(
                json!({"id": id, "name": name, "mime_type": mime_type, "bytes": size, "sha256": sha256}),
            )
        }
        fn drop_lent(&self, id: &str) -> Result<(), String> {
            self.events.borrow_mut().push(format!("drop {id}"));
            Ok(())
        }
    }

    /// The identity the stand-in browser gives its `n`th lent file.
    pub(crate) fn lent_id(n: u64) -> String {
        format!("eeeeeeee-4444-4444-8444-{n:012x}")
    }

    impl Fake {
        pub(crate) fn new(sites: Vec<Site>) -> Self {
            Fake {
                world: Mutex::new(World {
                    sites,
                    ..World::default()
                }),
                activation: Mutex::new(None),
                close_clean: true,
                register_error: None,
                forget_clean: true,
                store: Mutex::new(None),
                worker_files: Mutex::new(HashMap::new()),
                store_calls: Mutex::new(Vec::new()),
                pause_read: Default::default(),
                clock: std::sync::Arc::new(AtomicI64::new(1_700_000_000_000)),
                lend_refused: Mutex::new(None),
                lent_serial: AtomicU64::new(0),
                takeover: Mutex::new(None),
                scopes: Mutex::new(HashMap::new()),
            }
        }
        /// The stand-in the work session's calls reach (made on first use), to set up and inspect it.
        pub(crate) fn scope(&self, work: &str) -> std::sync::Arc<Fake> {
            let sites = self.world.lock().unwrap().sites.clone();
            self.scopes
                .lock()
                .unwrap()
                .entry(work.to_owned())
                .or_insert_with(|| std::sync::Arc::new(Fake::new(sites)))
                .clone()
        }
        /// Handing the AI's browser to the person ends this way.
        pub(crate) fn taking(self, outcome: Takeover) -> Self {
            *self.takeover.lock().unwrap() = Some(outcome);
            self
        }
        /// Lets `ms` milliseconds pass for the store.
        pub(crate) fn advance(&self, ms: i64) {
            self.clock.fetch_add(ms, Ordering::SeqCst);
        }
        /// The browser has an artifact store for the origin of the test site.
        pub(crate) fn with_store(self) -> Self {
            let directory = tempfile::tempdir().unwrap();
            let shared = std::sync::Arc::new(SharedUsage::default());
            let store = ArtifactStore::new(
                TestEnv(AtomicU64::new(0), self.clock.clone()),
                StoreConfig {
                    origin: STORE_ORIGIN.to_owned(),
                    evict_delivered: false,
                    spool: Some(Spool::new(directory.path().to_owned(), shared.clone())),
                    limits: Limits::default(),
                    shared,
                },
            );
            *self.store.lock().unwrap() = Some(TestStore {
                store,
                _directory: directory,
            });
            self
        }
        /// The worker holds a capture under `id`.
        pub(crate) fn worker_capture(self, id: &str, bytes: Vec<u8>) -> Self {
            let described = json!({
                "id": id, "uri": format!("isoc-artifact://capture/{id}"), "mime_type": "image/png",
                "scope": {"origin": STORE_ORIGIN},
            });
            self.worker_files
                .lock()
                .unwrap()
                .insert(id.to_owned(), (described, bytes));
            self
        }
        /// The worker holds a downloaded file under `id`.
        pub(crate) fn worker_download(
            self,
            id: &str,
            name: &str,
            mime: &str,
            bytes: Vec<u8>,
        ) -> Self {
            let described = json!({
                "id": id, "uri": format!("isoc-artifact://download/{id}"), "kind": "download",
                "name": name, "mime_type": mime, "scope": {"origin": STORE_ORIGIN},
            });
            self.worker_files
                .lock()
                .unwrap()
                .insert(id.to_owned(), (described, bytes));
            self
        }
        /// Puts what the worker holds under `id` into the store, as the Core would on a result; the store's id.
        pub(crate) fn stored(&self, id: &str) -> String {
            let (described, bytes) = self.worker_files.lock().unwrap().remove(id).unwrap();
            let mut guard = self.store.lock().unwrap();
            let store = &mut guard.as_mut().unwrap().store;
            let reply = store.adopt(
                &described,
                &mut Cursor::new(bytes.clone()),
                bytes.len() as u64,
                &hex(&bytes),
            );
            assert_eq!(reply.status, "OK", "{reply:?}");
            reply.data.unwrap()["id"].as_str().unwrap().to_owned()
        }
        /// The member's public context is open with these pages.
        pub(crate) fn with_public(self, pages: &[&str]) -> Self {
            {
                let mut world = self.world.lock().unwrap();
                world.public = Some("99999999-9999-4999-8999-999999999999".to_owned());
                world.public_pages = pages.iter().map(|page| (*page).to_owned()).collect();
            }
            self
        }
        pub(crate) fn with_saved(self, site: &Site, saved: Saved) -> Self {
            self.world
                .lock()
                .unwrap()
                .saved
                .insert(site.site_id.to_string(), saved);
            self
        }
        pub(crate) fn with_live(self, ready: bool, restored: bool, site: &Site) -> Self {
            self.world.lock().unwrap().live = Some(LiveState {
                anonymous: false,
                wanted: false,
                handoff_scope: None,
                site: site.site_id.to_string(),
                ready,
                restored,
                refused: false,
                restore_failure: None,
                taking: false,
                elsewhere: false,
            });
            self
        }
        /// The member has this site open too, used before the one `with_live` names.
        pub(crate) fn also_live(self, ready: bool, site: &Site) -> Self {
            self.world.lock().unwrap().also_live.push(LiveState {
                anonymous: false,
                wanted: false,
                handoff_scope: None,
                site: site.site_id.to_string(),
                ready,
                restored: false,
                refused: false,
                restore_failure: None,
                taking: false,
                elsewhere: false,
            });
            self
        }
        pub(crate) fn answering(self, activation: SiteActivation) -> Self {
            *self.activation.lock().unwrap() = Some(activation);
            self
        }
    }

    pub(crate) fn site(alias: &str, origin: &str, kind: Kind, account: Option<&str>) -> Site {
        Site {
            site_id: Uuid::new_v4(),
            alias: alias.into(),
            origin: origin.into(),
            kind,
            account: account.map(Into::into),
            created: "2026-01-01T00:00:00.000Z".into(),
            updated: "2026-01-01T00:00:00.000Z".into(),
        }
    }

    impl Fake {
        /// The browser has these pages open.
        pub(crate) fn with_pages(self, pages: &[&str]) -> Self {
            self.world.lock().unwrap().pages =
                Some(pages.iter().map(|page| (*page).to_owned()).collect());
            self
        }
        /// The next page operation ends this way.
        pub(crate) fn then(self, outcome: PageOutcome) -> Self {
            self.world.lock().unwrap().outcomes.push(outcome);
            self
        }
    }

    impl Plane for Fake {
        fn scoped(&self, work: &str) -> Option<std::sync::Arc<dyn Plane>> {
            Some(self.scope(work))
        }
        fn close_work<'a>(&'a self, _: &'a str, work: &'a str) -> BoxFuture<'a, bool> {
            Box::pin(async {
                let mut world = self.world.lock().unwrap();
                world.closed_works.push(work.to_owned());
                !world.works_unclean
            })
        }
        fn sites(&self, _: &str) -> Result<Vec<Site>, Status> {
            Ok(self.world.lock().unwrap().sites.clone())
        }
        fn lives<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Vec<LiveState>> {
            Box::pin(async {
                let world = self.world.lock().unwrap();
                world
                    .live
                    .iter()
                    .chain(world.also_live.iter())
                    .map(|state| LiveState {
                        anonymous: state.anonymous,
                        wanted: state.wanted,
                        handoff_scope: state.handoff_scope,
                        site: state.site.clone(),
                        ready: state.ready,
                        restored: state.restored,
                        refused: state.refused,
                        restore_failure: state.restore_failure.clone(),
                        taking: false,
                        elsewhere: state.elsewhere,
                    })
                    .collect()
            })
        }
        fn closed_for_room(&self, _: &str, id: &str) -> Option<bool> {
            self.world.lock().unwrap().room_closed.get(id).copied()
        }
        fn saved_standing(&self, _: &str, id: &str) -> Saved {
            self.world
                .lock()
                .unwrap()
                .saved
                .get(id)
                .copied()
                .unwrap_or(Saved::Absent)
        }
        fn browser_settings<'a>(&'a self, _: &'a str, _: &'a str) -> BoxFuture<'a, Option<Value>> {
            Box::pin(async { self.world.lock().unwrap().settings.clone() })
        }
        fn take_made_room(&self, _: &str) -> Vec<(String, bool)> {
            std::mem::take(&mut self.world.lock().unwrap().made_room)
        }
        fn take_control<'a>(&'a self, _: &'a str, _: &'a str) -> BoxFuture<'a, Takeover> {
            Box::pin(async {
                let answer = self
                    .takeover
                    .lock()
                    .unwrap()
                    .unwrap_or(Takeover::Unavailable);
                let mut world = self.world.lock().unwrap();
                world.takeovers += 1;
                if answer == Takeover::Taken {
                    if let Some(live) = world.live.as_mut() {
                        live.ready = false;
                    }
                }
                answer
            })
        }
        fn register<'a>(
            &'a self,
            _: &'a str,
            entries: Vec<Entry>,
        ) -> BoxFuture<'a, Result<Vec<Site>, Status>> {
            Box::pin(async move {
                if let Some(code) = self.register_error {
                    return Err(code);
                }
                let mut world = self.world.lock().unwrap();
                let added: Vec<Site> = entries
                    .iter()
                    .map(|entry| {
                        site(
                            entry.alias.as_deref().unwrap_or(&entry.origin),
                            &format!("https://{}", entry.origin.trim_start_matches("https://")),
                            if entry.account.is_some() {
                                Kind::Dp
                            } else {
                                Kind::Generic
                            },
                            entry.account.as_deref(),
                        )
                    })
                    .collect();
                world.registered.extend(entries);
                world.sites.extend(added.clone());
                Ok(added)
            })
        }
        fn amend<'a>(
            &'a self,
            _: &'a str,
            site: Site,
            change: Option<Change>,
        ) -> BoxFuture<'a, Result<Option<Site>, Status>> {
            Box::pin(async move {
                let mut world = self.world.lock().unwrap();
                world.amended.push((
                    site.site_id,
                    change.as_ref().map(|change| Change {
                        alias: change.alias.clone(),
                        origin: change.origin.clone(),
                    }),
                ));
                match change {
                    None => {
                        world.sites.retain(|row| row.site_id != site.site_id);
                        Ok(None)
                    }
                    Some(change) => {
                        let mut next = site.clone();
                        if let Some(alias) = change.alias {
                            next.alias = alias;
                        }
                        if let Some(origin) = change.origin {
                            next.origin = origin;
                        }
                        for row in world.sites.iter_mut() {
                            if row.site_id == site.site_id {
                                *row = next.clone();
                            }
                        }
                        Ok(Some(next))
                    }
                }
            })
        }
        fn open<'a>(
            &'a self,
            _: &'a str,
            id: &'a str,
            fresh: bool,
        ) -> BoxFuture<'a, SiteActivation> {
            Box::pin(async move {
                let activation = self
                    .activation
                    .lock()
                    .unwrap()
                    .take()
                    .unwrap_or(SiteActivation::Ready);
                let mut world = self.world.lock().unwrap();
                world.opened.push((id.to_owned(), fresh));
                // An opened site is open: ready when it restored, waiting for the person otherwise.
                if world.live.is_none() {
                    let ready = match activation {
                        SiteActivation::Ready => Some(true),
                        SiteActivation::Login(_) => Some(false),
                        _ => None,
                    };
                    if let Some(ready) = ready {
                        world.live = Some(LiveState {
                            anonymous: false,
                            wanted: false,
                            handoff_scope: None,
                            site: id.to_owned(),
                            ready,
                            restored: ready,
                            refused: false,
                            restore_failure: None,
                            taking: false,
                            elsewhere: false,
                        });
                    }
                }
                activation
            })
        }
        fn close<'a>(&'a self, _: &'a str, id: &'a str) -> BoxFuture<'a, bool> {
            Box::pin(async move {
                self.world.lock().unwrap().closed.push(id.to_owned());
                self.close_clean
            })
        }
        fn forget_saved_sign_in(&self, _: &str, id: &str) -> bool {
            self.world.lock().unwrap().forgotten.push(id.to_owned());
            self.forget_clean
        }
        fn link(&self, id: &str) -> String {
            format!("https://reach.example/native-login/site-add?site_id={id}")
        }
        fn pages<'a>(&'a self, _: &'a str, id: &'a str) -> BoxFuture<'a, Option<Vec<String>>> {
            Box::pin(async move {
                let world = self.world.lock().unwrap();
                if world.public.as_deref() == Some(id) {
                    return Some(world.public_pages.clone());
                }
                world.pages.clone()
            })
        }
        fn public_context<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Option<String>> {
            Box::pin(async { self.world.lock().unwrap().public.clone() })
        }
        fn open_public<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<String, &'static str>> {
            Box::pin(async {
                let mut world = self.world.lock().unwrap();
                if let Some(refusal) = world.public_refusal {
                    return Err(refusal);
                }
                if world.public.is_none() {
                    world.public = Some("99999999-9999-4999-8999-999999999999".to_owned());
                    world.public_pages = vec!["w1".to_owned()];
                    world.public_opened += 1;
                }
                Ok(world.public.clone().unwrap())
            })
        }
        fn close_public<'a>(&'a self, _: &'a str) -> BoxFuture<'a, bool> {
            Box::pin(async {
                let mut world = self.world.lock().unwrap();
                if world.public.take().is_some() {
                    world.public_closed += 1;
                    world.public_pages.clear();
                }
                !world.public_unclean
            })
        }
        fn page_call<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            call: PageCall,
        ) -> BoxFuture<'a, PageOutcome> {
            Box::pin(async move {
                let mut world = self.world.lock().unwrap();
                world
                    .page_calls
                    .push((call.operation, call.page, call.input, call.deadline_ms));
                if world.end_on_call {
                    world.live = None;
                    world.public = None;
                    world.public_pages.clear();
                }
                if world.outcomes.is_empty() {
                    PageOutcome::Gone
                } else {
                    world.outcomes.remove(0)
                }
            })
        }
        fn artifact<'a>(
            &'a self,
            _: &'a str,
            site: &'a str,
            operation: ArtifactOp,
        ) -> BoxFuture<'a, Option<ArtifactAnswer>> {
            Box::pin(async move {
                if let Some(wait) = self.pause_read.get() {
                    wait.notified().await;
                }
                // A site that is not open has no session store (what a member kept of it is the vault's).
                let open = {
                    let world = self.world.lock().unwrap();
                    world
                        .live
                        .iter()
                        .chain(world.also_live.iter())
                        .any(|state| state.site == site)
                };
                if !open {
                    return None;
                }
                let mut guard = self.store.lock().unwrap();
                let store = &mut guard.as_mut()?.store;
                let mut calls = self.store_calls.lock().unwrap();
                Some(match operation {
                    ArtifactOp::List => {
                        calls.push("list".into());
                        ArtifactAnswer::Reply(store.list())
                    }
                    ArtifactOp::Read { id, options } => {
                        calls.push(format!(
                            "read {id} {:?} {:?}",
                            options.offset, options.limit
                        ));
                        ArtifactAnswer::Read(store.read(&id, &options))
                    }
                    ArtifactOp::Acknowledge {
                        ticket,
                        start,
                        length,
                    } => {
                        calls.push(format!("acknowledge {start} {length}"));
                        store.acknowledge(&ticket, start, length);
                        ArtifactAnswer::Done
                    }
                    ArtifactOp::Adopt { worker_artifact } => {
                        calls.push(format!("adopt {worker_artifact}"));
                        let Some((described, bytes)) =
                            self.worker_files.lock().unwrap().remove(&worker_artifact)
                        else {
                            return Some(ArtifactAnswer::Reply(Reply::refused("NOT_OBSERVED")));
                        };
                        ArtifactAnswer::Reply(store.adopt(
                            &described,
                            &mut Cursor::new(bytes.clone()),
                            bytes.len() as u64,
                            &hex(&bytes),
                        ))
                    }
                    ArtifactOp::Put { input } => {
                        calls.push("put".into());
                        ArtifactAnswer::Reply(store.put(&input))
                    }
                    ArtifactOp::Lend { ids } => {
                        calls.push(format!("lend {}", ids.join(",")));
                        let sink = StandIn {
                            events: Default::default(),
                            serial: &self.lent_serial,
                            refuse: self.lend_refused.lock().unwrap().clone(),
                        };
                        let lending = reach_compose::lend_artifacts(&sink, store, &ids);
                        calls.extend(sink.events.into_inner());
                        ArtifactAnswer::Lending(lending)
                    }
                    ArtifactOp::Retain { id } => {
                        calls.push(format!("retain {id}"));
                        ArtifactAnswer::Reply(store.retain(&id))
                    }
                    ArtifactOp::Return { lent } => {
                        let sink = StandIn {
                            events: Default::default(),
                            serial: &self.lent_serial,
                            refuse: None,
                        };
                        reach_compose::return_lent(&sink, &lent);
                        calls.extend(sink.events.into_inner());
                        ArtifactAnswer::Returned
                    }
                })
            })
        }
    }

    async fn call(plane: &Fake, name: &str, arguments: Value) -> Value {
        site_tool(plane, "alice", name, arguments)
            .await
            .expect("a site tool")
    }

    fn link(site: &Site) -> String {
        format!(
            "https://reach.example/native-login/site-add?site_id={}",
            site.site_id
        )
    }

    #[tokio::test]
    async fn only_site_tools_are_answered_here() {
        let plane = Fake::new(vec![]);
        assert!(site_tool(&plane, "alice", "browser_navigate", json!({}))
            .await
            .is_none());
        assert!(is_site_tool("site_list") && !is_site_tool("artifact_list"));
    }

    #[tokio::test]
    async fn the_list_carries_each_sites_sign_in_state_and_a_link_only_where_one_is_needed() {
        let ready = site("Ready", "https://a.example", Kind::Generic, None);
        let pending = site("Pending", "https://b.example", Kind::Generic, None);
        let idle = site("Idle", "https://c.example", Kind::Dp, Some("acct"));
        let plane = Fake::new(vec![ready.clone(), pending.clone(), idle.clone()])
            .with_live(true, true, &ready);
        let listed = call(&plane, "site_list", json!({})).await;
        assert_eq!(listed["status"], "OK");
        let sites = listed["sites"].as_array().unwrap();
        assert_eq!(sites[0]["auth_state"], "ready");
        assert_eq!(sites[0]["control"], "ai");
        assert_eq!(sites[0]["auth_evidence"], "restored_unverified");
        assert_eq!(sites[0]["auth_note"], RESTORED_NOTE);
        assert!(sites[0].get("login_url").is_none());
        for idle_site in [&sites[1], &sites[2]] {
            assert_eq!(idle_site["auth_state"], "none");
            assert_eq!(idle_site["session_state"], "none");
            assert_eq!(idle_site["control"], "none");
            assert_eq!(idle_site["active"], false);
            assert!(idle_site.get("login_url").is_none());
        }
        assert_eq!(sites[2]["kind"], "dp");
        assert!(sites[2].get("account").is_none());
        // A site waiting for the person to sign in carries the stable link and where to return control.
        let waiting = Fake::new(vec![pending.clone()]).with_live(false, false, &pending);
        let listed = call(&waiting, "site_list", json!({})).await;
        let record = &listed["sites"][0];
        assert_eq!(record["auth_state"], "login_required");
        assert_eq!(record["control"], "human");
        assert_eq!(record["login_url"], link(&pending));
        assert_eq!(record["control_url"], link(&pending));
        // Arguments are not part of the list.
        assert_eq!(
            call(&plane, "site_list", json!({"site_id": "x"})).await,
            invalid()
        );
        // A signed-in session the person established is not "restored".
        let signed = Fake::new(vec![ready.clone()]).with_live(true, false, &ready);
        let listed = call(&signed, "site_list", json!({})).await;
        assert_eq!(listed["sites"][0]["auth_evidence"], "signed_in_by_user");
        let known = call(&signed, "auth_status", json!({})).await;
        assert_eq!(known["authenticated"], true, "{known}");
        let restored = Fake::new(vec![ready.clone()]).with_live(true, true, &ready);
        let known = call(&restored, "auth_status", json!({})).await;
        assert_eq!(known["authenticated"], Value::Null, "nobody asked the site");
        assert!(listed["sites"][0].get("auth_note").is_none());
        // A sign-in the site refused for a product operation is never listed as confirmed, whoever signed in.
        signed.world.lock().unwrap().live.as_mut().unwrap().refused = true;
        let listed = call(&signed, "site_list", json!({})).await;
        assert_eq!(listed["sites"][0]["auth_state"], "ready");
        assert_eq!(listed["sites"][0]["auth_evidence"], "refused_by_site");
        let known = call(&signed, "auth_status", json!({})).await;
        assert_eq!(known["authenticated"], false);
        assert_eq!(listed["sites"][0]["auth_note"], REFUSED_NOTE);
    }

    #[test]
    fn one_address_with_several_accounts_is_never_chosen_for_the_caller() {
        let named = |account: &str| site(account, "https://dp.example", Kind::Dp, Some(account));
        let (one, two) = (named("a@example.com"), named("b@example.com"));
        let entry = |account: Option<&str>| Entry {
            origin: "https://dp.example/".into(),
            account: account.map(Into::into),
            alias: None,
        };
        let both = [one.clone(), two.clone()];
        let refused = find_registered(&both, &entry(None), None)
            .map(|_| ())
            .unwrap_err();
        assert_eq!(refused["status"], "AMBIGUOUS_SITE");
        assert_eq!(refused["candidates"][0]["account"], "a@example.com");
        assert_eq!(refused["candidates"].as_array().unwrap().len(), 2);
        let found = find_registered(&both, &entry(Some("b@example.com")), None).unwrap();
        assert_eq!(found.unwrap().site_id, two.site_id);
        let found = find_registered(&both[..1], &entry(None), None).unwrap();
        assert_eq!(found.unwrap().site_id, one.site_id);
        // A site of the Web at the same address is the one a bare address means.
        let web = site("Web", "https://dp.example", Kind::Generic, None);
        let all = [one, web.clone(), two];
        let found = find_registered(&all, &entry(None), None).unwrap();
        assert_eq!(found.unwrap().site_id, web.site_id);
    }

    #[tokio::test]
    async fn a_site_is_selected_by_identifier_alias_or_as_the_only_one() {
        let one = site("Docs", "https://docs.example", Kind::Generic, None);
        let two = site("Mail", "https://mail.example", Kind::Generic, None);
        let twin = site("mail", "https://mail2.example", Kind::Generic, None);
        let plane = Fake::new(vec![one.clone(), two.clone(), twin.clone()]);
        let by_id = call(
            &plane,
            "auth_status",
            json!({"site_id": one.site_id.to_string()}),
        )
        .await;
        assert_eq!(by_id["site_id"], json!(one.site_id));
        assert_eq!(by_id["authenticated"], false);
        let by_alias = call(&plane, "auth_status", json!({"site_id": "DOCS"})).await;
        assert_eq!(by_alias["site_id"], json!(one.site_id));
        let ambiguous = call(&plane, "auth_status", json!({"site_id": "MAIL"})).await;
        assert_eq!(ambiguous["status"], "AMBIGUOUS_SITE");
        assert_eq!(ambiguous["candidates"].as_array().unwrap().len(), 2);
        assert_eq!(
            call(&plane, "auth_status", json!({"site_id": "nope"})).await["status"],
            "SITE_UNAVAILABLE"
        );
        assert_eq!(
            call(&plane, "auth_status", json!({})).await["status"],
            "SITE_REQUIRED"
        );
        let sole = Fake::new(vec![one.clone()]);
        assert_eq!(
            call(&sole, "auth_status", json!({})).await["site_id"],
            json!(one.site_id)
        );
        // Handles that site management does not take.
        assert_eq!(
            call(&plane, "auth_status", json!({"page_id": "p"})).await,
            invalid()
        );
        assert_eq!(
            call(&plane, "auth_status", json!({"site_id": 7})).await,
            invalid()
        );
        let long = "x".repeat(301);
        assert_eq!(
            call(&plane, "auth_status", json!({"site_id": long})).await,
            invalid()
        );
    }

    #[tokio::test]
    async fn adding_a_known_site_reuses_it_and_a_new_site_is_prepared_for_sign_in() {
        let known = site("Docs", "https://docs.example", Kind::Generic, None);
        let plane = Fake::new(vec![known.clone()]);
        let again = call(
            &plane,
            "site_add",
            json!({"origin": "https://docs.example"}),
        )
        .await;
        assert_eq!(again["status"], "OK");
        assert_eq!(again["site_id"], json!(known.site_id));
        assert!(plane.world.lock().unwrap().registered.is_empty());
        // The site was opened so a stored session is restored or its sign-in is ready; nobody has signed in.
        assert_eq!(plane.world.lock().unwrap().opened.len(), 1);
        // A new origin is registered and prepared; the person gets the link while sign-in is pending.
        let plane = Fake::new(vec![]).answering(SiteActivation::Login("viewer".into()));
        let added = call(
            &plane,
            "site_add",
            json!({"origin": "https://new.example", "alias": "New"}),
        )
        .await;
        assert_eq!(added["status"], "OK");
        assert_eq!(added["alias"], "New");
        assert!(added["login_url"]
            .as_str()
            .unwrap()
            .contains("/native-login/site-add?site_id="));
        assert!(added.get("prepare_status").is_none());
        // A preparation that failed is said so.
        let plane = Fake::new(vec![]).answering(SiteActivation::SiteBusy);
        let added = call(
            &plane,
            "site_add",
            json!({"origin": "https://other.example"}),
        )
        .await;
        assert_eq!(added["status"], "OK");
        assert_eq!(added["prepare_status"], "SITE_BUSY");
    }

    #[tokio::test]
    async fn a_batch_registers_lazily_and_rejects_anything_else_alongside_it() {
        let plane = Fake::new(vec![]);
        let added = call(
            &plane,
            "site_add",
            json!({"sites": [{"origin": "https://a.example"}, {"origin": "dp.example", "account": "svc"}]}),
        )
        .await;
        assert_eq!(added["status"], "OK");
        assert_eq!(added["sites"].as_array().unwrap().len(), 2);
        assert!(plane.world.lock().unwrap().opened.is_empty());
        assert_eq!(added["sites"][1]["kind"], "dp");
        for bad in [
            json!({"sites": [], }),
            json!({"sites": [{"origin": 1}]}),
            json!({"sites": [{"origin": "https://a.example"}], "origin": "x"}),
            json!({"sites": "nope"}),
            json!({"origin": "https://a.example", "extra": true}),
            json!({"origin": "https://a.example", "account": 5}),
            json!({"origin": "https://a.example", "kind": "dp"}),
            json!({"origin": "https://a.example", "kind": "generic", "account": "x"}),
            json!({"origin": "https://a.example", "kind": "other"}),
            json!({}),
        ] {
            assert_eq!(
                call(&plane, "site_add", bad.clone()).await,
                invalid(),
                "{bad}"
            );
        }
        let mut full = Fake::new(vec![]);
        full.register_error = Some("LIMIT_EXCEEDED");
        let refused = call(&full, "site_add", json!({"origin": "https://a.example"})).await;
        assert_eq!(refused, json!({"status": "LIMIT_EXCEEDED", "limit": 50}));
        let mut broken = Fake::new(vec![]);
        broken.register_error = Some("INVALID_INPUT");
        assert_eq!(
            call(&broken, "site_add", json!({"origin": "https://a.example"})).await,
            invalid()
        );
    }

    #[tokio::test]
    async fn login_by_origin_registers_prepares_and_honours_force_only_as_a_boolean() {
        let plane = Fake::new(vec![]);
        let result = call(
            &plane,
            "site_login",
            json!({"origin": "https://new.example", "force": true}),
        )
        .await;
        assert_eq!(result["status"], "OK");
        assert_eq!(plane.world.lock().unwrap().registered.len(), 1);
        assert!(
            plane.world.lock().unwrap().opened[0].1,
            "force drops the saved sign-in"
        );
        assert_eq!(
            call(
                &plane,
                "site_login",
                json!({"origin": "https://new.example", "force": "yes"})
            )
            .await,
            invalid()
        );
        assert_eq!(
            call(
                &plane,
                "site_login",
                json!({"origin": "https://new.example", "site_id": "x"})
            )
            .await,
            invalid()
        );
        // The site is known by now, so naming it again registers nothing more.
        call(
            &plane,
            "site_login",
            json!({"origin": "https://new.example"}),
        )
        .await;
        assert_eq!(plane.world.lock().unwrap().registered.len(), 1);
        // A refusal names the site.
        let busy = Fake::new(vec![]).answering(SiteActivation::SiteBusy);
        let result = call(&busy, "site_login", json!({"origin": "https://x.example"})).await;
        assert_eq!(result["status"], "SITE_BUSY");
        assert!(result["site_id"].is_string());
        // A site that gave no answer to go by is no reason to have the person sign in.
        let silent = Fake::new(vec![]).answering(SiteActivation::Unconfirmed);
        let result = call(
            &silent,
            "site_login",
            json!({"origin": "https://x.example"}),
        )
        .await;
        assert_eq!(result["status"], "SITE_UNAVAILABLE");
        assert_eq!(result["data"]["reason"], "sign_in_not_confirmed");
        assert_eq!(result["data"]["saved_sign_in"], true);
        assert!(result.get("login_url").is_none());
    }

    #[tokio::test]
    async fn login_for_a_registered_site_reports_ready_or_hands_out_the_link() {
        let docs = site("Docs", "https://docs.example", Kind::Generic, None);
        // The site opens signed in: no link.
        let plane = Fake::new(vec![docs.clone()]).with_live(true, false, &docs);
        let ready = call(&plane, "site_login", json!({"site_id": "Docs"})).await;
        assert_eq!(ready["status"], "OK");
        assert_eq!(ready["auth_state"], "ready");
        assert!(ready.get("login_url").is_none());
        // It opens waiting for the person.
        let plane = Fake::new(vec![docs.clone()])
            .with_live(false, false, &docs)
            .answering(SiteActivation::Login("viewer".into()));
        let waiting = call(
            &plane,
            "site_login",
            json!({"site_id": "Docs", "force": true}),
        )
        .await;
        assert_eq!(waiting["status"], "OK");
        assert_eq!(waiting["login_url"], link(&docs));
        assert_eq!(waiting["control_url"], link(&docs));
        assert!(plane.world.lock().unwrap().opened[0].1);
        // A refusal is passed on, with no link.
        let plane = Fake::new(vec![docs.clone()]).answering(SiteActivation::LimitExceeded);
        let refused = call(&plane, "site_login", json!({"site_id": "Docs"})).await;
        assert_eq!(refused["status"], "LIMIT_EXCEEDED");
        assert!(refused.get("login_url").is_none());
        // Anything else in the request is refused before anything opens.
        let plane = Fake::new(vec![docs.clone()]);
        assert_eq!(
            call(
                &plane,
                "site_login",
                json!({"site_id": "Docs", "alias": "x"})
            )
            .await,
            invalid()
        );
        assert_eq!(
            call(&plane, "site_login", json!({"site_id": "Docs", "force": 1})).await,
            invalid()
        );
        assert!(plane.world.lock().unwrap().opened.is_empty());
    }

    #[tokio::test]
    async fn authenticate_accepts_only_signed_out_true_and_never_hands_out_a_link_for_a_signed_in_site(
    ) {
        let docs = site("Docs", "https://docs.example", Kind::Generic, None);
        let plane = Fake::new(vec![docs.clone()]).with_live(true, false, &docs);
        let ready = call(&plane, "authenticate", json!({"site_id": "Docs"})).await;
        assert_eq!(ready["status"], "OK");
        assert!(ready.get("login_url").is_none());
        assert!(!plane.world.lock().unwrap().opened[0].1);
        for bad in [
            json!({"signed_out": false}),
            json!({"signed_out": "true"}),
            json!({"force": true}),
        ] {
            let mut arguments = bad.clone();
            arguments["site_id"] = json!("Docs");
            assert_eq!(
                call(&plane, "authenticate", arguments).await,
                invalid(),
                "{bad}"
            );
        }
        // Reporting a signed-out application requests a fresh sign-in and the trusted link.
        let plane = Fake::new(vec![docs.clone()])
            .with_live(false, false, &docs)
            .answering(SiteActivation::Login("viewer".into()));
        let waiting = call(
            &plane,
            "authenticate",
            json!({"site_id": "Docs", "signed_out": true}),
        )
        .await;
        assert_eq!(waiting["login_url"], link(&docs));
        assert!(plane.world.lock().unwrap().opened[0].1);
        // Only this work session's browser is replaced (by the opening itself): nothing is closed for the member's
        // other work sessions on the word of one of them.
        assert!(plane.world.lock().unwrap().closed.is_empty());
    }

    #[tokio::test]
    async fn a_sign_in_pending_in_another_work_session_is_not_a_browser_of_this_one() {
        let docs = site("Docs", "https://docs.example", Kind::Generic, None);
        let plane = Fake::new(vec![docs.clone()]).with_live(false, false, &docs);
        plane.world.lock().unwrap().live.as_mut().unwrap().elsewhere = true;
        let status = call(&plane, "auth_status", json!({"site_id": "Docs"})).await;
        let list = call(&plane, "site_list", json!({})).await;
        let listed = list["sites"][0].clone();
        for record in [&status, &listed] {
            assert_eq!(record["auth_state"], "login_required", "{record}");
            assert_eq!(record["sign_in_pending"], "other_work_session", "{record}");
            assert_eq!(record["login_url"], link(&docs), "{record}");
            // No browser, page or controller of this work session is claimed.
            assert_eq!(record["active"], false, "{record}");
            assert_eq!(record["session_state"], "none", "{record}");
            assert_eq!(record["control"], "none", "{record}");
            assert!(record.get("control_url").is_none(), "{record}");
            assert!(record.get("page_ids_known").is_none(), "{record}");
        }
        // The two tools tell one site the same way.
        for key in [
            "auth_state",
            "state",
            "session_state",
            "control",
            "active",
            "reauth_required",
        ] {
            assert_eq!(status[key], listed[key], "{key}");
        }
    }

    #[tokio::test]
    async fn the_list_shows_every_open_site_and_the_site_closed_to_make_room() {
        let docs = site("Docs", "https://docs.example", Kind::Generic, None);
        let crm = site("Crm", "https://crm.example", Kind::Generic, None);
        let mail = site("Mail", "https://mail.example", Kind::Generic, None);
        let plane = Fake::new(vec![docs.clone(), crm.clone(), mail.clone()])
            .with_live(true, false, &docs)
            .also_live(false, &crm);
        plane
            .world
            .lock()
            .unwrap()
            .room_closed
            .insert(mail.site_id.to_string(), true);
        let listed = call(&plane, "site_list", json!({})).await;
        let by = |alias: &str| {
            listed["sites"]
                .as_array()
                .unwrap()
                .iter()
                .find(|record| record["alias"] == alias)
                .unwrap()
                .clone()
        };
        assert_eq!(
            (
                by("Docs")["auth_state"].clone(),
                by("Docs")["active"].clone()
            ),
            (json!("ready"), json!(true))
        );
        assert_eq!(
            (by("Crm")["auth_state"].clone(), by("Crm")["active"].clone()),
            (json!("login_required"), json!(true)),
            "each open site has its own state"
        );
        let closed = by("Mail");
        assert_eq!(closed["active"], false);
        assert_eq!(closed["closed_reason"], "capacity");
        assert_eq!(closed["saved_sign_in"], true);
        assert!(by("Docs").get("closed_reason").is_none());
        assert!(by("Crm").get("saved_sign_in").is_none());
    }

    #[tokio::test]
    async fn a_site_without_a_browser_still_says_what_is_saved_and_whether_it_can_be_used() {
        let usable = site("Mail", "https://a.example", Kind::Generic, None);
        let ended = site("Docs", "https://b.example", Kind::Generic, None);
        let nothing = site("Crm", "https://c.example", Kind::Generic, None);
        let open = site("Open", "https://d.example", Kind::Generic, None);
        let waiting = site("Wait", "https://e.example", Kind::Generic, None);
        let plane = Fake::new(vec![
            usable.clone(),
            ended.clone(),
            nothing.clone(),
            open.clone(),
        ])
        .with_saved(&usable, Saved::Usable)
        .with_saved(&ended, Saved::Ended("upstream_expired"))
        .with_live(true, false, &open);
        let listed = call(&plane, "site_list", json!({})).await;
        let by = |alias: &str| -> Value {
            listed["sites"]
                .as_array()
                .unwrap()
                .iter()
                .find(|record| record["alias"] == alias)
                .unwrap()
                .clone()
        };
        // Saved and usable by the look of it: not "none", no link (nothing to sign in to), not claimed as verified.
        let mail = by("Mail");
        assert_eq!(mail["auth_state"], "saved");
        assert_eq!(mail["state"], "saved");
        assert_eq!(mail["auth_evidence"], "saved_unverified");
        assert_eq!(mail["saved_sign_in"], true);
        assert_eq!(mail["restorable"], true);
        assert_eq!(mail["reauth_required"], false);
        assert_eq!(mail["active"], false);
        assert_eq!(mail["session_state"], "none");
        assert!(mail.get("login_url").is_none());
        // Saved but the application's own session ended: say so, and that the person has to sign in again.
        let docs = by("Docs");
        assert_eq!(docs["auth_state"], "expired");
        assert_eq!(docs["sign_in_ended"], "upstream_expired");
        assert_eq!(docs["saved_sign_in"], true);
        assert_eq!(docs["restorable"], false);
        assert_eq!(docs["reauth_required"], true);
        assert!(docs.get("auth_evidence").is_none());
        // Nothing saved.
        let crm = by("Crm");
        assert_eq!(crm["auth_state"], "none");
        assert_eq!(crm["saved_sign_in"], false);
        assert_eq!(crm["restorable"], false);
        assert_eq!(
            crm["reauth_required"], false,
            "a web application opens first and asks when it has to"
        );
        // An open, signed-in site needs nothing from the person.
        assert_eq!(by("Open")["reauth_required"], false);
        // One waiting for the person does.
        let pending = Fake::new(vec![waiting.clone()]).with_live(false, false, &waiting);
        let listed = call(&pending, "site_list", json!({})).await;
        assert_eq!(listed["sites"][0]["reauth_required"], true);
    }

    #[tokio::test]
    async fn a_signed_in_site_and_the_public_context_carry_the_browsers_locale_and_time_zone() {
        let docs = site("Docs", "https://docs.example", Kind::Generic, None);
        let plane = Fake::new(vec![docs.clone()]).with_live(true, false, &docs);
        plane.world.lock().unwrap().settings =
            Some(json!({"locale": "ko-KR", "timezone_id": "Asia/Seoul"}));
        plane.world.lock().unwrap().pages = Some(vec!["p1".into()]);
        let listed = call(&plane, "site_list", json!({})).await;
        let record = &listed["sites"][0];
        assert_eq!(
            (record["locale"].clone(), record["timezone_id"].clone()),
            (json!("ko-KR"), json!("Asia/Seoul"))
        );
        let closed = Fake::new(vec![docs.clone()]);
        closed.world.lock().unwrap().settings = Some(json!({"locale": "ko-KR"}));
        let listed = call(&closed, "site_list", json!({})).await;
        assert!(
            listed["sites"][0].get("locale").is_none(),
            "a site with no browser has no settings to show"
        );
    }

    #[tokio::test]
    async fn opening_a_site_names_what_was_closed_to_make_room_once() {
        let docs = site("Docs", "https://docs.example", Kind::Generic, None);
        let crm = site("Crm", "https://crm.example", Kind::Generic, None);
        let plane = Fake::new(vec![docs.clone(), crm.clone()])
            .with_live(true, false, &docs)
            .answering(SiteActivation::Ready);
        plane
            .world
            .lock()
            .unwrap()
            .made_room
            .push((crm.site_id.to_string(), true));
        let opened = call(&plane, "site_login", json!({"site_id": "Docs"})).await;
        assert_eq!(opened["status"], "OK");
        assert_eq!(
            opened["closed_to_make_room"],
            json!([{"site_id": crm.site_id.to_string(), "saved_sign_in": true}])
        );
        let again = call(&plane, "site_login", json!({"site_id": "Docs"})).await;
        assert!(again.get("closed_to_make_room").is_none(), "reported once");
    }

    #[tokio::test]
    async fn closing_keeps_the_saved_sign_in_and_logout_discards_it() {
        let docs = site("Docs", "https://docs.example", Kind::Generic, None);
        let plane = Fake::new(vec![docs.clone()]);
        let closed = call(&plane, "site_close", json!({"site_id": "Docs"})).await;
        assert_eq!(closed, json!({"status": "OK", "site_id": docs.site_id}));
        assert!(plane.world.lock().unwrap().forgotten.is_empty());
        // A logout is this work session's too: its browser ends, and nobody is signed out of anything.
        let out = call(&plane, "logout", json!({"site_id": "Docs"})).await;
        assert_eq!(out["status"], "OK");
        assert_eq!(out["scope"], "work_session");
        assert_eq!(plane.world.lock().unwrap().closed.len(), 2);
        assert!(plane.world.lock().unwrap().forgotten.is_empty());
        // Only the logout that says so signs the member out: every work session's browser, and the saved sign-in.
        let out = call(
            &plane,
            "logout",
            json!({"site_id": "Docs", "all_work_sessions": true}),
        )
        .await;
        assert_eq!(out["status"], "OK");
        assert_eq!(out["scope"], "member");
        assert_eq!(plane.world.lock().unwrap().closed.len(), 3);
        assert_eq!(plane.world.lock().unwrap().forgotten.len(), 1);
        for bad in [json!(false), json!("true"), json!(1)] {
            assert_eq!(
                call(
                    &plane,
                    "logout",
                    json!({"site_id": "Docs", "all_work_sessions": bad})
                )
                .await,
                invalid()
            );
        }
        // Closing a site never takes the member-wide form.
        assert_eq!(
            call(
                &plane,
                "site_close",
                json!({"site_id": "Docs", "all_work_sessions": true})
            )
            .await,
            invalid()
        );
        let mut stuck = Fake::new(vec![docs.clone()]);
        stuck.close_clean = false;
        assert_eq!(
            call(&stuck, "site_close", json!({"site_id": "Docs"})).await["status"],
            "OUTCOME_UNKNOWN"
        );
        assert_eq!(
            call(&stuck, "logout", json!({})).await["status"],
            "OUTCOME_UNKNOWN"
        );
        let mut unforgotten = Fake::new(vec![docs.clone()]);
        unforgotten.forget_clean = false;
        assert_eq!(
            call(&unforgotten, "logout", json!({})).await["status"],
            "OK"
        );
        assert_eq!(
            call(
                &unforgotten,
                "logout",
                json!({"site_id": "Docs", "all_work_sessions": true})
            )
            .await["status"],
            "OUTCOME_UNKNOWN"
        );
        assert_eq!(
            call(&plane, "site_close", json!({"site_id": "Docs", "x": 1})).await,
            invalid()
        );
    }

    #[tokio::test]
    async fn the_list_names_the_public_context_and_every_page_of_every_browser() {
        let docs = site("Docs", "https://docs.example", Kind::Generic, None);
        let idle = Fake::new(vec![docs.clone()]);
        let listed = call(&idle, "site_list", json!({})).await;
        assert_eq!(
            listed["public_context"],
            json!({"state": "idle", "page_ids": []})
        );
        assert_eq!(listed["pages"], json!([]));
        let both = Fake::new(vec![docs.clone()])
            .with_live(true, false, &docs)
            .with_pages(&["p1", "p2"])
            .with_public(&["w1"]);
        let listed = call(&both, "site_list", json!({})).await;
        assert_eq!(listed["sites"][0]["page_ids"], json!(["p1", "p2"]));
        assert_eq!(
            listed["public_context"],
            json!({"context_id": PUBLIC, "state": "ready", "page_ids": ["w1"]})
        );
        assert_eq!(
            listed["pages"],
            json!([
                {"page_id": "p1", "site_id": docs.site_id},
                {"page_id": "p2", "site_id": docs.site_id},
                {"page_id": "w1", "context_id": PUBLIC},
            ])
        );
        // A context whose browser shows no page is not usable.
        let blank = Fake::new(vec![]).with_public(&[]);
        let listed = call(&blank, "site_list", json!({})).await;
        assert_eq!(listed["public_context"]["state"], "unavailable");
        // A site that is not open lists no pages.
        let closed = Fake::new(vec![docs.clone()]).with_pages(&["p9"]);
        let listed = call(&closed, "site_list", json!({})).await;
        assert!(
            listed["sites"][0]["page_ids"].is_null() || listed["sites"][0]["page_ids"] == json!([])
        );
    }

    // Real use (2026-12-19): auth_status and site_list showed an empty page_ids while the work's browser had pages open.
    #[tokio::test]
    async fn an_open_browsers_pages_are_listed_by_the_status_and_an_unknown_answer_is_not_an_empty_one(
    ) {
        let docs = site("Docs", "https://docs.example", Kind::Generic, None);
        let open = Fake::new(vec![docs.clone()])
            .with_live(true, true, &docs)
            .with_pages(&["p1", "p2"]);
        let status = call(&open, "auth_status", json!({"site_id": "Docs"})).await;
        assert_eq!(status["page_ids"], json!(["p1", "p2"]), "{status}");
        assert!(status.get("page_ids_known").is_none(), "{status}");
        // The browser is open but could not say which pages it has: that is not "no pages".
        let silent = Fake::new(vec![docs.clone()]).with_live(true, true, &docs);
        let status = call(&silent, "auth_status", json!({"site_id": "Docs"})).await;
        assert_eq!(status["page_ids"], json!([]), "{status}");
        assert_eq!(status["page_ids_known"], json!(false), "{status}");
        let listed = call(&silent, "site_list", json!({})).await;
        assert_eq!(listed["sites"][0]["page_ids"], json!([]), "{listed}");
        assert_eq!(
            listed["sites"][0]["page_ids_known"],
            json!(false),
            "{listed}"
        );
        // A site with no browser open has no pages to be unknown about.
        let closed = Fake::new(vec![docs.clone()]).with_pages(&["p9"]);
        let status = call(&closed, "auth_status", json!({"site_id": "Docs"})).await;
        assert_eq!(status["page_ids"], json!([]), "{status}");
        assert!(status.get("page_ids_known").is_none(), "{status}");
    }

    #[tokio::test]
    async fn invalid_logout_keeps_the_only_public_browser() {
        let plane = Fake::new(vec![]).with_public(&["w1"]);
        let answer = call(&plane, "logout", json!({"x": 1})).await;
        assert_eq!(plane.world.lock().unwrap().public_closed, 0);
        assert_eq!(answer, invalid());
    }

    #[tokio::test]
    async fn the_public_context_ends_by_its_identifier_and_with_a_logout_that_names_no_site() {
        let docs = site("Docs", "https://docs.example", Kind::Generic, None);
        let mail = site("Mail", "https://mail.example", Kind::Generic, None);
        // Closing it by its identifier takes nothing but the context.
        let plane = Fake::new(vec![docs.clone()]).with_public(&["w1"]);
        let closed = call(&plane, "site_close", json!({"site_id": PUBLIC})).await;
        assert_eq!(closed, json!({"status": "OK", "site_id": PUBLIC}));
        assert!(plane.world.lock().unwrap().closed.is_empty());
        assert_eq!(plane.world.lock().unwrap().public_closed, 1);
        // The same call with a second argument is refused and leaves the context.
        let plane = Fake::new(vec![docs.clone()]).with_public(&["w1"]);
        assert_eq!(
            call(&plane, "site_close", json!({"site_id": PUBLIC, "x": 1})).await,
            invalid()
        );
        assert_eq!(plane.world.lock().unwrap().public_closed, 0);
        // A context that does not end cleanly is an unknown outcome.
        let plane = Fake::new(vec![]).with_public(&["w1"]);
        plane.world.lock().unwrap().public_unclean = true;
        assert_eq!(
            call(&plane, "site_close", json!({"site_id": PUBLIC})).await["status"],
            "OUTCOME_UNKNOWN"
        );
        // A logout with a site also ends the public context.
        let plane = Fake::new(vec![docs.clone()]).with_public(&["w1"]);
        let out = call(&plane, "logout", json!({})).await;
        assert_eq!(out["status"], "OK");
        assert!(plane.world.lock().unwrap().forgotten.is_empty());
        assert_eq!(plane.world.lock().unwrap().public_closed, 1);
        // A logout that names a site is that site's alone.
        let plane = Fake::new(vec![docs.clone(), mail.clone()]).with_public(&["w1"]);
        let out = call(&plane, "logout", json!({"site_id": "Docs"})).await;
        assert_eq!(out["status"], "OK");
        assert_eq!(plane.world.lock().unwrap().public_closed, 0);
        // Several sites and none open: the logout is the public context's.
        let plane = Fake::new(vec![docs.clone(), mail.clone()]).with_public(&["w1"]);
        assert_eq!(call(&plane, "logout", json!({})).await["status"], "OK");
        assert!(plane.world.lock().unwrap().forgotten.is_empty());
        assert_eq!(plane.world.lock().unwrap().public_closed, 1);
        let plane = Fake::new(vec![docs.clone(), mail.clone()]).with_public(&["w1"]);
        assert_eq!(call(&plane, "logout", json!({"x": 1})).await, invalid());
        // With no context there is nothing public to end, and the sites answer as before.
        let plane = Fake::new(vec![docs.clone(), mail.clone()]);
        assert_eq!(
            call(&plane, "logout", json!({})).await["status"],
            "SITE_REQUIRED"
        );
        // An unclean public end turns a clean logout into an unknown outcome.
        let plane = Fake::new(vec![docs.clone()]).with_public(&["w1"]);
        plane.world.lock().unwrap().public_unclean = true;
        assert_eq!(
            call(&plane, "logout", json!({})).await["status"],
            "OUTCOME_UNKNOWN"
        );
    }

    #[tokio::test]
    async fn control_is_requested_for_a_named_open_site_and_only_when_the_person_does_not_have_it_yet(
    ) {
        let docs = site("Docs", "https://docs.example", Kind::Generic, None);
        let mail = site("Mail", "https://mail.example", Kind::Generic, None);
        // It needs a site, and nothing else.
        let plane = Fake::new(vec![docs.clone()]).with_live(false, false, &docs);
        assert_eq!(
            call(&plane, "site_request_control", json!({})).await,
            invalid()
        );
        assert_eq!(
            call(
                &plane,
                "site_request_control",
                json!({"site_id": "Docs", "x": 1})
            )
            .await,
            invalid()
        );
        // The person already has the browser: the answer says where to continue.
        let answer = call(&plane, "site_request_control", json!({"site_id": "Docs"})).await;
        assert_eq!(answer["status"], "OK", "{answer}");
        assert_eq!(answer["control"], "human");
        assert_eq!(answer["control_url"], link(&docs));
        assert_eq!(answer["login_url"], link(&docs));
        assert_eq!(plane.world.lock().unwrap().takeovers, 0);
        // The AI has a signed-in browser: the worker hands the same session to the person.
        let ai = Fake::new(vec![docs.clone()]).with_live(true, false, &docs);
        // The worker could not: the answer says so and the AI keeps the browser.
        let answer = call(&ai, "site_request_control", json!({"site_id": "Docs"})).await;
        assert_eq!(
            answer,
            json!({"status": "CONTROL_UNAVAILABLE", "site_id": docs.site_id})
        );
        for (outcome, status) in [
            (Takeover::Busy, "BUSY"),
            (Takeover::Required, "SESSION_REQUIRED"),
        ] {
            let plane = Fake::new(vec![docs.clone()])
                .with_live(true, false, &docs)
                .taking(outcome);
            let answer = call(&plane, "site_request_control", json!({"site_id": "Docs"})).await;
            assert_eq!(answer, json!({"status": status, "site_id": docs.site_id}));
            let state = plane.live("alice").await.unwrap();
            assert!(
                state.ready,
                "a refused hand-over leaves the browser with the AI"
            );
        }
        let taken = Fake::new(vec![docs.clone()])
            .with_live(true, false, &docs)
            .taking(Takeover::Taken);
        let answer = call(&taken, "site_request_control", json!({"site_id": "Docs"})).await;
        assert_eq!(answer["status"], "OK", "{answer}");
        assert_eq!(answer["control"], "human");
        assert_eq!(answer["auth_state"], "login_required");
        assert_eq!(answer["control_url"], link(&docs));
        assert_eq!(answer["login_url"], link(&docs));
        assert_eq!(taken.world.lock().unwrap().takeovers, 1);
        // Asked again, the person already has it: no second hand-over.
        let again = call(&taken, "site_request_control", json!({"site_id": "Docs"})).await;
        assert_eq!(again["control"], "human", "{again}");
        assert_eq!(taken.world.lock().unwrap().takeovers, 1);
        // A site that is not open, or another site's browser, has no session to hand over.
        let other = Fake::new(vec![docs.clone(), mail.clone()]).with_live(true, false, &mail);
        for plane in [&other, &Fake::new(vec![docs.clone()])] {
            let answer = call(plane, "site_request_control", json!({"site_id": "Docs"})).await;
            assert_eq!(
                answer,
                json!({"status": "SESSION_REQUIRED", "site_id": docs.site_id})
            );
            assert_eq!(plane.world.lock().unwrap().takeovers, 0);
        }
        let unknown = call(&ai, "site_request_control", json!({"site_id": "Nowhere"})).await;
        assert_eq!(unknown["status"], "SITE_UNAVAILABLE");
    }

    #[tokio::test]
    async fn update_and_remove_need_an_explicit_site_and_a_valid_change() {
        let docs = site("Docs", "https://docs.example", Kind::Generic, None);
        let plane = Fake::new(vec![docs.clone()]);
        assert_eq!(
            call(&plane, "site_update", json!({"alias": "x"})).await,
            invalid()
        );
        assert_eq!(call(&plane, "site_remove", json!({})).await, invalid());
        assert_eq!(
            call(
                &plane,
                "site_remove",
                json!({"site_id": "Docs", "alias": "x"})
            )
            .await,
            invalid()
        );
        for bad in [
            json!({}),
            json!({"kind": "dp"}),
            json!({"alias": 3}),
            json!({"origin": []}),
        ] {
            let mut arguments = bad.clone();
            arguments["site_id"] = json!("Docs");
            assert_eq!(
                call(&plane, "site_update", arguments).await,
                invalid(),
                "{bad}"
            );
        }
        assert!(plane.world.lock().unwrap().amended.is_empty());
        let updated = call(
            &plane,
            "site_update",
            json!({"site_id": "Docs", "alias": "Manuals"}),
        )
        .await;
        assert_eq!(updated["status"], "OK");
        assert_eq!(updated["alias"], "Manuals");
        assert_eq!(updated["site_id"], json!(docs.site_id));
        let removed = call(&plane, "site_remove", json!({"site_id": "Manuals"})).await;
        assert_eq!(removed, json!({"status": "OK", "site_id": docs.site_id}));
        assert!(plane.world.lock().unwrap().sites.is_empty());
        let (id, change) = plane.world.lock().unwrap().amended.pop().unwrap();
        assert_eq!(id, docs.site_id);
        assert!(change.is_none(), "removal is a deletion, not a change");
    }
}
