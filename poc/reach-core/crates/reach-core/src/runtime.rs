//! The Core's own runtime behind the gateway: which member a connection belongs to, and what a member's tool call reaches.
//!
//! A connection is bound to the member who approved it. The approval proof is the member's console cookie on the request
//! that resumes the authorization (the trusted consent page has already put the member's decision in front of that
//! request); the binding is kept with the grant (`persistence_extra`) as the member's id and the fingerprint of the
//! member's invitation, so a grant survives a restart and ends when the member is removed or the invitation is rotated.
pub(crate) mod portal;
use crate::{
    artifacts, desktop, pages,
    tools::{self, Plane},
    work,
};
use futures_util::future::BoxFuture;
use reach_gateway::member::team::Engine;
use reach_gateway::{
    catalog,
    mcp::{BindingCapabilities, BindingReply, BindingRuntime, Identity, ToolCall},
    member::MemberAuth,
    oauth::{
        Approval, ClientMetadata, Enrollment, EnrollmentRuntime, GrantAuthorizer, GrantEnd,
        StoredGrant,
    },
};
use reach_lease::work::WorkRegistry;
use reach_sync::Mutex;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// The profile a signed-in member's tools are listed under until the native catalogs are bound.
const PROFILE: &str = "registered_workspace_with_public_context";

/// Ends the MCP sessions of one connection and says how many there were.
type EndSessions = Box<dyn Fn(&str) -> usize + Send + Sync>;

pub(crate) struct CoreRuntime {
    auth: MemberAuth,
    /// Connections approved since the start, by connection id; a grant restored after a restart carries its own record.
    approved: Mutex<HashMap<Uuid, String>>,
    enrollment: OnceLock<GrantAuthorizer>,
    /// Ends the MCP sessions of a connection whose grant ended (bound once the MCP endpoint exists).
    sessions: OnceLock<EndSessions>,
    /// What the member's tools act on; without it no tool is served.
    plane: Option<Arc<dyn Plane>>,
    native_reads: bool,
    /// The member's desktops, when the deployment serves any.
    desktop: Option<desktop::Desktop>,
    /// The whole resource reads under way, by member.
    whole_reads: artifacts::WholeReads,
    /// The work sessions of the members' jobs. Without it every call is one job's: the plane is used as it is.
    works: Option<Arc<WorkRegistry>>,
    /// What a call that names no work session gets.
    binding: crate::config::WorkBinding,
    /// Whether every work-scoped call is written to the journal with the work session it was bound to.
    audit: crate::config::WorkAudit,
    /// The ways each connection has bound its calls so far (`connection:how`), so that the journal says once how a client
    /// uses work sessions: it names them, leaves them out and is served by the default one, or is refused.
    noted: Mutex<HashSet<String>>,
    restart: Option<Arc<crate::restart::Restart>>,
}

/// The member record a grant carries, in the form the Node gateway wrote (`{"m":member,"f":fingerprint}`), so a
/// grant outlives a move between the two gateways in either direction.
fn record(member: &str, fingerprint: &str) -> String {
    json!({"m": member, "f": fingerprint}).to_string()
}

fn parse(extra: &str) -> Option<(String, String)> {
    let value: Value = serde_json::from_str(extra).ok()?;
    let object = value.as_object().filter(|object| {
        object.len() == 2 || (object.len() == 3 && object.get("team").is_some_and(Value::is_string))
    })?;
    Some((
        object.get("m")?.as_str()?.to_owned(),
        object.get("f")?.as_str()?.to_owned(),
    ))
}

impl CoreRuntime {
    pub(crate) fn new(auth: MemberAuth) -> Self {
        CoreRuntime {
            auth,
            approved: Mutex::new(HashMap::new()),
            enrollment: OnceLock::new(),
            sessions: OnceLock::new(),
            plane: None,
            native_reads: false,
            desktop: None,
            whole_reads: artifacts::WholeReads::default(),
            works: None,
            binding: crate::config::WorkBinding::Default,
            audit: crate::config::WorkAudit::Off,
            noted: Mutex::new(HashSet::new()),
            restart: None,
        }
    }

    /// Counts the calls under way and refuses new ones while the Core makes room for a restart.
    pub(crate) fn with_restart(mut self, restart: Arc<crate::restart::Restart>) -> Self {
        self.restart = Some(restart);
        self
    }

    /// Whether the journal gets a line for every work-scoped call.
    pub(crate) fn with_audit(mut self, audit: crate::config::WorkAudit) -> Self {
        self.audit = audit;
        self
    }

    /// One line for one call, when the deployment asks for it: the connection and the work session by the start of their
    /// identifiers (never a whole one), the tool, and what happened to the call's binding (`named`, `default`,
    /// `refused` or `refused_<reason>`; `work` is `none` where no work session took the call).
    fn note_call(&self, call: &ToolCall<'_>, work: Option<&str>, how: &str) {
        if self.audit != crate::config::WorkAudit::Calls {
            return;
        }
        let short: String = call.identity.connection.chars().take(8).collect();
        let request: String = call.correlation.chars().take(8).collect();
        let work: String = work
            .map(|id| id.trim_start_matches("ws_").chars().take(8).collect())
            .unwrap_or_else(|| "none".to_owned());
        crate::observe::event(
            "work_call",
            &[
                ("connection", &short),
                ("work", &work),
                ("tool", &call.name),
                ("how", &how),
                ("request", &request),
            ],
        );
    }

    /// Binds what ends a connection's MCP sessions when its grant ends.
    pub(crate) fn bind_sessions(&self, end: impl Fn(&str) -> usize + Send + Sync + 'static) {
        let _ = self.sessions.set(Box::new(end));
    }

    /// Whether a call that names no work session is served by the connection's default one or refused.
    pub(crate) fn with_binding(mut self, binding: crate::config::WorkBinding) -> Self {
        self.binding = binding;
        self
    }

    /// Writes to the journal, once per connection and way, how the connection binds its calls to work sessions. A
    /// connection is named by the start of its identifier only.
    fn note_binding(&self, connection: &str, how: &str) {
        let key = format!("{connection}:{how}");
        let mut noted = self.noted.lock().unwrap();
        if noted.len() >= 4096 {
            noted.clear();
        }
        if noted.insert(key) {
            let short: String = connection.chars().take(8).collect();
            crate::observe::event("work_binding", &[("connection", &short), ("how", &how)]);
        }
    }

    /// Binds every browser, page and artifact call to a work session.
    pub(crate) fn with_works(mut self, works: Arc<WorkRegistry>) -> Self {
        self.works = Some(works);
        self
    }

    pub(crate) fn with_desktop(mut self, desktop: desktop::Desktop) -> Self {
        self.desktop = Some(desktop);
        self
    }

    pub(crate) fn with_native_reads(mut self, enabled: bool) -> Self {
        self.native_reads = enabled;
        self
    }

    /// Binds the tools to the Core's sites and workers.
    pub(crate) fn with_plane(mut self, plane: Arc<dyn Plane>) -> Self {
        self.plane = Some(plane);
        self
    }

    /// The enrollment whose tokens this runtime authorizes (it is built with this runtime, so it is set afterwards).
    pub(crate) fn serve(&self, enrollment: &Enrollment) {
        let _ = self.enrollment.set(enrollment.grant_authorizer());
    }

    /// The member a record names, while that member and invitation still exist.
    fn member_of(&self, extra: &str) -> Option<String> {
        let (member, fingerprint) = parse(extra)?;
        let data: Value = serde_json::from_str(extra).ok()?;
        if let Some(t) = data.get("team") {
            if self.auth.team_of(&member)?.team != t.as_str()? {
                return None;
            }
        }
        (self.auth.scope_access(&member).as_deref() == Some(&fingerprint)
            || (data.get("team").is_none() && self.auth.accepts_legacy(&member, &fingerprint)))
        .then_some(member)
    }
}

/// Ends every work session one connection opened, with its browsers. `false` when one of them could not be ended yet.
async fn end_works_of(
    works: &WorkRegistry,
    plane: Option<&Arc<dyn Plane>>,
    member: &str,
    connection: &str,
    closed: &mut Vec<String>,
) -> bool {
    let Ok(open) = works.open_of(member) else {
        return false;
    };
    let mut ended = true;
    // Closed already, and something of it was not cleaned up the last time.
    if let Some(plane) = plane {
        for id in closed.iter() {
            ended &= plane.close_work(member, id).await;
        }
    }
    for record in open.iter().filter(|record| record.principal == connection) {
        let id = record.id.to_string();
        if works.close(member, connection, &id).is_err() {
            ended = false;
            continue;
        }
        if let Some(plane) = plane {
            if !plane.close_work(member, &id).await {
                ended = false;
                closed.push(id);
            }
        }
    }
    ended
}

impl EnrollmentRuntime for CoreRuntime {
    fn approve<'a>(&'a self, request: Approval<'a>) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let Some(member) = self.auth.identify(&request.request.headers) else {
                return false;
            };
            if self.auth.scope_access(&member).is_none() {
                return false;
            }
            self.approved
                .lock()
                .unwrap()
                .insert(request.connection, member);
            true
        })
    }

    fn validate<'a>(
        &'a self,
        grant: &'a StoredGrant,
        cancellation: CancellationToken,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            !cancellation.is_cancelled()
                && grant
                    .extra
                    .as_deref()
                    .is_some_and(|extra| self.member_of(extra).is_some())
        })
    }

    fn abandon(&self, connection: Uuid) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.approved.lock().unwrap().remove(&connection);
        })
    }

    fn revoked<'a>(&'a self, grant: &'a StoredGrant, reason: GrantEnd) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if let Ok(connection) = grant.id.parse::<Uuid>() {
                self.approved.lock().unwrap().remove(&connection);
            }
            let why = match reason {
                GrantEnd::Expired => "expired",
                GrantEnd::ClientRevoked => "revoked",
                // A refresh token that had been exchanged before was used again: somebody else may hold it.
                GrantEnd::Replay => "refresh_token_reused",
                GrantEnd::RefreshFailed => "refresh_failed",
                GrantEnd::Terminal => "member_ended",
            };
            // The tokens are gone; so is what was admitted with them: calls in flight are cancelled and open streams end.
            if let Some(end) = self.sessions.get() {
                let ended = end(&grant.id);
                let short: String = grant.id.chars().take(8).collect();
                crate::observe::event(
                    "connection_revoked",
                    &[
                        ("connection", &short),
                        ("sessions", &ended),
                        ("reason", &why),
                    ],
                );
            }
            // No other connection can reach the work sessions this one opened: they end with it, and their browsers
            // with them. Saved sign-ins stay the member's.
            let member = grant
                .extra
                .as_deref()
                .and_then(parse)
                .map(|(member, _)| member);
            if let (Some(works), Some(member)) = (&self.works, member) {
                let (works, plane, grant) = (works.clone(), self.plane.clone(), grant.id.clone());
                let mut closed = Vec::new();
                if !end_works_of(&works, plane.as_ref(), &member, &grant, &mut closed).await {
                    // The connection is refused already; what it opened must not live on because the store could not be
                    // written just now.
                    tokio::spawn(async move {
                        let mut pause = Duration::from_secs(1);
                        loop {
                            tokio::time::sleep(pause).await;
                            let plane = plane.as_ref();
                            if end_works_of(&works, plane, &member, &grant, &mut closed).await {
                                break;
                            }
                            pause = (pause * 2).min(Duration::from_secs(60));
                        }
                    });
                }
            }
        })
    }

    fn client_metadata<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Option<ClientMetadata>> {
        // A client named by an HTTPS address is resolved by the gateway's own metadata resolver (`client_metadata`
        // in the configuration); this hook is only asked when none is configured, and then no client is named that way.
        Box::pin(async { None })
    }

    fn persistence_extra(&self, connection: Uuid) -> Option<String> {
        let member = self.approved.lock().unwrap().get(&connection)?.clone();
        let f = self.auth.scope_access(&member)?;
        Some(match self.auth.team_of(&member) {
            Some(row) => json!({"m":member,"f":f,"team":row.team}).to_string(),
            None => record(&member, &f),
        })
    }

    fn account_count(&self) -> Option<usize> {
        Some(self.auth.account_count())
    }
    fn account_key(&self, key: &str) -> String {
        self.auth.credential_of(key).0
    }
    fn member_key(&self, extra: &str) -> Option<String> {
        parse(extra).map(|(member, _)| self.auth.credential_of(&member).0)
    }

    fn persist_grant(&self, connection: Uuid) -> bool {
        self.approved.lock().unwrap().contains_key(&connection)
    }
}

impl BindingRuntime for CoreRuntime {
    fn authorize<'a>(&'a self, bearer: &'a str) -> BoxFuture<'a, Option<Identity>> {
        Box::pin(async move {
            let (connection, extra) = self.enrollment.get()?.authorize_grant(bearer)?;
            let member = self.member_of(&extra?)?;
            Some(Identity { member, connection })
        })
    }

    fn tool_enabled(&self, identity: &Identity, name: &str) -> bool {
        let key = &identity.member;
        if catalog::is_work_tool(name) || artifacts::is_artifact_tool(name) {
            return self.auth.scope_access(key).is_some();
        }
        if matches!(name, "native_preview_query" | "execute_operation") {
            return self.auth.allows(key, Engine::Api);
        }
        if desktop::is_desktop_tool(name) {
            return self.auth.allows(key, Engine::Rdp);
        }
        self.auth.allows(key, Engine::Browser)
            // The applications of a person and the sign-in to them, which Native API stands on as well.
            || (tools::is_site_tool(name) && self.auth.signs_in(key))
            || (self.auth.allows(key, Engine::Rdp)
                && self.desktop.as_ref().is_some_and(|d| d.has_targets(key))
                && desktop::routed(name))
    }
    fn capabilities(&self, identity: &Identity) -> Option<BindingCapabilities> {
        self.auth.scope_access(&identity.member)?;
        let desktop = self.auth.allows(&identity.member, Engine::Rdp)
            && self
                .desktop
                .as_ref()
                .is_some_and(|desktop| desktop.has_targets(&identity.member));
        let native = self.auth.allows(&identity.member, Engine::Api)
            && self.native_reads
            && self.plane.as_ref().is_some_and(|plane| {
                plane
                    .sites(&identity.member)
                    .is_ok_and(|sites| sites.iter().any(crate::native::eligible))
            });
        Some(BindingCapabilities {
            profile: match (desktop, native) {
                (true, true) => "desktop_with_native_preview",
                (false, true) => "registered_workspace_with_native_preview",
                (true, false) => "desktop",
                (false, false) => PROFILE,
            },
        })
    }

    fn tool<'a>(&'a self, call: ToolCall<'a>) -> BoxFuture<'a, BindingReply> {
        Box::pin(async move {
            let _under_way = match &self.restart {
                Some(restart) => match restart.enter() {
                    Some(under) => Some(under),
                    None => return crate::restart::coming_back(),
                },
                None => None,
            };
            let (name, links) = (call.name, call.resource_links);
            let reply = crate::admission::answer(
                call.cancellation.clone(),
                call.deadline,
                self.dispatch(call),
            )
            .await;
            if links {
                artifacts::linked(name, reply)
            } else {
                reply
            }
        })
    }

    fn resource<'a>(
        &'a self,
        identity: &'a Identity,
        _session: &'a str,
        uri: &'a str,
    ) -> BoxFuture<'a, Option<Value>> {
        Box::pin(async move {
            // Reading a file is work under way like a call: a restart waits for it, and takes no new one on its way out.
            let _under_way = match &self.restart {
                Some(restart) => match restart.enter() {
                    Some(under) => Some(under),
                    None => return Some(artifacts::coming_back()),
                },
                None => None,
            };
            let member = &identity.member;
            self.auth.scope_access(member)?;
            let wanted = artifacts::parse_resource(uri)?;
            if wanted.work.is_none() && self.binding == crate::config::WorkBinding::Required {
                return None;
            }
            let scope = match &self.works {
                Some(works) => {
                    match works.scope(member, &identity.connection, wanted.work.as_deref()) {
                        Ok(scope) => Some(scope),
                        // The Work has ended: what it left the member is still read by its own link.
                        Err(_) if wanted.work.is_some() => {
                            let _place = self.whole_reads.enter(member)?;
                            let plane = self.plane.as_deref()?;
                            return artifacts::left_resource(plane, member, &wanted, uri).await;
                        }
                        Err(_) => return None,
                    }
                }
                None => None,
            };
            // A whole read copies and encodes up to 8 MiB, so a member has only a few under way at once.
            let _place = if wanted.whole() {
                match self.whole_reads.enter(member) {
                    Some(place) => Some(place),
                    None => return Some(artifacts::busy()),
                }
            } else {
                None
            };
            let scoped = scope
                .as_ref()
                .and_then(|scope| self.plane.as_ref()?.scoped(&scope.work));
            // The Work is in use while something of it is read: it does not end as an idle one meanwhile.
            let _running = scope
                .as_ref()
                .and_then(|scope| Some(self.works.as_ref()?.running(&scope.work)));
            let plane = scoped.as_deref().or(self.plane.as_deref());
            let answer = async {
                if let (Some(desktop), Some(site)) = (&self.desktop, wanted.site.as_deref()) {
                    if let Some(answer) = desktop
                        .scoped(scope.clone())
                        .resource(member, site, &wanted, uri, plane)
                        .await
                    {
                        return answer;
                    }
                }
                artifacts::member_resource(plane?, member, &wanted, uri).await
            }
            .await;
            if let (Some(works), Some(scope)) = (&self.works, scope) {
                if !works.current(&scope) {
                    return None;
                }
            }
            answer
        })
    }
}

impl CoreRuntime {
    fn dispatch<'a>(&'a self, mut call: ToolCall<'a>) -> BoxFuture<'a, BindingReply> {
        Box::pin(async move {
            // A grant outlives neither its member nor the invitation it was approved under.
            if self.auth.scope_access(&call.identity.member).is_none() {
                return BindingReply::Status(json!({"status": "AUTH_REQUIRED"}));
            }
            if !self.tool_enabled(call.identity, call.name) {
                return BindingReply::Status(tools::status("ROUTE_UNAVAILABLE"));
            }
            if catalog::is_work_tool(call.name) {
                let Some(works) = &self.works else {
                    return BindingReply::Status(json!({"status": "ROUTE_UNAVAILABLE"}));
                };
                let result = work::tool(
                    works,
                    self.plane.as_deref(),
                    &call.identity.member,
                    &call.identity.connection,
                    call.name,
                    call.arguments,
                )
                .await;
                // Its desktops end with it, also when something else of it is still being cleaned up.
                if call.name == "work_close" && result["data"]["state"] == "closed" {
                    if let Some(desktop) = &self.desktop {
                        desktop.manager.close_ended().await;
                    }
                }
                return BindingReply::Status(result);
            }
            // The work session the call names is not an argument of anything below it.
            let scoped_call = catalog::work_scoped(call.name);
            let named = if self.works.is_some() && scoped_call {
                match work::take_argument(&mut call.arguments) {
                    Ok(named) => named,
                    Err(refused) => {
                        if let Some(reason) = refused["data"]["reason"].as_str() {
                            let how = format!("refused_{reason}");
                            self.note_call(&call, None, &how);
                        }
                        return BindingReply::Status(refused);
                    }
                }
            } else {
                None
            };
            // A member read must never create a default Work or borrow an open one.
            if let Some(works) = &self.works {
                let member = &call.identity.member;
                if matches!(
                    call.name,
                    "artifact_list" | "artifact_fetch" | "artifact_view"
                ) && named.as_deref().is_none_or(|id| {
                    works
                        .closed_of(member)
                        .is_ok_and(|ids| ids.iter().any(|w| w == id))
                }) {
                    let Some(plane) = self.plane.as_deref() else {
                        return BindingReply::Status(tools::status("ROUTE_UNAVAILABLE"));
                    };
                    self.note_call(&call, None, "member");
                    let gone = || BindingReply::Status(tools::status("ARTIFACT_UNAVAILABLE"));
                    let id = call.arguments.get("id").cloned();
                    // A call that names an ended Work gets what that Work left and nothing of another one.
                    let (other, listing) = match &named {
                        Some(work) if call.name != "artifact_list" => {
                            let left =
                                artifacts::artifact_tool(plane, member, "artifact_list", json!({}))
                                    .await;
                            let own = matches!(&left, Some(BindingReply::Status(body))
                                if body["data"]["artifacts"].as_array().is_some_and(|rows| rows
                                    .iter()
                                    .any(|row| Some(&row["id"]) == id.as_ref()
                                        && row["work_session"] == **work)));
                            (!own, None)
                        }
                        work => (false, work.as_deref()),
                    };
                    let mut answer = if other {
                        gone()
                    } else {
                        artifacts::artifact_tool(plane, member, call.name, call.arguments)
                            .await
                            .unwrap_or_else(gone)
                    };
                    if let (Some(work), BindingReply::Status(body)) = (listing, &mut answer) {
                        if let Some(rows) = body["data"]["artifacts"].as_array_mut() {
                            rows.retain(|row| row["work_session"] == *work);
                        }
                    }
                    if let BindingReply::Status(body) = &mut answer {
                        if body["status"] == "ARTIFACT_UNAVAILABLE" {
                            body["data"] = json!({"message":"Temporary files end with the Work. Use artifact_list for kept files or name the open Work."});
                        }
                    }
                    return answer;
                }
            }
            // The call's work session: the one it names, else the connection's own. Its plane has the work session's
            // browsers, pages, references and artifacts and nobody else's.
            let mut bound = None;
            let mut scoped = None;
            let mut _running = None;
            // One that is for all of them needs none and opens none; it may still name the one it was called from.
            let scoped_call = scoped_call
                && (named.is_some() || !catalog::for_every_work(call.name, &call.arguments));
            if let Some(works) = &self.works {
                if scoped_call {
                    let required = self.binding == crate::config::WorkBinding::Required;
                    let how = match (named.is_some(), required) {
                        (true, _) => "named",
                        (false, false) => "default",
                        (false, true) => "refused",
                    };
                    self.note_binding(&call.identity.connection, how);
                    if named.is_none() && required {
                        self.note_call(&call, None, how);
                        return BindingReply::Status(work::required());
                    }
                    match work::resolve(
                        works,
                        &call.identity.member,
                        &call.identity.connection,
                        named.as_deref(),
                    ) {
                        Ok(record) => {
                            self.note_call(&call, Some(&record.id), how);
                            _running = Some(works.running(&record.id));
                            scoped = self.plane.as_ref().and_then(|base| base.scoped(&record.id));
                            bound = Some(record);
                        }
                        Err(refused) => {
                            if let Some(reason) = refused["data"]["reason"].as_str() {
                                let how = format!("refused_{reason}");
                                self.note_binding(&call.identity.connection, &how);
                                self.note_call(&call, None, &how);
                            }
                            return BindingReply::Status(refused);
                        }
                    }
                }
            }
            let member = &call.identity.member;
            let plane = scoped.as_ref().or(self.plane.as_ref());
            let native_tool = matches!(call.name, "native_preview_query" | "execute_operation");
            let desktop_reply = if native_tool {
                None
            } else if let Some(service) = &self.desktop {
                let desktop = service
                    .scoped(bound.as_ref().map(reach_lease::work::Scope::from))
                    .until(call.cancellation.clone());
                if desktop::is_desktop_tool(call.name) {
                    Some(BindingReply::Status(
                        desktop.tool(member, call.name, &call.arguments).await,
                    ))
                } else {
                    desktop
                        .route(
                            member,
                            call.name,
                            &call.arguments,
                            plane.map(|p| p.as_ref()),
                        )
                        .await
                }
            } else {
                None
            };
            let reply = if native_tool {
                match (self.native_reads, bound.as_ref(), scoped.as_ref()) {
                    (true, Some(record), Some(native_plane)) => Some(
                        crate::native::public_read(
                            call.name,
                            native_plane.as_ref(),
                            &reach_lease::work::Scope::from(record),
                            call.arguments,
                            pages::Bounds {
                                deadline: call.deadline,
                                cancellation: call.cancellation,
                            },
                        )
                        .await,
                    ),
                    _ => Some(BindingReply::Status(tools::status("ROUTE_UNAVAILABLE"))),
                }
            } else if desktop_reply.is_some() {
                desktop_reply
            } else if !self.auth.allows(member, Engine::Browser)
                && !artifacts::is_artifact_tool(call.name)
                && !(tools::is_site_tool(call.name) && self.auth.signs_in(member))
            {
                return BindingReply::Status(tools::status("ROUTE_UNAVAILABLE"));
            } else if let Some(plane) = plane {
                if tools::is_site_tool(call.name) {
                    tools::site_tool(plane.as_ref(), member, call.name, call.arguments)
                        .await
                        .map(BindingReply::Status)
                } else if artifacts::is_artifact_tool(call.name) {
                    artifacts::artifact_tool(plane.as_ref(), member, call.name, call.arguments)
                        .await
                } else if pages::is_page_tool(call.name) {
                    let bounds = pages::Bounds {
                        deadline: call.deadline,
                        cancellation: call.cancellation,
                    };
                    pages::page_tool(plane.as_ref(), member, call.name, call.arguments, bounds)
                        .await
                } else {
                    None
                }
            } else {
                None
            };
            let Some(reply) = reply else {
                return BindingReply::Status(json!({"status": "ROUTE_UNAVAILABLE"}));
            };
            let (Some(works), Some(record)) = (&self.works, bound) else {
                return reply;
            };
            // The work session may have been closed, expired or renewed while the call ran: what it answers is then
            // about browsers that are gone, and a caller that acted on it would act on nothing.
            if !works.current(&reach_lease::work::Scope::from(&record)) {
                return BindingReply::Status(work::ended(&record.id));
            }
            work::stamp(reply, &record.id)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{header, HeaderMap, HeaderValue};
    use reach_gateway::member::{self, hash_invitation, MemberRecord, SignIn};

    const ORIGIN: &str = "https://reach.example";
    const INVITATION: &str = "correct horse battery staple invitation";

    fn auth(invitation: &str) -> MemberAuth {
        MemberAuth::new(
            member::Config::new(ORIGIN.to_owned()),
            &[MemberRecord {
                id: "alice".to_owned(),
                code_hash: hash_invitation(invitation).unwrap(),
            }],
        )
        .unwrap()
    }

    fn headers_with_cookie(auth: &MemberAuth) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::ORIGIN, HeaderValue::from_static(ORIGIN));
        let SignIn::Accepted(cookie) = auth.sign_in(&headers, "alice", INVITATION) else {
            panic!("sign-in refused");
        };
        let pair = cookie
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        headers.insert(header::COOKIE, HeaderValue::from_str(&pair).unwrap());
        headers
    }

    #[tokio::test]
    async fn a_connection_is_bound_to_the_member_who_approved_it_and_ends_with_the_member() {
        let auth = auth(INVITATION);
        let runtime = CoreRuntime::new(auth.clone());
        let connection = Uuid::new_v4();
        // No console cookie: no member, nothing approved, nothing recorded.
        assert!(runtime.persistence_extra(connection).is_none());
        assert!(!runtime.persist_grant(connection));
        let headers = headers_with_cookie(&auth);
        let (mut parts, _) = axum::http::Request::new(()).into_parts();
        parts.headers = headers;
        let approved = runtime
            .approve(Approval {
                request: &parts,
                request_id: Uuid::new_v4(),
                connection,
                client: "client",
                redirect: "https://client.invalid/callback",
                resource: "https://reach.example/mcp",
                scope: "mcp:tools",
                cancellation: CancellationToken::new(),
            })
            .await;
        assert!(approved);
        assert!(runtime.persist_grant(connection));
        let extra = runtime.persistence_extra(connection).expect("a record");
        let grant = StoredGrant {
            id: connection.to_string(),
            client: "client".to_owned(),
            expires: u64::MAX,
            hard: u64::MAX,
            extra: Some(extra.clone()),
        };
        assert!(runtime.validate(&grant, CancellationToken::new()).await);
        assert!(
            !runtime
                .validate(&grant, {
                    let cancelled = CancellationToken::new();
                    cancelled.cancel();
                    cancelled
                })
                .await
        );
        // The record is the one the Node gateway writes, key for key.
        let written: Value = serde_json::from_str(&extra).unwrap();
        assert_eq!(written.as_object().unwrap().len(), 2);
        assert_eq!(written["m"], "alice");
        assert_eq!(written["f"], auth.scope_access("alice").unwrap());
        // And a record the Node gateway wrote is honoured.
        let node_written = StoredGrant {
            extra: Some(format!(
                "{{\"m\":\"alice\",\"f\":\"{}\"}}",
                auth.scope_access("alice").unwrap()
            )),
            ..grant.clone()
        };
        assert!(
            runtime
                .validate(&node_written, CancellationToken::new())
                .await
        );
        // This Core's earlier long-key form was never persisted and is not a record.
        let long_keys = StoredGrant {
            extra: Some(
                json!({"member": "alice", "fingerprint": auth.scope_access("alice").unwrap()})
                    .to_string(),
            ),
            ..grant.clone()
        };
        assert!(!runtime.validate(&long_keys, CancellationToken::new()).await);
        // A restarted Core (no memory of approvals) honours the grant's own record.
        let restarted = CoreRuntime::new(auth.clone());
        assert!(restarted.validate(&grant, CancellationToken::new()).await);
        // A grant without a record, with a foreign record, or whose invitation was rotated is refused.
        let mut without = grant.clone();
        without.extra = None;
        assert!(!runtime.validate(&without, CancellationToken::new()).await);
        let mut foreign = grant.clone();
        foreign.extra = Some(record("mallory", "00"));
        assert!(!runtime.validate(&foreign, CancellationToken::new()).await);
        let mut loose = grant.clone();
        loose.extra = Some(json!({"m": "alice", "f": "x", "admin": true}).to_string());
        assert!(!runtime.validate(&loose, CancellationToken::new()).await);
        let rotated = CoreRuntime::new(self::auth("another invitation entirely different"));
        assert!(!rotated.validate(&grant, CancellationToken::new()).await);
        // Revocation and abandonment forget the approval.
        runtime.revoked(&grant, GrantEnd::Terminal).await;
        assert!(runtime.persistence_extra(connection).is_none());
        runtime.abandon(connection).await;
    }

    #[tokio::test]
    async fn without_a_signed_in_member_nothing_is_approved() {
        let auth = auth(INVITATION);
        let runtime = CoreRuntime::new(auth);
        let (parts, _) = axum::http::Request::new(()).into_parts();
        let connection = Uuid::new_v4();
        let approved = runtime
            .approve(Approval {
                request: &parts,
                request_id: Uuid::new_v4(),
                connection,
                client: "client",
                redirect: "https://client.invalid/callback",
                resource: "https://reach.example/mcp",
                scope: "mcp:tools",
                cancellation: CancellationToken::new(),
            })
            .await;
        assert!(!approved);
        assert!(!runtime.persist_grant(connection));
        // And with no enrollment served, no bearer is authorized.
        assert!(runtime.authorize("anything").await.is_none());
    }

    #[test]
    fn capabilities_exist_only_for_current_members() {
        let runtime = CoreRuntime::new(auth(INVITATION));
        let known = Identity {
            member: "alice".to_owned(),
            connection: Uuid::new_v4().to_string(),
        };
        assert_eq!(runtime.capabilities(&known).unwrap().profile, PROFILE);
        let stranger = Identity {
            member: "mallory".to_owned(),
            connection: known.connection.clone(),
        };
        assert!(runtime.capabilities(&stranger).is_none());
    }

    #[test]
    fn native_preview_is_listed_only_for_opted_in_dp_members() {
        use crate::tools::tests::{site, Fake};
        use reach_gateway::sites::Kind;

        let known = identity("alice");
        let dp = site("DP", "https://dp.example", Kind::Dp, Some("fixture"));
        let web = site("Web", "https://web.example", Kind::Generic, None);
        let runtime = |sites, enabled| {
            CoreRuntime::new(auth(INVITATION))
                .with_plane(Arc::new(Fake::new(sites)))
                .with_native_reads(enabled)
        };
        for (sites, enabled, expected) in [
            (vec![dp.clone()], false, PROFILE),
            (vec![web], true, PROFILE),
            (vec![], true, PROFILE),
            (vec![dp], true, "registered_workspace_with_native_preview"),
        ] {
            assert_eq!(
                runtime(sites, enabled)
                    .capabilities(&known)
                    .unwrap()
                    .profile,
                expected
            );
        }
    }

    struct NoWorker;

    impl desktop::Spawner for NoWorker {
        fn spawn(&self, _member: &str) -> Result<Arc<desktop::Live>, desktop::Failure> {
            Err(desktop::Failure::Launch)
        }
    }

    fn with_desktops() -> CoreRuntime {
        let record = |id: &str, invitation: &str| MemberRecord {
            id: id.to_owned(),
            code_hash: hash_invitation(invitation).unwrap(),
        };
        let members = [
            record("alice", INVITATION),
            record("bob", "another invitation, long enough here"),
        ];
        let auth = MemberAuth::new(member::Config::new(ORIGIN.to_owned()), &members).unwrap();
        let roster: crate::config::DesktopRoster = serde_json::from_value(json!({
            "allowCidrs": ["10.0.0.0/8"],
            "targets": [{"alias": "Jump", "host": "10.0.0.5", "port": 3389,
                         "certificateSha256": "a".repeat(64), "members": ["alice"]}]
        }))
        .unwrap();
        let targets = Arc::new(desktop::Targets::new(&roster, &members).unwrap());
        let manager = desktop::Manager::new(targets.clone(), Arc::new(NoWorker), 2, 1);
        CoreRuntime::new(auth.clone()).with_desktop(desktop::Desktop::new(auth, targets, manager))
    }

    fn identity(member: &str) -> Identity {
        Identity {
            member: member.to_owned(),
            connection: Uuid::new_v4().to_string(),
        }
    }

    #[test]
    fn only_members_with_desktops_get_the_desktop_profile() {
        let runtime = with_desktops();
        assert_eq!(
            runtime.capabilities(&identity("alice")).unwrap().profile,
            "desktop"
        );
        assert_eq!(
            runtime.capabilities(&identity("bob")).unwrap().profile,
            PROFILE
        );
        assert!(runtime.capabilities(&identity("mallory")).is_none());
        // Without a desktop service nobody gets it.
        assert_eq!(
            CoreRuntime::new(auth(INVITATION))
                .capabilities(&identity("alice"))
                .unwrap()
                .profile,
            PROFILE
        );
    }

    #[tokio::test]
    async fn a_resource_is_read_for_a_member_on_the_roster_and_only_what_the_uri_names() {
        let runtime = with_desktops();
        let id = "11111111-1111-4111-8111-111111111111";
        let desktop = format!("isoc-artifact://capture/{}/{id}", "a".repeat(64));
        // No frame was ever kept, and nothing the member has is a browser: there is nothing to read.
        for uri in [
            desktop.as_str(),
            "isoc-artifact://capture/Jump/11111111-1111-4111-8111-111111111111",
            "isoc-artifact://capture/11111111-1111-4111-8111-111111111111",
            "isoc-artifact://capture/not-an-id",
            "https://example.com/a",
        ] {
            for member in ["alice", "bob", "mallory"] {
                assert!(
                    runtime
                        .resource(&identity(member), "session", uri)
                        .await
                        .is_none(),
                    "{member} {uri}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_member_with_whole_reads_under_way_is_told_to_read_in_chunks() {
        let runtime = with_desktops();
        let id = "11111111-1111-4111-8111-111111111111";
        let whole = format!("isoc-artifact://download/{id}");
        let ranged = format!("{whole}?offset=0");
        let read = |member: &'static str, uri: String| {
            let runtime = &runtime;
            async move { runtime.resource(&identity(member), "session", &uri).await }
        };
        // Nothing is open, so there is nothing to read; that is not a busy answer.
        assert!(read("alice", whole.clone()).await.is_none());
        let first = runtime.whole_reads.enter("alice").unwrap();
        let second = runtime.whole_reads.enter("alice").unwrap();
        assert_eq!(read("alice", whole.clone()).await, Some(artifacts::busy()));
        // A range is not a whole read, and another member's reads are their own.
        assert!(read("alice", ranged).await.is_none());
        assert!(read("bob", whole.clone()).await.is_none());
        drop(first);
        assert!(read("alice", whole.clone()).await.is_none());
        drop(second);
    }

    #[tokio::test]
    async fn restart_waits_for_an_unfinished_resource_read() {
        use crate::tools::tests::{site, Fake};
        let restart = Arc::new(crate::restart::Restart::default());
        let docs = site(
            "Docs",
            "https://docs.example",
            reach_gateway::sites::Kind::Generic,
            None,
        );
        let plane = Arc::new(
            Fake::new(vec![docs.clone()])
                .with_live(true, false, &docs)
                .with_store(),
        );
        plane.pause_read.set(Default::default()).unwrap();
        let runtime = with_desktops()
            .with_plane(plane.clone())
            .with_restart(restart.clone());
        let uri = format!(
            "isoc-artifact://download/{}/11111111-1111-4111-8111-111111111111",
            docs.site_id
        );
        let who = identity("alice");
        let mut read = runtime.resource(&who, "session", &uri);
        assert!(futures_util::poll!(&mut read).is_pending());
        restart.drain(true);
        assert_eq!(restart.calls(), 1);
        assert_eq!(
            runtime.resource(&who, "session", &uri).await,
            Some(artifacts::coming_back())
        );
        plane.pause_read.get().unwrap().notify_one();
        read.await;
        assert_eq!(restart.calls(), 0);
    }

    #[tokio::test]
    async fn a_resource_read_counts_as_a_call_and_none_begins_while_the_service_goes_down() {
        let restart = Arc::new(crate::restart::Restart::default());
        let runtime = with_desktops().with_restart(restart.clone());
        let uri = "isoc-artifact://download/11111111-1111-4111-8111-111111111111";
        let read = || async { runtime.resource(&identity("alice"), "session", uri).await };
        assert!(read().await.is_none());
        assert_eq!(restart.calls(), 0, "it is counted out again");
        restart.drain(true);
        assert_eq!(read().await, Some(artifacts::coming_back()));
        restart.drain(false);
        assert!(read().await.is_none());
    }

    #[tokio::test]
    async fn desktop_tools_are_served_for_the_calling_member_only() {
        let runtime = with_desktops();
        let call = |member: &'static str, name: &'static str, arguments: Value| {
            let runtime = &runtime;
            async move {
                let who = identity(member);
                let reply = runtime
                    .tool(ToolCall {
                        identity: &who,
                        session: "session",
                        name,
                        arguments,
                        deadline: std::time::Instant::now() + std::time::Duration::from_secs(5),
                        cancellation: CancellationToken::new(),
                        resource_links: false,
                        correlation: "00000000-0000-4000-8000-000000000000",
                    })
                    .await;
                match reply {
                    BindingReply::Status(value) | BindingReply::Result(value) => value,
                }
            }
        };
        let listed = call("alice", "desktop_list", json!({})).await;
        assert_eq!(listed["desktops"].as_array().unwrap().len(), 1);
        assert_eq!(listed["desktops"][0]["alias"], "Jump");
        // The artifact tools reach the desktop they name from the MCP entry point, not the browser's store:
        // with no session there is nothing kept, which the browser's store would have called an unknown site.
        for name in ["artifact_retain", "artifact_fetch", "artifact_view"] {
            let none = call(
                "alice",
                name,
                json!({"site_id": "Jump", "id": "aaaaaaaa-0000-4000-8000-000000000001"}),
            )
            .await;
            assert_eq!(none["status"], "ARTIFACT_UNAVAILABLE", "{name}: {none}");
        }
        let kept = call("alice", "artifact_list", json!({"site_id": "Jump"})).await;
        assert_ne!(kept["status"], "SITE_UNAVAILABLE", "{kept}");
        // Another member sees no desktop and cannot open this one by name.
        let other = call("bob", "desktop_list", json!({})).await;
        assert_eq!(other["desktops"].as_array().unwrap().len(), 0);
        assert_eq!(
            call("bob", "desktop_login", json!({"target": "Jump"})).await,
            json!({"status": "TARGET_UNAVAILABLE"})
        );
        // The link is issued without starting a worker: a worker that cannot
        // start is only found out when the person submits the form (the
        // `spawn_failed` end is covered in `desktop::tests`).
        let issued = call("alice", "desktop_login", json!({"target": "Jump"})).await;
        assert_eq!(issued["status"], "AUTH_REQUIRED");
        assert_eq!(issued["expires_in_s"], 1800);
        assert!(issued["login_url"]
            .as_str()
            .unwrap()
            .contains("/native-login/desktop/"));
        // A member who is no longer on the roster gets nothing.
        assert_eq!(
            call("mallory", "desktop_list", json!({})).await,
            json!({"status": "AUTH_REQUIRED"})
        );
    }

    #[tokio::test]
    async fn a_browser_tool_that_names_a_members_desktop_drives_it_and_no_other_tool_does() {
        let runtime = with_desktops();
        let call = |member: &'static str, name: &'static str, arguments: Value| {
            let runtime = &runtime;
            async move {
                let who = identity(member);
                let reply = runtime
                    .tool(ToolCall {
                        identity: &who,
                        session: "session",
                        name,
                        arguments,
                        deadline: std::time::Instant::now() + std::time::Duration::from_secs(5),
                        cancellation: CancellationToken::new(),
                        resource_links: false,
                        correlation: "00000000-0000-4000-8000-000000000000",
                    })
                    .await;
                match reply {
                    BindingReply::Status(value) | BindingReply::Result(value) => value,
                }
            }
        };
        // The desktop is named, so the desktop answers: it is not signed in.
        assert_eq!(
            call(
                "alice",
                "browser_capture",
                json!({"site_id": "Jump", "kind": "viewport"})
            )
            .await,
            json!({"status": "AUTH_REQUIRED"})
        );
        // Without a name, with another name, or for another member's desktop it is the browser's tool.
        for (member, arguments) in [
            ("alice", json!({"kind": "viewport"})),
            ("alice", json!({"site_id": "Docs", "kind": "viewport"})),
            ("bob", json!({"site_id": "Jump", "kind": "viewport"})),
        ] {
            assert_eq!(
                call(member, "browser_capture", arguments).await,
                json!({"status": "ROUTE_UNAVAILABLE"}),
                "{member}"
            );
        }
        // A member who is no longer on the roster is refused before any tool is looked at.
        assert_eq!(
            call(
                "mallory",
                "browser_capture",
                json!({"site_id": "Jump", "kind": "viewport"})
            )
            .await,
            json!({"status": "AUTH_REQUIRED"})
        );
    }

    /// A runtime whose tools reach a stand-in plane that serves each work session from a world of its own.
    fn with_works() -> (CoreRuntime, Arc<tools::tests::Fake>, tempfile::TempDir) {
        use reach_gateway::sites::Kind;
        let directory = tempfile::tempdir().unwrap();
        let works = Arc::new(
            WorkRegistry::new(
                reach_state::StateStore::open(directory.path().join("state")).unwrap(),
                3,
                None,
            )
            .unwrap(),
        );
        let site = tools::tests::site("Docs", "https://docs.example", Kind::Generic, None);
        let plane = Arc::new(tools::tests::Fake::new(vec![site]));
        let record = |id: &str, invitation: &str| MemberRecord {
            id: id.to_owned(),
            code_hash: hash_invitation(invitation).unwrap(),
        };
        let auth = MemberAuth::new(
            member::Config::new(ORIGIN.to_owned()),
            &[
                record("alice", INVITATION),
                record("bob", "another invitation, long enough here"),
            ],
        )
        .unwrap();
        let runtime = CoreRuntime::new(auth)
            .with_works(works)
            .with_plane(plane.clone());
        (runtime, plane, directory)
    }

    async fn run(runtime: &CoreRuntime, who: &Identity, name: &str, arguments: Value) -> Value {
        let name: &'static str = Box::leak(name.to_owned().into_boxed_str());
        match runtime
            .tool(ToolCall {
                identity: who,
                session: "session",
                name,
                arguments,
                deadline: std::time::Instant::now() + std::time::Duration::from_secs(5),
                cancellation: CancellationToken::new(),
                resource_links: false,
                correlation: "00000000-0000-4000-8000-000000000000",
            })
            .await
        {
            BindingReply::Status(value) | BindingReply::Result(value) => value,
        }
    }

    fn reason(answer: &Value) -> (&str, &str) {
        (
            answer["status"].as_str().unwrap(),
            answer["data"]["reason"].as_str().unwrap_or_default(),
        )
    }

    #[tokio::test]
    async fn kept_bytes_without_a_work_exclude_open_jobs_and_other_members() {
        let root = tempfile::tempdir().unwrap();
        let app = crate::tests::central::portal_fixture(root.path());
        let alice = identity("alice");
        let bob = identity("bob");
        let w = app
            .workers
            .settings
            .works
            .open("alice", &alice.connection, "Report")
            .unwrap();
        let mut live = crate::evidence::tests::session(&Default::default(), "alice");
        let id = crate::evidence::tests::take(&mut live, 3);
        let vault = app.workers.evidence();
        let kept = vault
            .keep_for(&mut live, "alice", "site", &w.id, &id)
            .data
            .unwrap();
        let fetch = |who, arguments| run(&app.runtime, who, "artifact_fetch", arguments);
        assert_eq!(
            fetch(&alice, json!({"id":id})).await["status"],
            "ARTIFACT_UNAVAILABLE"
        );
        app.workers
            .settings
            .works
            .close("alice", &alice.connection, &w.id)
            .unwrap();
        for scope in [json!({}), json!({"work_session":w.id})] {
            let list = run(&app.runtime, &alice, "artifact_list", scope.clone()).await;
            assert_eq!(list["data"]["artifacts"][0]["id"], id, "{list}");
            let mut input = scope;
            input["id"] = json!(id);
            let result = fetch(&alice, input.clone()).await;
            assert_eq!(
                result["structuredContent"]["sha256"], kept["sha256"],
                "{result}"
            );
            let view = run(&app.runtime, &alice, "artifact_view", input).await;
            assert_eq!(
                view["content"][0]["data"],
                result["content"][0]["resource"]["blob"]
            );
            assert!(view["content"][0]["data"].is_string());
        }
        assert_eq!(
            fetch(&bob, json!({"id":id})).await["status"],
            "ARTIFACT_UNAVAILABLE"
        );
        // Another ended Work of the same member: named, it answers for itself alone.
        let works = &app.workers.settings.works;
        let other = works.open("alice", &alice.connection, "Other").unwrap();
        works.close("alice", &alice.connection, &other.id).unwrap();
        let named = json!({"work_session":other.id});
        let list = run(&app.runtime, &alice, "artifact_list", named).await;
        assert_eq!(list["data"]["artifacts"], json!([]), "{list}");
        for tool in ["artifact_fetch", "artifact_view"] {
            let input = json!({"id":id,"work_session":other.id});
            let answer = run(&app.runtime, &alice, tool, input).await;
            assert_eq!(answer["status"], "ARTIFACT_UNAVAILABLE", "{answer}");
        }
        assert!(app
            .workers
            .settings
            .works
            .open_of("alice")
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn a_work_session_is_opened_listed_and_closed_by_the_connection_that_owns_it() {
        let (runtime, plane, _directory) = with_works();
        let (alice, other) = (identity("alice"), identity("alice"));
        let opened = run(
            &runtime,
            &alice,
            "work_open",
            json!({"label": "AI-SOC report"}),
        )
        .await;
        assert_eq!(opened["status"], "OK", "{opened}");
        let id = opened["data"]["work_session"].as_str().unwrap().to_owned();
        assert_eq!(opened["data"]["label"], "AI-SOC report");
        let listed = run(&runtime, &alice, "work_list", json!({})).await;
        let ids: Vec<_> = listed["data"]["work_sessions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["work_session"].as_str().unwrap())
            .collect();
        assert_eq!(ids, [id.as_str()]);
        // Another connection of the same member can neither use, close nor see it; another member cannot tell it exists.
        let wrong_connection =
            run(&runtime, &other, "site_list", json!({"work_session": id})).await;
        assert_eq!(
            reason(&wrong_connection),
            ("FORBIDDEN", "work_session_forbidden")
        );
        let wrong_close = run(&runtime, &other, "work_close", json!({"work_session": id})).await;
        assert_eq!(
            reason(&wrong_close),
            ("FORBIDDEN", "work_session_forbidden")
        );
        assert_eq!(
            run(&runtime, &other, "work_list", json!({})).await["data"]["work_sessions"],
            json!([])
        );
        let bob = identity("bob");
        let foreign = run(&runtime, &bob, "site_list", json!({"work_session": id})).await;
        assert_eq!(reason(&foreign), ("NOT_FOUND", "work_session_unknown"));
        // Closing ends its browsers; a repeat is told it was closed already; a closed one is never used again.
        let closed = run(&runtime, &alice, "work_close", json!({"work_session": id})).await;
        assert_eq!(closed["data"]["state"], "closed", "{closed}");
        assert_eq!(
            plane.world.lock().unwrap().closed_works,
            std::slice::from_ref(&id)
        );
        let again = run(&runtime, &alice, "work_close", json!({"work_session": id})).await;
        assert_eq!(again["data"]["already_closed"], true);
        // A closed one is only listed for whoever asks for those too.
        for (asked, expected) in [
            (json!({}), 0),
            (json!({"include_closed": false}), 0),
            (json!({"include_closed": true}), 1),
        ] {
            let listed = run(&runtime, &alice, "work_list", asked).await;
            assert_eq!(
                listed["data"]["work_sessions"].as_array().unwrap().len(),
                expected
            );
        }
        assert_eq!(
            run(&runtime, &alice, "work_list", json!({"closed": true})).await["status"],
            "INVALID_INPUT"
        );
        let kept = run(
            &runtime,
            &alice,
            "artifact_list",
            json!({"work_session":id}),
        )
        .await;
        assert_eq!(kept["status"], "OK", "{kept}");
        let after = run(&runtime, &alice, "site_list", json!({"work_session": id})).await;
        assert_eq!(reason(&after), ("NOT_FOUND", "work_session_closed"));
        // What is not an identifier is refused before anything looks it up.
        for bad in [
            json!("x"),
            json!(7),
            json!("ws_ABCDEF0123456789abcdef0123456789"),
        ] {
            let refused = run(&runtime, &alice, "site_list", json!({"work_session": bad})).await;
            assert_eq!(
                reason(&refused),
                ("INVALID_INPUT", "work_session_malformed")
            );
        }
    }

    #[tokio::test]
    async fn a_member_holds_only_so_many_work_sessions() {
        let (runtime, _plane, _directory) = with_works();
        let alice = identity("alice");
        for _ in 0..3 {
            let opened = run(&runtime, &alice, "work_open", json!({})).await;
            assert_eq!(opened["status"], "OK", "{opened}");
        }
        let refused = run(&runtime, &alice, "work_open", json!({})).await;
        assert_eq!(reason(&refused), ("LIMIT_EXCEEDED", "work_session_limit"));
        // The limit is the member's own: another member is unaffected, and closing one makes room.
        let bob = identity("bob");
        assert_eq!(
            run(&runtime, &bob, "work_open", json!({})).await["status"],
            "OK"
        );
        let listed = run(&runtime, &alice, "work_list", json!({})).await;
        let first = listed["data"]["work_sessions"][0]["work_session"].clone();
        run(
            &runtime,
            &alice,
            "work_close",
            json!({"work_session": first}),
        )
        .await;
        assert_eq!(
            run(&runtime, &alice, "work_open", json!({})).await["status"],
            "OK"
        );
    }

    #[tokio::test]
    async fn a_work_whose_browser_did_not_end_cleanly_is_closed_and_not_called_done() {
        let (runtime, plane, _directory) = with_works();
        let alice = identity("alice");
        let opened = run(&runtime, &alice, "work_open", json!({})).await;
        let id = opened["data"]["work_session"].as_str().unwrap().to_owned();
        plane.world.lock().unwrap().works_unclean = true;
        let closed = run(&runtime, &alice, "work_close", json!({"work_session": id})).await;
        assert_eq!(closed["status"], "OUTCOME_UNKNOWN", "{closed}");
        assert_eq!(closed["data"]["state"], "closed");
        assert_eq!(closed["data"]["cleanup"], "pending");
        // Nobody gets to it any more, and asking again tells when it is done.
        let used = run(&runtime, &alice, "site_list", json!({"work_session": id})).await;
        assert_ne!(used["status"], "OK", "{used}");
        plane.world.lock().unwrap().works_unclean = false;
        let again = run(&runtime, &alice, "work_close", json!({"work_session": id})).await;
        assert_eq!(again["status"], "OK", "{again}");
        assert!(again["data"].get("cleanup").is_none());
        // A connection that ends takes its Works with it, and one that was not cleaned up is not forgotten.
        let works = runtime.works.clone().unwrap();
        let opened = run(&runtime, &alice, "work_open", json!({})).await;
        assert_eq!(opened["status"], "OK");
        let plane_ref: Arc<dyn Plane> = plane.clone();
        let mut left = Vec::new();
        plane.world.lock().unwrap().works_unclean = true;
        let grant = alice.connection.as_str();
        assert!(!end_works_of(&works, Some(&plane_ref), "alice", grant, &mut left).await);
        assert_eq!(left.len(), 1);
        assert!(!end_works_of(&works, Some(&plane_ref), "alice", grant, &mut left).await);
        plane.world.lock().unwrap().works_unclean = false;
        assert!(end_works_of(&works, Some(&plane_ref), "alice", grant, &mut left).await);
    }

    #[tokio::test]
    async fn two_work_sessions_of_one_member_reach_two_planes_and_a_bare_call_reaches_neither() {
        let (runtime, plane, _directory) = with_works();
        let alice = identity("alice");
        let open = |label: &'static str| {
            let (runtime, alice) = (&runtime, &alice);
            async move {
                run(runtime, alice, "work_open", json!({"label": label})).await["data"]
                    ["work_session"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            }
        };
        let (reach, soc) = (open("reach").await, open("soc").await);
        assert_ne!(reach, soc);
        let site = plane.world.lock().unwrap().sites[0].site_id.to_string();
        // Only the first work session's browser is open.
        plane.scope(&reach).world.lock().unwrap().live = Some(crate::workers::LiveState {
            anonymous: false,
            wanted: false,
            handoff_scope: None,
            site: site.clone(),
            ready: true,
            restored: false,
            refused: false,
            restore_failure: None,
            taking: false,
            elsewhere: false,
        });
        let in_reach = run(
            &runtime,
            &alice,
            "site_list",
            json!({"work_session": reach}),
        )
        .await;
        let in_soc = run(&runtime, &alice, "site_list", json!({"work_session": soc})).await;
        let bare = run(&runtime, &alice, "site_list", json!({})).await;
        assert_eq!(in_reach["work_session"], json!(reach), "{in_reach}");
        assert_eq!(in_soc["work_session"], json!(soc));
        assert_ne!(in_reach["sites"], in_soc["sites"], "{in_reach} {in_soc}");
        // A call without an identifier is the connection's own default work session: not the first, not the second.
        let default = bare["work_session"].as_str().unwrap();
        assert!(default != reach && default != soc, "{bare}");
        assert_eq!(bare["sites"], in_soc["sites"]);
        assert_eq!(
            run(&runtime, &alice, "site_list", json!({})).await["work_session"],
            json!(default)
        );
        // The listing tells where the browser is.
        let listed = run(&runtime, &alice, "work_list", json!({})).await;
        let sites_of = |id: &str| {
            listed["data"]["work_sessions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["work_session"] == id)
                .map(|item| item["sites"].as_array().unwrap().len())
        };
        assert_eq!((sites_of(&reach), sites_of(&soc)), (Some(1), Some(0)));
        // The argument never reaches a tool that does not take it.
        let refused = run(
            &runtime,
            &alice,
            "site_update",
            json!({"site_id": "Docs", "alias": "x", "work_session": reach}),
        )
        .await;
        assert_ne!(refused["status"], "OK");
    }

    #[tokio::test]
    async fn where_a_work_session_is_required_a_call_without_one_is_refused_and_touches_nothing() {
        let (runtime, plane, _directory) = with_works();
        let runtime = runtime.with_binding(crate::config::WorkBinding::Required);
        let alice = identity("alice");
        let bare = run(&runtime, &alice, "site_list", json!({})).await;
        assert_eq!(
            reason(&bare),
            ("INVALID_INPUT", "work_session_required"),
            "{bare}"
        );
        assert_eq!(bare["data"]["effect"], "none");
        assert!(bare["data"]["next"].as_str().unwrap().contains("work_open"));
        let kept = run(&runtime, &alice, "artifact_list", json!({})).await;
        assert_eq!(kept["status"], "OK", "{kept}");
        for name in [
            "desktop_list",
            "desktop_login",
            "desktop_close",
            "browser_navigate",
            "browser_observe",
            "site_login",
            "native_preview_query",
            "execute_operation",
        ] {
            let answer = run(&runtime, &alice, name, json!({"site_id": "Docs"})).await;
            assert_eq!(
                reason(&answer),
                ("INVALID_INPUT", "work_session_required"),
                "{name}"
            );
        }
        // Nothing was opened for the connection on the way, not even its default work session.
        let listed = run(&runtime, &alice, "work_list", json!({})).await;
        assert_eq!(
            listed["data"]["work_sessions"].as_array().unwrap().len(),
            0,
            "{listed}"
        );
        // The work session tools themselves are not refused, and a named work session is served as usual.
        let opened = run(&runtime, &alice, "work_open", json!({"label": "job"})).await;
        let id = opened["data"]["work_session"].as_str().unwrap().to_owned();
        let served = run(&runtime, &alice, "site_list", json!({"work_session": id})).await;
        assert_eq!(served["work_session"], json!(id), "{served}");
        assert_eq!(plane.world.lock().unwrap().closed_works.len(), 0);
        // A logout ends the browser of one work session, so it says which. The one for all of them belongs to none.
        let bare = run(&runtime, &alice, "logout", json!({"site_id": "Docs"})).await;
        assert_eq!(reason(&bare).1, "work_session_required", "{bare}");
        let named = json!({"site_id": "Docs", "work_session": id});
        let named = run(&runtime, &alice, "logout", named).await;
        assert_eq!(named["scope"], "work_session", "{named}");
        let all = json!({"site_id": "Docs", "all_work_sessions": true});
        let all = run(&runtime, &alice, "logout", all).await;
        assert_eq!(all["scope"], "member", "{all}");
    }

    #[tokio::test]
    async fn without_a_registry_the_plane_serves_every_call_as_before() {
        let (runtime, plane, _directory) = with_works();
        let bare = CoreRuntime::new(runtime.auth.clone()).with_plane(plane);
        let alice = identity("alice");
        let answer = run(&bare, &alice, "site_list", json!({})).await;
        assert_eq!(answer["status"], "OK", "{answer}");
        assert!(answer.get("work_session").is_none());
        let refused = run(&bare, &alice, "work_open", json!({})).await;
        assert_eq!(refused["status"], "ROUTE_UNAVAILABLE");
    }
}
