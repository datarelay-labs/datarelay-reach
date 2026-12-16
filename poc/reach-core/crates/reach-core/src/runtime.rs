//! The Core's own runtime behind the gateway: which member a connection belongs to, and what a member's tool call reaches.
//!
//! A connection is bound to the member who approved it. The approval proof is the member's console cookie on the request
//! that resumes the authorization (the trusted consent page has already put the member's decision in front of that
//! request); the binding is kept with the grant (`persistence_extra`) as the member's id and the fingerprint of the
//! member's invitation, so a grant survives a restart and ends when the member is removed or the invitation is rotated.
use crate::{
    artifacts, desktop, pages,
    tools::{self, Plane},
};
use futures_util::future::BoxFuture;
use reach_gateway::{
    mcp::{BindingCapabilities, BindingReply, BindingRuntime, Identity, ToolCall},
    member::MemberAuth,
    oauth::{
        Approval, ClientMetadata, Enrollment, EnrollmentRuntime, GrantAuthorizer, GrantEnd,
        StoredGrant,
    },
};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, OnceLock},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// The profile a signed-in member's tools are listed under until the native catalogs are bound.
const PROFILE: &str = "registered_workspace_with_public_context";

pub(crate) struct CoreRuntime {
    auth: MemberAuth,
    /// Connections approved since the start, by connection id; a grant restored after a restart carries its own record.
    approved: Mutex<HashMap<Uuid, String>>,
    enrollment: OnceLock<GrantAuthorizer>,
    /// What the member's tools act on; without it no tool is served.
    plane: Option<Arc<dyn Plane>>,
    native_reads: bool,
    /// The member's desktops, when the deployment serves any.
    desktop: Option<desktop::Desktop>,
    /// The whole resource reads under way, by member.
    whole_reads: artifacts::WholeReads,
}

/// The member record a grant carries, in the form the Node gateway wrote (`{"m":member,"f":fingerprint}`), so a
/// grant outlives a move between the two gateways in either direction.
fn record(member: &str, fingerprint: &str) -> String {
    json!({"m": member, "f": fingerprint}).to_string()
}

fn parse(extra: &str) -> Option<(String, String)> {
    let value: Value = serde_json::from_str(extra).ok()?;
    let object = value.as_object().filter(|object| object.len() == 2)?;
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
            plane: None,
            native_reads: false,
            desktop: None,
            whole_reads: artifacts::WholeReads::default(),
        }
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
        (self.auth.member_fingerprint(&member).as_deref() == Some(fingerprint.as_str()))
            .then_some(member)
    }
}

impl EnrollmentRuntime for CoreRuntime {
    fn approve<'a>(&'a self, request: Approval<'a>) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let Some(member) = self.auth.identify(&request.request.headers) else {
                return false;
            };
            if self.auth.member_fingerprint(&member).is_none() {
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

    fn revoked<'a>(&'a self, grant: &'a StoredGrant, _: GrantEnd) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if let Ok(connection) = grant.id.parse::<Uuid>() {
                self.approved.lock().unwrap().remove(&connection);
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
        Some(record(&member, &self.auth.member_fingerprint(&member)?))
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

    fn capabilities(&self, identity: &Identity) -> Option<BindingCapabilities> {
        self.auth.member_fingerprint(&identity.member)?;
        let desktop = self
            .desktop
            .as_ref()
            .is_some_and(|desktop| desktop.has_targets(&identity.member));
        let native = self.native_reads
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
            file_staging: false,
        })
    }

    fn tool<'a>(&'a self, call: ToolCall<'a>) -> BoxFuture<'a, BindingReply> {
        Box::pin(async move {
            let (name, links) = (call.name, call.resource_links);
            let reply = self.dispatch(call).await;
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
            let member = &identity.member;
            self.auth.member_fingerprint(member)?;
            let wanted = artifacts::parse_resource(uri)?;
            // A whole read copies and encodes up to 8 MiB, so a member has only a few under way at once.
            let _place = if wanted.whole() {
                match self.whole_reads.enter(member) {
                    Some(place) => Some(place),
                    None => return Some(artifacts::busy()),
                }
            } else {
                None
            };
            if let (Some(desktop), Some(site)) = (&self.desktop, wanted.site.as_deref()) {
                if let Some(answer) = desktop
                    .resource(member, site, &wanted, uri, self.plane.as_deref())
                    .await
                {
                    return answer;
                }
            }
            artifacts::member_resource(self.plane.as_deref()?, member, &wanted, uri).await
        })
    }
}

impl CoreRuntime {
    fn dispatch<'a>(&'a self, call: ToolCall<'a>) -> BoxFuture<'a, BindingReply> {
        Box::pin(async move {
            // A grant outlives neither its member nor the invitation it was approved under.
            if self
                .auth
                .member_fingerprint(&call.identity.member)
                .is_none()
            {
                return BindingReply::Status(json!({"status": "AUTH_REQUIRED"}));
            }
            if desktop::is_desktop_tool(call.name) {
                if let Some(desktop) = &self.desktop {
                    return BindingReply::Status(
                        desktop
                            .tool(&call.identity.member, call.name, &call.arguments)
                            .await,
                    );
                }
            }
            // A tool that names one of the member's desktops drives that desktop; no other tool is a desktop's.
            if let Some(desktop) = &self.desktop {
                if let Some(reply) = desktop
                    .route(
                        &call.identity.member,
                        call.name,
                        &call.arguments,
                        self.plane.as_deref(),
                    )
                    .await
                {
                    return reply;
                }
            }
            // The tools bound so far manage the member's sites; the rest reach the member's worker as MS-6C binds
            // them, and until then they are served by nothing and act on nothing.
            let Some(plane) = &self.plane else {
                return BindingReply::Status(json!({"status": "ROUTE_UNAVAILABLE"}));
            };
            let member = &call.identity.member;
            if call.name == "native_preview_query" {
                if !self.native_reads {
                    return BindingReply::Status(tools::status("ROUTE_UNAVAILABLE"));
                }
                return crate::native::preview(
                    plane.as_ref(),
                    member,
                    call.arguments,
                    pages::Bounds {
                        deadline: call.deadline,
                        cancellation: call.cancellation,
                    },
                )
                .await;
            }
            if tools::is_site_tool(call.name) {
                if let Some(result) =
                    tools::site_tool(plane.as_ref(), member, call.name, call.arguments).await
                {
                    return BindingReply::Status(result);
                }
            } else if artifacts::is_artifact_tool(call.name) {
                if let Some(reply) =
                    artifacts::artifact_tool(plane.as_ref(), member, call.name, call.arguments)
                        .await
                {
                    return reply;
                }
            } else if pages::is_page_tool(call.name) {
                let bounds = pages::Bounds {
                    deadline: call.deadline,
                    cancellation: call.cancellation,
                };
                if let Some(reply) =
                    pages::page_tool(plane.as_ref(), member, call.name, call.arguments, bounds)
                        .await
                {
                    return reply;
                }
            }
            BindingReply::Status(json!({"status": "ROUTE_UNAVAILABLE"}))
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
        assert_eq!(written["f"], auth.member_fingerprint("alice").unwrap());
        // And a record the Node gateway wrote is honoured.
        let node_written = StoredGrant {
            extra: Some(format!(
                "{{\"m\":\"alice\",\"f\":\"{}\"}}",
                auth.member_fingerprint("alice").unwrap()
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
                json!({"member": "alice", "fingerprint": auth.member_fingerprint("alice").unwrap()})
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
}
