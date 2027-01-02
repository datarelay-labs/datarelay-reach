use axum::{
    body::{to_bytes, Body},
    http::Request,
    response::Response,
    Router,
};
use futures_util::future::BoxFuture;
use reach_gateway::mcp::{
    BindingCapabilities, BindingReply, BindingRuntime, Config, Identity, Mcp, ToolCall,
};
use reach_lease::LeaseManager;
use reach_state::StateStore;
use serde_json::{json, Value};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::sync::Notify;
use tower::ServiceExt;

struct Tree(PathBuf);
impl Tree {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!("reach-mcp-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        Self(directory)
    }
}
impl Drop for Tree {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

#[derive(Default)]
struct Runtime {
    dispatched: Notify,
    cancelled: Notify,
    finished: Notify,
}
impl BindingRuntime for Runtime {
    fn authorize<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Option<Identity>> {
        Box::pin(async move {
            let name = match token {
                "synthetic-a" => "a",
                "synthetic-b" => "b",
                _ => return None,
            };
            Some(Identity {
                member: name.to_owned(),
                connection: name.to_owned(),
            })
        })
    }

    fn capabilities(&self, _identity: &Identity) -> Option<BindingCapabilities> {
        Some(BindingCapabilities { profile: "generic" })
    }

    fn tool<'a>(&'a self, call: ToolCall<'a>) -> BoxFuture<'a, BindingReply> {
        Box::pin(async move {
            assert_eq!(call.identity.member, "a");
            assert_eq!(call.name, "auth_status");
            self.dispatched.notify_one();
            call.cancellation.cancelled().await;
            self.cancelled.notify_one();
            self.finished.notified().await;
            BindingReply::Status(json!({"status":"CANCELLED"}))
        })
    }
}

async fn request(
    app: Router,
    method: &str,
    token: Option<&str>,
    session: Option<&str>,
    body: Value,
) -> Response {
    let mut builder = Request::builder()
        .method(method)
        .uri("/mcp")
        .header("host", "127.0.0.1:1")
        .header("origin", "https://fixture.invalid")
        .header("accept", "application/json, text/event-stream")
        .header("content-type", "application/json");
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    if let Some(session) = session {
        builder = builder.header("mcp-session-id", session);
    }
    app.oneshot(builder.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap()
}

async fn json_body(response: Response) -> Value {
    serde_json::from_slice(&to_bytes(response.into_body(), 1_000_000).await.unwrap()).unwrap()
}

fn initialize() -> Value {
    json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}})
}

fn session(response: &Response) -> String {
    response.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn a_revoked_connection_loses_its_sessions_at_once_and_only_its_own() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let directory = Tree::new();
        let leases = Arc::new(
            LeaseManager::new(
                StateStore::open(directory.0.join("state")).unwrap(),
                4,
                2,
                None,
            )
            .unwrap(),
        );
        let runtime = Arc::new(Runtime::default());
        let mcp = Mcp::new(
            Config {
                host: "127.0.0.1:1".to_owned(),
                allowed_origins: vec!["https://fixture.invalid".to_owned()],
                resource_metadata: None,
                request_timeout: Duration::from_secs(2),
                audit_capacity: 32,
            },
            leases.clone(),
            runtime.clone(),
        )
        .unwrap();
        let app = mcp.router();
        let (a, b) = (Some("synthetic-a"), Some("synthetic-b"));
        let sid_a = session(&request(app.clone(), "POST", a, None, initialize()).await);
        let sid_b = session(&request(app.clone(), "POST", b, None, initialize()).await);
        // A call of the connection is in flight when its grant is revoked.
        let tool = json!({"jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":"auth_status","arguments":{}}});
        let running = tokio::spawn({
            let (app, sid) = (app.clone(), sid_a.clone());
            async move { request(app, "POST", a, Some(&sid), tool).await }
        });
        runtime.dispatched.notified().await;
        let revoke = mcp.connection_revoker();
        assert_eq!(revoke("a"), 1);
        runtime.cancelled.notified().await;
        runtime.finished.notify_one();
        // The call in flight is not answered as its own, and the session is gone for what comes next.
        let cut = running.await.unwrap();
        assert_ne!(cut.status(), 200);
        let list = json!({"jsonrpc":"2.0","id":3,"method":"tools/list"});
        let after = request(app.clone(), "POST", a, Some(&sid_a), list.clone()).await;
        assert_eq!(after.status(), 404);
        assert_eq!(
            json_body(after).await["error"]["data"]["status"],
            "SESSION_GONE"
        );
        // Another connection keeps its session, and a second revocation finds nothing left.
        assert_eq!(
            request(app.clone(), "POST", b, Some(&sid_b), list)
                .await
                .status(),
            200
        );
        assert_eq!(revoke("a"), 0);
        assert_eq!(mcp.revoke_connection("unknown"), 0);
        // What ends a connection's sessions keeps nothing of the endpoint alive: once the endpoint is gone it ends nothing.
        drop(app);
        drop(mcp);
        assert_eq!(revoke("b"), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http_authentication_admission_and_worker_drain() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let directory = Tree::new();
        let leases = Arc::new(LeaseManager::new(StateStore::open(directory.0.join("state")).unwrap(), 2, 1, None).unwrap());
        let runtime = Arc::new(Runtime::default());
        let mcp = Mcp::new(Config {
            host: "127.0.0.1:1".to_owned(), allowed_origins: vec!["https://fixture.invalid".to_owned()],
            resource_metadata: Some("https://fixture.invalid/.well-known/oauth-protected-resource/mcp".to_owned()),
            request_timeout: Duration::from_secs(2), audit_capacity: 32,
        }, leases.clone(), runtime.clone()).unwrap();
        let app = mcp.router();
        let a = Some("synthetic-a");
        let b = Some("synthetic-b");

        let unauthorized = request(app.clone(), "POST", None, None, initialize()).await;
        assert_eq!(unauthorized.status(), 401);
        assert_eq!(unauthorized.headers()["www-authenticate"],
            "Bearer resource_metadata=\"https://fixture.invalid/.well-known/oauth-protected-resource/mcp\", scope=\"mcp:tools\"");
        let opened = request(app.clone(), "POST", a, None, initialize()).await;
        let sid = session(&opened);
        let handshake = json_body(opened).await;
        assert_eq!(handshake["result"]["protocolVersion"], "2025-06-18");

        for method in ["GET", "POST", "DELETE"] {
            let response = request(app.clone(), method, b, Some(&sid), json!(null)).await;
            assert_eq!(response.status(), 404);
            assert_eq!(json_body(response).await["error"]["data"]["status"], "SESSION_GONE");
        }
        let tool = json!({"jsonrpc":"2.0","id":2,"method":"tools/call",
            "params":{"name":"auth_status","arguments":{"fixture":"synthetic-credential"}}});
        let running = tokio::spawn({
            let (app, sid) = (app.clone(), sid.clone());
            async move { request(app, "POST", a, Some(&sid), tool).await }
        });
        runtime.dispatched.notified().await;

        let refusal = request(app.clone(), "POST", a, None, initialize()).await;
        assert_eq!(refusal.status(), 429);
        assert_eq!(refusal.headers()["retry-after"], "5");
        assert_eq!(json_body(refusal).await["error"]["data"]["status"], "SESSION_CAPACITY");

        // Dropping the caller cancels its work, but the slot is held until worker acknowledgement.
        running.abort();
        assert!(running.await.unwrap_err().is_cancelled());
        runtime.cancelled.notified().await;
        assert_eq!(request(app.clone(), "POST", a, None, initialize()).await.status(), 429);
        runtime.finished.notify_one();
        while !mcp.audit().iter().any(|event| event.tool == "auth_status") {
            tokio::task::yield_now().await;
        }

        let replacement = request(app.clone(), "POST", a, None, initialize()).await;
        let new_sid = session(&replacement);
        assert_ne!(sid, new_sid);
        let get = request(app.clone(), "GET", a, Some(&new_sid), json!(null)).await;
        assert_eq!(get.status(), 200);
        assert_eq!(get.headers()["content-type"], "text/event-stream");
        assert_eq!(request(app.clone(), "DELETE", a, Some(&new_sid), json!(null)).await.status(), 200);
        drop(get);
        assert_eq!(leases.snapshot().unwrap().session_ids().count(), 0);
        assert!(!format!("{:?}", mcp.audit()).contains("synthetic-credential"));
    }).await.unwrap();
}

/// Answers a call with what the gateway told it about the client, and one resource read with the URI it was given.
struct Linking;
impl BindingRuntime for Linking {
    fn authorize<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Option<Identity>> {
        Box::pin(async move {
            (token == "synthetic-a").then(|| Identity {
                member: "a".to_owned(),
                connection: "a".to_owned(),
            })
        })
    }

    fn capabilities(&self, _identity: &Identity) -> Option<BindingCapabilities> {
        Some(BindingCapabilities { profile: "generic" })
    }

    fn tool<'a>(&'a self, call: ToolCall<'a>) -> BoxFuture<'a, BindingReply> {
        Box::pin(async move {
            BindingReply::Status(json!({"status":"OK","resource_links":call.resource_links}))
        })
    }

    fn resource<'a>(
        &'a self,
        identity: &'a Identity,
        _session: &'a str,
        uri: &'a str,
    ) -> BoxFuture<'a, Option<Value>> {
        Box::pin(async move {
            if identity.member != "a" {
                return None;
            }
            match uri {
                "isoc-artifact://capture/known" => {
                    Some(json!({"contents":[{"uri":uri,"mimeType":"text/plain","text":"seen"}]}))
                }
                "isoc-artifact://capture/busy" => Some(reach_gateway::mcp::resource_failure(
                    -32603,
                    "Artifact read busy",
                    json!({"status": "ARTIFACT_READ_BUSY", "use": "artifact_fetch"}),
                )),
                _ => None,
            }
        })
    }
}

#[tokio::test]
async fn a_client_is_offered_resource_links_only_from_the_protocol_that_follows_them() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for (version, links) in [
            ("2025-11-25", true),
            ("2025-06-18", true),
            ("2025-03-26", false),
            ("2024-11-05", false),
            ("1999-01-01", true),
        ] {
            let directory = Tree::new();
            let leases = Arc::new(
                LeaseManager::new(StateStore::open(directory.0.join("state")).unwrap(), 2, 1, None)
                    .unwrap(),
            );
            let mcp = Mcp::new(
                Config {
                    host: "127.0.0.1:1".to_owned(),
                    allowed_origins: vec!["https://fixture.invalid".to_owned()],
                    resource_metadata: None,
                    request_timeout: Duration::from_secs(2),
                    audit_capacity: 32,
                },
                leases,
                Arc::new(Linking),
            )
            .unwrap();
            let app = mcp.router();
            let a = Some("synthetic-a");
            let mut hello = initialize();
            hello["params"]["protocolVersion"] = json!(version);
            let opened = request(app.clone(), "POST", a, None, hello).await;
            let sid = session(&opened);
            json_body(opened).await;
            let tool = json!({"jsonrpc":"2.0","id":2,"method":"tools/call",
                "params":{"name":"auth_status","arguments":{}}});
            let answer = json_body(request(app.clone(), "POST", a, Some(&sid), tool).await).await;
            let text: Value =
                serde_json::from_str(answer["result"]["content"][0]["text"].as_str().unwrap())
                    .unwrap();
            assert_eq!(text["resource_links"], links, "{version}");

            let read = |uri: &str, id: u64| {
                json!({"jsonrpc":"2.0","id":id,"method":"resources/read","params":{"uri":uri}})
            };
            let seen = json_body(
                request(app.clone(), "POST", a, Some(&sid), read("isoc-artifact://capture/known", 3)).await,
            )
            .await;
            assert_eq!(seen["result"]["contents"][0]["text"], "seen", "{version}");
            let unknown = json_body(
                request(app.clone(), "POST", a, Some(&sid), read("isoc-artifact://capture/other", 4)).await,
            )
            .await;
            assert_eq!(unknown["error"]["code"], -32602, "{version}");
            assert!(unknown["error"].get("data").is_none(), "{version}");
            let busy = json_body(
                request(app.clone(), "POST", a, Some(&sid), read("isoc-artifact://capture/busy", 5)).await,
            )
            .await;
            assert_eq!(busy["error"]["code"], -32603, "{version}");
            assert_eq!(busy["error"]["message"], "Artifact read busy", "{version}");
            assert_eq!(busy["error"]["data"]["use"], "artifact_fetch", "{version}");
            assert!(busy.get("result").is_none(), "{version}");
        }
    })
    .await
    .unwrap();
}

/// Answers every call with how much file text came through.
struct Taking {
    files: bool,
}
impl BindingRuntime for Taking {
    fn authorize<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Option<Identity>> {
        Linking.authorize(token)
    }
    fn capabilities(&self, _identity: &Identity) -> Option<BindingCapabilities> {
        Some(BindingCapabilities {
            profile: "registered_workspace_with_public_context",
        })
    }
    fn tool_enabled(&self, _identity: &Identity, name: &str) -> bool {
        self.files || name != "file_put"
    }
    fn tool<'a>(&'a self, call: ToolCall<'a>) -> BoxFuture<'a, BindingReply> {
        Box::pin(async move {
            let got = call.arguments["data_base64"].as_str().map_or(0, str::len);
            BindingReply::Status(json!({"status":"OK","taken":got}))
        })
    }
}

/// Every length the schema of a tool allows for this field, wherever it is written.
fn longest(schema: &Value, field: &str, out: &mut Vec<u64>) {
    match schema {
        Value::Object(object) => {
            for (key, inner) in object {
                if key == field {
                    out.extend(inner["maxLength"].as_u64());
                }
                longest(inner, field, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|item| longest(item, field, out)),
        _ => (),
    }
}

/// The schema offered 512 KiB of a file in one call, and the server refused every call above 64 KiB: a file of more than about
/// 48 KiB could not be sent at all. What the schema allows is sent here as a client sends it.
#[tokio::test]
async fn the_largest_chunk_the_schema_allows_goes_through_and_nothing_else_grows_with_it() {
    use reach_gateway::limits;
    let serve = |files: bool| {
        let directory = Tree::new();
        let leases = Arc::new(
            LeaseManager::new(
                StateStore::open(directory.0.join("state")).unwrap(),
                2,
                1,
                None,
            )
            .unwrap(),
        );
        let mcp = Mcp::new(
            Config {
                host: "127.0.0.1:1".to_owned(),
                allowed_origins: vec!["https://fixture.invalid".to_owned()],
                resource_metadata: None,
                request_timeout: Duration::from_secs(5),
                audit_capacity: 32,
            },
            leases,
            Arc::new(Taking { files }),
        )
        .unwrap();
        (directory, mcp.router())
    };
    let a = Some("synthetic-a");
    let (_kept, app) = serve(true);
    let opened = request(app.clone(), "POST", a, None, initialize()).await;
    let sid = session(&opened);
    let listed = json_body(
        request(
            app.clone(),
            "POST",
            a,
            Some(&sid),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        )
        .await,
    )
    .await;
    let tools = listed["result"]["tools"].as_array().unwrap();
    let offered = tools
        .iter()
        .find(|tool| tool["name"] == "file_put")
        .unwrap();
    let mut allowed = vec![];
    longest(&offered["inputSchema"], "data_base64", &mut allowed);
    assert!(
        !allowed.is_empty()
            && allowed
                .iter()
                .all(|n| *n == limits::FILE_CHUNK_BASE64 as u64),
        "{allowed:?}"
    );

    // The longest name of a file beside the largest chunk, as the schema has them.
    let put = |name: &str, bytes: usize| {
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":name,"arguments":{
            "work_session":"ws_00000000000000000000000000000000","upload_id":"00000000-0000-4000-8000-000000000001",
            "name":"\u{d30c}".repeat(80) + ".bin","mime_type":"application/octet-stream","total_bytes":limits::FILE_CHUNK,
            "sha256":"0".repeat(64),"offset":0,"data_base64":"A".repeat(bytes)}}})
    };
    let largest = request(
        app.clone(),
        "POST",
        a,
        Some(&sid),
        put("file_put", limits::FILE_CHUNK_BASE64),
    )
    .await;
    assert_eq!(largest.status(), 200);
    let answer = json_body(largest).await.to_string();
    assert!(
        answer.contains(&limits::FILE_CHUNK_BASE64.to_string()),
        "{}",
        &answer[..answer.len().min(400)]
    );

    // Everything else keeps the small limit, and a file call has one too.
    let other = request(
        app.clone(),
        "POST",
        a,
        Some(&sid),
        put("auth_status", limits::CALL),
    )
    .await;
    assert_eq!(other.status(), 413);
    let beyond = request(
        app.clone(),
        "POST",
        a,
        Some(&sid),
        put("file_put", limits::FILE_CALL),
    )
    .await;
    assert_eq!(beyond.status(), 413);
    // Nobody who is not signed in, and nobody without the tool, sends that much.
    let stranger = request(
        app,
        "POST",
        Some("nobody"),
        Some(&sid),
        put("file_put", limits::FILE_CHUNK_BASE64),
    )
    .await;
    assert_eq!(stranger.status(), 401);
    let (_kept, app) = serve(false);
    let opened = request(app.clone(), "POST", a, None, initialize()).await;
    let sid = session(&opened);
    let without = request(
        app,
        "POST",
        a,
        Some(&sid),
        put("file_put", limits::FILE_CHUNK_BASE64),
    )
    .await;
    assert_eq!(without.status(), 413);
}
