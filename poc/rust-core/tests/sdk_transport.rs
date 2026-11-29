//! Test-only actual SDK transport. No real DP, authentication or listener.
use rmcp::{
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ListToolsResult,
        PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
    },
    service::RequestContext,
    ErrorData, RoleServer, ServerHandler, ServiceExt,
};
use serde_json::{json, Value};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

// This synthetic state is constructed only by the test, never by MCP input.
struct Fixture(Arc<AtomicBool>);
impl ServerHandler for Fixture {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }
    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let empty = json!({"type":"object","properties":{},"additionalProperties":false});
        let execute = json!({"type":"object","properties":{"operation_id":{"type":"string","enum":["auth.status","user.current"]},"parameters":empty},"required":["operation_id","parameters"],"additionalProperties":false});
        Ok(ListToolsResult {
            tools: vec![
                Tool::new(
                    "auth_status",
                    "Synthetic status only",
                    Arc::new(empty.as_object().unwrap().clone()),
                ),
                Tool::new(
                    "execute_operation",
                    "Synthetic fixed read only",
                    Arc::new(execute.as_object().unwrap().clone()),
                ),
            ],
            ..Default::default()
        })
    }
    async fn call_tool(
        &self,
        req: CallToolRequestParams,
        _: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let args = req.arguments.unwrap_or_default();
        let authenticated = self.0.load(Ordering::Acquire);
        let body = match req.name.as_ref() {
            "auth_status" if args.is_empty() => {
                json!({"status":"OK","authenticated":authenticated})
            }
            "auth_status" => json!({"status":"INVALID_INPUT"}),
            "execute_operation"
                if args.len() != 2
                    || !args
                        .get("parameters")
                        .and_then(Value::as_object)
                        .is_some_and(|x| x.is_empty()) =>
            {
                json!({"status":"INVALID_INPUT"})
            }
            "execute_operation" => match args.get("operation_id").and_then(Value::as_str) {
                Some("auth.status") => json!({"status":"OK","authenticated":authenticated}),
                Some("user.current") if authenticated => {
                    json!({"status":"OK","current_user_read":true})
                }
                Some("user.current") => json!({"status":"AUTH_REQUIRED"}),
                _ => json!({"status":"UNVERIFIED_OPERATION"}),
            },
            _ => json!({"status":"UNVERIFIED_OPERATION"}),
        };
        let content = vec![ContentBlock::text(body.to_string())];
        Ok(if body["status"] == "OK" {
            CallToolResult::success(content)
        } else {
            CallToolResult::error(content)
        }
        .into())
    }
}

#[tokio::test]
async fn real_sdk_initialize_list_call_isolation_and_revocation() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let states = [
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(false)),
        ];
        let mut clients = Vec::new();
        let mut servers = Vec::new();
        for state in &states {
            let (s, c) = tokio::io::duplex(65536);
            let (server, client) = tokio::join!(Fixture(state.clone()).serve(s), ().serve(c));
            servers.push(server.unwrap());
            clients.push(client.unwrap());
        }
        for (i, client) in clients.iter().enumerate() {
            assert!(client.peer_info().is_some());
            let list = client.list_tools(None).await.unwrap();
            assert_eq!(
                list.tools
                    .iter()
                    .map(|t| t.name.as_ref())
                    .collect::<Vec<_>>(),
                ["auth_status", "execute_operation"]
            );
            let status = client
                .call_tool(CallToolRequestParams::new("auth_status"))
                .await
                .unwrap();
            assert_eq!(status.is_error, Some(false));
            let v: Value =
                serde_json::from_str(status.content[0].as_text().unwrap().text.as_str()).unwrap();
            assert_eq!(v["authenticated"], i == 0);
        }
        let read = || {
            CallToolRequestParams::new("execute_operation").with_arguments(
                json!({"operation_id":"user.current","parameters":{}})
                    .as_object()
                    .unwrap()
                    .clone(),
            )
        };
        let a = clients[0].call_tool(read()).await.unwrap();
        assert_eq!(a.is_error, Some(false));
        let b = clients[1].call_tool(read()).await.unwrap();
        assert_eq!(b.is_error, Some(true));
        for (args, expected) in [
            (
                json!({"operation_id":"system.info","parameters":{}}),
                "UNVERIFIED_OPERATION",
            ),
            (
                json!({"operation_id":"user.current","parameters":{"unexpected":true}}),
                "INVALID_INPUT",
            ),
        ] {
            let r = clients[0]
                .call_tool(
                    CallToolRequestParams::new("execute_operation")
                        .with_arguments(args.as_object().unwrap().clone()),
                )
                .await
                .unwrap();
            assert_eq!(r.is_error, Some(true));
            assert!(r.content[0].as_text().unwrap().text.contains(expected));
        }
        states[0].store(false, Ordering::Release);
        assert_eq!(
            clients[0].call_tool(read()).await.unwrap().is_error,
            Some(true)
        );
        for client in clients {
            client.cancel().await.unwrap();
        }
        for server in servers {
            server.cancel().await.unwrap();
        }
    })
    .await
    .expect("bounded SDK fixture");
}

// Direct HTTP Service requests (real SDK HTTP framing, no socket/listener).
mod http_fixture {
    use super::*;
    use bytes::Bytes;
    use http::{Request, StatusCode};
    use http_body_util::Full;
    use rmcp::transport::streamable_http_server::{
        session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
    };
    use tokio_util::sync::CancellationToken;
    use tower::ServiceExt as TowerServiceExt;

    type Http = StreamableHttpService<Fixture, LocalSessionManager>;
    fn request(method: &str, body: &str, sid: Option<&str>) -> Request<Full<Bytes>> {
        let mut r = Request::builder()
            .method(method)
            .uri("/mcp")
            .header("host", "127.0.0.1:12345")
            .header("accept", "application/json, text/event-stream")
            .header("content-type", "application/json")
            .header("mcp-protocol-version", "2025-06-18");
        if let Some(s) = sid {
            r = r.header("mcp-session-id", s);
        }
        r.body(Full::new(Bytes::copy_from_slice(body.as_bytes())))
            .unwrap()
    }
    const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}"#;
    const LIST: &str = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
    const CALL: &str = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"auth_status","arguments":{}}}"#;
    fn service(ct: CancellationToken, legacy: bool) -> Http {
        Http::new(
            || Ok(Fixture(Arc::new(AtomicBool::new(false)))),
            Default::default(),
            StreamableHttpServerConfig::default()
                .with_legacy_session_mode(legacy)
                .with_json_response(true)
                .with_sse_keep_alive(None)
                .with_allowed_hosts(["127.0.0.1:12345"])
                .enforce_origin_validation()
                .with_max_request_body_bytes(65536)
                .with_cancellation_token(ct),
        )
    }
    // Legacy responses may stay open; read only until the matching RPC result.
    async fn result<B>(mut body: B, id: i64) -> Value
    where
        B: http_body_util::BodyExt + Unpin,
        B::Data: AsRef<[u8]>,
        B::Error: std::fmt::Debug,
    {
        let mut data = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.unwrap();
            if let Ok(chunk) = frame.into_data() {
                data.extend_from_slice(chunk.as_ref());
            }
            assert!(data.len() <= 65536);
            let text = String::from_utf8_lossy(&data);
            if let Ok(v) = serde_json::from_str::<Value>(&text) {
                if v["id"] == id {
                    return v;
                }
            }
            for line in text.lines().filter_map(|s| s.strip_prefix("data:")) {
                if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
                    if v["id"] == id {
                        return v;
                    }
                }
            }
        }
        panic!("No matching synthetic RPC reply");
    }
    #[tokio::test]
    async fn stateful_http_initialize_list_call_delete() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let ct = CancellationToken::new();
            let svc = service(ct.clone(), true);
            let init = svc
                .clone()
                .oneshot(request("POST", INIT, None))
                .await
                .unwrap();
            assert_eq!(init.status(), StatusCode::OK);
            let sid = init
                .headers()
                .get("mcp-session-id")
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            assert!(init.headers()["content-type"]
                .to_str()
                .unwrap()
                .contains("text/event-stream"));
            assert_eq!(
                result(init.into_body(), 1).await["result"]["protocolVersion"],
                "2025-06-18"
            );
            let initialized = svc
                .clone()
                .oneshot(request(
                    "POST",
                    r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                    Some(&sid),
                ))
                .await
                .unwrap();
            assert_eq!(initialized.status(), StatusCode::ACCEPTED);
            let list = svc
                .clone()
                .oneshot(request("POST", LIST, Some(&sid)))
                .await
                .unwrap();
            assert_eq!(list.status(), StatusCode::OK);
            assert_eq!(
                result(list.into_body(), 2).await["result"]["tools"]
                    .as_array()
                    .unwrap()
                    .len(),
                2
            );
            let call = svc
                .clone()
                .oneshot(request("POST", CALL, Some(&sid)))
                .await
                .unwrap();
            assert_eq!(call.status(), StatusCode::OK);
            let body = result(call.into_body(), 3).await;
            let text = body["result"]["content"][0]["text"].as_str().unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(text).unwrap()["authenticated"],
                false
            );
            let deleted = svc
                .clone()
                .oneshot(request("DELETE", "", Some(&sid)))
                .await
                .unwrap();
            assert!(deleted.status().is_success());
            let stale = svc
                .clone()
                .oneshot(request("POST", LIST, Some(&sid)))
                .await
                .unwrap();
            assert_eq!(stale.status(), StatusCode::NOT_FOUND);
            ct.cancel();
        })
        .await
        .expect("bounded HTTP fixture");
    }
    #[tokio::test]
    async fn stateless_json_and_http_rejections() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let ct = CancellationToken::new();
            let svc = service(ct.clone(), false);
            let init = svc
                .clone()
                .oneshot(request("POST", INIT, None))
                .await
                .unwrap();
            assert_eq!(init.status(), StatusCode::OK);
            assert!(init.headers()["content-type"]
                .to_str()
                .unwrap()
                .contains("application/json"));
            assert!(init.headers().get("mcp-session-id").is_none());
            assert_eq!(result(init.into_body(), 1).await["id"], 1);
            let mut bad = request("POST", INIT, None);
            bad.headers_mut()
                .insert("host", "foreign.invalid".parse().unwrap());
            assert!(svc
                .clone()
                .oneshot(bad)
                .await
                .unwrap()
                .status()
                .is_client_error());
            let mut bad = request("POST", INIT, None);
            bad.headers_mut()
                .insert("origin", "https://foreign.invalid".parse().unwrap());
            assert!(svc
                .clone()
                .oneshot(bad)
                .await
                .unwrap()
                .status()
                .is_client_error());
            let oversized = svc
                .clone()
                .oneshot(request("POST", &" ".repeat(65537), None))
                .await
                .unwrap();
            assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
            ct.cancel();
        })
        .await
        .expect("bounded HTTP fixture");
    }

    use isoc_core_poc::{
        gateway::{tools, Dispatch, NativeOutcome, NativeRead, ReadGateway},
        session_ledger::SessionLedger,
    };
    use std::{sync::Mutex, time::Instant};
    use tokio::sync::Notify;
    #[derive(Clone)]
    struct Integrated {
        gateway: ReadGateway,
        authenticated: Arc<AtomicBool>,
        started: Arc<Notify>,
        release: Arc<Notify>,
    }
    impl ServerHandler for Integrated {
        fn get_info(&self) -> ServerConfig {
            ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
        }
        async fn list_tools(
            &self,
            _: Option<PaginatedRequestParams>,
            _: RequestContext<RoleServer>,
        ) -> Result<ListToolsResult, ErrorData> {
            Ok(ListToolsResult {
                tools: if self.gateway.active() {
                    serde_json::from_value(tools()).unwrap()
                } else {
                    vec![]
                },
                ..Default::default()
            })
        }
        async fn call_tool(
            &self,
            req: CallToolRequestParams,
            _: RequestContext<RoleServer>,
        ) -> Result<CallToolResponse, ErrorData> {
            let body = match self
                .gateway
                .begin(&req.name, &Value::Object(req.arguments.unwrap_or_default()))
            {
                Dispatch::Immediate(v) => v,
                Dispatch::Native(f) => {
                    let out = match f.operation() {
                        NativeRead::Status => {
                            if self.authenticated.load(Ordering::Acquire) {
                                NativeOutcome::Authenticated
                            } else {
                                NativeOutcome::Anonymous
                            }
                        }
                        NativeRead::CurrentUser => {
                            self.started.notify_one();
                            self.release.notified().await;
                            if self.authenticated.load(Ordering::Acquire) {
                                NativeOutcome::CurrentUserVerified
                            } else {
                                NativeOutcome::IdentityLost
                            }
                        }
                    };
                    f.complete(out)
                }
            };
            let content = vec![ContentBlock::text(body.to_string())];
            Ok(if body["status"] == "OK" {
                CallToolResult::success(content)
            } else {
                CallToolResult::error(content)
            }
            .into())
        }
    }
    type IntegratedHttp = StreamableHttpService<Integrated, LocalSessionManager>;
    fn integrated_http(f: Integrated, ct: CancellationToken) -> IntegratedHttp {
        IntegratedHttp::new(
            move || Ok(f.clone()),
            Default::default(),
            StreamableHttpServerConfig::default()
                .with_legacy_session_mode(true)
                .with_sse_keep_alive(None)
                .with_allowed_hosts(["127.0.0.1:12345"])
                .enforce_origin_validation()
                .with_max_request_body_bytes(65536)
                .with_cancellation_token(ct),
        )
    }
    async fn start(s: &IntegratedHttp) -> String {
        let r = s
            .clone()
            .oneshot(request("POST", INIT, None))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let sid = r.headers()["mcp-session-id"].to_str().unwrap().to_owned();
        assert_eq!(result(r.into_body(), 1).await["id"], 1);
        let n = s
            .clone()
            .oneshot(request(
                "POST",
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                Some(&sid),
            ))
            .await
            .unwrap();
        assert_eq!(n.status(), StatusCode::ACCEPTED);
        sid
    }
    async fn call(s: &IntegratedHttp, sid: &str, id: i64, name: &str, args: Value) -> Value {
        let body=json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":args}}).to_string();
        let r = s
            .clone()
            .oneshot(request("POST", &body, Some(sid)))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let v = result(r.into_body(), id).await;
        serde_json::from_str(v["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    }
    #[tokio::test]
    async fn integrated_http_catalog_owner_isolation_revocation_and_capacity() {
        tokio::time::timeout(Duration::from_secs(10), async {
            // Owner identity is provided by the trusted test harness, never by
            // HTTP headers or arguments. Each owner has a separate SDK manager.
            let now = Instant::now();
            let mut l = SessionLedger::new(2).unwrap();
            let a = l.reserve(1, now, Duration::from_secs(5)).unwrap();
            let b = l.reserve(2, now, Duration::from_secs(5)).unwrap();
            l.activate(a, now).unwrap();
            l.activate(b, now).unwrap();
            let ledger = Arc::new(Mutex::new(l));
            let ct = CancellationToken::new();
            let fa = Integrated {
                gateway: ReadGateway::new(ledger.clone(), a, true).unwrap(),
                authenticated: Arc::new(AtomicBool::new(true)),
                started: Arc::new(Notify::new()),
                release: Arc::new(Notify::new()),
            };
            let fb = Integrated {
                gateway: ReadGateway::new(ledger.clone(), b, false).unwrap(),
                authenticated: Arc::new(AtomicBool::new(false)),
                started: Arc::new(Notify::new()),
                release: Arc::new(Notify::new()),
            };
            let sa = integrated_http(fa.clone(), ct.child_token());
            let sb = integrated_http(fb.clone(), ct.child_token());
            let (ida, idb) = tokio::join!(start(&sa), start(&sb));
            assert_ne!(ida, idb);
            let list = sa
                .clone()
                .oneshot(request("POST", LIST, Some(&ida)))
                .await
                .unwrap();
            let data = result(list.into_body(), 2).await;
            assert_eq!(
                data["result"]["tools"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|t| t["name"].as_str().unwrap())
                    .collect::<Vec<_>>(),
                [
                    "auth_status",
                    "search_operations",
                    "describe_operation",
                    "execute_operation"
                ]
            );
            let search = call(&sa, &ida, 3, "search_operations", json!({"page_size":1})).await;
            assert_eq!(search["pagination"]["total"], 2);
            assert_eq!(search["pagination"]["has_more"], true);
            assert_eq!(
                call(
                    &sa,
                    &ida,
                    4,
                    "describe_operation",
                    json!({"operation_id":"user.current"})
                )
                .await["result_schema"]["properties"]["current_user_read"]["const"],
                true
            );
            assert_eq!(
                call(
                    &sa,
                    &ida,
                    5,
                    "execute_operation",
                    json!({"operation_id":"system.info","parameters":{}})
                )
                .await["status"],
                "UNVERIFIED_OPERATION"
            );
            assert_eq!(
                call(&sb, &idb, 6, "auth_status", json!({})).await["authenticated"],
                false
            );
            let cross = sb
                .clone()
                .oneshot(request("POST", LIST, Some(&ida)))
                .await
                .unwrap();
            assert_eq!(cross.status(), StatusCode::NOT_FOUND);
            let sa1 = sa.clone();
            let ida1 = ida.clone();
            let flight = tokio::spawn(async move {
                call(
                    &sa1,
                    &ida1,
                    7,
                    "execute_operation",
                    json!({"operation_id":"user.current","parameters":{}}),
                )
                .await
            });
            fa.started.notified().await;
            assert_eq!(
                call(&sa, &ida, 8, "auth_status", json!({})).await["status"],
                "LIMIT_EXCEEDED"
            );
            assert_eq!(
                call(&sb, &idb, 9, "auth_status", json!({})).await["status"],
                "OK"
            );
            ledger.lock().unwrap().invalidate(a).unwrap();
            assert_eq!(ledger.lock().unwrap().reserved(), 2);
            fa.release.notify_one();
            assert_eq!(flight.await.unwrap()["status"], "AUTH_REQUIRED");
            assert_eq!(
                call(&sa, &ida, 10, "search_operations", json!({})).await["status"],
                "AUTH_REQUIRED"
            );
            let deleted = sa
                .clone()
                .oneshot(request("DELETE", "", Some(&ida)))
                .await
                .unwrap();
            assert!(deleted.status().is_success());
            // Only the trusted harness may acknowledge completed disposal.
            ledger.lock().unwrap().finish_cleanup(a).unwrap();
            assert_eq!(ledger.lock().unwrap().reserved(), 1);
            assert_eq!(
                call(&sb, &idb, 11, "auth_status", json!({})).await["status"],
                "OK"
            );
            ct.cancel();
            ledger.lock().unwrap().shutdown();
        })
        .await
        .expect("bounded integrated HTTP fixture");
    }
    use isoc_core_poc::adapter::{
        lifecycle_tools, AdapterFuture, BoundSession, Limits, NativeAdapter,
    };
    struct LifecycleFixture(Arc<std::sync::atomic::AtomicUsize>);
    impl NativeAdapter for LifecycleFixture {
        fn read(&self, op: NativeRead) -> AdapterFuture<'_, NativeOutcome> {
            Box::pin(async move {
                match op {
                    NativeRead::Status => NativeOutcome::Authenticated,
                    NativeRead::CurrentUser => NativeOutcome::CurrentUserVerified,
                }
            })
        }
        fn logout(&self) -> AdapterFuture<'_, bool> {
            Box::pin(async move {
                self.0.fetch_add(1, Ordering::SeqCst);
                true
            })
        }
        fn dispose(&self) -> AdapterFuture<'_, bool> {
            Box::pin(async { true })
        }
    }
    struct LifecycleHandler(BoundSession);
    impl ServerHandler for LifecycleHandler {
        fn get_info(&self) -> ServerConfig {
            ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
        }
        async fn list_tools(
            &self,
            _: Option<PaginatedRequestParams>,
            _: RequestContext<RoleServer>,
        ) -> Result<ListToolsResult, ErrorData> {
            Ok(ListToolsResult {
                tools: serde_json::from_value(lifecycle_tools()).unwrap(),
                ..Default::default()
            })
        }
        async fn call_tool(
            &self,
            req: CallToolRequestParams,
            _: RequestContext<RoleServer>,
        ) -> Result<CallToolResponse, ErrorData> {
            let body = self
                .0
                .invoke(&req.name, &Value::Object(req.arguments.unwrap_or_default()))
                .await;
            let content = vec![ContentBlock::text(body.to_string())];
            Ok(if body["status"] == "OK" {
                CallToolResult::success(content)
            } else {
                CallToolResult::error(content)
            }
            .into())
        }
    }
    #[tokio::test]
    async fn six_tool_sdk_lifecycle_with_one_shot_logout() {
        tokio::time::timeout(Duration::from_secs(10), async {
            let mut l = SessionLedger::new(1).unwrap();
            let now = Instant::now();
            let lease = l.reserve(1, now, Duration::from_secs(1)).unwrap();
            l.activate(lease, now).unwrap();
            let ledger = Arc::new(Mutex::new(l));
            let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let bound = BoundSession::new(
                ledger.clone(),
                lease,
                Arc::new(LifecycleFixture(count.clone())),
                Limits {
                    read: Duration::from_secs(1),
                    cleanup: Duration::from_secs(1),
                    lifetime: Duration::from_secs(5),
                },
                true,
            )
            .unwrap();
            let (s, c) = tokio::io::duplex(65536);
            let (server, client) =
                tokio::join!(LifecycleHandler(bound.clone()).serve(s), ().serve(c));
            let server = server.unwrap();
            let client = client.unwrap();
            let list = client.list_tools(None).await.unwrap();
            assert_eq!(
                list.tools
                    .iter()
                    .map(|t| t.name.as_ref())
                    .collect::<Vec<_>>(),
                [
                    "auth_status",
                    "search_operations",
                    "describe_operation",
                    "execute_operation",
                    "authenticate",
                    "logout"
                ]
            );
            for name in ["authenticate", "logout", "logout", "auth_status"] {
                let r = client
                    .call_tool(CallToolRequestParams::new(name))
                    .await
                    .unwrap();
                let v: Value = serde_json::from_str(&r.content[0].as_text().unwrap().text).unwrap();
                assert_eq!(
                    v["status"],
                    if name == "auth_status" {
                        "AUTH_REQUIRED"
                    } else {
                        "OK"
                    }
                );
            }
            assert_eq!(count.load(Ordering::SeqCst), 1);
            assert_eq!(ledger.lock().unwrap().reserved(), 0);
            assert!(!bound.active());
            client.cancel().await.unwrap();
            server.cancel().await.unwrap();
        })
        .await
        .expect("bounded lifecycle SDK test");
    }
}
