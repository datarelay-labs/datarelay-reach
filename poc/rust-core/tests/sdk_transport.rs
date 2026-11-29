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
}
