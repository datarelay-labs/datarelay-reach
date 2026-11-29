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
