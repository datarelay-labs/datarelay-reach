//! Actual rmcp HTTP dispatch to a trusted native proof channel. No listener
//! or authentication middleware; the fixture owns an exact trusted lease.
use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use isoc_core_poc::{
    adapter::{BoundSession, Limits},
    http_gateway::{HttpReply, OwnerRouter},
    native_channel::ProofChannel,
    session_ledger::{Lease, SessionLedger},
};
use serde_json::{json, Value};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
const HOST: &str = "127.0.0.1:12345";
fn request(method: &str, body: Value, sid: Option<&str>) -> Request<Bytes> {
    let mut r = Request::builder()
        .method(method)
        .uri("/mcp")
        .header("host", HOST)
        .header("accept", "application/json, text/event-stream")
        .header("content-type", "application/json")
        .header("mcp-protocol-version", "2025-06-18");
    if let Some(s) = sid {
        r = r.header("mcp-session-id", s);
    }
    r.body(if method == "POST" {
        Bytes::from(body.to_string())
    } else {
        Bytes::new()
    })
    .unwrap()
}
async fn result(r: HttpReply, id: i64) -> Option<Value> {
    if r.status() != StatusCode::OK {
        return None;
    }
    let mut stream = r.into_body();
    let mut data = Vec::new();
    while let Some(frame) = stream.frame().await {
        let f = frame.ok()?;
        if let Some(b) = f.data_ref() {
            if data.len() + b.len() > 65536 {
                return None;
            }
            data.extend_from_slice(b);
            let t = std::str::from_utf8(&data).ok()?;
            if let Ok(v) = serde_json::from_str::<Value>(t) {
                if v["id"] == id {
                    return Some(v);
                }
            }
            for line in t.lines().filter_map(|s| s.strip_prefix("data:")) {
                if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
                    if v["id"] == id {
                        return Some(v);
                    }
                }
            }
        }
    }
    None
}
async fn call(
    router: &OwnerRouter,
    lease: Lease,
    sid: &str,
    id: i64,
    name: &str,
    args: Value,
) -> Option<Value> {
    let r=router.handle(Some(lease),request("POST",json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":args}}),Some(sid))).await;
    let v = result(r, id).await?;
    serde_json::from_str(v["result"]["content"][0]["text"].as_str()?).ok()
}
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let pass = tokio::time::timeout(Duration::from_secs(12), run()).await == Ok(true);
    if !pass {
        std::process::exit(1)
    }
}
async fn run() -> bool {
    let mut ledger = SessionLedger::new(1).unwrap();
    let now = Instant::now();
    let lease = ledger.reserve(1, now, Duration::from_secs(1)).unwrap();
    ledger.activate(lease, now).unwrap();
    let ledger = Arc::new(Mutex::new(ledger));
    let adapter = Arc::new(ProofChannel::new(tokio::io::stdin(), tokio::io::stdout()));
    let s = BoundSession::new(
        ledger.clone(),
        lease,
        adapter,
        Limits {
            read: Duration::from_secs(4),
            cleanup: Duration::from_secs(4),
            lifetime: Duration::from_secs(15),
        },
        false,
    )
    .unwrap();
    let router = OwnerRouter::new(HOST.into(), 1, ledger.clone()).unwrap();
    router.attach(s).unwrap();
    let init = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"native-proof-fixture","version":"1"}}});
    let missing = router
        .handle(None, request("POST", init.clone(), None))
        .await
        .status()
        == StatusCode::UNAUTHORIZED;
    let r = router
        .handle(Some(lease), request("POST", init, None))
        .await;
    let Some(sid) = r
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    else {
        return false;
    };
    if result(r, 1).await.is_none() {
        return false;
    }
    if router
        .handle(
            Some(lease),
            request(
                "POST",
                json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
                Some(&sid),
            ),
        )
        .await
        .status()
        != StatusCode::ACCEPTED
    {
        return false;
    }
    let list = result(
        router
            .handle(
                Some(lease),
                request(
                    "POST",
                    json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
                    Some(&sid),
                ),
            )
            .await,
        2,
    )
    .await
    .is_some_and(|v| {
        v["result"]["tools"]
            .as_array()
            .is_some_and(|a| a.len() == 6)
    });
    let status = call(&router, lease, &sid, 3, "auth_status", json!({})).await
        == Some(json!({"status":"OK","authenticated":false}));
    let protected = call(
        &router,
        lease,
        &sid,
        4,
        "execute_operation",
        json!({"operation_id":"user.current","parameters":{}}),
    )
    .await
    .is_some_and(|v| v["status"] == "AUTH_REQUIRED");
    let unregistered = call(
        &router,
        lease,
        &sid,
        5,
        "execute_operation",
        json!({"operation_id":"system.info","parameters":{}}),
    )
    .await
    .is_some_and(|v| v["status"] == "UNVERIFIED_OPERATION");
    let disposed = router.revoke(lease).await;
    let denied = router
        .handle(
            Some(lease),
            request(
                "POST",
                json!({"jsonrpc":"2.0","id":6,"method":"tools/list"}),
                Some(&sid),
            ),
        )
        .await
        .status()
        == StatusCode::UNAUTHORIZED;
    let reserved = ledger.lock().unwrap().reserved();
    missing && list && status && protected && unregistered && disposed && denied && reserved == 0
}
