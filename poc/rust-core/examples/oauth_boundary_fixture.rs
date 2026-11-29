//! TEST ONLY: existing JS OAuth provider may map synthetic grants to exact
//! leases over inherited stdin/stdout. No real auth, native data, or listener.
use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use isoc_core_poc::{
    adapter::{AdapterFuture, BoundSession, Limits, NativeAdapter},
    gateway::{NativeOutcome, NativeRead},
    http_gateway::{OwnerRouter, MAX_BODY},
    session_ledger::{Lease, SessionLedger},
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
const HOST: &str = "127.0.0.1:12345";
struct Synthetic;
impl NativeAdapter for Synthetic {
    fn read(&self, op: NativeRead) -> AdapterFuture<'_, NativeOutcome> {
        Box::pin(async move {
            match op {
                NativeRead::Status => NativeOutcome::Authenticated,
                NativeRead::CurrentUser => NativeOutcome::CurrentUserVerified,
            }
        })
    }
    fn logout(&self) -> AdapterFuture<'_, bool> {
        Box::pin(async { true })
    }
    fn dispose(&self) -> AdapterFuture<'_, bool> {
        Box::pin(async { true })
    }
}
#[tokio::main(flavor = "current_thread")]
async fn main() {
    if tokio::time::timeout(Duration::from_secs(25), run()).await != Ok(true) {
        std::process::exit(1)
    }
}
async fn run() -> bool {
    let ledger = Arc::new(Mutex::new(SessionLedger::new(2).unwrap()));
    let router = OwnerRouter::new(HOST.into(), 2, ledger.clone()).unwrap();
    let mut owners = BTreeMap::<u64, Lease>::new();
    let mut input = BufReader::new(tokio::io::stdin());
    let mut output = tokio::io::stdout();
    for _ in 0..100 {
        // Read a bounded frame without unbounded line allocation.
        let mut line = Vec::new();
        loop {
            let b = match input.fill_buf().await {
                Ok(b) if !b.is_empty() => b,
                _ => return false,
            };
            let end = b.iter().position(|x| *x == b'\n');
            let n = end.map_or(b.len(), |i| i + 1);
            if line.len() + n > 131072 {
                return false;
            }
            line.extend_from_slice(&b[..n]);
            input.consume(n);
            if end.is_some() {
                break;
            }
        }
        let v: Value = match serde_json::from_slice(&line) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let owner = v["owner"].as_u64().unwrap_or(0);
        let cmd = v["cmd"].as_str().unwrap_or("");
        let response = match cmd {
            "attach" if (1..=16).contains(&owner) && !owners.contains_key(&owner) => {
                let lease = {
                    let mut l = ledger.lock().unwrap();
                    let now = Instant::now();
                    match l.reserve(owner, now, Duration::from_secs(1)) {
                        Ok(a) => {
                            l.activate(a, now).unwrap();
                            Some(a)
                        }
                        Err(_) => None,
                    }
                };
                if let Some(lease) = lease {
                    let session = BoundSession::new(
                        ledger.clone(),
                        lease,
                        Arc::new(Synthetic),
                        Limits {
                            read: Duration::from_secs(1),
                            cleanup: Duration::from_secs(1),
                            lifetime: Duration::from_secs(20),
                        },
                        true,
                    )
                    .unwrap();
                    router.attach(session).unwrap();
                    owners.insert(owner, lease);
                    json!({"ok":true})
                } else {
                    json!({"ok":false})
                }
            }
            "revoke" => {
                json!({"ok":if let Some(lease)=owners.remove(&owner){router.revoke(lease).await}else{false}})
            }
            "request" => route(&router, owners.get(&owner).copied(), &v).await,
            "close" => {
                let ok = router.close().await && ledger.lock().unwrap().reserved() == 0;
                let mut line = json!({"ok":ok}).to_string();
                line.push('\n');
                if output.write_all(line.as_bytes()).await.is_err() || output.flush().await.is_err()
                {
                    return false;
                }
                return ok;
            }
            _ => json!({"ok":false}),
        };
        let mut line = response.to_string();
        line.push('\n');
        if output.write_all(line.as_bytes()).await.is_err() || output.flush().await.is_err() {
            return false;
        }
    }
    false
}
async fn route(router: &OwnerRouter, lease: Option<Lease>, v: &Value) -> Value {
    let method = v["method"].as_str().unwrap_or("");
    if !matches!(method, "POST" | "DELETE") {
        return json!({"status":405});
    }
    let mut req = Request::builder()
        .method(method)
        .uri("/mcp")
        .header("host", HOST)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream");
    if let Some(version) = v["protocol"].as_str() {
        req = req.header("mcp-protocol-version", version);
    }
    if let Some(sid) = v["sid"].as_str() {
        req = req.header("mcp-session-id", sid)
    }
    let body = if method == "POST" {
        Bytes::from(v["body"].to_string())
    } else {
        Bytes::new()
    };
    if body.len() > MAX_BODY {
        return json!({"status":413});
    }
    let Ok(req) = req.body(body) else {
        return json!({"status":400});
    };
    let r = router.handle(lease, req).await;
    let status = r.status();
    let sid = r
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    if status != StatusCode::OK || v["body"].get("id").is_none() {
        return json!({"status":status.as_u16(),"sid":sid});
    }
    let mut stream = r.into_body();
    let mut data = Vec::new();
    let id = &v["body"]["id"];
    while let Some(frame) = stream.frame().await {
        let Ok(f) = frame;
        if let Some(b) = f.data_ref() {
            if data.len() + b.len() > MAX_BODY {
                break;
            }
            data.extend_from_slice(b);
            let Ok(t) = std::str::from_utf8(&data) else {
                continue;
            };
            if let Ok(r) = serde_json::from_str::<Value>(t) {
                if &r["id"] == id {
                    return json!({"status":200,"sid":sid,"rpc":r});
                }
            }
            for line in t.lines().filter_map(|s| s.strip_prefix("data:")) {
                if let Ok(r) = serde_json::from_str::<Value>(line.trim()) {
                    if &r["id"] == id {
                        return json!({"status":200,"sid":sid,"rpc":r});
                    }
                }
            }
        }
    }
    json!({"status":502})
}
