//! Real loopback TCP HTTP, SDK server, and synthetic authenticated-owner
//! fixture. No product credentials or deployable authorization middleware.
use axum::{
    body::{to_bytes, Body},
    extract::State,
    response::IntoResponse,
    routing::any,
    Router,
};
use bytes::Bytes;
use http::{Request, StatusCode};
use isoc_core_poc::{
    adapter::{AdapterFuture, BoundSession, Limits, NativeAdapter},
    audit::AuditTrail,
    gateway::{NativeOutcome, NativeRead},
    http_gateway::{OwnerRouter, MAX_BODY},
    session_ledger::{Lease, SessionLedger},
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, sync::Notify};

struct Fake {
    reads: AtomicUsize,
    logouts: AtomicUsize,
    disposed: AtomicUsize,
    auth: AtomicBool,
    hold: bool,
    started: Notify,
    release: Notify,
}
impl Fake {
    fn new(auth: bool, hold: bool) -> Arc<Self> {
        Arc::new(Self {
            reads: AtomicUsize::new(0),
            logouts: AtomicUsize::new(0),
            disposed: AtomicUsize::new(0),
            auth: AtomicBool::new(auth),
            hold,
            started: Notify::new(),
            release: Notify::new(),
        })
    }
}
impl NativeAdapter for Fake {
    fn read(&self, op: NativeRead) -> AdapterFuture<'_, NativeOutcome> {
        Box::pin(async move {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if self.hold && op == NativeRead::CurrentUser {
                self.started.notify_one();
                self.release.notified().await;
            }
            if !self.auth.load(Ordering::Acquire) {
                return NativeOutcome::Anonymous;
            }
            match op {
                NativeRead::Status => NativeOutcome::Authenticated,
                NativeRead::CurrentUser => NativeOutcome::CurrentUserVerified,
            }
        })
    }
    fn logout(&self) -> AdapterFuture<'_, bool> {
        Box::pin(async move {
            self.logouts.fetch_add(1, Ordering::SeqCst);
            true
        })
    }
    fn dispose(&self) -> AdapterFuture<'_, bool> {
        Box::pin(async move {
            self.disposed.fetch_add(1, Ordering::SeqCst);
            true
        })
    }
}
fn attach(
    router: &OwnerRouter,
    ledger: &Arc<Mutex<SessionLedger>>,
    owner: u64,
    f: Arc<Fake>,
    lifetime: Duration,
) -> (Lease, AuditTrail) {
    let lease = {
        let mut l = ledger.lock().unwrap();
        let now = Instant::now();
        let lease = l.reserve(owner, now, Duration::from_secs(1)).unwrap();
        l.activate(lease, now).unwrap();
        lease
    };
    let s = BoundSession::new(
        ledger.clone(),
        lease,
        f.clone(),
        Limits {
            read: Duration::from_secs(2),
            cleanup: Duration::from_secs(1),
            lifetime,
        },
        f.auth.load(Ordering::Acquire),
    )
    .unwrap();
    let audit = s.audit();
    router.attach(s).unwrap();
    (lease, audit)
}
fn req(method: &str, body: impl Into<Bytes>, sid: Option<&str>, host: &str) -> Request<Bytes> {
    let mut b = Request::builder()
        .method(method)
        .uri("/mcp")
        .header("host", host)
        .header("accept", "application/json, text/event-stream")
        .header("content-type", "application/json")
        .header("mcp-protocol-version", "2025-06-18");
    if let Some(s) = sid {
        b = b.header("mcp-session-id", s);
    }
    b.body(body.into()).unwrap()
}
const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}"#;
const INITIALIZED: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
fn call_body(id: i64, name: &str, args: Value) -> String {
    json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":args}})
        .to_string()
}
async fn maybe_result(mut r: reqwest::Response, id: i64) -> Option<Value> {
    if r.status() != StatusCode::OK {
        return None;
    }
    let mut all = Vec::new();
    while let Ok(Some(chunk)) = r.chunk().await {
        all.extend_from_slice(&chunk);
        assert!(all.len() < 65536);
        let t = String::from_utf8_lossy(&all);
        if let Ok(v) = serde_json::from_str::<Value>(&t) {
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
    None
}
async fn result(r: reqwest::Response, id: i64) -> Value {
    maybe_result(r, id).await.expect("fixture RPC result")
}
#[derive(Clone)]
struct TestState {
    router: Arc<OwnerRouter>,
    owners: Arc<BTreeMap<String, Lease>>,
}
async fn fixture_http(State(s): State<TestState>, r: Request<Body>) -> axum::response::Response {
    // The test alone maps dummy fixture strings to authenticated leases.
    // No production code trusts an HTTP header as an owner identifier.
    let owner = r
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| s.owners.get(v))
        .copied();
    let (parts, body) = r.into_parts();
    match to_bytes(body, MAX_BODY).await {
        Ok(bytes) => s
            .router
            .handle(owner, Request::from_parts(parts, bytes))
            .await
            .into_response(),
        Err(_) => StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    }
}
struct Client {
    http: reqwest::Client,
    url: String,
    token: String,
}
impl Client {
    async fn send_result(
        &self,
        method: &str,
        body: &str,
        sid: Option<&str>,
    ) -> Result<reqwest::Response, reqwest::Error> {
        let mut b = self
            .http
            .request(method.parse().unwrap(), &self.url)
            .header("accept", "application/json, text/event-stream")
            .header("content-type", "application/json")
            .header("mcp-protocol-version", "2025-06-18")
            .header("authorization", &self.token);
        if let Some(s) = sid {
            b = b.header("mcp-session-id", s);
        }
        b.body(body.to_owned()).send().await
    }
    async fn send(&self, method: &str, body: &str, sid: Option<&str>) -> reqwest::Response {
        self.send_result(method, body, sid).await.unwrap()
    }
    async fn init(&self) -> String {
        let r = self.send("POST", INIT, None).await;
        let sid = r.headers()["mcp-session-id"].to_str().unwrap().to_owned();
        assert_eq!(
            result(r, 1).await["result"]["protocolVersion"],
            "2025-06-18"
        );
        assert_eq!(
            self.send("POST", INITIALIZED, Some(&sid)).await.status(),
            StatusCode::ACCEPTED
        );
        sid
    }
    async fn call(&self, sid: &str, id: i64, name: &str, args: Value) -> Value {
        let v = result(
            self.send("POST", &call_body(id, name, args), Some(sid))
                .await,
            id,
        )
        .await;
        serde_json::from_str(v["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    }
}
#[tokio::test]
async fn actual_tcp_http_owner_isolation_reconnect_and_revocation() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ledger = Arc::new(Mutex::new(SessionLedger::new(2).unwrap()));
        let router = Arc::new(OwnerRouter::new(addr.to_string(), 2, ledger.clone()).unwrap());
        let fa = Fake::new(true, true);
        let fb = Fake::new(false, false);
        let (a, audit_a) = attach(&router, &ledger, 1, fa.clone(), Duration::from_secs(10));
        let (b, audit_b) = attach(&router, &ledger, 2, fb.clone(), Duration::from_secs(10));
        let app = Router::new()
            .fallback(any(fixture_http))
            .with_state(TestState {
                router: router.clone(),
                owners: Arc::new(BTreeMap::from([
                    ("Bearer fixture-a".into(), a),
                    ("Bearer fixture-b".into(), b),
                ])),
            });
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let url = format!("http://{addr}/mcp");
        let ca = Arc::new(Client {
            http: http.clone(),
            url: url.clone(),
            token: "Bearer fixture-a".into(),
        });
        let cb = Client {
            http: http.clone(),
            url: url.clone(),
            token: "Bearer fixture-b".into(),
        };
        let bad = Client {
            http,
            url,
            token: "Bearer invalid".into(),
        };
        assert_eq!(
            bad.send("POST", INIT, None).await.status(),
            StatusCode::UNAUTHORIZED
        );
        let (sa, sb) = tokio::join!(ca.init(), cb.init());
        assert_ne!(sa, sb);
        assert_eq!(
            ca.send("POST", INIT, None).await.status(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            cb.send("POST", &call_body(2, "auth_status", json!({})), Some(&sa))
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            ca.call(&sa, 3, "auth_status", json!({})).await["authenticated"],
            true
        );
        assert_eq!(
            cb.call(&sb, 4, "auth_status", json!({})).await["authenticated"],
            false
        );
        let list = result(
            ca.send(
                "POST",
                r#"{"jsonrpc":"2.0","id":5,"method":"tools/list"}"#,
                Some(&sa),
            )
            .await,
            5,
        )
        .await;
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 6);
        assert_eq!(
            ca.call(
                &sa,
                6,
                "execute_operation",
                json!({"operation_id":"system.info","parameters":{}})
            )
            .await["status"],
            "UNVERIFIED_OPERATION"
        );
        assert!(ca.send("DELETE", "", Some(&sa)).await.status().is_success());
        assert_eq!(fa.logouts.load(Ordering::SeqCst), 0);
        assert_eq!(fa.disposed.load(Ordering::SeqCst), 0);
        let before = audit_a.snapshot().events;
        let anew = ca.init().await;
        assert_eq!(audit_a.snapshot().events, before);
        assert_ne!(sa, anew);
        assert_eq!(
            ca.send("POST", &call_body(7, "auth_status", json!({})), Some(&sa))
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        let c = ca.clone();
        let sid = anew.clone();
        let pending = tokio::spawn(async move {
            c.send_result(
                "POST",
                &call_body(
                    8,
                    "execute_operation",
                    json!({"operation_id":"user.current","parameters":{}}),
                ),
                Some(&sid),
            )
            .await
        });
        fa.started.notified().await;
        assert_eq!(
            ca.call(&anew, 9, "auth_status", json!({})).await["status"],
            "LIMIT_EXCEEDED"
        );
        assert_eq!(
            cb.call(&sb, 10, "auth_status", json!({})).await["status"],
            "OK"
        );
        assert!(router.revoke(a).await);
        if let Ok(response) = pending.await.unwrap() {
            if let Some(v) = maybe_result(response, 8).await {
                if let Some(t) = v["result"]["content"][0]["text"].as_str() {
                    let b: Value = serde_json::from_str(t).unwrap();
                    assert_ne!(b["status"], "OK");
                } else {
                    assert!(v.get("error").is_some());
                }
            }
        }
        assert_eq!(fa.disposed.load(Ordering::SeqCst), 1);
        assert_eq!(
            ca.send(
                "POST",
                &call_body(11, "auth_status", json!({})),
                Some(&anew)
            )
            .await
            .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            cb.call(&sb, 12, "auth_status", json!({})).await["status"],
            "OK"
        );
        assert_eq!(ledger.lock().unwrap().reserved(), 1);
        fb.auth.store(true, Ordering::Release);
        assert_eq!(
            cb.call(&sb, 15, "auth_status", json!({})).await["authenticated"],
            true
        );
        let logout = cb.call(&sb, 13, "logout", json!({})).await;
        assert_eq!(logout["status"], "OK");
        assert_eq!(fb.logouts.load(Ordering::SeqCst), 1);
        assert_eq!(
            cb.send("POST", &call_body(14, "auth_status", json!({})), Some(&sb))
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert!(router.close().await);
        assert_eq!(ledger.lock().unwrap().reserved(), 0);
        let aa = audit_a.snapshot().events;
        let bb = audit_b.snapshot().events;
        assert!(aa.iter().any(|e| e.status == "UNVERIFIED_OPERATION"));
        assert!(aa.iter().any(|e| e.status == "LIMIT_EXCEEDED"));
        assert!(aa
            .iter()
            .any(|e| e.tool == "cleanup_revoke" && e.status == "DISPOSED"));
        assert!(bb
            .iter()
            .any(|e| e.tool == "cleanup_logout" && e.status == "DISPOSED"));
        assert!(!bb
            .iter()
            .any(|e| e.status == "UNVERIFIED_OPERATION" || e.status == "LIMIT_EXCEEDED"));
        server.abort();
        let _ = server.await;
    })
    .await
    .expect("bounded actual HTTP fixture");
}
#[tokio::test]
async fn exact_generation_and_protocol_admission() {
    let host = "127.0.0.1:12345";
    let ledger = Arc::new(Mutex::new(SessionLedger::new(1).unwrap()));
    let router = OwnerRouter::new(host.into(), 1, ledger.clone()).unwrap();
    let (a, _) = attach(
        &router,
        &ledger,
        1,
        Fake::new(true, false),
        Duration::from_secs(5),
    );
    assert_eq!(
        router
            .handle(Some(a), req("POST", INIT, None, "foreign.invalid"))
            .await
            .status(),
        StatusCode::FORBIDDEN
    );
    let mut bad = req("POST", INIT, None, host);
    bad.headers_mut()
        .append("origin", "https://foreign.invalid".parse().unwrap());
    assert_eq!(
        router.handle(Some(a), bad).await.status(),
        StatusCode::FORBIDDEN
    );
    let mut bad = req("POST", INIT, None, host);
    bad.headers_mut()
        .append("mcp-protocol-version", "2026-07-28".parse().unwrap());
    assert_eq!(
        router.handle(Some(a), bad).await.status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        router
            .handle(
                Some(a),
                req("POST", INIT.replace("2025-06-18", "2026-07-28"), None, host)
            )
            .await
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        router
            .handle(
                Some(a),
                req("POST", Bytes::from(vec![b' '; MAX_BODY + 1]), None, host)
            )
            .await
            .status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert!(router.revoke(a).await);
    let (b, _) = attach(
        &router,
        &ledger,
        1,
        Fake::new(true, false),
        Duration::from_secs(5),
    );
    assert_ne!(a, b);
    assert_eq!(
        router
            .handle(Some(a), req("POST", INIT, None, host))
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(!router.revoke(a).await);
    let r = router.handle(Some(b), req("POST", INIT, None, host)).await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(r.headers().contains_key("mcp-session-id"));
    drop(r);
    assert!(router.close().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loopback_concurrent_owners() {
    tokio::time::timeout(Duration::from_secs(25),async{
  for n in [1usize,4,16]{
   let listener=TcpListener::bind("127.0.0.1:0").await.unwrap();let addr=listener.local_addr().unwrap();let ledger=Arc::new(Mutex::new(SessionLedger::new(n).unwrap()));let router=Arc::new(OwnerRouter::new(addr.to_string(),n,ledger.clone()).unwrap());let mut owners=BTreeMap::new();let mut clients=Vec::new();let http=reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(5)).build().unwrap();
   for i in 0..n{let token=format!("Bearer fixture-{i}");let f=Fake::new(true,false);let (lease,_)=attach(&router,&ledger,i as u64,f,Duration::from_secs(20));owners.insert(token.clone(),lease);clients.push(Client{http:http.clone(),url:format!("http://{addr}/mcp"),token});}
   let app=Router::new().fallback(any(fixture_http)).with_state(TestState{router:router.clone(),owners:Arc::new(owners)});let server=tokio::spawn(async move{axum::serve(listener,app).await.unwrap()});
   let mut sessions=Vec::new();for c in clients{let sid=c.init().await;assert_eq!(c.call(&sid,2,"auth_status",json!({})).await["authenticated"],true);sessions.push((c,sid));}
   let barrier=Arc::new(tokio::sync::Barrier::new(n+1));let mut jobs=tokio::task::JoinSet::new();for(c,sid)in sessions{let b=barrier.clone();jobs.spawn(async move{b.wait().await;let mut times=Vec::new();for i in 0..32{let start=Instant::now();let(v,expected)=if i%2==0{(c.call(&sid,i+10,"auth_status",json!({})).await,"authenticated")}else{(c.call(&sid,i+10,"search_operations",json!({"page_size":1})).await,"operations")};assert_eq!(v["status"],"OK");assert!(v.get(expected).is_some());times.push(start.elapsed().as_secs_f64()*1000.0);}times});}
   let start=Instant::now();barrier.wait().await;let mut samples=Vec::new();while let Some(job)=jobs.join_next().await{samples.extend(job.unwrap());}let elapsed=start.elapsed().as_secs_f64();assert_eq!(samples.len(),n*32);samples.sort_by(f64::total_cmp);let q=|p:f64|samples[((samples.len() as f64*p).ceil() as usize).max(1)-1];println!("LOOPBACK owners={n} calls={} errors=0 ops_s={:.2} p50_ms={:.3} p95_ms={:.3} p99_ms={:.3}",samples.len(),samples.len() as f64/elapsed,q(0.50),q(0.95),q(0.99));
   assert!(router.close().await);assert_eq!(ledger.lock().unwrap().reserved(),0);server.abort();let _=server.await;
  }
 }).await.expect("bounded loopback concurrency regression");
}

#[tokio::test]
async fn close_does_not_attest_unattached_pending_allocation_cleanup() {
    let ledger = Arc::new(Mutex::new(SessionLedger::new(2).unwrap()));
    let router = OwnerRouter::new("127.0.0.1:12345".into(), 2, ledger.clone()).unwrap();
    let fake = Fake::new(true, false);
    attach(&router, &ledger, 1, fake.clone(), Duration::from_secs(5));
    let pending = ledger
        .lock()
        .unwrap()
        .reserve(2, Instant::now(), Duration::from_secs(1))
        .unwrap();
    assert!(!router.close().await);
    assert_eq!(fake.disposed.load(Ordering::SeqCst), 1);
    {
        let mut l = ledger.lock().unwrap();
        assert_eq!(l.reserved(), 1);
        assert!(l.activate(pending, Instant::now()).is_err());
        assert!(l
            .reserve(3, Instant::now(), Duration::from_secs(1))
            .is_err());
        // Only the external factory owner can acknowledge its actual cleanup.
        l.finish_cleanup(pending).unwrap();
    }
    assert!(router.close().await);
}
