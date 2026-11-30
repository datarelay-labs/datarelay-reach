//! Private Rust HTTP routing candidate. A trusted outer authenticator must
//! establish owner identity on EVERY request. A session ID is never identity.
//! No listener, bearer/token parser, native credentials or product endpoint.
use crate::{
    adapter::{lifecycle_tools, BoundSession, End},
    session_ledger::{Lease, SessionLedger},
};
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use rmcp::{
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ListToolsResult,
        PaginatedRequestParams, ProtocolVersion, ServerCapabilities, ServerConfig,
    },
    service::RequestContext,
    transport::streamable_http_server::{
        session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
    },
    ErrorData, RoleServer, ServerHandler,
};
use serde_json::Value;
use std::{
    borrow::Cow,
    collections::BTreeMap,
    convert::Infallible,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;

pub const MAX_BODY: usize = 65536;
pub type HttpReply = Response<BoxBody<Bytes, Infallible>>;
const LEGACY_VERSIONS: [&str; 2] = ["2025-06-18", "2025-11-25"];
fn reject(code: StatusCode) -> HttpReply {
    Response::builder()
        .status(code)
        .header("cache-control", "no-store")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from_static(b"{\"error\":\"request_rejected\"}")).boxed())
        .unwrap()
}
fn safe_sid(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
fn single_header<'a>(r: &'a Request<Bytes>, name: &str) -> Result<Option<&'a str>, ()> {
    let mut v = r.headers().get_all(name).iter();
    let first = v.next().map(|x| x.to_str().map_err(|_| ())).transpose()?;
    if v.next().is_some() {
        return Err(());
    }
    Ok(first)
}

#[derive(Clone)]
struct Handler(BoundSession);
impl ServerHandler for Handler {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
    }
    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(&[ProtocolVersion::V_2025_06_18, ProtocolVersion::V_2025_11_25])
    }
    async fn list_tools(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult {
            tools: if self.0.active() {
                serde_json::from_value(lifecycle_tools()).expect("fixed schema")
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
        let v = self
            .0
            .invoke(&req.name, &Value::Object(req.arguments.unwrap_or_default()))
            .await;
        let c = vec![ContentBlock::text(v.to_string())];
        Ok(if v["status"] == "OK" {
            CallToolResult::success(c)
        } else {
            CallToolResult::error(c)
        }
        .into())
    }
}
type Sdk = StreamableHttpService<Handler, LocalSessionManager>;
struct Transport {
    sdk: Sdk,
    ct: CancellationToken,
    sid: String,
    version: String,
}
impl Drop for Transport {
    fn drop(&mut self) {
        self.ct.cancel();
    }
}
struct InitGuard(Option<CancellationToken>);
impl Drop for InitGuard {
    fn drop(&mut self) {
        if let Some(ct) = self.0.take() {
            ct.cancel();
        }
    }
}
struct LogoutDrain {
    session: BoundSession,
    ct: CancellationToken,
}
impl Drop for LogoutDrain {
    fn drop(&mut self) {
        if !self.session.active() {
            self.ct.cancel();
        }
    }
}
struct Binding {
    session: BoundSession,
    ct: CancellationToken,
    transport: AsyncMutex<Option<Arc<Transport>>>,
}
impl Drop for Binding {
    fn drop(&mut self) {
        self.ct.cancel();
        self.session.begin_revoke();
    }
}
impl Binding {
    fn active(&self) -> bool {
        !self.ct.is_cancelled() && self.session.active()
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachError {
    InvalidConfiguration,
    Closed,
    Inactive,
    Duplicate,
    Capacity,
}
struct State {
    closed: bool,
    owners: BTreeMap<u64, Arc<Binding>>,
}
pub struct OwnerRouter {
    host: String,
    limit: usize,
    ledger: Arc<Mutex<SessionLedger>>,
    state: Mutex<State>,
    closing: AtomicBool,
}
impl OwnerRouter {
    /// Exact loopback authority; network ingress/authentication is not provided.
    pub fn new(
        host: String,
        limit: usize,
        ledger: Arc<Mutex<SessionLedger>>,
    ) -> Result<Self, AttachError> {
        let addr = host
            .parse::<SocketAddr>()
            .map_err(|_| AttachError::InvalidConfiguration)?;
        if !addr.ip().is_loopback() || addr.port() == 0 || !(1..=20).contains(&limit) {
            return Err(AttachError::InvalidConfiguration);
        }
        Ok(Self {
            host,
            limit,
            ledger,
            state: Mutex::new(State {
                closed: false,
                owners: BTreeMap::new(),
            }),
            closing: AtomicBool::new(false),
        })
    }
    /// Trusted code only, after native proof. Owner is derived from the lease.
    pub fn attach(&self, session: BoundSession) -> Result<(), AttachError> {
        if !session.belongs_to(&self.ledger) {
            return Err(AttachError::InvalidConfiguration);
        }
        if !session.active() {
            return Err(AttachError::Inactive);
        }
        let owner = session.lease().owner();
        let runtime =
            tokio::runtime::Handle::try_current().map_err(|_| AttachError::InvalidConfiguration)?;
        let mut s = self.state.lock().map_err(|_| AttachError::Closed)?;
        if s.closed || self.closing.load(Ordering::Acquire) {
            return Err(AttachError::Closed);
        }
        s.owners.retain(|_, b| {
            if b.active() {
                true
            } else {
                b.ct.cancel();
                false
            }
        });
        if s.owners.contains_key(&owner) {
            return Err(AttachError::Duplicate);
        }
        if s.owners.len() >= self.limit {
            return Err(AttachError::Capacity);
        }
        let ct = CancellationToken::new();
        let mut stopped = session.stop_receiver();
        let watcher = ct.clone();
        let drain = session.logout_drain();
        runtime.spawn(async move {
            let terminal=tokio::select!{_=watcher.cancelled()=>return,r=stopped.wait_for(|v|v.is_some())=>r.ok().and_then(|v|*v)};
            if terminal==Some(End::Logout){tokio::select!{_=watcher.cancelled()=>return,_=tokio::time::sleep(drain)=>{}}}
            watcher.cancel();
        });
        s.owners.insert(
            owner,
            Arc::new(Binding {
                session,
                ct,
                transport: AsyncMutex::new(None),
            }),
        );
        Ok(())
    }
    /// The caller has already validated its own authentication and bounded the
    /// streaming body before constructing this request. `owner` is never read
    /// from an HTTP header, MCP argument or transport session identifier here.
    pub async fn handle(&self, owner: Option<Lease>, r: Request<Bytes>) -> HttpReply {
        if self.closing.load(Ordering::Acquire) {
            return reject(StatusCode::SERVICE_UNAVAILABLE);
        }
        if single_header(&r, "host") != Ok(Some(self.host.as_str()))
            || single_header(&r, "origin") != Ok(None)
        {
            return reject(StatusCode::FORBIDDEN);
        }
        if r.uri().path_and_query().map(|x| x.as_str()) != Some("/mcp") {
            return reject(StatusCode::NOT_FOUND);
        }
        if !matches!(*r.method(), Method::POST | Method::GET | Method::DELETE) {
            return reject(StatusCode::METHOD_NOT_ALLOWED);
        }
        let Some(owner) = owner else {
            return reject(StatusCode::UNAUTHORIZED);
        };
        let binding = match self.state.lock() {
            Ok(s) => s
                .owners
                .get(&owner.owner())
                .filter(|b| b.session.lease() == owner)
                .cloned(),
            Err(_) => None,
        };
        let Some(binding) = binding.filter(|b| b.active()) else {
            return reject(StatusCode::UNAUTHORIZED);
        };
        if r.body().len() > MAX_BODY {
            return reject(StatusCode::PAYLOAD_TOO_LARGE);
        }
        if r.method() != Method::POST && !r.body().is_empty() {
            return reject(StatusCode::BAD_REQUEST);
        }
        let sid = match single_header(&r, "mcp-session-id") {
            Ok(Some(s)) if safe_sid(s) => Some(s.to_owned()),
            Ok(None) => None,
            _ => return reject(StatusCode::BAD_REQUEST),
        };
        let version = match single_header(&r, "mcp-protocol-version") {
            Ok(None) => None,
            Ok(Some(v)) if LEGACY_VERSIONS.contains(&v) => Some(v.to_owned()),
            _ => return reject(StatusCode::BAD_REQUEST),
        };
        let response = if let Some(sid) = sid {
            let mut slot = binding.transport.lock().await;
            if !binding.active() {
                return reject(StatusCode::UNAUTHORIZED);
            }
            let Some(t) = slot.as_ref().filter(|t| t.sid == sid).cloned() else {
                return reject(StatusCode::NOT_FOUND);
            };
            if version.as_ref().is_some_and(|v| v != &t.version) {
                return reject(StatusCode::BAD_REQUEST);
            }
            if r.method() == Method::DELETE {
                // Retire old transport before a reconnect; no native logout here.
                slot.take();
                let _cancel = InitGuard(Some(t.ct.clone()));
                let response =
                    tokio::time::timeout(Duration::from_secs(10), t.sdk.handle(r.map(Full::new)))
                        .await
                        .unwrap_or_else(|_| reject(StatusCode::GATEWAY_TIMEOUT));
                t.ct.cancel();
                response
            } else {
                drop(slot);
                let logout = r.method() == Method::POST
                    && serde_json::from_slice::<Value>(r.body()).is_ok_and(|v| {
                        v["method"] == "tools/call" && v["params"]["name"] == "logout"
                    });
                let response = t.sdk.handle(r.map(Full::new)).await;
                if logout {
                    let guard = LogoutDrain {
                        session: binding.session.clone(),
                        ct: binding.ct.clone(),
                    };
                    response.map(|body| {
                        body.map_frame(move |frame| {
                            let _ = &guard;
                            frame
                        })
                        .boxed()
                    })
                } else {
                    response
                }
            }
        } else {
            if r.method() != Method::POST {
                return reject(StatusCode::BAD_REQUEST);
            }
            let requested = serde_json::from_slice::<Value>(r.body())
                .ok()
                .and_then(|v| {
                    if v["jsonrpc"] != "2.0"
                        || v["method"] != "initialize"
                        || !(v["id"].is_number() || v["id"].is_string())
                    {
                        return None;
                    }
                    v["params"]["protocolVersion"]
                        .as_str()
                        .filter(|x| LEGACY_VERSIONS.contains(x))
                        .map(str::to_owned)
                });
            let Some(requested) = requested else {
                return reject(StatusCode::BAD_REQUEST);
            };
            if version.as_ref().is_some_and(|v| v != &requested) {
                return reject(StatusCode::BAD_REQUEST);
            }
            let mut slot = binding.transport.lock().await;
            if !binding.active() {
                return reject(StatusCode::UNAUTHORIZED);
            }
            if slot.is_some() {
                return reject(StatusCode::CONFLICT);
            }
            let ct = binding.ct.child_token();
            let mut guard = InitGuard(Some(ct.clone()));
            let session = binding.session.clone();
            let sdk = Sdk::new(
                move || Ok(Handler(session.clone())),
                Default::default(),
                StreamableHttpServerConfig::default()
                    .with_legacy_session_mode(true)
                    .with_sse_keep_alive(None)
                    .with_allowed_hosts([self.host.clone()])
                    .enforce_origin_validation()
                    .with_max_request_body_bytes(MAX_BODY)
                    .with_cancellation_token(ct.clone()),
            );
            let response =
                tokio::time::timeout(Duration::from_secs(10), sdk.handle(r.map(Full::new)))
                    .await
                    .unwrap_or_else(|_| reject(StatusCode::GATEWAY_TIMEOUT));
            if !binding.active() {
                return reject(StatusCode::UNAUTHORIZED);
            }
            if response.status().is_success() {
                let Some(sid) = response
                    .headers()
                    .get("mcp-session-id")
                    .and_then(|v| v.to_str().ok())
                    .filter(|s| safe_sid(s))
                    .map(str::to_owned)
                else {
                    return reject(StatusCode::BAD_REQUEST);
                };
                *slot = Some(Arc::new(Transport {
                    sdk,
                    ct,
                    sid,
                    version: requested,
                }));
                guard.0 = None;
            }
            response
        };
        let mut response = response;
        response
            .headers_mut()
            .insert("cache-control", http::HeaderValue::from_static("no-store"));
        response
    }
    pub async fn revoke(&self, owner: Lease) -> bool {
        let entry = self.state.lock().ok().and_then(|mut s| {
            if s.owners
                .get(&owner.owner())
                .is_some_and(|b| b.session.lease() == owner)
            {
                s.owners.remove(&owner.owner())
            } else {
                None
            }
        });
        if let Some(b) = entry {
            b.ct.cancel();
            b.session.revoke().await
        } else {
            false
        }
    }
    pub async fn close(&self) -> bool {
        self.closing.store(true, Ordering::Release);
        let owners = match self.state.lock() {
            Ok(mut s) => {
                s.closed = true;
                std::mem::take(&mut s.owners)
            }
            Err(_) => return false,
        };
        // This router owns the shared ledger's admission boundary. Close it
        // before cleanup so an unattached or late factory cannot activate.
        if let Ok(mut ledger) = self.ledger.lock() {
            ledger.shutdown();
        } else {
            return false;
        }
        let mut jobs = tokio::task::JoinSet::new();
        for (_, b) in owners {
            b.ct.cancel();
            b.session.begin_revoke();
            jobs.spawn(async move { b.session.revoke().await });
        }
        let mut success = true;
        while let Some(v) = jobs.join_next().await {
            success &= matches!(v, Ok(true))
        }
        // Removed/pruned bindings and pending allocations can still retain
        // capacity. Their trusted owner must acknowledge cleanup; do not
        // attest shutdown success simply because the router map is empty.
        success && self.ledger.lock().is_ok_and(|l| l.reserved() == 0)
    }
}
