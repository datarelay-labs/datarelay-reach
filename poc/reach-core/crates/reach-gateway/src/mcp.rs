//! MCP transport and admission for an injected, trusted binding runtime.
use crate::{catalog, limits};
use axum::{
    body::{to_bytes, Body, Bytes},
    extract::State,
    http::{header, HeaderMap, Method, Request},
    response::Response,
    Router,
};
use futures_util::{future::BoxFuture, stream, StreamExt};
use reach_lease::{Error, LeaseManager, Work};
use reach_sync::Mutex;
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    str::FromStr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;

const VERSIONS: &[&str] = &[
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
    "2024-10-07",
];
const SESSION_REQUIRED: &str =
    "Bad Request: Mcp-Session-Id header required; send an initialize request first";
const SESSION_GONE: &str =
    "Session not found; send a new initialize request without the old session id";
const SESSION_CAPACITY: &str = "Session capacity reached: every session of this connection is in use by a running call; retry initialize after 5 seconds or when a call completes";
const REQUEST_ID_BUSY: &str = "A request with this JSON-RPC id is still in progress and may already have acted; do not resend it, read the state once it completes";

#[derive(Clone, Eq, PartialEq)]
pub struct Identity {
    pub member: String,
    pub connection: String,
}

pub struct BindingCapabilities {
    pub profile: &'static str,
}

pub struct ToolCall<'a> {
    pub identity: &'a Identity,
    pub session: &'a str,
    pub name: &'a str,
    pub arguments: Value,
    pub deadline: Instant,
    pub cancellation: CancellationToken,
    /// The client's protocol version follows resource links (2025-06-18 and later): an answer that names artifacts may link
    /// them.
    pub resource_links: bool,
    /// The identifier the answer carries (`_meta.correlation_id`), so that a line about this call can be told from any other.
    pub correlation: &'a str,
}

pub enum BindingReply {
    Status(Value),
    Result(Value),
}

/// What a resource read answers when the artifact exists but cannot be handed out (gone, or too much to give whole right
/// now), as opposed to `None` (nothing by that name). The gateway turns it into the protocol error with this code,
/// message and data.
pub fn resource_failure(code: i32, message: &str, data: Value) -> Value {
    json!({"error": {"code": code, "message": message, "data": data}})
}

fn failure_of(value: &Value) -> Option<(i32, &str, &Value)> {
    let error = value.get("error")?;
    Some((
        i32::try_from(error["code"].as_i64()?).ok()?,
        error["message"].as_str()?,
        &error["data"],
    ))
}

pub trait BindingRuntime: Send + Sync {
    fn authorize<'a>(&'a self, bearer: &'a str) -> BoxFuture<'a, Option<Identity>>;
    fn capabilities(&self, identity: &Identity) -> Option<BindingCapabilities>;
    fn tool_enabled(&self, _identity: &Identity, _name: &str) -> bool {
        true
    }
    /// Resolve only after dispatch finishes or the worker acknowledges cancellation.
    fn tool<'a>(&'a self, call: ToolCall<'a>) -> BoxFuture<'a, BindingReply>;

    /// Read only through the session's authorized artifact service.
    fn resource<'a>(
        &'a self,
        _identity: &'a Identity,
        _session: &'a str,
        _uri: &'a str,
    ) -> BoxFuture<'a, Option<Value>> {
        Box::pin(async { None })
    }
}

#[derive(Clone)]
pub struct Config {
    pub host: String,
    pub allowed_origins: Vec<String>,
    pub resource_metadata: Option<String>,
    pub request_timeout: Duration,
    pub audit_capacity: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditOutcome {
    Completed,
    Deadline,
    Cancelled,
}

#[derive(Clone, Debug)]
pub struct AuditEvent {
    pub tool: String,
    pub outcome: AuditOutcome,
    pub elapsed_ms: u64,
}

#[derive(Clone)]
pub struct Mcp {
    config: Arc<Config>,
    leases: Arc<LeaseManager>,
    runtime: Arc<dyn BindingRuntime>,
    sessions: Arc<Mutex<HashMap<String, Arc<Session>>>>,
    audit: Arc<Mutex<VecDeque<AuditEvent>>>,
}

struct Session {
    owner: Identity,
    resource_links: bool,
    revoked: AtomicBool,
    lifetime: CancellationToken,
    requests: Mutex<HashMap<String, CancellationToken>>,
    event_stream: Mutex<bool>,
    events: tokio::sync::broadcast::Sender<Bytes>,
}

const TOOLS_CHANGED: Bytes = Bytes::from_static(
    b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n",
);

/// Calls of one JSON-RPC batch that run at the same time.
const BATCH_AT_ONCE: usize = 8;

impl Mcp {
    pub fn new(
        config: Config,
        leases: Arc<LeaseManager>,
        runtime: Arc<dyn BindingRuntime>,
    ) -> Result<Self, &'static str> {
        let valid_origins = config.allowed_origins.iter().all(|origin| {
            url::Url::parse(origin).is_ok_and(|url| {
                url.scheme() == "https" && url.origin().ascii_serialization() == *origin
            })
        });
        let valid_metadata = config.resource_metadata.as_ref().is_none_or(|input| {
            url::Url::parse(input).is_ok_and(|url| {
                url.scheme() == "https"
                    && url.as_str() == input
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none()
            })
        });
        if axum::http::uri::Authority::from_str(&config.host).is_err()
            || !valid_origins
            || !valid_metadata
            || !(1..=600_000).contains(&config.request_timeout.as_millis())
            || !(1..=4096).contains(&config.audit_capacity)
        {
            return Err("Invalid trusted MCP HTTP configuration");
        }
        Ok(Self {
            config: Arc::new(config),
            leases,
            runtime,
            sessions: Arc::default(),
            audit: Arc::default(),
        })
    }

    pub fn router(&self) -> Router {
        Router::new()
            .route("/mcp", axum::routing::any(handle))
            .with_state(self.clone())
    }

    pub(crate) fn listener(&self) -> Option<std::net::SocketAddr> {
        self.config.host.parse().ok()
    }

    pub(crate) fn trusted_host(&self, headers: &HeaderMap) -> bool {
        single(headers, "host") == Ok(Some(&self.config.host))
    }

    pub(crate) fn trusted_headers(&self, headers: &HeaderMap) -> bool {
        let listener = format!("http://{}", self.config.host);
        self.trusted_host(headers)
            && single(headers, "origin").is_ok_and(|origin| {
                origin.is_none_or(|origin| {
                    origin == listener
                        || self
                            .config
                            .allowed_origins
                            .iter()
                            .any(|allowed| allowed == origin)
                })
            })
    }

    pub fn tools_changed(&self, identity: &Identity, session: &str) -> bool {
        self.sessions
            .lock()
            .unwrap()
            .get(session)
            .filter(|session| session.owner == *identity)
            .is_some_and(|session| session.events.send(TOOLS_CHANGED).is_ok())
    }

    /// Tells every open stream of the member that the tools it may call are different now. Returns how many heard it.
    pub fn tools_changed_for(&self, member: &str) -> usize {
        self.sessions
            .lock()
            .unwrap()
            .values()
            .filter(|session| session.owner.member == member)
            .filter(|session| session.events.send(TOOLS_CHANGED).is_ok())
            .count()
    }

    pub fn audit(&self) -> Vec<AuditEvent> {
        self.audit.lock().unwrap().iter().cloned().collect()
    }

    pub fn revoke_member(&self, member: &str) -> Result<usize, Error> {
        let mut sessions = self.sessions.lock().unwrap();
        let result = self.leases.revoke(member);
        sessions.retain(|_, session| {
            if session.owner.member == member {
                session.revoked.store(true, Ordering::Release);
                session.lifetime.cancel();
                false
            } else {
                true
            }
        });
        result
    }

    /// Ends every MCP session of one connection, whose grant was revoked or has ended: a call in flight is cancelled,
    /// an open stream ends, and the session is gone for whatever comes next. Returns how many were ended. Sessions of
    /// the member's other connections are not touched.
    pub fn revoke_connection(&self, connection: &str) -> usize {
        end_connection(&self.sessions, connection)
    }

    /// `revoke_connection` for a holder that must not keep the endpoint alive (the runtime the endpoint itself holds).
    pub fn connection_revoker(&self) -> impl Fn(&str) -> usize + Send + Sync + 'static {
        let sessions = Arc::downgrade(&self.sessions);
        move |connection| {
            sessions
                .upgrade()
                .map_or(0, |sessions| end_connection(&sessions, connection))
        }
    }

    pub fn expire(&self, unix_epoch_ms: u64) -> Result<usize, Error> {
        let mut sessions = self.sessions.lock().unwrap();
        let expired = self.leases.expire(unix_epoch_ms)?;
        for id in &expired {
            remove(&mut sessions, id);
        }
        Ok(expired.len())
    }

    async fn request(&self, request: Request<Body>) -> Response {
        let (parts, body) = request.into_parts();
        let headers = &parts.headers;
        if !self.trusted_headers(headers) {
            return rejection(403);
        }
        if parts.uri.query().is_some() {
            return rejection(404);
        }
        let method = parts.method;
        if !matches!(method, Method::GET | Method::POST | Method::DELETE) {
            return rejection(405);
        }
        let Some(token) = single(headers, "authorization")
            .ok()
            .flatten()
            .and_then(bearer)
        else {
            return self.unauthorized();
        };
        let Some(owner) = self
            .runtime
            .authorize(token)
            .await
            .filter(|owner| valid_identity(&owner.connection) && !owner.member.is_empty())
        else {
            return self.unauthorized();
        };
        let Ok(id) = single(headers, "mcp-session-id") else {
            return gone();
        };
        let pending = if let Some(id) = id {
            let sessions = self.sessions.lock().unwrap();
            let Some(session) = sessions.get(id).filter(|session| session.owner == owner) else {
                return gone();
            };
            match Pending::new(&self.leases, id, session.clone()) {
                Ok(guard) => Some(guard),
                Err(_) => return gone(),
            }
        } else {
            None
        };
        let capabilities = self.runtime.capabilities(&owner);
        let payload = if method == Method::POST {
            match parse(
                headers,
                body,
                // Whoever is offered the tool may send what its schema allows. It used to be a switch of its own, which was off.
                pending.is_some()
                    && capabilities.is_some()
                    && self.runtime.tool_enabled(&owner, "file_put"),
            )
            .await
            {
                Ok(value) => value,
                Err(code) => return rejection(code),
            }
        } else {
            Value::Null
        };
        if pending.is_none() && (method != Method::POST || payload["method"] != "initialize") {
            return transport_error(400, "SESSION_REQUIRED", SESSION_REQUIRED, "none");
        }
        if self.runtime.authorize(token).await.as_ref() != Some(&owner) {
            return self.unauthorized();
        }
        if let Some(pending) = &pending {
            if pending.session.revoked.load(Ordering::Acquire) {
                return self.revoked();
            }
            if pending.session.lifetime.is_cancelled() {
                return gone();
            }
        }
        let accept = single(headers, "accept").ok().flatten().unwrap_or_default();
        if method == Method::POST
            && !(accept.contains("application/json") && accept.contains("text/event-stream"))
        {
            return sdk_error(
                406,
                -32000,
                "Not Acceptable: Client must accept both application/json and text/event-stream",
            );
        }
        if method == Method::GET && !accept.contains("text/event-stream") {
            return sdk_error(
                406,
                -32000,
                "Not Acceptable: Client must accept text/event-stream",
            );
        }
        if pending.is_some() {
            let version = single(headers, "mcp-protocol-version");
            if !version
                .is_ok_and(|version| version.is_none_or(|version| VERSIONS.contains(&version)))
            {
                // Never reflect arbitrary header values into errors.
                return sdk_error(400, -32000, "Bad Request: Unsupported protocol version");
            }
        }
        let Some(pending) = pending else {
            let request_id = payload["id"].clone();
            if payload["jsonrpc"] != "2.0"
                || rpc_id(&request_id).is_none()
                || !payload["params"]["protocolVersion"].is_string()
                || !payload["params"]["capabilities"].is_object()
                || !payload["params"]["clientInfo"]["name"].is_string()
                || !payload["params"]["clientInfo"]["version"].is_string()
            {
                return sdk_error(400, -32600, "Invalid Request");
            }
            let mut version = payload["params"]["protocolVersion"].as_str().unwrap();
            if !VERSIONS.contains(&version) {
                version = VERSIONS[0];
            }
            if capabilities
                .as_ref()
                .and_then(|binding| catalog::tools(binding.profile))
                .is_none()
            {
                return transport_error(500, "TRANSPORT_ERROR", "MCP request failed", "none");
            }
            let mut sessions = self.sessions.lock().unwrap();
            let opened = match self
                .leases
                .open_session_with_diagnostic(&owner.member, &owner.connection)
            {
                Ok(opened) => opened,
                Err(Error::Refused(refusal)) if refusal.reason == "session_capacity" => {
                    let mut response =
                        transport_error(429, "SESSION_CAPACITY", SESSION_CAPACITY, "none");
                    response
                        .headers_mut()
                        .insert("retry-after", header::HeaderValue::from_static("5"));
                    return response;
                }
                Err(Error::Refused(_)) => return rejection(429),
                Err(_) => return rejection(503),
            };
            if let Some(victim) = opened.evicted {
                remove(&mut sessions, &victim);
            }
            sessions.insert(
                opened.id.clone(),
                Arc::new(Session {
                    owner,
                    resource_links: version >= "2025-06-18",
                    revoked: AtomicBool::new(false),
                    lifetime: CancellationToken::new(),
                    requests: Mutex::default(),
                    event_stream: Mutex::default(),
                    events: tokio::sync::broadcast::channel(32).0,
                }),
            );
            let mut response = send_json(
                200,
                result(
                    request_id,
                    catalog::initialize(
                        capabilities.as_ref().map(|binding| binding.profile),
                        version,
                    ),
                ),
            );
            response
                .headers_mut()
                .insert("mcp-session-id", opened.id.parse().expect("lease UUID"));
            response
                .headers_mut()
                .insert("mcp-session-id", opened.id.parse().expect("lease UUID"));
            return response;
        };
        if method == Method::GET {
            return event_response(pending);
        }
        if method == Method::DELETE {
            remove(&mut self.sessions.lock().unwrap(), &pending.id);
            drop(pending);
            return empty(200);
        }
        let response = self.rpc(&pending, capabilities, payload).await;
        if pending.session.revoked.load(Ordering::Acquire) {
            return self.revoked();
        }
        hold_response(response, pending)
    }

    async fn rpc(
        &self,
        pending: &Pending,
        capabilities: Option<BindingCapabilities>,
        payload: Value,
    ) -> Response {
        let messages = match payload {
            Value::Array(values) => values,
            value => vec![value],
        };
        if messages.is_empty()
            || messages.iter().any(|m| {
                m["jsonrpc"] != "2.0"
                    || !m["method"].is_string()
                    || m.get("id").is_some_and(|id| rpc_id(id).is_none())
            })
        {
            return sdk_error(400, -32700, "Parse error");
        }
        if messages
            .iter()
            .any(|message| message["method"] == "initialize")
        {
            return sdk_error(400, -32600, "Invalid Request: Server already initialized");
        }
        let mut unique = HashSet::new();
        let ids: Vec<_> = messages
            .iter()
            .filter_map(|message| rpc_id(&message["id"]))
            .collect();
        let tokens = {
            let mut requests = pending.session.requests.lock().unwrap();
            if ids
                .iter()
                .any(|id| !unique.insert(id) || requests.contains_key(id))
            {
                return transport_error(409, "REQUEST_ID_IN_USE", REQUEST_ID_BUSY, "unknown");
            }
            ids.into_iter()
                .map(|id| {
                    let token = pending.session.lifetime.child_token();
                    requests.insert(id.clone(), token.clone());
                    RequestToken(Arc::new(Registration {
                        session: pending.session.clone(),
                        id,
                        token,
                    }))
                })
                .collect::<Vec<_>>()
        };
        // One request is not a way around the limits of many: its calls run a few at a time.
        let responses: Vec<Value> =
            futures_util::StreamExt::collect::<Vec<_>>(futures_util::StreamExt::buffered(
                futures_util::stream::iter(messages.into_iter().map(|message| {
                    let token = rpc_id(&message["id"])
                        .and_then(|id| tokens.iter().find(|entry| entry.0.id == id));
                    self.message(pending, capabilities.as_ref(), message, token)
                })),
                BATCH_AT_ONCE,
            ))
            .await
            .into_iter()
            .flatten()
            .collect();
        if responses.is_empty() {
            return empty(202);
        }
        let mut response = if responses.len() == 1 {
            send_json(200, responses.into_iter().next().unwrap())
        } else {
            send_json(200, json!(responses))
        };
        response
            .headers_mut()
            .insert("mcp-session-id", pending.id.parse().expect("lease UUID"));
        response
    }

    async fn message(
        &self,
        pending: &Pending,
        capabilities: Option<&BindingCapabilities>,
        message: Value,
        token: Option<&RequestToken>,
    ) -> Option<Value> {
        let method = message["method"].as_str().unwrap();
        let params = &message["params"];
        let id = message["id"].clone();
        let Some(token) = token else {
            if method == "notifications/cancelled" {
                if let Some(id) = rpc_id(&params["requestId"]) {
                    if let Some(token) = pending.session.requests.lock().unwrap().get(&id) {
                        token.cancel();
                    }
                }
            }
            return None;
        };
        let listed = capabilities
            .and_then(|binding| catalog::tools(binding.profile))
            .unwrap_or_default();
        let value = match method {
            "ping" => json!({}),
            "tools/list" => {
                let mut tools: Vec<Value> = listed
                    .iter()
                    .filter(|t| {
                        self.runtime
                            .tool_enabled(&pending.session.owner, t["name"].as_str().unwrap_or(""))
                    })
                    .cloned()
                    .collect();
                for tool in &mut tools {
                    catalog::plain(&mut tool["inputSchema"]);
                }
                if self.config.resource_metadata.is_some() {
                    let schemes = json!([{"type":"oauth2","scopes":["mcp:tools"]}]);
                    for tool in &mut tools {
                        tool["securitySchemes"] = schemes.clone();
                        tool["_meta"] = json!({"securitySchemes":schemes});
                    }
                }
                json!({"tools":tools})
            }
            "resources/list" if resources_enabled(capabilities) => json!({"resources":[]}),
            "resources/read" if resources_enabled(capabilities) => {
                let Some(uri) = params["uri"].as_str() else {
                    return Some(rpc_error(id, -32602, "Invalid resource URI", None));
                };
                let read = self
                    .runtime
                    .resource(&pending.session.owner, &pending.id, uri);
                match tokio::time::timeout(self.config.request_timeout, read).await {
                    Ok(Some(value)) if !pending.session.lifetime.is_cancelled() => {
                        if let Some((code, message, data)) = failure_of(&value) {
                            return Some(rpc_error(id, code, message, Some(data.clone())));
                        }
                        value
                    }
                    _ => return Some(rpc_error(id, -32602, "Resource unavailable", None)),
                }
            }
            "tools/call" => {
                let name = params["name"].as_str();
                let Some(tool) = listed.iter().find(|tool| {
                    tool["name"].as_str() == name
                        && name
                            .is_some_and(|n| self.runtime.tool_enabled(&pending.session.owner, n))
                }) else {
                    return Some(rpc_error(id, -32602, "Tool not found", None));
                };
                let arguments = match params.get("arguments") {
                    None => json!({}),
                    Some(arguments) if arguments.is_object() => arguments.clone(),
                    _ => return Some(rpc_error(id, -32602, "Invalid arguments", None)),
                };
                let name = tool["name"].as_str().unwrap();
                let start = Instant::now();
                let described = arguments.clone();
                let correlation = uuid::Uuid::new_v4().to_string();
                let answer = self
                    .run_tool(pending, token, name, arguments, correlation.clone())
                    .await;
                let mut value = match answer {
                    BindingReply::Status(mut status) => {
                        catalog::attach_invalid_field(&mut status, tool, &described);
                        catalog::attach_example(&mut status, name, &described);
                        catalog::attach_error(&mut status);
                        json!({"isError":status["status"] != "OK", "content":[{"type":"text","text":status.to_string()}]})
                    }
                    BindingReply::Result(result) => result,
                };
                if !value.is_object() {
                    return Some(rpc_error(id, -32603, "MCP request failed", None));
                }
                if !value["_meta"].is_object() {
                    value["_meta"] = json!({});
                }
                value["_meta"]["correlation_id"] = json!(correlation);
                if value["_meta"].get("phase_ms").is_none() {
                    value["_meta"]["phase_ms"] =
                        json!({"browser_dispatch":start.elapsed().as_millis() as u64});
                }
                value
            }
            _ => return Some(rpc_error(id, -32601, "Method not found", None)),
        };
        Some(result(id, value))
    }

    async fn run_tool(
        &self,
        pending: &Pending,
        request: &RequestToken,
        name: &'static str,
        arguments: Value,
        correlation: String,
    ) -> BindingReply {
        let unavailable = || {
            BindingReply::Status(json!({"status":"OUTCOME_UNKNOWN","data":{"effect":"unknown"}}))
        };
        if request.0.token.is_cancelled() {
            return BindingReply::Status(json!({"status":"CANCELLED","data":{"effect":"none"}}));
        }
        if self.leases.begin_work(&pending.id, Work::Running).is_err() {
            return BindingReply::Status(json!({"status":"SESSION_GONE"}));
        }
        let work = Running {
            leases: self.leases.clone(),
            id: pending.id.clone(),
            lifetime: pending.session.lifetime.clone(),
        };
        let registration = request.0.clone();
        let resource_links = pending.session.resource_links;
        let runtime = self.runtime.clone();
        let began = Instant::now();
        let deadline = began + self.config.request_timeout;
        let audit = self.audit.clone();
        let capacity = self.config.audit_capacity;
        let (reply, receive) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let cancel = &registration.token;
            let drive = runtime.tool(ToolCall {
                identity: &registration.session.owner,
                session: &work.id,
                name,
                arguments,
                deadline,
                cancellation: cancel.clone(),
                resource_links,
                correlation: &correlation,
            });
            tokio::pin!(drive);
            let outcome = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    let _ = reply.send(unavailable());
                    drive.await;
                    AuditOutcome::Cancelled
                }
                _ = tokio::time::sleep_until(deadline.into()) => {
                    cancel.cancel();
                    let _ = reply.send(unavailable());
                    drive.await;
                    AuditOutcome::Deadline
                }
                value = &mut drive => {
                    let _ = reply.send(value);
                    AuditOutcome::Completed
                }
            };
            let mut audit = audit.lock().unwrap();
            if audit.len() == capacity {
                audit.pop_front();
            }
            audit.push_back(AuditEvent {
                tool: name.to_owned(),
                outcome,
                elapsed_ms: began.elapsed().as_millis().try_into().unwrap_or(u64::MAX),
            });
        });
        receive.await.unwrap_or_else(|_| unavailable())
    }

    fn unauthorized(&self) -> Response {
        self.bearer_challenge(rejection(401))
    }

    fn revoked(&self) -> Response {
        self.bearer_challenge(transport_error(401, "AUTH_REQUIRED", "The MCP authorization for this connection was revoked; authorize again, then send a new initialize request", "unknown"))
    }

    fn bearer_challenge(&self, mut response: Response) -> Response {
        if let Some(url) = &self.config.resource_metadata {
            if let Ok(value) =
                format!("Bearer resource_metadata=\"{url}\", scope=\"mcp:tools\"").parse()
            {
                response
                    .headers_mut()
                    .insert(header::WWW_AUTHENTICATE, value);
            }
        }
        response
    }
}

struct Pending {
    leases: Arc<LeaseManager>,
    id: String,
    session: Arc<Session>,
}

impl Pending {
    fn new(leases: &Arc<LeaseManager>, id: &str, session: Arc<Session>) -> Result<Self, Error> {
        leases.begin_work(id, Work::Pending)?;
        Ok(Self {
            leases: leases.clone(),
            id: id.to_owned(),
            session,
        })
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        finish(
            &self.leases,
            &self.id,
            Work::Pending,
            &self.session.lifetime,
        );
    }
}

struct Running {
    leases: Arc<LeaseManager>,
    id: String,
    lifetime: CancellationToken,
}

impl Drop for Running {
    fn drop(&mut self) {
        finish(&self.leases, &self.id, Work::Running, &self.lifetime);
    }
}

fn finish(leases: &LeaseManager, id: &str, counter: Work, lifetime: &CancellationToken) {
    let _ = leases.finish_work(id, counter);
    if lifetime.is_cancelled() {
        let _ = leases.close_session(id);
    }
}

struct RequestToken(Arc<Registration>);
impl Drop for RequestToken {
    fn drop(&mut self) {
        self.0.token.cancel();
    }
}

struct Registration {
    session: Arc<Session>,
    id: String,
    token: CancellationToken,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.session.requests.lock().unwrap().remove(&self.id);
    }
}

struct EventStream(Pending);
impl Drop for EventStream {
    fn drop(&mut self) {
        *self.0.session.event_stream.lock().unwrap() = false;
    }
}

fn hold_response(response: Response, pending: Pending) -> Response {
    if response.status().as_u16() == 202 {
        return response;
    }
    let (parts, body) = response.into_parts();
    let guarded = stream::unfold(
        (pending, body.into_data_stream()),
        |(hold, mut body)| async move { body.next().await.map(|item| (item, (hold, body))) },
    );
    Response::from_parts(parts, Body::from_stream(guarded))
}

fn event_response(pending: Pending) -> Response {
    {
        let mut open = pending.session.event_stream.lock().unwrap();
        if *open {
            return sdk_error(
                409,
                -32000,
                "Conflict: Only one SSE stream is allowed per session",
            );
        }
        *open = true;
    }
    let id = pending.id.clone();
    let events = pending.session.events.subscribe();
    let interval = Duration::from_secs(15);
    let mut heartbeat = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let events = stream::unfold(
        (EventStream(pending), events, heartbeat),
        |(guard, mut events, mut heartbeat)| async move {
            loop {
                tokio::select! {
                    biased;
                    _ = guard.0.session.lifetime.cancelled() => return None,
                    event = events.recv() => match event {
                        Ok(event) => return Some((Ok::<_, std::io::Error>(event), (guard, events, heartbeat))),
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                    },
                    _ = heartbeat.tick() => return Some((Ok(Bytes::from_static(b": keepalive\n\n")), (guard, events, heartbeat))),
                }
            }
        },
    );
    Response::builder()
        .status(200)
        .header("content-type", "text/event-stream")
        .header("connection", "keep-alive")
        .header("x-accel-buffering", "no")
        .header("cache-control", "no-cache, no-transform")
        .header("mcp-session-id", id)
        .body(Body::from_stream(events))
        .unwrap()
}

fn resources_enabled(capabilities: Option<&BindingCapabilities>) -> bool {
    capabilities.is_some_and(|binding| {
        catalog::initialize(Some(binding.profile), VERSIONS[0])["capabilities"]
            .get("resources")
            .is_some()
    })
}

fn end_connection(sessions: &Mutex<HashMap<String, Arc<Session>>>, connection: &str) -> usize {
    let mut sessions = sessions.lock().unwrap();
    let before = sessions.len();
    sessions.retain(|_, session| {
        if session.owner.connection == connection {
            session.revoked.store(true, Ordering::Release);
            session.lifetime.cancel();
            false
        } else {
            true
        }
    });
    before - sessions.len()
}

fn remove(sessions: &mut HashMap<String, Arc<Session>>, id: &str) {
    if let Some(session) = sessions.remove(id) {
        session.lifetime.cancel();
    }
}

async fn handle(State(mcp): State<Mcp>, request: Request<Body>) -> Response {
    let mut response = mcp.request(request).await;
    response
        .headers_mut()
        .entry(header::CACHE_CONTROL)
        .or_insert(header::HeaderValue::from_static("no-store"));
    response
}

async fn parse(headers: &HeaderMap, body: Body, files: bool) -> Result<Value, u16> {
    let content_type = single(headers, "content-type")
        .ok()
        .flatten()
        .unwrap_or_default();
    if !content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim_end()
        .eq_ignore_ascii_case("application/json")
    {
        return Err(415);
    }
    let cap = if files {
        limits::FILE_CALL
    } else {
        limits::CALL
    };
    if single(headers, "content-length").is_ok_and(|length| {
        length.is_some_and(|length| length.parse::<usize>().map_or(true, |length| length > cap))
    }) {
        return Err(413);
    }
    let bytes = to_bytes(body, cap).await.map_err(|_| 413u16)?;
    let parsed: Value = serde_json::from_slice(&bytes).map_err(|_| 400u16)?;
    if bytes.len() > limits::CALL
        && (parsed["method"] != "tools/call" || parsed["params"]["name"] != "file_put")
    {
        return Err(413);
    }
    Ok(parsed)
}

fn valid_identity(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}

fn bearer(auth: &str) -> Option<&str> {
    if auth.len() > 4096 {
        return None;
    }
    let token = auth.strip_prefix("Bearer ")?;
    let base = token.trim_end_matches('=');
    (!base.is_empty()
        && base
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._~+/-".contains(&byte)))
    .then_some(token)
}

fn single<'a>(headers: &'a HeaderMap, key: &str) -> Result<Option<&'a str>, ()> {
    let mut values = headers.get_all(key).iter();
    let first = values
        .next()
        .map(|v| v.to_str().map_err(|_| ()))
        .transpose()?;
    if values.next().is_some() {
        Err(())
    } else {
        Ok(first)
    }
}

fn rpc_id(id: &Value) -> Option<String> {
    (id.is_number() || id.is_string()).then(|| id.to_string())
}

fn result(id: Value, value: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"result":value})
}

fn rpc_error(id: Value, code: i32, message: &str, data: Option<Value>) -> Value {
    let mut error = json!({"code":code,"message":message});
    if let Some(data) = data {
        error["data"] = data;
    }
    json!({"jsonrpc":"2.0","id":id,"error":error})
}

fn sdk_error(status: u16, code: i32, message: &str) -> Response {
    send_json(status, rpc_error(Value::Null, code, message, None))
}

fn gone() -> Response {
    transport_error(404, "SESSION_GONE", SESSION_GONE, "none")
}

fn transport_error(status: u16, code: &str, message: &str, effect: &str) -> Response {
    let mut response = send_json(
        status,
        rpc_error(
            Value::Null,
            -32000,
            message,
            Some(json!({"status":code,"effect":effect})),
        ),
    );
    response.headers_mut().insert(
        header::CONNECTION,
        header::HeaderValue::from_static("close"),
    );
    response
}

fn rejection(status: u16) -> Response {
    let value =
        match status {
            401 => json!({"error":"authentication_required"}),
            503 => return transport_error(
                503,
                "TRANSPORT_CLOSING",
                "MCP transport is closing; initialize a new session when the service is available",
                "none",
            ),
            _ => json!({"error":"MCP request rejected","effect":"none"}),
        };
    let mut response = send_json(status, value);
    response.headers_mut().insert(
        header::CONNECTION,
        header::HeaderValue::from_static("close"),
    );
    response
}

fn send_json(status: u16, value: Value) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(value.to_string()))
        .unwrap()
}

fn empty(status: u16) -> Response {
    Response::builder()
        .status(status)
        .body(Body::empty())
        .unwrap()
}
