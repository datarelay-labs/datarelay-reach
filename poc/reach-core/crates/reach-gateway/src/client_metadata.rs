//! Bounded OAuth Client ID Metadata Document discovery over an address-pinned HTTPS request.
use crate::oauth::{CallbackPolicy, ClientMetadata};
use axum::http::HeaderMap;
use futures_util::future::BoxFuture;
use reach_netproxy::{
    ip::{Cidr, Ip},
    DpPolicy, PolicyConfig, Resolver,
};
use reach_sync::Mutex;
use serde_json::Value;
use std::{
    collections::{HashMap, VecDeque},
    io::{BufRead, BufReader, Read},
    net::IpAddr,
    path::PathBuf,
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::watch;
use url::Url;

pub const MAX_DOCUMENT: usize = 64 * 1024;
const MAX_CACHE: usize = 128;
const MAX_FLIGHTS: usize = 8;
const TRUST: &str = "Trusted client metadata configuration required";

pub struct FetchRequest {
    address: IpAddr,
    url: Url,
    timeout: Duration,
}

impl FetchRequest {
    pub fn address(&self) -> IpAddr {
        self.address
    }
    pub fn url(&self) -> &Url {
        &self.url
    }
    pub fn timeout(&self) -> Duration {
        self.timeout
    }
}

pub struct FetchResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FetchFailed;

pub trait Fetch: Send + Sync {
    fn fetch(&self, request: FetchRequest) -> BoxFuture<'_, Result<FetchResponse, FetchFailed>>;
}

/// Direct HTTPS transport using the deployment's trusted curl executable and CA roots.
pub struct CurlFetch {
    executable: PathBuf,
}

impl CurlFetch {
    pub fn new(executable: PathBuf) -> Result<Self, &'static str> {
        if !executable.is_absolute() {
            return Err(TRUST);
        }
        Ok(Self { executable })
    }
}

impl Fetch for CurlFetch {
    fn fetch(&self, request: FetchRequest) -> BoxFuture<'_, Result<FetchResponse, FetchFailed>> {
        let executable = self.executable.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || curl(executable, request))
                .await
                .map_err(|_| FetchFailed)?
        })
    }
}

fn curl(executable: PathBuf, request: FetchRequest) -> Result<FetchResponse, FetchFailed> {
    let hostname = request.url.host_str().ok_or(FetchFailed)?;
    let connect = match request.address {
        IpAddr::V4(address) => format!("{hostname}:443:{address}"),
        IpAddr::V6(address) => format!("{hostname}:443:[{address}]"),
    };
    let seconds = |duration: Duration| format!("{:.3}", duration.as_secs_f64().max(0.001));
    // The first flag disables curlrc. No proxy, redirects, retries, cookies, or inherited TLS overrides.
    let mut child = Command::new(executable)
        .env_clear()
        .args([
            "--disable",
            "--silent",
            "--noproxy",
            "*",
            "--proto",
            "=https",
            "--max-time",
            &seconds(request.timeout),
            "--connect-timeout",
            &seconds(request.timeout.min(Duration::from_secs(4))),
            "--max-filesize",
            &MAX_DOCUMENT.to_string(),
            "--resolve",
            &connect,
            "--dump-header",
            "-",
            "--header",
            "Accept: application/json",
            "--user-agent",
            "isoc-mcp-client-metadata",
            "--url",
            request.url.as_str(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| FetchFailed)?;
    let stdout = child.stdout.take().ok_or(FetchFailed)?;
    let result = read_response(BufReader::new(stdout));
    if result.is_err() {
        let _ = child.kill();
    }
    if !child.wait().map_err(|_| FetchFailed)?.success() {
        return Err(FetchFailed);
    }
    result
}

fn read_response(mut reader: impl BufRead) -> Result<FetchResponse, FetchFailed> {
    let mut header_budget = MAX_DOCUMENT as u64;
    let mut line = Vec::new();
    let (status, headers) = loop {
        read_header_line(&mut reader, &mut header_budget, &mut line)?;
        let status = std::str::from_utf8(&line)
            .map_err(|_| FetchFailed)?
            .split_ascii_whitespace()
            .nth(1)
            .and_then(|status| status.parse::<u16>().ok())
            .ok_or(FetchFailed)?;
        let mut headers = HeaderMap::new();
        loop {
            read_header_line(&mut reader, &mut header_budget, &mut line)?;
            if line == b"\r\n" {
                break;
            }
            let colon = line
                .iter()
                .position(|byte| *byte == b':')
                .ok_or(FetchFailed)?;
            let name =
                axum::http::HeaderName::from_bytes(&line[..colon]).map_err(|_| FetchFailed)?;
            let value = axum::http::HeaderValue::from_bytes(line[colon + 1..].trim_ascii())
                .map_err(|_| FetchFailed)?;
            headers.append(name, value);
        }
        if !(100..200).contains(&status) || status == 101 {
            break (status, headers);
        }
    };
    let mut body = Vec::new();
    reader
        .take((MAX_DOCUMENT + 1) as u64)
        .read_to_end(&mut body)
        .map_err(|_| FetchFailed)?;
    if body.len() > MAX_DOCUMENT {
        return Err(FetchFailed);
    }
    Ok(FetchResponse {
        status,
        headers,
        body,
    })
}

fn read_header_line(
    reader: &mut impl BufRead,
    remaining: &mut u64,
    line: &mut Vec<u8>,
) -> Result<(), FetchFailed> {
    line.clear();
    let consumed = reader
        .take(*remaining)
        .read_until(b'\n', line)
        .map_err(|_| FetchFailed)? as u64;
    *remaining -= consumed;
    if !line.ends_with(b"\r\n") {
        return Err(FetchFailed);
    }
    Ok(())
}

#[derive(Clone)]
pub struct MetadataResolver(Arc<Inner>);

struct Inner {
    callbacks: CallbackPolicy,
    resolver: Arc<dyn Resolver + Send + Sync>,
    policy: DpPolicy,
    fetch: Arc<dyn Fetch>,
    deadline: Duration,
    clock: fn() -> u64,
    state: Mutex<State>,
}

type Flight = watch::Receiver<Option<Option<ClientMetadata>>>;
#[derive(Default)]
struct State {
    cache: VecDeque<(String, u64, ClientMetadata)>,
    flights: HashMap<String, Flight>,
}

impl State {
    fn can_fetch(&self, url: &Url) -> bool {
        self.flights.len() < MAX_FLIGHTS
            && self
                .flights
                .keys()
                .filter_map(|id| Url::parse(id).ok())
                .filter(|other| other.host_str() == url.host_str())
                .count()
                < 2
    }
}
impl MetadataResolver {
    pub fn new(
        callbacks: CallbackPolicy,
        resolver: Arc<dyn Resolver + Send + Sync>,
        fetch: Arc<dyn Fetch>,
        deadline: Duration,
        clock: fn() -> u64,
    ) -> Result<Self, &'static str> {
        if !(1..=30_000).contains(&deadline.as_millis()) {
            return Err(TRUST);
        }
        let policy = DpPolicy::new(&PolicyConfig {
            timeout_ms: deadline.as_millis() as u64,
            ..Default::default()
        })
        .map_err(|_| TRUST)?;
        Ok(Self(Arc::new(Inner {
            callbacks,
            resolver,
            policy,
            fetch,
            deadline,
            clock,
            state: Default::default(),
        })))
    }

    pub async fn resolve(&self, id: &str) -> Option<ClientMetadata> {
        let url = parse_id(id)?;
        let mut receiver = {
            let mut state = self.0.state.lock().unwrap();
            let now = (self.0.clock)();
            state.cache.retain(|(_, until, _)| *until > now);
            if let Some((_, _, cached)) = state.cache.iter().find(|(key, _, _)| key == id) {
                return Some(cached.clone());
            }
            if let Some(flight) = state.flights.get(id) {
                flight.clone()
            } else {
                if !state.can_fetch(&url) {
                    return None;
                }
                let (sender, receiver) = watch::channel(None);
                state.flights.insert(id.to_owned(), receiver.clone());
                let inner = self.0.clone();
                tokio::spawn(async move {
                    let id = url.as_str().to_owned();
                    let result = tokio::time::timeout(inner.deadline, inner.clone().discover(url))
                        .await
                        .ok()
                        .flatten();
                    let mut state = inner.state.lock().unwrap();
                    if let Some((seconds, client)) =
                        result.as_ref().filter(|(seconds, _)| *seconds > 0)
                    {
                        let now = (inner.clock)();
                        state.cache.retain(|(_, until, _)| *until > now);
                        if state.cache.len() >= MAX_CACHE {
                            state.cache.pop_front();
                        }
                        state.cache.push_back((
                            id.clone(),
                            now.saturating_add(seconds * 1000),
                            client.clone(),
                        ));
                    }
                    state.flights.remove(&id);
                    sender.send_replace(Some(result.map(|(_, client)| client)));
                });
                receiver
            }
        };
        let result = receiver.wait_for(Option::is_some).await.ok()?.clone();
        result.flatten()
    }

    pub fn cache_size(&self) -> usize {
        self.0.state.lock().unwrap().cache.len()
    }
}

impl Inner {
    async fn discover(self: Arc<Self>, url: Url) -> Option<(u64, ClientMetadata)> {
        let started = Instant::now();
        let host = url.host_str()?.to_owned();
        let inner = self.clone();
        let addresses = tokio::task::spawn_blocking(move || {
            inner
                .policy
                .resolve_destination(inner.resolver.as_ref(), &host, true, true)
                .ok()
        })
        .await
        .ok()??;
        if !addresses.iter().all(|address| metadata_address(address)) {
            return None;
        }
        let mut response = None;
        for (index, ip) in addresses.iter().enumerate() {
            let remaining = self.deadline.checked_sub(started.elapsed())?;
            let timeout = remaining.checked_div((addresses.len() - index).try_into().ok()?)?;
            if timeout.is_zero() {
                return None;
            }
            let request = FetchRequest {
                address: ip.parse().ok()?,
                url: url.clone(),
                timeout,
            };
            if let Ok(Ok(answer)) = tokio::time::timeout(timeout, self.fetch.fetch(request)).await {
                response = Some(answer);
                break;
            }
        }
        let response = response?;
        if started.elapsed() >= self.deadline
            || response.status != 200
            || response.body.len() > MAX_DOCUMENT
        {
            return None;
        }
        let mime = response
            .headers
            .get("content-type")?
            .to_str()
            .ok()?
            .split(';')
            .next()?
            .trim()
            .to_ascii_lowercase();
        if mime != "application/json"
            && !(mime.starts_with("application/") && mime.ends_with("+json"))
        {
            return None;
        }
        let document = serde_json::from_str(&String::from_utf8_lossy(&response.body)).ok()?;
        Some((
            cache_seconds(&response.headers),
            validate(&document, url.as_str(), &self.callbacks)?,
        ))
    }
}

/// CIMD additionally excludes transition and compatibility prefixes without policy overrides.
fn metadata_address(address: &str) -> bool {
    let Some(ip) = Ip::parse(address) else {
        return false;
    };
    !["::/96", "64:ff9b::/96", "100::/64", "2002::/16"]
        .iter()
        .any(|cidr| Cidr::parse(cidr).is_some_and(|cidr| cidr.contains(&ip)))
}

pub fn parse_id(id: &str) -> Option<Url> {
    if id.len() > 2048 || !id.starts_with("https://") {
        return None;
    }
    let url = Url::parse(id).ok()?;
    let host = url.host_str()?;
    let (name, tld) = host.rsplit_once('.')?;
    if url.as_str() != id
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || name.is_empty()
        || tld.bytes().all(|b| b.is_ascii_digit())
        || !host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        || !url.path().strip_prefix('/')?.split('/').all(|part| {
            !part.is_empty()
                && !matches!(part, "." | "..")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
        })
    {
        return None;
    }
    Some(url)
}

fn validate(document: &Value, id: &str, callbacks: &CallbackPolicy) -> Option<ClientMetadata> {
    let object = document.as_object()?;
    if object.get("client_id")?.as_str()? != id
        || [
            "client_secret",
            "client_secret_expires_at",
            "software_statement",
        ]
        .iter()
        .any(|name| object.contains_key(*name))
    {
        return None;
    }
    let preference = object.get("token_endpoint_auth_method");
    let auth = match object.get("token_endpoint_auth_methods_supported") {
        None => preference.is_none_or(|value| value == "none"),
        Some(methods) => methods.as_array().is_some_and(|methods| {
            methods
                .iter()
                .all(|value| value == "none" || value == "private_key_jwt")
                && methods.iter().any(|value| value == "none")
                && preference.is_none_or(|value| methods.contains(value))
        }),
    };
    let contains = |name, required: &str| {
        object.get(name).is_none_or(|value| {
            value.as_array().is_some_and(|list| {
                list.iter().all(Value::is_string) && list.iter().any(|value| value == required)
            })
        })
    };
    if !auth
        || !contains("grant_types", "authorization_code")
        || !contains("response_types", "code")
    {
        return None;
    }
    let redirects = object.get("redirect_uris")?.as_array()?;
    if !(1..=8).contains(&redirects.len()) {
        return None;
    }
    let redirect_uris = redirects
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<_>>>()?;
    if !redirect_uris.iter().all(|uri| callbacks.allowed(uri)) {
        return None;
    }
    if object.get("application_type").is_some_and(|value| {
        value != "native"
            && !(value == "web"
                && !redirect_uris
                    .iter()
                    .any(|uri| Url::parse(uri).is_ok_and(|uri| uri.scheme() == "http")))
    }) {
        return None;
    }
    Some(ClientMetadata {
        client_id: id.into(),
        client_id_issued_at: None,
        redirect_uris: redirect_uris.into_iter().map(str::to_owned).collect(),
    })
}

fn cache_seconds(headers: &HeaderMap) -> u64 {
    if headers
        .get_all("vary")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|part| part.trim() == "*")
    {
        return 0;
    }
    let mut max_age = None;
    for part in headers
        .get_all("cache-control")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
    {
        let (key, value) = part.split_once('=').unwrap_or((part, ""));
        match key.trim().to_ascii_lowercase().as_str() {
            "private" | "no-cache" | "no-store" => return 0,
            "max-age" => {
                if max_age.is_some() {
                    return 0;
                }
                let value = value.trim().trim_matches('"');
                max_age = decimal(value);
                if max_age.is_none() {
                    return 0;
                }
            }
            _ => {}
        }
    }
    let age = headers
        .get("age")
        .and_then(|value| value.to_str().ok())
        .and_then(decimal)
        .unwrap_or(0);
    max_age.unwrap_or(60).min(300).saturating_sub(age)
}

fn decimal(value: &str) -> Option<u64> {
    ((1..=9).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit()))
        .then(|| value.parse().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fetch_framing_bounds_headers_and_body() {
        let response = b"HTTP/1.1 103 Early Hints\r\nLink: </ignored>\r\n\r\nHTTP/2 200\r\nContent-Type: application/json\r\nCache-Control: max-age=100\r\nCache-Control: no-store\r\n\r\n{}\n";
        let parsed = read_response(response.as_slice()).unwrap();
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.body, b"{}\n");
        assert_eq!(cache_seconds(&parsed.headers), 0);
        let mut oversized = b"HTTP/2 200\r\nContent-Type: application/json\r\n\r\n".to_vec();
        oversized.resize(oversized.len() + MAX_DOCUMENT + 1, b' ');
        assert!(read_response(oversized.as_slice()).is_err());
        let mut bad_header = b"HTTP/2 200\r\nLong: ".to_vec();
        bad_header.resize(MAX_DOCUMENT + 1, b' ');
        bad_header.extend_from_slice(b"\r\n\r\n");
        assert!(read_response(bad_header.as_slice()).is_err());
    }
}

#[test]
fn capacity_one_host_cannot_fill_metadata_flights() {
    let mut state = State::default();
    for i in 0..2 {
        state
            .flights
            .insert(format!("https://slow.invalid/{i}"), watch::channel(None).1);
    }
    assert!(!state.can_fetch(&Url::parse("https://slow.invalid/next").unwrap()));
    assert!(state.can_fetch(&Url::parse("https://other.invalid/next").unwrap()));
}
