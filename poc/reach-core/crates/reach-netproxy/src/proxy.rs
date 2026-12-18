//! The per-worker loopback HTTP proxy the browser is pointed at (the Rust form of the dial and
//! tunnel loop of `poc/browser/native_tunnel_proxy.mjs`).
//!
//! The decisions are the crate's own (`policy`, `verifier`, `url`); what is injected is where an
//! address comes from (`Destinations`) and how a peer's certificate is read (`PeerProbe`). The
//! proxy admits an authority, asks for its address, checks the pinned peer before any byte is
//! tunnelled, dials exactly the admitted numeric address and then relays bytes. It is
//! synchronous: one accept thread, one thread per connection, every socket tracked so `close`
//! tears all of them down.

use crate::ip::Ip;
use crate::url::{self, Host};
use crate::verifier::{CertificateFacts, Verifier, VERDICT_REJECT};
use crate::Unavailable;
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MAX_AUTHORITIES: usize = 64;
const MAX_SOCKETS: usize = 256;
const MAX_HEADER: usize = 16 * 1024;
const DIAL_DEADLINE: Duration = Duration::from_secs(10);
const HEADER_DEADLINE: Duration = Duration::from_secs(10);
const RESOLUTION_REUSE: Duration = Duration::from_secs(5);
const APPROVAL_REUSE: Duration = Duration::from_secs(5);
const PROBE_DEADLINE: Duration = Duration::from_secs(10);

/// Where the addresses of an admitted authority come from. Both answers are already decided by
/// the address policy; the proxy only checks they are bounded.
pub trait Destinations: Send + Sync + 'static {
    /// Public context: every address the name may be dialled at (all answers were checked).
    fn public(&self, hostname: &str, port: u16) -> Option<Vec<IpAddr>>;
    /// A registered site's own resources: one numeric address, decided in the site's form.
    fn site(&self, hostname: &str) -> Option<IpAddr>;
}

/// Reads the certificate a peer presents at a numeric address. The verification error is the
/// code the pinned verifier maps (`0`, `-200`, `-202` or `-2`).
pub trait PeerProbe: Send + Sync + 'static {
    fn probe(
        &self,
        address: IpAddr,
        hostname: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<(CertificateFacts, i32), Unavailable>;
}

#[derive(Clone, Debug)]
pub enum Context {
    /// A public Web page: any admitted public authority.
    Public,
    /// A registered site: its own origin and resources on its port or 443.
    Site {
        origin: String,
        pin: String,
        connect_address: Option<IpAddr>,
        /// `false` means the CA-validated origin is checked by the browser alone (no leaf pin).
        native_certificate_exception: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    pub reason: &'static str,
    pub phase: &'static str,
    pub ms: u64,
}

pub struct ProxyConfig {
    pub context: Context,
    pub destinations: Arc<dyn Destinations>,
    pub probe: Arc<dyn PeerProbe>,
    pub diagnostics: Option<Arc<dyn Fn(Diagnostic) + Send + Sync>>,
    pub now_ms: fn() -> i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum OpenError {
    Invalid(&'static str),
    Io(String),
}

struct Entry {
    hostname: String,
    port: u16,
    verifier: Option<Verifier>,
    resolved: Option<(Instant, Vec<IpAddr>)>,
    approved: Option<(IpAddr, Instant)>,
    denied_at: Option<Instant>,
    /// Serialises one handshake per authority; a second caller reuses its outcome.
    handshake: Arc<Mutex<()>>,
}

struct Shared {
    context: Context,
    destinations: Arc<dyn Destinations>,
    probe: Arc<dyn PeerProbe>,
    diagnostics: Option<Arc<dyn Fn(Diagnostic) + Send + Sync>>,
    now_ms: fn() -> i64,
    expected: Vec<u8>,
    app: Option<String>,
    app_address: Option<IpAddr>,
    entries: Mutex<HashMap<String, Entry>>,
    sockets: Mutex<HashMap<u64, TcpStream>>,
    next: AtomicUsize,
    live: AtomicUsize,
    accepted: AtomicUsize,
    relayed: AtomicUsize,
    closed: AtomicBool,
}

pub struct Proxy {
    shared: Arc<Shared>,
    address: SocketAddr,
    username: String,
    password: String,
    accept: Mutex<Option<thread::JoinHandle<()>>>,
}

impl Proxy {
    pub fn open(config: ProxyConfig) -> Result<Proxy, OpenError> {
        let (app, app_entry, app_address) = match &config.context {
            Context::Public => (None, None, None),
            Context::Site {
                origin,
                pin,
                connect_address,
                native_certificate_exception,
            } => {
                let invalid = OpenError::Invalid("Invalid TLS destination");
                let canonical = crate::canonical_site_origin(origin)
                    .map_err(|_| OpenError::Invalid("Invalid TLS destination"))?;
                let parsed = url::parse(&canonical).ok_or(invalid)?;
                let port = parsed.port.unwrap_or(443);
                let hostname = parsed.host.bare();
                let verifier = if *native_certificate_exception {
                    Some(
                        Verifier::new(&canonical, pin)
                            .map_err(|_| OpenError::Invalid("Invalid pin"))?,
                    )
                } else {
                    None
                };
                let key = format!("{}:{}", parsed.host.hostname(), port);
                let literal = Ip::parse(&hostname).map(|_| hostname.clone());
                let address = connect_address
                    .map(|a| a.to_string())
                    .or(literal)
                    .and_then(|text| text.parse::<IpAddr>().ok());
                (
                    Some(key),
                    Some(Entry {
                        hostname,
                        port,
                        verifier,
                        resolved: None,
                        approved: None,
                        denied_at: None,
                        handshake: Arc::default(),
                    }),
                    address,
                )
            }
        };
        let username = "isoc".to_owned();
        let password = random_secret().map_err(|e| OpenError::Io(e.to_string()))?;
        let expected = format!(
            "Basic {}",
            base64(format!("{username}:{password}").as_bytes())
        );
        let mut entries = HashMap::new();
        if let (Some(key), Some(entry)) = (app.clone(), app_entry) {
            entries.insert(key, entry);
        }
        let listener =
            TcpListener::bind(("127.0.0.1", 0)).map_err(|e| OpenError::Io(e.to_string()))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| OpenError::Io(e.to_string()))?;
        let address = listener
            .local_addr()
            .map_err(|e| OpenError::Io(e.to_string()))?;
        let shared = Arc::new(Shared {
            context: config.context,
            destinations: config.destinations,
            probe: config.probe,
            diagnostics: config.diagnostics,
            now_ms: config.now_ms,
            expected: expected.into_bytes(),
            app,
            app_address,
            entries: Mutex::new(entries),
            sockets: Mutex::new(HashMap::new()),
            next: AtomicUsize::new(0),
            live: AtomicUsize::new(0),
            accepted: AtomicUsize::new(0),
            relayed: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
        });
        let loop_shared = Arc::clone(&shared);
        let accept = thread::spawn(move || accept_loop(listener, loop_shared));
        Ok(Proxy {
            shared,
            address,
            username,
            password,
            accept: Mutex::new(Some(accept)),
        })
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// The credentials the browser presents. They are the proxy's alone and never logged.
    pub fn credentials(&self) -> (&str, &str) {
        (&self.username, &self.password)
    }

    /// Whether a recent admission of this authority was refused (public context only).
    pub fn destination_denied(&self, hostname: &str, port: u16) -> bool {
        recently_denied(&self.shared, hostname, port)
    }

    /// Bidirectional tunnel payload and plain HTTP relay bytes.
    pub fn relayed_bytes(&self) -> usize {
        self.shared.relayed.load(Ordering::Relaxed)
    }

    pub fn accepted_connections(&self) -> usize {
        self.shared.accepted.load(Ordering::SeqCst)
    }

    /// Open sockets and in-flight work, for tests and telemetry.
    pub fn live_sockets(&self) -> usize {
        self.shared.live.load(Ordering::SeqCst)
    }

    /// Close admission and every tracked socket, then wait for all relay
    /// pumps and in-flight handlers to exit. Timeout is not evidence.
    pub fn close_confirmed(&self, timeout: Duration) -> bool {
        self.close();
        let deadline = Instant::now() + timeout;
        while self.live_sockets() != 0 {
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(5));
        }
        true
    }

    pub fn close(&self) {
        self.shared.closed.store(true, Ordering::SeqCst);
        for (_, socket) in self.shared.sockets.lock().unwrap().drain() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        if let Some(handle) = self.accept.lock().unwrap().take() {
            let _ = handle.join();
        }
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.close();
    }
}

fn accept_loop(listener: TcpListener, shared: Arc<Shared>) {
    while !shared.closed.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                shared.accepted.fetch_add(1, Ordering::SeqCst);
                if shared.live.load(Ordering::SeqCst) >= MAX_SOCKETS {
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                let _ = stream.set_nonblocking(false);
                let shared = Arc::clone(&shared);
                // The socket is counted before the thread starts, so a burst cannot pass the cap.
                let Some(tracked) = Tracked::new(&shared, &stream) else {
                    continue;
                };
                thread::spawn(move || serve(stream, shared, tracked));
            }
            Err(_) => thread::sleep(Duration::from_millis(5)),
        }
    }
}

/// A tracked socket: counted and shut down by `close`; removed when the guard drops.
struct Tracked {
    shared: Arc<Shared>,
    id: u64,
}

impl Tracked {
    fn new(shared: &Arc<Shared>, stream: &TcpStream) -> Option<Tracked> {
        let id = shared.next.fetch_add(1, Ordering::SeqCst) as u64;
        let clone = stream.try_clone().ok()?;
        {
            let mut sockets = shared.sockets.lock().unwrap();
            if shared.closed.load(Ordering::SeqCst) {
                return None;
            }
            sockets.insert(id, clone);
        }
        shared.live.fetch_add(1, Ordering::SeqCst);
        Some(Tracked {
            shared: Arc::clone(shared),
            id,
        })
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        self.shared.sockets.lock().unwrap().remove(&self.id);
        self.shared.live.fetch_sub(1, Ordering::SeqCst);
    }
}

fn recently_denied(shared: &Shared, hostname: &str, port: u16) -> bool {
    let host = hostname.trim_matches(['[', ']']).trim_end_matches('.');
    shared
        .entries
        .lock()
        .unwrap()
        .get(&format!("{host}:{port}"))
        .and_then(|entry| entry.denied_at)
        .is_some_and(|at| at.elapsed() < Duration::from_secs(5))
}

/// The path of the worker's own question to its proxy: `GET /isoc/denied/<host>:<port>`. It is answered
/// only to a caller that holds the proxy credentials, so a page can learn nothing from it.
const DENIED_QUESTION: &str = "/isoc/denied/";

/// `1` when the authority was refused in the last five seconds, otherwise `0`. A question that is not a
/// well-formed authority is "not denied": it can never read as a verdict about a real destination.
fn denied_answer(shared: &Shared, authority: &str) -> &'static str {
    let denied = authority
        .rsplit_once(':')
        .and_then(|(host, port)| {
            let valid_host = !host.is_empty()
                && host.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']')
                });
            let port: u16 = port.parse().ok().filter(|port| *port != 0)?;
            valid_host.then(|| recently_denied(shared, host, port))
        })
        .unwrap_or(false);
    if denied {
        "X-Isoc-Denied: 1\r\n"
    } else {
        "X-Isoc-Denied: 0\r\n"
    }
}

fn reply(stream: &mut TcpStream, status: &str, headers: &str) {
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\n{headers}Connection: close\r\nContent-Length: 0\r\n\r\n"
    );
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Both);
}

struct Head {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    /// Bytes read past the header block.
    rest: Vec<u8>,
}

fn read_head(stream: &mut TcpStream) -> Option<Head> {
    let deadline = Instant::now() + HEADER_DEADLINE;
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        stream.set_read_timeout(Some(left)).ok()?;
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..n]);
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            let text = std::str::from_utf8(&buffer[..end]).ok()?;
            let mut lines = text.split("\r\n");
            let mut request = lines.next()?.split(' ');
            let method = request.next()?.to_owned();
            let target = request.next()?.to_owned();
            if !request.next()?.starts_with("HTTP/1.") || request.next().is_some() {
                return None;
            }
            let mut headers = Vec::new();
            for line in lines {
                let (name, value) = line.split_once(':')?;
                headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
            }
            let rest = buffer[end + 4..].to_vec();
            stream.set_read_timeout(None).ok()?;
            return Some(Head {
                method,
                target,
                headers,
                rest,
            });
        }
        if buffer.len() > MAX_HEADER {
            return None;
        }
    }
}

fn header<'a>(head: &'a Head, name: &str) -> Option<&'a str> {
    let mut found = head.headers.iter().filter(|(n, _)| n == name);
    let first = found.next()?;
    found.next().is_none().then_some(first.1.as_str())
}

fn constant_time_equal(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn diagnostic(shared: &Shared, reason: &'static str, phase: &'static str, start: Instant) {
    if shared.closed.load(Ordering::SeqCst) {
        return;
    }
    if let Some(sink) = &shared.diagnostics {
        sink(Diagnostic {
            reason,
            phase,
            ms: start.elapsed().as_millis() as u64,
        });
    }
}

fn serve(mut client: TcpStream, shared: Arc<Shared>, _tracked: Tracked) {
    let start = Instant::now();
    let Some(head) = read_head(&mut client) else {
        reply(&mut client, "400 Bad Request", "");
        return;
    };
    let authorized = header(&head, "proxy-authorization")
        .is_some_and(|value| constant_time_equal(value.as_bytes(), &shared.expected));
    if !authorized {
        reply(
            &mut client,
            "407 Proxy Authentication Required",
            "Proxy-Authenticate: Basic realm=\"ISOC\"\r\n",
        );
        return;
    }
    if head.method == "GET" {
        if let Some(authority) = head.target.strip_prefix(DENIED_QUESTION) {
            let answer = denied_answer(&shared, authority);
            reply(&mut client, "200 OK", answer);
            return;
        }
    }
    if head.method != "CONNECT" {
        // Plain HTTP is relayed only for a public page; a registered site's origin is HTTPS.
        if matches!(shared.context, Context::Public) {
            relay_http(client, head, &shared);
        } else {
            reply(&mut client, "403 Forbidden", "");
        }
        return;
    }
    let Some(key) = admit(&shared, &head.target) else {
        diagnostic(&shared, "destination_denied", "proxy", start);
        reply(&mut client, "403 Forbidden", "");
        return;
    };
    let Some(addresses) = resolve(&shared, &key) else {
        mark_denied(&shared, &key);
        diagnostic(&shared, "destination_denied", "proxy", start);
        reply(&mut client, "403 Forbidden", "");
        return;
    };
    if !preflight(&shared, &key, &addresses) {
        diagnostic(&shared, "tls_verification", "upstream", start);
        reply(&mut client, "403 Forbidden", "");
        return;
    }
    clear_denied(&shared, &key);
    let port = port_of(&key);
    let Some(upstream) = dial(&addresses, port, &shared) else {
        diagnostic(&shared, "request_failed", "upstream", start);
        reply(&mut client, "502 Bad Gateway", "");
        return;
    };
    let Some(_upstream_tracked) = Tracked::new(&shared, &upstream) else {
        return;
    };
    if write!(client, "HTTP/1.1 200 Connection established\r\n\r\n").is_err() {
        return;
    }
    let Ok(mut upstream_write) = upstream.try_clone() else {
        return;
    };
    if !head.rest.is_empty() && upstream_write.write_all(&head.rest).is_err() {
        return;
    }
    shared.relayed.fetch_add(head.rest.len(), Ordering::Relaxed);
    tunnel(client, upstream, upstream_write, shared);
}

fn port_of(key: &str) -> u16 {
    key.rsplit(':')
        .next()
        .and_then(|p| p.parse().ok())
        .unwrap_or(443)
}

/// Both directions run until both ends are done; an error ends both at once.
fn tunnel(client: TcpStream, upstream: TcpStream, upstream_write: TcpStream, shared: Arc<Shared>) {
    let Ok(client_write) = client.try_clone() else {
        return;
    };
    let up_stats = shared.clone();
    let up = thread::spawn(move || pump(client, upstream_write, &up_stats));
    pump(upstream, client_write, &shared);
    let _ = up.join();
}

fn pump(mut from: TcpStream, mut to: TcpStream, shared: &Shared) {
    let mut buffer = [0u8; 16 * 1024];
    loop {
        match from.read(&mut buffer) {
            Ok(0) => {
                let _ = to.shutdown(Shutdown::Write);
                return;
            }
            Ok(n) => {
                shared.relayed.fetch_add(n, Ordering::Relaxed);
                if to.write_all(&buffer[..n]).is_err() {
                    let _ = from.shutdown(Shutdown::Both);
                    let _ = to.shutdown(Shutdown::Both);
                    return;
                }
            }
            Err(_) => {
                let _ = from.shutdown(Shutdown::Both);
                let _ = to.shutdown(Shutdown::Both);
                return;
            }
        }
    }
}

fn dial(addresses: &[IpAddr], port: u16, shared: &Shared) -> Option<TcpStream> {
    let deadline = Instant::now() + DIAL_DEADLINE;
    // Only the admitted numeric addresses are tried, in order; no name lookup can happen here.
    for address in addresses {
        let left = deadline.checked_duration_since(Instant::now())?;
        if shared.closed.load(Ordering::SeqCst) {
            return None;
        }
        if let Ok(stream) = TcpStream::connect_timeout(&SocketAddr::new(*address, port), left) {
            let _ = stream.set_nodelay(true);
            return Some(stream);
        }
    }
    None
}

/// The authority of a CONNECT target, admitted into the entry table; `None` refuses it.
fn admit(shared: &Shared, raw: &str) -> Option<String> {
    let (host_text, port_text) = raw.rsplit_once(':')?;
    let bracketed = host_text.starts_with('[') && host_text.ends_with(']');
    let plain = !host_text.is_empty()
        && host_text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    let literal6 = bracketed
        && host_text.len() > 2
        && host_text[1..host_text.len() - 1]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.');
    if !(plain || literal6)
        || port_text.is_empty()
        || port_text.len() > 5
        || !port_text.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let parsed = url::parse(&format!("https://{raw}"))?;
    if parsed.has_userinfo || parsed.path != "/" || parsed.has_query || parsed.has_fragment {
        return None;
    }
    let port = parsed.port.unwrap_or(443);
    if port == 0 {
        return None;
    }
    // A public page's trailing dot is dropped; a registered site keeps the name it was typed with.
    let public_context = matches!(shared.context, Context::Public);
    let trim = |text: String| {
        if public_context {
            text.trim_end_matches('.').to_owned()
        } else {
            text
        }
    };
    let hostname = trim(parsed.host.bare());
    if let Host::Name(name) = &parsed.host {
        if name.len() > 253 || !crate::address::is_hostname(name.trim_end_matches('.')) {
            return None;
        }
    }
    let key = format!("{}:{}", trim(parsed.host.hostname()), port);
    let mut entries = shared.entries.lock().unwrap();
    match &shared.context {
        Context::Public => {
            if entries.contains_key(&key) {
                return Some(key);
            }
            if entries.len() >= MAX_AUTHORITIES {
                // Only an authority with no work in flight may be evicted.
                let idle = entries
                    .iter()
                    .find(|(_, e)| e.handshake.try_lock().is_ok())
                    .map(|(k, _)| k.clone())?;
                entries.remove(&idle);
            }
        }
        Context::Site { .. } => {
            let app_port = shared.app.as_deref().map_or(443, port_of);
            if (port != 443 && port != app_port)
                || raw.to_ascii_lowercase() != format!("{}:{}", parsed.host.hostname(), port)
            {
                return None;
            }
            if entries.contains_key(&key) {
                return Some(key);
            }
            if entries.len() >= MAX_AUTHORITIES {
                return None;
            }
        }
    }
    entries.insert(
        key.clone(),
        Entry {
            hostname,
            port,
            verifier: None,
            resolved: None,
            approved: None,
            denied_at: None,
            handshake: Arc::default(),
        },
    );
    Some(key)
}

fn resolve(shared: &Shared, key: &str) -> Option<Vec<IpAddr>> {
    let (hostname, port) = {
        let entries = shared.entries.lock().unwrap();
        let entry = entries.get(key)?;
        (entry.hostname.clone(), entry.port)
    };
    // The caller already admitted the app origin; an address literal or `connectAddress` needs no
    // second answer.
    if shared.app.as_deref() == Some(key) {
        if let Some(address) = shared.app_address {
            return Some(vec![address]);
        }
    }
    let public = matches!(shared.context, Context::Public);
    if !public {
        let entries = shared.entries.lock().unwrap();
        if let Some((at, cached)) = entries.get(key).and_then(|e| e.resolved.as_ref()) {
            if at.elapsed() < RESOLUTION_REUSE {
                return Some(cached.clone());
            }
        }
    }
    let answer: Vec<IpAddr> = if public {
        let list = shared.destinations.public(&hostname, port)?;
        if list.is_empty() || list.len() > 16 {
            return None;
        }
        list
    } else {
        vec![shared.destinations.site(&hostname)?]
    };
    // A late answer never starts a connection once the proxy is closed.
    if shared.closed.load(Ordering::SeqCst) {
        return None;
    }
    if !public {
        if let Some(entry) = shared.entries.lock().unwrap().get_mut(key) {
            entry.resolved = Some((Instant::now(), answer.clone()));
        }
    }
    Some(answer)
}

fn preflight(shared: &Shared, key: &str, addresses: &[IpAddr]) -> bool {
    let (verifier, hostname, port, gate) = {
        let entries = shared.entries.lock().unwrap();
        let Some(entry) = entries.get(key) else {
            return false;
        };
        (
            entry.verifier.clone(),
            entry.hostname.clone(),
            entry.port,
            Arc::clone(&entry.handshake),
        )
    };
    let Some(verifier) = verifier else {
        return true;
    };
    let address = addresses[0];
    let _one_at_a_time = gate.lock().unwrap();
    {
        let entries = shared.entries.lock().unwrap();
        if let Some((approved, until)) = entries.get(key).and_then(|e| e.approved) {
            if approved == address && Instant::now() < until {
                return true;
            }
        }
    }
    let Ok((facts, error)) = shared.probe.probe(address, &hostname, port, PROBE_DEADLINE) else {
        return false;
    };
    let now = (shared.now_ms)();
    if verifier.decision(&hostname, error, Some(&facts), now) == VERDICT_REJECT {
        return false;
    }
    let remaining =
        Duration::from_millis((facts.not_after_ms - now).clamp(0, 5000) as u64).min(APPROVAL_REUSE);
    if let Some(entry) = shared.entries.lock().unwrap().get_mut(key) {
        entry.approved = Some((address, Instant::now() + remaining));
    }
    true
}

fn mark_denied(shared: &Shared, key: &str) {
    if matches!(shared.context, Context::Public) {
        if let Some(entry) = shared.entries.lock().unwrap().get_mut(key) {
            entry.denied_at = Some(Instant::now());
        }
    }
}

fn clear_denied(shared: &Shared, key: &str) {
    if matches!(shared.context, Context::Public) {
        if let Some(entry) = shared.entries.lock().unwrap().get_mut(key) {
            entry.denied_at = None;
        }
    }
}

const HOP: [&str; 9] = [
    "connection",
    "proxy-connection",
    "proxy-authorization",
    "proxy-authenticate",
    "keep-alive",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// A plain `http:` request of a public page: relayed to the admitted address with the original
/// Host, hop headers removed and one request per connection.
fn relay_http(mut client: TcpStream, head: Head, shared: &Arc<Shared>) {
    let start = Instant::now();
    let Some(parsed) = head
        .target
        .strip_prefix("http://")
        .filter(|rest| !rest.starts_with('/') && !rest.contains(['\\', ' ']))
        .and_then(|_| url::parse(&head.target))
        .filter(|u| u.scheme == "http" && !u.has_userinfo && u.port != Some(0))
    else {
        reply(
            &mut client,
            "403 Forbidden",
            "X-Isoc-Destination-Denied: 1\r\n",
        );
        return;
    };
    let port = parsed.port.unwrap_or(80);
    let raw = format!("{}:{}", parsed.host.hostname(), port);
    let Some(key) = admit(shared, &raw) else {
        reply(
            &mut client,
            "403 Forbidden",
            "X-Isoc-Destination-Denied: 1\r\n",
        );
        return;
    };
    let Some(addresses) = resolve(shared, &key) else {
        mark_denied(shared, &key);
        diagnostic(shared, "destination_denied", "proxy", start);
        reply(
            &mut client,
            "403 Forbidden",
            "X-Isoc-Destination-Denied: 1\r\n",
        );
        return;
    };
    let Some(upstream) = dial(&addresses, port, shared) else {
        diagnostic(shared, "request_failed", "upstream", start);
        reply(&mut client, "502 Bad Gateway", "");
        return;
    };
    let Some(_tracked) = Tracked::new(shared, &upstream) else {
        return;
    };
    let path = {
        let after = &head.target["http://".len()..];
        after
            .find('/')
            .map_or("/".to_owned(), |i| after[i..].to_owned())
    };
    let mut request = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        head.method,
        path,
        parsed.host_port()
    );
    let mut removed: Vec<String> = HOP.iter().map(|s| (*s).to_owned()).collect();
    if let Some(connection) = header(&head, "connection") {
        removed.extend(connection.split(',').map(|v| v.trim().to_ascii_lowercase()));
    }
    for (name, value) in &head.headers {
        if name != "host" && !removed.contains(name) {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    request.push_str("\r\n");
    let Ok(mut upstream_write) = upstream.try_clone() else {
        return;
    };
    if upstream_write.write_all(request.as_bytes()).is_err()
        || (!head.rest.is_empty() && upstream_write.write_all(&head.rest).is_err())
    {
        return;
    }
    let Ok(client_read) = client.try_clone() else {
        return;
    };
    shared
        .relayed
        .fetch_add(request.len() + head.rest.len(), Ordering::Relaxed);
    let stats = shared.clone();
    let body = thread::spawn(move || pump(client_read, upstream_write, &stats));
    relay_response(upstream, &mut client, shared);
    let _ = client.shutdown(Shutdown::Both);
    let _ = body.join();
}

fn relay_response(mut upstream: TcpStream, client: &mut TcpStream, shared: &Shared) {
    let Some(head) = read_response_head(&mut upstream) else {
        reply(client, "502 Bad Gateway", "");
        return;
    };
    shared.relayed.fetch_add(head.len(), Ordering::Relaxed);
    let _ = client.write_all(head.as_bytes());
    let mut buffer = [0u8; 16 * 1024];
    loop {
        match upstream.read(&mut buffer) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                shared.relayed.fetch_add(n, Ordering::Relaxed);
                if client.write_all(&buffer[..n]).is_err() {
                    return;
                }
            }
        }
    }
}

fn read_response_head(upstream: &mut TcpStream) -> Option<String> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1];
    upstream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .ok()?;
    while buffer.len() < MAX_HEADER {
        if upstream.read(&mut chunk).ok()? == 0 {
            return None;
        }
        buffer.push(chunk[0]);
        if buffer.ends_with(b"\r\n\r\n") {
            let text = std::str::from_utf8(&buffer[..buffer.len() - 4]).ok()?;
            let mut lines = text.split("\r\n");
            let status = lines.next()?;
            let mut out = format!("{status}\r\n");
            let mut removed: Vec<String> = HOP.iter().map(|s| (*s).to_owned()).collect();
            let rest: Vec<(String, String)> = lines
                .filter_map(|l| l.split_once(':'))
                .map(|(n, v)| (n.to_ascii_lowercase(), v.trim().to_owned()))
                .collect();
            if let Some((_, connection)) = rest.iter().find(|(n, _)| n == "connection") {
                removed.extend(connection.split(',').map(|v| v.trim().to_ascii_lowercase()));
            }
            removed.push("x-isoc-destination-denied".to_owned());
            for (name, value) in &rest {
                if !removed.contains(name) {
                    out.push_str(&format!("{name}: {value}\r\n"));
                }
            }
            out.push_str("Connection: close\r\n\r\n");
            upstream.set_read_timeout(None).ok()?;
            return Some(out);
        }
    }
    None
}

fn random_secret() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(base64(&bytes)
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_"))
}

fn base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests;
