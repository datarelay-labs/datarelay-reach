//! The Core's real decision path with the real Browser Worker and Chromium: destinations are
//! decided by the `reach-netproxy` policy, registered sites come from the asking member's own
//! registry. Ignored by default: it needs Node, Playwright's Chromium, a tmpfs `/dev/shm` and
//! loopback. Run with `cargo test -p reach-compose --test chromium -- --ignored --nocapture`.

use reach_compose::{CoreDecisions, SiteDirectory, SiteLookup};
use reach_netproxy::proxy::{Context, Destinations, PeerProbe, Proxy, ProxyConfig};
use reach_netproxy::{CertificateFacts, DpPolicy, PolicyConfig, Resolver, Unavailable};
use reach_scheduler::{Limits, Scheduler, Usage};
use reach_supervisor::{
    process_environment, CloseMode, DecisionPolicy, Launch, RequestOptions, Supervisor,
    SupervisorConfig, WorkerKind, WorkerLimits, ENVIRONMENT_ALLOW_LIST,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{IpAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

const PAGE: &str =
    "<!doctype html><title>Fixture</title><h1>Fixture page</h1><button>Press me</button>";

/// The address of the test's public site. The public context never reaches a private one, whatever the operator allows for
/// registered sites, so the site has a public address and only this test ends a connection to it on this host.
const PUBLIC: &str = "8.8.4.4";

/// The Core's own decisions, with the one address of the test's site answered here after it was decided.
struct Landed(CoreDecisions<Names>);

fn land(address: Value) -> Value {
    match address {
        Value::String(address) if address == PUBLIC => json!("127.0.0.1"),
        Value::Array(list) => Value::Array(list.into_iter().map(land).collect()),
        other => other,
    }
}

impl DecisionPolicy for Landed {
    fn destination(&self, hostname: &str, port: u16) -> Value {
        land(self.0.destination(hostname, port))
    }
    fn registered_origin(&self, origin: &str) -> Value {
        self.0.registered_origin(origin)
    }
    fn registered_origin_for(&self, member: &str, origin: &str) -> Value {
        self.0.registered_origin_for(member, origin)
    }
}

impl Destinations for Landed {
    fn public(&self, hostname: &str, port: u16) -> Option<Vec<IpAddr>> {
        let landed = |address: IpAddr| match address.to_string().as_str() {
            PUBLIC => IpAddr::from([127, 0, 0, 1]),
            _ => address,
        };
        Some(
            Destinations::public(&self.0, hostname, port)?
                .into_iter()
                .map(landed)
                .collect(),
        )
    }
    fn site(&self, hostname: &str) -> Option<IpAddr> {
        Destinations::site(&self.0, hostname)
    }
}

struct Names;

impl Resolver for Names {
    fn resolve(&self, hostname: &str) -> Result<Vec<String>, Unavailable> {
        match hostname {
            "public-worker.test" | "registered-worker.test" => Ok(vec![PUBLIC.into()]),
            "loopback-worker.test" => Ok(vec!["127.0.0.1".into()]),
            "denied-worker.test" => Ok(vec!["169.254.169.254".into()]),
            _ => Err(Unavailable),
        }
    }
}

/// `alice` registered the fixture origin; `bob` did not.
struct Directory(String);

impl SiteDirectory for Directory {
    fn lookup(&self, member: &str, origin: &str) -> SiteLookup {
        if member == "alice" && origin == self.0 {
            SiteLookup::Registered("fixture-site".into())
        } else {
            SiteLookup::Unregistered
        }
    }
}

fn serve() -> (u16, Arc<AtomicBool>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let port = listener.local_addr().expect("address").port();
    listener.set_nonblocking(true).expect("nonblocking");
    let stop = Arc::new(AtomicBool::new(false));
    let served = Arc::new(AtomicUsize::new(0));
    let (flag, count) = (Arc::clone(&stop), Arc::clone(&served));
    thread::spawn(move || {
        while !flag.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let count = Arc::clone(&count);
                    thread::spawn(move || answer(stream, &count));
                }
                Err(_) => thread::sleep(Duration::from_millis(10)),
            }
        }
    });
    (port, stop, served)
}

fn answer(mut stream: TcpStream, count: &AtomicUsize) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut request = [0u8; 4096];
    let Ok(read) = stream.read(&mut request) else {
        return;
    };
    let first = String::from_utf8_lossy(&request[..read]);
    let (status, body) = if first.split_whitespace().nth(1) == Some("/") {
        count.fetch_add(1, Ordering::SeqCst);
        ("200 OK", PAGE)
    } else {
        ("404 Not Found", "")
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

fn node() -> PathBuf {
    std::env::var_os("PATH")
        .and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join("node"))
                .find(|candidate| candidate.is_file())
        })
        .expect("node is on PATH")
}

fn usage(_: bool) -> std::io::Result<Usage> {
    Ok(Usage {
        mem_available_bytes: u64::MAX,
        tree_rss_bytes: 0,
        open_fds: 0,
        spool_bytes: 0,
        cpu_usage_usec: None,
    })
}

type UsageFn = fn(bool) -> std::io::Result<Usage>;

fn supervisor(registered: String) -> Supervisor<UsageFn> {
    let scheduler = Arc::new(
        Scheduler::new(
            Limits {
                max_workers: 2,
                min_free_memory_bytes: 0,
                max_tree_rss_bytes: None,
                max_open_fds: None,
                max_spool_bytes: None,
                retry_after_seconds: 5,
                cpu: None,
            },
            usage as UsageFn,
        )
        .expect("scheduler"),
    );
    let policy = DpPolicy::new(&PolicyConfig {
        allow_cidrs: vec!["127.0.0.1/32".into()],
        allow_hosts: None,
        approved_pins: Vec::new(),
        generic_targets: Vec::new(),
        timeout_ms: 5000,
    })
    .expect("policy");
    let mut env: BTreeMap<String, String> = process_environment();
    env.retain(|key, _| ENVIRONMENT_ALLOW_LIST.contains(&key.as_str()));
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../worker-host/worker_main.mjs");
    Supervisor::new(
        scheduler,
        SupervisorConfig {
            browser: Some(Launch {
                program: node(),
                args: vec![script.into_os_string()],
                env,
                cwd: None,
            }),
            policy: Some(Arc::new(Landed(CoreDecisions::new(
                policy,
                Names,
                Arc::new(Directory(registered)),
            )))),
            ..SupervisorConfig::default()
        },
    )
}

fn navigate(sup: &Supervisor<UsageFn>, member: &str, urls: &[String]) -> Vec<String> {
    navigate_via(sup, member, urls, None, true)
        .iter()
        .map(|body| body["status"].as_str().unwrap_or("none").to_owned())
        .collect()
}

/// Opens a public worker (behind the Core's proxy when `proxy` is given), navigates to each address and returns
/// every reply body. `close` ends the worker gracefully; otherwise it is killed.
fn navigate_via(
    sup: &Supervisor<UsageFn>,
    member: &str,
    urls: &[String],
    proxy: Option<&Proxy>,
    close: bool,
) -> Vec<Value> {
    let handle = sup
        .spawn(
            WorkerKind::Browser,
            member,
            WorkerLimits {
                hello_timeout: Duration::from_secs(10),
                deadline_grace: Duration::from_secs(2),
                app_limit: 16,
                heartbeat: None,
            },
        )
        .expect("spawn");
    let mut arguments = json!({ "headless": true, "locale": "en-US", "timezoneId": "UTC" });
    if let Some(proxy) = proxy {
        let (username, password) = proxy.credentials();
        arguments["proxy"] = json!({
            "port": proxy.address().port(), "username": username, "password": password
        });
    }
    let open = handle.request(
        "open",
        arguments,
        RequestOptions {
            deadline_ms: 60_000,
            cancel: None,
        },
    );
    let page = open.result.expect("open result")["pageIds"][0]
        .as_str()
        .expect("page")
        .to_owned();
    let statuses = urls
        .iter()
        .map(|url| {
            let reply = handle.request(
                "navigate",
                json!({ "pageId": page, "input": { "surface": "page", "url": url } }),
                RequestOptions {
                    deadline_ms: 30_000,
                    cancel: None,
                },
            );
            reply.result.unwrap_or(Value::Null)["body"].clone()
        })
        .collect();
    assert!(handle.close(if close {
        CloseMode::Graceful
    } else {
        CloseMode::Immediate
    }));
    statuses
}

#[test]
#[ignore = "needs Node, Playwright Chromium, a tmpfs /dev/shm and loopback sockets"]
fn destinations_and_registered_sites_are_decided_by_the_core_per_member() {
    let (port, stop, served) = serve();
    let registered = format!("http://registered-worker.test:{port}");
    let sup = supervisor(registered.clone());
    let public = format!("http://public-worker.test:{port}/");
    let denied = format!("http://denied-worker.test:{port}/");

    // alice registered the fixture origin, so a public worker must not reach it.
    let alice = navigate(
        &sup,
        "alice",
        &[
            public.clone(),
            denied.clone(),
            registered.clone(),
            format!("http://loopback-worker.test:{port}/"),
        ],
    );
    assert_eq!(alice[0], "OK", "{alice:?}");
    assert_ne!(
        alice[1], "OK",
        "a refused destination is not dialled: {alice:?}"
    );
    assert_eq!(alice[2], "AUTH_REQUIRED", "{alice:?}");
    assert_eq!(
        alice[3], "FORBIDDEN",
        "what the operator allows for registered sites is not reached in public: {alice:?}"
    );
    let after_alice = served.load(Ordering::SeqCst);
    assert_eq!(after_alice, 1, "only the public page was ever fetched");

    // bob has no such site: the same origin is an ordinary public page for him.
    let bob = navigate(&sup, "bob", &[registered]);
    assert_eq!(bob[0], "OK", "{bob:?}");
    assert_eq!(served.load(Ordering::SeqCst), 2);
    stop.store(true, Ordering::SeqCst);
}

/// A public context never pins a certificate, so the proxy never reads one.
struct NoPeer;

impl PeerProbe for NoPeer {
    fn probe(
        &self,
        _: std::net::IpAddr,
        _: &str,
        _: u16,
        _: Duration,
    ) -> Result<(CertificateFacts, i32), Unavailable> {
        Err(Unavailable)
    }
}

fn core_proxy() -> Proxy {
    let policy = DpPolicy::new(&PolicyConfig {
        allow_cidrs: vec!["127.0.0.1/32".into()],
        allow_hosts: None,
        approved_pins: Vec::new(),
        generic_targets: Vec::new(),
        timeout_ms: 5000,
    })
    .expect("policy");
    Proxy::open(ProxyConfig {
        context: Context::Public,
        destinations: Arc::new(Landed(CoreDecisions::new(
            policy,
            Names,
            Arc::new(Directory(String::new())),
        ))),
        probe: Arc::new(NoPeer),
        diagnostics: None,
        now_ms: || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as i64)
        },
    })
    .expect("proxy")
}

fn quiet(proxy: &Proxy) -> bool {
    for _ in 0..100 {
        if proxy.live_sockets() == 0 {
            return true;
        }
        thread::sleep(Duration::from_millis(50));
    }
    false
}

#[test]
#[ignore = "needs Node, Playwright Chromium, a tmpfs /dev/shm and loopback sockets"]
fn a_worker_behind_the_cores_rust_proxy_gets_the_same_decisions_and_leaves_nothing_open() {
    let (port, stop, served) = serve();
    let registered = format!("http://registered-worker.test:{port}");
    let sup = supervisor(registered.clone());
    let (alice_proxy, bob_proxy) = (core_proxy(), core_proxy());
    let public = format!("http://public-worker.test:{port}/");
    let denied = format!("http://denied-worker.test:{port}/");
    let denied_tunnel = "https://denied-worker.test/".to_owned();
    let unknown_tunnel = "https://nowhere-worker.test/".to_owned();

    let alice = navigate_via(
        &sup,
        "alice",
        &[
            public.clone(),
            denied,
            denied_tunnel,
            unknown_tunnel,
            registered.clone(),
            format!("http://loopback-worker.test:{port}/"),
        ],
        Some(&alice_proxy),
        true,
    );
    let status = |index: usize| alice[index]["status"].as_str().unwrap_or("none").to_owned();
    assert_eq!(status(0), "OK", "{alice:?}");
    assert_eq!(
        status(1),
        "FORBIDDEN",
        "a refused address over plain HTTP: {alice:?}"
    );
    assert_eq!(alice[1]["reason"], "destination_not_permitted", "{alice:?}");
    assert_eq!(
        status(2),
        "FORBIDDEN",
        "a refused address behind a tunnel is told by the proxy, in order: {alice:?}"
    );
    assert_eq!(alice[2]["reason"], "destination_not_permitted", "{alice:?}");
    assert_ne!(
        status(3),
        "OK",
        "an unresolvable name is not dialled: {alice:?}"
    );
    assert_eq!(
        status(4),
        "AUTH_REQUIRED",
        "the member's registered origin is still decided by the Core: {alice:?}"
    );
    assert_eq!(
        status(5),
        "FORBIDDEN",
        "a loopback address the operator allows for registered sites: {alice:?}"
    );
    assert_eq!(
        served.load(Ordering::SeqCst),
        1,
        "only the public page was fetched"
    );
    assert!(
        alice_proxy.accepted_connections() >= 4,
        "the browser's traffic went through the Core's proxy"
    );
    assert_eq!(
        bob_proxy.accepted_connections(),
        0,
        "another member's proxy saw none of it"
    );
    assert!(
        quiet(&alice_proxy),
        "no socket is left after the worker closed"
    );

    // Another member's proxy is another proxy: its secret opens nothing here.
    let (alice_user, alice_secret) = alice_proxy.credentials();
    let (_, bob_secret) = bob_proxy.credentials();
    assert_ne!(alice_secret, bob_secret);
    assert_eq!(alice_user, "isoc");
    let mut foreign = TcpStream::connect(alice_proxy.address()).expect("connect");
    let bob_authorization = {
        let (user, password) = bob_proxy.credentials();
        format!("Basic {}", base64(format!("{user}:{password}").as_bytes()))
    };
    write!(
        foreign,
        "CONNECT public-worker.test:{port} HTTP/1.1\r\nProxy-Authorization: {bob_authorization}\r\n\r\n"
    )
    .expect("write");
    let mut reply = String::new();
    foreign
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let _ = foreign.read_to_string(&mut reply);
    assert!(reply.starts_with("HTTP/1.1 407"), "{reply}");

    // bob has no such site: the same origin is an ordinary public page for him.
    let bob = navigate_via(&sup, "bob", &[registered], Some(&bob_proxy), true);
    assert_eq!(bob[0]["status"], "OK", "{bob:?}");
    assert_eq!(served.load(Ordering::SeqCst), 2);
    assert!(
        bob_proxy.accepted_connections() >= 1,
        "bob's traffic went through bob's proxy"
    );

    // A worker that dies leaves nothing behind in the proxy, and a closed proxy accepts nothing.
    let killed = navigate_via(&sup, "alice", &[public], Some(&alice_proxy), false);
    assert_eq!(killed[0]["status"], "OK", "{killed:?}");
    assert!(quiet(&alice_proxy), "a killed worker leaves no socket");
    let address = alice_proxy.address();
    alice_proxy.close();
    assert!(
        TcpStream::connect(address).is_err(),
        "a closed proxy accepts nothing"
    );
    bob_proxy.close();
    stop.store(true, Ordering::SeqCst);
}

fn base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(TABLE[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}
