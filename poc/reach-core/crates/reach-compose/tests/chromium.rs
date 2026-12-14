//! The Core's real decision path with the real Browser Worker and Chromium: destinations are
//! decided by the `reach-netproxy` policy, registered sites come from the asking member's own
//! registry. Ignored by default: it needs Node, Playwright's Chromium, a tmpfs `/dev/shm` and
//! loopback. Run with `cargo test -p reach-compose --test chromium -- --ignored --nocapture`.

use reach_compose::{CoreDecisions, SiteDirectory, SiteLookup};
use reach_netproxy::{DpPolicy, PolicyConfig, Resolver, Unavailable};
use reach_scheduler::{Limits, Scheduler, Usage};
use reach_supervisor::{
    process_environment, CloseMode, Launch, RequestOptions, Supervisor, SupervisorConfig,
    WorkerKind, WorkerLimits, ENVIRONMENT_ALLOW_LIST,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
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

struct Names;

impl Resolver for Names {
    fn resolve(&self, hostname: &str) -> Result<Vec<String>, Unavailable> {
        match hostname {
            "public-worker.test" | "registered-worker.test" => Ok(vec!["127.0.0.1".into()]),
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
            policy: Some(Arc::new(CoreDecisions::new(
                policy,
                Names,
                Arc::new(Directory(registered)),
            ))),
            ..SupervisorConfig::default()
        },
    )
}

fn navigate(sup: &Supervisor<UsageFn>, member: &str, urls: &[String]) -> Vec<String> {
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
    let open = handle.request(
        "open",
        json!({ "headless": true, "locale": "en-US", "timezoneId": "UTC" }),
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
            reply.result.unwrap_or(Value::Null)["body"]["status"]
                .as_str()
                .unwrap_or("none")
                .to_owned()
        })
        .collect();
    assert!(handle.close(CloseMode::Graceful));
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
        &[public.clone(), denied.clone(), registered.clone()],
    );
    assert_eq!(alice[0], "OK", "{alice:?}");
    assert_ne!(
        alice[1], "OK",
        "a refused destination is not dialled: {alice:?}"
    );
    assert_eq!(alice[2], "AUTH_REQUIRED", "{alice:?}");
    let after_alice = served.load(Ordering::SeqCst);
    assert_eq!(after_alice, 1, "only the public page was ever fetched");

    // bob has no such site: the same origin is an ordinary public page for him.
    let bob = navigate(&sup, "bob", &[registered]);
    assert_eq!(bob[0], "OK", "{bob:?}");
    assert_eq!(served.load(Ordering::SeqCst), 2);
    stop.store(true, Ordering::SeqCst);
}
