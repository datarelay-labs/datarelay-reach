//! The Rust supervisor drives the real Browser Worker (`poc/worker-host/worker_main.mjs`) with a
//! real Chromium: handshake, open, navigate, observe, a Core decision that refuses a destination,
//! graceful close and reaping of the worker and its browser profile.
//!
//! Ignored by default: it needs Node, Playwright's Chromium, a tmpfs `/dev/shm` and loopback.
//! Run with `cargo test -p reach-supervisor --test chromium_worker -- --ignored --nocapture`.

mod common;

use common::{supervisor, UsageFn};
use reach_supervisor::{
    process_environment, CloseMode, DecisionPolicy, Launch, RequestOptions, Supervisor,
    SupervisorConfig, WorkerKind, WorkerLimits, ENVIRONMENT_ALLOW_LIST,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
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

const PAGE: &str = "<!doctype html><title>Fixture</title><h1>Fixture page</h1>\
<button id=press onclick=\"document.getElementById('out').textContent='clicked'\">Press me</button>\
<p id=out>idle</p>";

struct Fixture {
    port: u16,
    stop: Arc<AtomicBool>,
    served: Arc<AtomicUsize>,
}

impl Fixture {
    fn start() -> Fixture {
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
        Fixture { port, stop, served }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn answer(mut stream: TcpStream, count: &AtomicUsize) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut request = [0u8; 4096];
    let Ok(read) = stream.read(&mut request) else {
        return;
    };
    let first = String::from_utf8_lossy(&request[..read]);
    let path = first.split_whitespace().nth(1).unwrap_or("/");
    let (status, body) = if path == "/" {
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

/// The Core's answer to a parked destination decision: only the public fixture host resolves,
/// to the loopback address the fixture listens on. Everything else is refused.
struct Policy;

impl DecisionPolicy for Policy {
    fn destination(&self, hostname: &str, _port: u16) -> Value {
        if hostname == "public-worker.test" {
            json!(["127.0.0.1"])
        } else {
            Value::Null
        }
    }

    fn registered_origin(&self, _origin: &str) -> Value {
        Value::Null
    }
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

fn profiles() -> BTreeSet<String> {
    fs::read_dir("/dev/shm")
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|entry| entry.file_name().into_string().ok())
                .filter(|name| name.starts_with("isoc-playwright-"))
                .collect()
        })
        .unwrap_or_default()
}

fn opts(ms: u64) -> RequestOptions {
    RequestOptions {
        deadline_ms: ms,
        cancel: None,
    }
}

fn worker_supervisor() -> Supervisor<UsageFn> {
    let mut env: BTreeMap<String, String> = process_environment();
    env.retain(|key, _| ENVIRONMENT_ALLOW_LIST.contains(&key.as_str()));
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../worker-host/worker_main.mjs");
    let base = supervisor(1);
    Supervisor::new(
        Arc::clone(base.scheduler()),
        SupervisorConfig {
            browser: Some(Launch {
                program: node(),
                args: vec![script.into_os_string()],
                env,
                cwd: None,
            }),
            policy: Some(Arc::new(Policy)),
            ..SupervisorConfig::default()
        },
    )
}

fn status(body: &Value) -> &str {
    body["body"]["status"].as_str().unwrap_or("")
}

#[test]
#[ignore = "needs Node, Playwright Chromium, a tmpfs /dev/shm and loopback sockets"]
fn the_rust_supervisor_drives_the_real_browser_worker() {
    let fixture = Fixture::start();
    let before = profiles();
    let sup = worker_supervisor();
    let handle = sup
        .spawn(
            WorkerKind::Browser,
            "chromium-member",
            WorkerLimits {
                hello_timeout: Duration::from_secs(10),
                deadline_grace: Duration::from_secs(2),
                app_limit: 16,
                heartbeat: None,
            },
        )
        .expect("the worker completes the capability handshake");
    let pid = handle.process_id().expect("worker pid");

    let open = handle.request(
        "open",
        json!({ "headless": true, "locale": "en-US", "timezoneId": "UTC" }),
        opts(60_000),
    );
    assert!(open.is_ok(), "open: {open:?}");
    let opened = open.result.expect("open result");
    let page = opened["pageIds"][0].as_str().expect("one page").to_owned();
    assert_eq!(opened["status"], "OK");
    assert!(opened["browserSettings"].is_object());

    let url = format!("http://public-worker.test:{}/", fixture.port);
    let navigate = handle.request(
        "navigate",
        json!({ "pageId": page, "input": { "surface": "page", "url": url } }),
        opts(30_000),
    );
    let navigated = navigate.result.clone().expect("navigate result");
    assert_eq!(status(&navigated), "OK", "{navigated}");
    assert!(fixture.served.load(Ordering::SeqCst) >= 1);

    let observe = handle.request(
        "observe",
        json!({ "pageId": page, "input": { "view": "compact" } }),
        opts(30_000),
    );
    let observed = observe.result.expect("observe result");
    assert_eq!(status(&observed), "OK", "{observed}");
    assert!(
        observed.to_string().contains("Press me"),
        "the compact observation lists the button: {observed}"
    );

    // A destination the Core refuses never leaves the worker's browser.
    let denied = handle.request(
        "navigate",
        json!({ "pageId": page, "input": { "surface": "page", "url": format!("http://denied-worker.test:{}/", fixture.port) } }),
        opts(30_000),
    );
    let denied = denied.result.expect("denied navigate result");
    assert_ne!(status(&denied), "OK", "{denied}");
    assert_eq!(
        fixture.served.load(Ordering::SeqCst),
        1,
        "the refused destination was not dialled"
    );

    // A public page is looked at like any other: what is captured there is kept, and read back by its ID alone.
    let captured = handle.request(
        "capture",
        json!({ "pageId": page, "input": { "kind": "viewport", "resolution": "fhd" } }),
        opts(30_000),
    );
    let captured = captured.result.expect("capture result");
    assert_eq!(status(&captured), "OK", "{captured}");
    let read = |id: &Value| {
        let reply = handle.request("read_artifact", json!({ "id": id }), opts(10_000));
        handle.read_result(&reply).expect("artifact result")
    };
    assert_eq!(status(&read(&captured["body"]["data"]["id"])), "OK");
    let unknown = read(&json!("00000000-0000-4000-8000-000000000000"));
    assert_ne!(status(&unknown), "OK", "{unknown}");
    // It takes no file from the member and has no list of its own.
    for operation in ["artifact_list", "file_put"] {
        let refused = handle.request(
            operation,
            json!({ "pageId": page, "input": {} }),
            opts(10_000),
        );
        let refused = refused.result.expect("refusal result");
        assert_eq!(
            refused["status"], "ROUTE_UNAVAILABLE",
            "{operation}: {refused}"
        );
    }

    assert!(handle.close(CloseMode::Graceful));
    assert_eq!(handle.ended(), Some(true));
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "the worker process is reaped"
    );
    let leftover: Vec<String> = profiles().difference(&before).cloned().collect();
    assert!(
        leftover.is_empty(),
        "browser profile left behind: {leftover:?}"
    );
    assert_eq!(sup.scheduler().status().0, 0);
}
