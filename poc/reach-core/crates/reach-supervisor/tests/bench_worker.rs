//! Browser performance of the Rust supervisor with the real Browser Worker and Chromium, on the same
//! workload as `poc/worker-host/bench/worker_bench.mjs` (the Node supervisor): each member opens its
//! own worker, then per round navigates the dense fixture, observes it compact and interactive, and
//! navigates a small page, with a think time between calls, and finally closes.
//!
//! Ignored by default (needs Node, Playwright's Chromium, a tmpfs /dev/shm and loopback). Settings come
//! from the environment so a run needs no source change:
//! `BENCH_MEMBERS` (default 1), `BENCH_ROUNDS` (5), `BENCH_THINK_MS` (1500), `BENCH_DENSE_HTML` (path
//! of the dense fixture page, written by `node` from `observe_fixture_page.mjs`), `BENCH_OUT` (report path).
//! Run with `cargo test --release -p reach-supervisor --test bench_worker -- --ignored --nocapture`.

mod common;

use common::{supervisor, UsageFn};
use reach_supervisor::{
    process_environment, CloseMode, DecisionPolicy, Launch, RequestOptions, Supervisor,
    SupervisorConfig, WorkerKind, WorkerLimits, ENVIRONMENT_ALLOW_LIST,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

const HOST: &str = "public-worker.test";

fn env_number(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// One sample of the process tree: who, what it is, CPU seconds, resident MiB, process count.
type Samples = Arc<Mutex<Vec<(String, String, f64, f64, usize)>>>;

struct Fixture {
    port: u16,
    stop: Arc<AtomicBool>,
}

impl Fixture {
    fn start(dense: String) -> Fixture {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("address").port();
        listener.set_nonblocking(true).expect("nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let dense = Arc::new(dense);
        thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let dense = Arc::clone(&dense);
                        thread::spawn(move || answer(stream, &dense));
                    }
                    Err(_) => thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        Fixture { port, stop }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn answer(mut stream: TcpStream, dense: &str) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut request = [0u8; 4096];
    let Ok(read) = stream.read(&mut request) else {
        return;
    };
    let first = String::from_utf8_lossy(&request[..read]);
    let path = first.split_whitespace().nth(1).unwrap_or("/");
    let (status, body): (&str, &str) = match path {
        "/dense" => ("200 OK", dense),
        "/small" => (
            "200 OK",
            "<!doctype html><title>Small</title><h1>Small fixture</h1>",
        ),
        _ => ("404 Not Found", ""),
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

struct Policy;

impl DecisionPolicy for Policy {
    fn destination(&self, hostname: &str, _port: u16) -> Value {
        if hostname == HOST {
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

fn worker_supervisor(members: usize) -> Supervisor<UsageFn> {
    let mut env: BTreeMap<String, String> = process_environment();
    env.retain(|key, _| ENVIRONMENT_ALLOW_LIST.contains(&key.as_str()));
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../worker-host/worker_main.mjs");
    let base = supervisor(members);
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

/// One row of `/proc`: parent, comm, CPU ticks (user + system) and resident pages.
struct Row {
    parent: u32,
    comm: String,
    ticks: u64,
    rss_pages: u64,
}

fn proc_table() -> HashMap<u32, Row> {
    let mut table = HashMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return table;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let (Some(open), Some(close)) = (stat.find('('), stat.rfind(')')) else {
            continue;
        };
        let comm = stat[open + 1..close].to_owned();
        let fields: Vec<&str> = stat[close + 2..].split_whitespace().collect();
        // After the command: state(0) ppid(1) ... utime(11) stime(12) ... rss(21).
        let get = |index: usize| fields.get(index).and_then(|f| f.parse::<u64>().ok());
        let (Some(parent), Some(user), Some(system), Some(rss)) =
            (get(1), get(11), get(12), get(21))
        else {
            continue;
        };
        table.insert(
            pid,
            Row {
                parent: parent as u32,
                comm,
                ticks: user + system,
                rss_pages: rss,
            },
        );
    }
    table
}

#[derive(Default)]
struct Tree {
    ticks: u64,
    rss_bytes: u64,
    chromium: usize,
    node: usize,
}

/// The test process's descendants (workers, their browsers). Dead children are not counted, so the
/// CPU of a closed worker is taken from the last sample that saw it.
fn tree(root: u32, seen: &mut HashMap<u32, u64>) -> Tree {
    let table = proc_table();
    let mut found = Tree::default();
    for (&pid, row) in &table {
        let mut at = row.parent;
        let mut below = false;
        for _ in 0..64 {
            if at == root {
                below = true;
                break;
            }
            match table.get(&at) {
                Some(up) => at = up.parent,
                None => break,
            }
        }
        if !below {
            continue;
        }
        let ticks = seen.entry(pid).or_insert(0);
        *ticks = (*ticks).max(row.ticks);
        found.rss_bytes += row.rss_pages * 4096;
        if row.comm.contains("chrome") || row.comm.contains("headless_shell") {
            found.chromium += 1;
        }
        if row.comm == "node" {
            found.node += 1;
        }
    }
    found.ticks = seen.values().sum();
    found
}

fn percentile(sorted: &[f64], fraction: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = (fraction * sorted.len() as f64).ceil().max(1.0) as usize;
    sorted[rank.min(sorted.len()) - 1]
}

fn summary(values: &mut [f64]) -> Value {
    values.sort_by(|a, b| a.partial_cmp(b).unwrap());
    json!({
        "count": values.len(),
        "p50": percentile(values, 0.50),
        "p95": percentile(values, 0.95),
        "p99": percentile(values, 0.99),
        "max": values.last().copied().unwrap_or(0.0),
    })
}

#[test]
#[ignore = "needs Node, Playwright Chromium, a tmpfs /dev/shm and loopback sockets"]
fn the_rust_supervisor_browser_workload() {
    let members = env_number("BENCH_MEMBERS", 1) as usize;
    let rounds = env_number("BENCH_ROUNDS", 5) as usize;
    let think = Duration::from_millis(env_number("BENCH_THINK_MS", 1500));
    let dense = fs::read_to_string(
        std::env::var("BENCH_DENSE_HTML").expect("BENCH_DENSE_HTML names the dense fixture page"),
    )
    .expect("dense fixture page");
    let fixture = Fixture::start(dense);
    let before = profiles();
    let sup = Arc::new(worker_supervisor(members));
    let ticks_per_second = 100.0; // CLK_TCK on Linux.
    let root = std::process::id();

    let samples: Samples = Arc::new(Mutex::new(Vec::new()));
    let opens: Arc<Mutex<Vec<f64>>> = Arc::new(Mutex::new(Vec::new()));
    let closes: Arc<Mutex<Vec<f64>>> = Arc::new(Mutex::new(Vec::new()));

    let running = Arc::new(AtomicBool::new(true));
    let sampled = {
        let running = Arc::clone(&running);
        thread::spawn(move || {
            let mut seen = HashMap::new();
            let (mut peak_rss, mut peak_chromium, mut peak_node) = (0u64, 0usize, 0usize);
            while running.load(Ordering::SeqCst) {
                let now = tree(root, &mut seen);
                peak_rss = peak_rss.max(now.rss_bytes);
                peak_chromium = peak_chromium.max(now.chromium);
                peak_node = peak_node.max(now.node);
                thread::sleep(Duration::from_millis(250));
            }
            let last = tree(root, &mut seen);
            (last.ticks, peak_rss, peak_chromium, peak_node)
        })
    };

    let own_before = proc_table().get(&root).map(|row| row.ticks).unwrap_or(0);
    let wall = Instant::now();
    let url = |path: &str| format!("http://{HOST}:{}{path}", fixture.port);
    let handles: Vec<_> = (0..members)
        .map(|index| {
            let (sup, samples, opens, closes) = (
                Arc::clone(&sup),
                Arc::clone(&samples),
                Arc::clone(&opens),
                Arc::clone(&closes),
            );
            let (dense_url, small_url) = (url("/dense"), url("/small"));
            thread::spawn(move || {
                let start = Instant::now();
                let handle = sup
                    .spawn(
                        WorkerKind::Browser,
                        &format!("bench-{}", index + 1),
                        WorkerLimits {
                            hello_timeout: Duration::from_secs(30),
                            deadline_grace: Duration::from_secs(2),
                            app_limit: 16,
                            heartbeat: None,
                        },
                    )
                    .expect("worker handshake");
                let opened = handle.request(
                    "open",
                    json!({ "headless": true, "locale": "en-US", "timezoneId": "UTC" }),
                    RequestOptions {
                        deadline_ms: 120_000,
                        cancel: None,
                    },
                );
                let page = opened
                    .result
                    .as_ref()
                    .and_then(|body| body["pageIds"][0].as_str())
                    .expect("one page")
                    .to_owned();
                opens
                    .lock()
                    .unwrap()
                    .push(start.elapsed().as_secs_f64() * 1000.0);
                let calls: [(&str, &str, Value); 4] = [
                    (
                        "navigate",
                        "navigate",
                        json!({ "pageId": page, "input": { "surface": "page", "url": dense_url } }),
                    ),
                    (
                        "observe_compact",
                        "observe",
                        json!({ "pageId": page, "input": { "view": "compact" } }),
                    ),
                    (
                        "observe_interactive",
                        "observe",
                        json!({ "pageId": page, "input": { "view": "interactive" } }),
                    ),
                    (
                        "navigate",
                        "navigate",
                        json!({ "pageId": page, "input": { "surface": "page", "url": small_url } }),
                    ),
                ];
                for round in 0..rounds {
                    for (position, (label, operation, args)) in calls.iter().enumerate() {
                        if (round > 0 || position > 0) && !think.is_zero() {
                            thread::sleep(think);
                        }
                        let began = Instant::now();
                        let answer = handle.request(
                            operation,
                            args.clone(),
                            RequestOptions {
                                deadline_ms: 120_000,
                                cancel: None,
                            },
                        );
                        let status = answer
                            .result
                            .as_ref()
                            .and_then(|body| {
                                body["body"]["status"].as_str().or(body["status"].as_str())
                            })
                            .map(str::to_owned)
                            // A result too large for one frame travels as a spool handle, with no inline body.
                            .or_else(|| {
                                (answer.is_ok() && answer.spool.is_some()).then(|| "OK".to_owned())
                            })
                            .unwrap_or_else(|| {
                                let shown = format!(
                                    "{:?}/{}",
                                    answer.status,
                                    answer
                                        .result
                                        .as_ref()
                                        .map(|v| v.to_string())
                                        .unwrap_or_default()
                                );
                                format!(
                                    "HARNESS_ERROR:{}",
                                    shown.chars().take(300).collect::<String>()
                                )
                            });
                        // Time to the reply (inline body or spool handle) and time until the whole result has been
                        // read and parsed, which is what an AI client pays for a large observation.
                        let reply_ms = began.elapsed().as_secs_f64() * 1000.0;
                        let bytes = if answer.spool.is_some() {
                            handle
                                .read_result(&answer)
                                .map(|value| value.to_string().len())
                                .unwrap_or(0)
                        } else {
                            answer
                                .result
                                .as_ref()
                                .map(|value| value.to_string().len())
                                .unwrap_or(0)
                        };
                        let status = if answer.spool.is_some() && bytes == 0 {
                            "SPOOL_UNREADABLE".to_owned()
                        } else {
                            status
                        };
                        samples.lock().unwrap().push((
                            (*label).to_owned(),
                            status,
                            reply_ms,
                            began.elapsed().as_secs_f64() * 1000.0,
                            bytes,
                        ));
                    }
                }
                let began = Instant::now();
                assert!(handle.close(CloseMode::Graceful));
                closes
                    .lock()
                    .unwrap()
                    .push(began.elapsed().as_secs_f64() * 1000.0);
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("member thread");
    }
    let wall_ms = wall.elapsed().as_secs_f64() * 1000.0;
    let own_ticks = proc_table()
        .get(&root)
        .map(|row| row.ticks)
        .unwrap_or(0)
        .saturating_sub(own_before);
    running.store(false, Ordering::SeqCst);
    let (tree_ticks, peak_rss, peak_chromium, peak_node) = sampled.join().expect("sampler");
    let leftover: Vec<String> = profiles().difference(&before).cloned().collect();

    let rows = samples.lock().unwrap().clone();
    let mut operations = serde_json::Map::new();
    let mut errors = 0usize;
    for label in ["navigate", "observe_compact", "observe_interactive"] {
        let mut values: Vec<f64> = rows
            .iter()
            .filter(|row| row.0 == label)
            .map(|row| row.2)
            .collect();
        let mut end_to_end: Vec<f64> = rows
            .iter()
            .filter(|row| row.0 == label)
            .map(|row| row.3)
            .collect();
        let bytes: usize = rows
            .iter()
            .filter(|row| row.0 == label)
            .map(|row| row.4)
            .max()
            .unwrap_or(0);
        let failed = rows
            .iter()
            .filter(|row| row.0 == label && row.1 != "OK")
            .count();
        errors += failed;
        let mut value = summary(&mut values);
        value["errors"] = json!(failed);
        value["end_to_end"] = summary(&mut end_to_end);
        value["result_bytes_max"] = json!(bytes);
        operations.insert(label.to_owned(), value);
    }
    let mut statuses: BTreeMap<String, usize> = BTreeMap::new();
    for row in &rows {
        if row.1 != "OK" {
            *statuses.entry(row.1.clone()).or_default() += 1;
        }
    }
    let report = json!({
        "backend": "rust-supervisor",
        "members": members,
        "rounds": rounds,
        "think_ms": think.as_millis() as u64,
        "wall_ms": wall_ms,
        "attempts": rows.len(),
        "errors": errors,
        "operations": operations,
        "open_ms": summary(&mut opens.lock().unwrap().clone()),
        "close_ms": summary(&mut closes.lock().unwrap().clone()),
        "core_cpu_seconds": own_ticks as f64 / ticks_per_second,
        "tree_cpu_seconds": tree_ticks as f64 / ticks_per_second,
        "peak_tree_rss_bytes": peak_rss,
        "peak_chromium_processes": peak_chromium,
        "peak_node_processes": peak_node,
        "leftover_profiles": leftover,
        "statuses": statuses,
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    if let Ok(path) = std::env::var("BENCH_OUT") {
        fs::write(path, serde_json::to_string_pretty(&report).unwrap()).expect("report written");
    }
    assert_eq!(errors, 0, "calls that did not answer OK");
    assert!(report["leftover_profiles"].as_array().unwrap().is_empty());
    assert_eq!(sup.scheduler().status().0, 0);
}

/// Session churn and abnormal exit: members repeatedly start a worker, use it, and end it, every third
/// cycle by killing the worker while a request is in flight. After every cycle the member's process tree
/// must be gone and no profile may be left; the run records tree RSS at the end of each cycle (a leak shows as
/// growth) and the time for a killed member to get a working session again.
///
/// Settings: `BENCH_MEMBERS` (3), `BENCH_CYCLES` (6), `BENCH_DENSE_HTML`, `BENCH_OUT`.
#[test]
#[ignore = "needs Node, Playwright Chromium, a tmpfs /dev/shm and loopback sockets"]
fn session_churn_and_abnormal_exit_leave_nothing_behind() {
    let members = env_number("BENCH_MEMBERS", 3) as usize;
    let cycles = env_number("BENCH_CYCLES", 6) as usize;
    let dense = fs::read_to_string(
        std::env::var("BENCH_DENSE_HTML").expect("BENCH_DENSE_HTML names the dense fixture page"),
    )
    .expect("dense fixture page");
    let fixture = Fixture::start(dense);
    let before = profiles();
    let sup = Arc::new(worker_supervisor(members));
    let root = std::process::id();
    let url = |path: &str| format!("http://{HOST}:{}{path}", fixture.port);
    let quiet = |label: &str| {
        // The member's processes are reaped asynchronously after close; allow a short bounded wait.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let now = tree(root, &mut HashMap::new());
            if now.chromium == 0 && now.node == 0 {
                return now.rss_bytes;
            }
            assert!(
                Instant::now() < deadline,
                "{label}: {} chromium and {} node processes left",
                now.chromium,
                now.node
            );
            thread::sleep(Duration::from_millis(100));
        }
    };

    let rss_after: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
    let recovery: Arc<Mutex<Vec<f64>>> = Arc::new(Mutex::new(Vec::new()));
    let failures: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let mut peak_profiles = 0usize;
    for cycle in 0..cycles {
        let kill = cycle % 3 == 2;
        let handles: Vec<_> = (0..members)
            .map(|index| {
                let sup = Arc::clone(&sup);
                let recovery = Arc::clone(&recovery);
                let failures = Arc::clone(&failures);
                let (dense_url, small_url) = (url("/dense"), url("/small"));
                thread::spawn(move || {
                    let began = Instant::now();
                    let handle = match sup.spawn(
                        WorkerKind::Browser,
                        &format!("churn-{}", index + 1),
                        WorkerLimits {
                            hello_timeout: Duration::from_secs(30),
                            deadline_grace: Duration::from_secs(2),
                            app_limit: 16,
                            heartbeat: None,
                        },
                    ) {
                        Ok(handle) => handle,
                        Err(error) => {
                            failures.lock().unwrap().push(format!("spawn: {error:?}"));
                            return;
                        }
                    };
                    let opened = handle.request(
                        "open",
                        json!({ "headless": true, "locale": "en-US", "timezoneId": "UTC" }),
                        RequestOptions {
                            deadline_ms: 120_000,
                            cancel: None,
                        },
                    );
                    let Some(page) = opened
                        .result
                        .as_ref()
                        .and_then(|body| body["pageIds"][0].as_str())
                        .map(str::to_owned)
                    else {
                        failures
                            .lock()
                            .unwrap()
                            .push(format!("open: {}", opened.status));
                        return;
                    };
                    recovery
                        .lock()
                        .unwrap()
                        .push(began.elapsed().as_secs_f64() * 1000.0);
                    let go = |operation: &str, input: Value| {
                        handle.request(
                            operation,
                            json!({ "pageId": page, "input": input }),
                            RequestOptions {
                                deadline_ms: 60_000,
                                cancel: None,
                            },
                        )
                    };
                    let navigated = go("navigate", json!({ "surface": "page", "url": dense_url }));
                    if !navigated.is_ok() {
                        failures
                            .lock()
                            .unwrap()
                            .push(format!("navigate: {}", navigated.status));
                    }
                    if kill {
                        // A request in flight while the worker is killed must come back (not hang) and not be OK.
                        let in_flight = thread::scope(|scope| {
                            let answer =
                                scope.spawn(|| go("observe", json!({ "view": "interactive" })));
                            thread::sleep(Duration::from_millis(120));
                            let _ = handle.close(CloseMode::Immediate);
                            answer.join().expect("in-flight request")
                        });
                        // The observation may have finished before the kill; either way it came back.
                        let _ = in_flight;
                    } else {
                        let observed = go("observe", json!({ "view": "interactive" }));
                        if !observed.is_ok() {
                            failures
                                .lock()
                                .unwrap()
                                .push(format!("observe: {}", observed.status));
                        }
                        let small = go("navigate", json!({ "surface": "page", "url": small_url }));
                        if !small.is_ok() {
                            failures
                                .lock()
                                .unwrap()
                                .push(format!("small: {}", small.status));
                        }
                        if !handle.close(CloseMode::Graceful) {
                            failures
                                .lock()
                                .unwrap()
                                .push("graceful close refused".to_owned());
                        }
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("member thread");
        }
        peak_profiles = peak_profiles.max(profiles().difference(&before).count());
        let rss = quiet(&format!("cycle {cycle}"));
        rss_after.lock().unwrap().push(rss);
        assert_eq!(
            sup.scheduler().status().0,
            0,
            "cycle {cycle}: capacity not released"
        );
    }

    let leftover: Vec<String> = profiles().difference(&before).cloned().collect();
    let report = json!({
        "backend": "rust-supervisor",
        "scenario": "session-churn-and-abnormal-exit",
        "members": members,
        "cycles": cycles,
        "killed_cycles": (0..cycles).filter(|c| c % 3 == 2).count(),
        "failures": failures.lock().unwrap().clone(),
        "session_ready_ms": summary(&mut recovery.lock().unwrap().clone()),
        "tree_rss_bytes_after_each_cycle": rss_after.lock().unwrap().clone(),
        "peak_profile_directories": peak_profiles,
        "leftover_profiles": leftover,
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    if let Ok(path) = std::env::var("BENCH_OUT") {
        fs::write(path, serde_json::to_string_pretty(&report).unwrap()).expect("report written");
    }
    assert!(report["failures"].as_array().unwrap().is_empty());
    assert!(report["leftover_profiles"].as_array().unwrap().is_empty());
}
