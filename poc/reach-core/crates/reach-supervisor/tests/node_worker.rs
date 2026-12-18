//! Conformance of the Rust supervisor against the real Node worker host stack
//! (`poc/worker-host/fake_worker.mjs`: Node channel, framing, parked decisions) over real
//! child-process pipes. Skipped when `node` is not installed.

mod common;

use common::{eventually, supervisor, usage, UsageFn};
use reach_supervisor::{
    process_environment, CloseMode, DecisionPolicy, Dispatched, Launch, ProcessControl,
    RequestOptions, Supervisor, SupervisorConfig, WorkerKind, WorkerLimits, ENVIRONMENT_ALLOW_LIST,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Duration,
};

fn node() -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join("node"))
            .find(|candidate| candidate.is_file())
    })
}

fn worker_script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../worker-host/fake_worker.mjs")
}

fn launch(args: &[&str]) -> Option<Launch> {
    let node = node()?;
    let mut env: BTreeMap<String, String> = process_environment();
    // Defaults are enough; nothing outside the allow-list can be in the map.
    env.retain(|key, _| ENVIRONMENT_ALLOW_LIST.contains(&key.as_str()));
    let mut argv = vec![worker_script().into_os_string()];
    argv.extend(args.iter().map(Into::into));
    Some(Launch {
        program: node,
        args: argv,
        env,
        cwd: None,
    })
}

struct Policy;

impl DecisionPolicy for Policy {
    fn destination(&self, hostname: &str, _port: u16) -> Value {
        if hostname == "fixture.test" {
            json!(["203.0.113.9"])
        } else {
            Value::Null
        }
    }

    fn registered_origin(&self, _origin: &str) -> Value {
        Value::Null
    }
}

fn node_supervisor(args: &[&str], policy: bool) -> Option<Supervisor<UsageFn>> {
    let launch = launch(args)?;
    let base = supervisor(1);
    Some(Supervisor::new(
        Arc::clone(base.scheduler()),
        SupervisorConfig {
            browser: Some(launch),
            policy: if policy { Some(Arc::new(Policy)) } else { None },
            ..SupervisorConfig::default()
        },
    ))
}

fn limits() -> WorkerLimits {
    WorkerLimits {
        hello_timeout: Duration::from_secs(5),
        deadline_grace: Duration::from_millis(300),
        app_limit: 16,
        heartbeat: None,
    }
}

fn opts(ms: u64) -> RequestOptions {
    RequestOptions {
        deadline_ms: ms,
        cancel: None,
    }
}

macro_rules! need_node {
    ($sup:expr) => {
        match $sup {
            Some(sup) => sup,
            None => {
                eprintln!("node is not installed: skipped");
                return;
            }
        }
    };
}

#[test]
fn handshake_open_navigate_and_close_against_the_node_worker() {
    let sup = need_node!(node_supervisor(&[], false));
    let handle = sup
        .spawn(WorkerKind::Browser, "m1", limits())
        .expect("spawn");
    assert!(handle.process_id().is_some());
    let open = handle.request("open", json!({}), opts(5000));
    assert!(open.is_ok(), "{open:?}");
    assert_eq!(
        open.result.as_ref().unwrap()["pageIds"],
        json!(["fixture-page"])
    );
    let navigate = handle.request(
        "navigate",
        json!({ "pageId": "fixture-page", "input": { "url": "https://example.test/" } }),
        opts(5000),
    );
    assert_eq!(navigate.result.unwrap()["body"]["data"]["value"], "fixture");
    let pid = handle.process_id().unwrap();
    assert!(handle.close(CloseMode::Graceful));
    assert_eq!(handle.ended(), Some(true));
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "worker process must be reaped"
    );
    assert_eq!(sup.scheduler().status().0, 0);
}

#[test]
fn the_worker_environment_is_the_allow_list_and_nothing_else() {
    let sup = need_node!(node_supervisor(&[], false));
    std::env::set_var("ISOC_TEST_SECRET_TOKEN", "must-not-leak");
    let handle = sup
        .spawn(WorkerKind::Browser, "m1", limits())
        .expect("spawn");
    let reply = handle.request("environment", json!({}), opts(5000));
    let keys: Vec<String> = serde_json::from_value(reply.result.unwrap()["keys"].clone()).unwrap();
    assert!(!keys.iter().any(|k| k.contains("SECRET")), "{keys:?}");
    assert!(
        keys.iter()
            .all(|k| ENVIRONMENT_ALLOW_LIST.contains(&k.as_str())),
        "{keys:?}"
    );
    assert!(keys.contains(&"PLAYWRIGHT_BROWSERS_PATH".to_owned()));
    handle.close(CloseMode::Immediate);
}

#[test]
fn a_parked_destination_decision_round_trips_through_the_node_worker() {
    let sup = need_node!(node_supervisor(&[], true));
    let handle = sup
        .spawn(WorkerKind::Browser, "m1", limits())
        .expect("spawn");
    let reply = handle.request("decide", json!({}), opts(6000));
    assert!(reply.is_ok(), "{reply:?}");
    assert_eq!(reply.result.unwrap()["value"], json!(["203.0.113.9"]));
    handle.close(CloseMode::Graceful);
}

/// Answers per member, so a decision can only ever reflect the member whose worker asked.
struct PerMember;

impl DecisionPolicy for PerMember {
    fn destination(&self, _hostname: &str, _port: u16) -> Value {
        Value::Null
    }

    fn registered_origin(&self, _origin: &str) -> Value {
        Value::Null
    }

    fn destination_for(&self, member: &str, _hostname: &str, _port: u16) -> Value {
        match member {
            "m1" => json!(["203.0.113.1"]),
            "m2" => json!(["203.0.113.2"]),
            _ => Value::Null,
        }
    }
}

#[test]
fn a_decision_is_answered_for_the_member_whose_worker_asked() {
    let launch = need_node!(launch(&[]));
    let base = supervisor(1);
    let sup = Supervisor::new(
        Arc::clone(base.scheduler()),
        SupervisorConfig {
            browser: Some(launch),
            policy: Some(Arc::new(PerMember)),
            ..SupervisorConfig::default()
        },
    );
    for (member, expected) in [("m1", "203.0.113.1"), ("m2", "203.0.113.2")] {
        let handle = sup
            .spawn(WorkerKind::Browser, member, limits())
            .expect("spawn");
        let reply = handle.request("decide", json!({}), opts(6000));
        assert!(reply.is_ok(), "{reply:?}");
        assert_eq!(
            reply.result.unwrap()["value"],
            json!([expected]),
            "{member}"
        );
        handle.close(CloseMode::Graceful);
    }
    let unknown = sup
        .spawn(WorkerKind::Browser, "m3", limits())
        .expect("spawn");
    let reply = unknown.request("decide", json!({}), opts(8000));
    assert_eq!(reply.result.unwrap()["value"], Value::Null);
    unknown.close(CloseMode::Graceful);
}

#[test]
fn without_a_policy_the_node_worker_parks_until_it_denies() {
    let sup = need_node!(node_supervisor(&[], false));
    let handle = sup
        .spawn(WorkerKind::Browser, "m1", limits())
        .expect("spawn");
    let reply = handle.request("decide", json!({}), opts(8000));
    assert!(reply.is_ok(), "{reply:?}");
    assert_eq!(reply.result.unwrap()["value"], Value::Null);
    handle.close(CloseMode::Graceful);
}

#[test]
fn killing_the_node_worker_mid_request_is_worker_lost_with_unknown_evidence() {
    let sup = need_node!(node_supervisor(&[], false));
    let handle = Arc::new(
        sup.spawn(WorkerKind::Browser, "m1", limits())
            .expect("spawn"),
    );
    let pid = handle.process_id().unwrap();
    let waiting = {
        let handle = Arc::clone(&handle);
        thread::spawn(move || {
            handle.request(
                "navigate",
                json!({ "pageId": "fixture-page", "input": { "url": "https://example.test/hang" } }),
                opts(20_000),
            )
        })
    };
    assert!(eventually(2000, || handle.status().pending == 1));
    // The worker dies underneath the request.
    // SAFETY: plain signal delivery to the worker this test started.
    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGKILL);
    }
    let reply = waiting.join().unwrap();
    assert_eq!(reply.status, "WORKER_LOST");
    assert_eq!(reply.dispatched, Some(Dispatched::Unknown));
    assert!(
        reply.result.is_none(),
        "a partial payload must never be returned"
    );
    assert!(eventually(5000, || handle.ended() == Some(true)));
    assert_eq!(sup.scheduler().status().0, 0);
    // A peer started afterwards is unaffected and gets a newer generation.
    let peer = sup
        .spawn(WorkerKind::Browser, "m1", limits())
        .expect("peer spawn");
    assert!(peer.generation() > handle.generation());
    assert!(peer.request("open", json!({}), opts(5000)).is_ok());
    peer.close(CloseMode::Graceful);
}

#[test]
fn the_node_worker_refusing_the_handshake_is_not_started() {
    let sup = need_node!(node_supervisor(&["refuse"], false));
    let err = sup
        .spawn(WorkerKind::Browser, "m1", limits())
        .err()
        .expect("must fail");
    assert!(
        matches!(err, reach_supervisor::SpawnError::Hello),
        "{err:?}"
    );
    assert!(eventually(3000, || sup.scheduler().status().0 == 0));
    for mode in ["version", "clock"] {
        let sup = need_node!(node_supervisor(&[mode], false));
        let err = sup
            .spawn(WorkerKind::Browser, "m1", limits())
            .err()
            .expect("must fail");
        assert!(
            matches!(err, reach_supervisor::SpawnError::Hello),
            "{mode}: {err:?}"
        );
    }
}

#[test]
fn the_whole_process_group_dies_with_the_worker() {
    // A worker that leaves a background child behind: the group kill takes both.
    let dir = std::env::temp_dir().join(format!("reach-sup-group-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pidfile = dir.join("child.pid");
    let script = format!("sleep 60 & echo $! > {}; exec sleep 60", pidfile.display());
    let launch = Launch {
        program: PathBuf::from("/bin/sh"),
        args: vec!["-c".into(), script.into()],
        env: BTreeMap::new(),
        cwd: None,
    };
    let (process, _out, _in) = reach_supervisor::ChildProcess::spawn(&launch).expect("spawn");
    assert!(eventually(3000, || pidfile.exists()
        && std::fs::read_to_string(&pidfile)
            .is_ok_and(|t| !t.trim().is_empty())));
    let child: u32 = std::fs::read_to_string(&pidfile)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(Path::new(&format!("/proc/{child}")).exists());
    let waiter = {
        let process = Arc::clone(&process);
        thread::spawn(move || process.wait())
    };
    process.kill();
    waiter.join().unwrap();
    assert!(eventually(3000, || !Path::new(&format!(
        "/proc/{child}/stat"
    ))
    .exists()
        || std::fs::read_to_string(format!("/proc/{child}/stat"))
            .is_ok_and(|s| s.contains(") Z "))));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = usage;
}
