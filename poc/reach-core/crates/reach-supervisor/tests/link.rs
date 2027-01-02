//! Conformance of the Rust supervisor against a protocol-v1 worker double:
//! handshake, request/response, ordering, cancel, deadline, crash, malformed frames,
//! generations, credit, two-phase close, parked decisions and scheduler release.

mod common;

use common::*;
use reach_supervisor::{
    CancelToken, CloseMode, DecisionPolicy, Dispatched, RequestOptions, SpawnError, Supervisor,
    SupervisorConfig,
};
use serde_json::{json, Value};
use std::{
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use worker_protocol::Kind;

fn opts(ms: u64) -> RequestOptions {
    RequestOptions {
        deadline_ms: ms,
        cancel: None,
    }
}

fn ok_handle(l: &Launched) -> &reach_supervisor::WorkerHandle {
    l.handle.as_ref().expect("worker handle")
}

#[test]
fn handshake_then_request_response() {
    let sup = supervisor(2);
    let l = launch(&sup, "m1", Hello::default(), echo_handler(), limits());
    let handle = ok_handle(&l);
    let reply = handle.request("echo", json!({ "value": 7 }), opts(2000));
    assert!(reply.is_ok());
    assert_eq!(reply.result.unwrap()["value"], 7);
    assert_eq!(reply.dispatched, None);
    // The HELLO carried the required fields.
    let hello = l.fake.received.lock().unwrap()[0].clone();
    assert_eq!(hello.kind, Kind::Hello as u8);
    assert_eq!(hello.payload["versions"], json!([1]));
    assert_eq!(hello.payload["workerKind"], "browser");
    assert_eq!(hello.payload["capabilities"], json!(["public-browser"]));
    assert_eq!(hello.payload["clock"], "monotonic-ms");
    assert_eq!(hello.payload["maxPayload"], 4096);
    assert_eq!(hello.payload["credit"]["frames"], "64");
    assert_eq!(handle.generation(), hello.generation);
    // The request carries an absolute monotonic deadline.
    let request = &l.fake.requests()[0];
    assert!(request.deadline > reach_supervisor::now_ms());
    assert_eq!(request.id, 1);
}

#[test]
fn a_refused_or_mismatched_handshake_is_not_a_worker() {
    for hello in [
        Hello {
            accepted: false,
            ..Hello::default()
        },
        Hello {
            version: 2,
            ..Hello::default()
        },
        Hello {
            clock: "wall-ms",
            ..Hello::default()
        },
        Hello {
            kind: "rdp",
            ..Hello::default()
        },
        Hello {
            capability: "something-else",
            ..Hello::default()
        },
        Hello {
            credit_frames: 0,
            max_payload: 64,
            ..Hello::default()
        },
    ] {
        let sup = supervisor(1);
        let l = launch(&sup, "m1", hello, echo_handler(), limits());
        assert!(matches!(l.handle, Err(SpawnError::Hello)));
        // The failed start released its scheduler slot once cleanup was confirmed.
        assert!(eventually(1000, || sup.scheduler().status().0 == 0));
    }
}

#[test]
fn a_silent_worker_hits_the_hello_deadline_and_is_killed() {
    let sup = supervisor(1);
    let started = Instant::now();
    let l = launch(
        &sup,
        "m1",
        Hello {
            respond: false,
            ..Hello::default()
        },
        echo_handler(),
        limits(),
    );
    assert!(matches!(l.handle, Err(SpawnError::Hello)));
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(eventually(1000, || sup.scheduler().status().0 == 0));
}

#[test]
fn per_member_exclusivity_and_capacity_come_from_the_scheduler() {
    let sup = supervisor(1);
    let first = launch(&sup, "m1", Hello::default(), echo_handler(), limits());
    assert!(first.handle.is_ok());
    let second = launch(&sup, "m2", Hello::default(), echo_handler(), limits());
    match second.handle {
        Err(SpawnError::Refused(refusal)) => assert_eq!(refusal.retry_after_seconds, 5),
        other => panic!("expected a scheduler refusal, got {:?}", other.err()),
    }
}

#[test]
fn deadline_in_the_past_never_leaves_core() {
    let sup = supervisor(1);
    let l = launch(&sup, "m1", Hello::default(), echo_handler(), limits());
    let handle = ok_handle(&l);
    let reply = handle.request(
        "echo",
        json!({}),
        RequestOptions {
            deadline_ms: 1,
            cancel: None,
        },
    );
    // 1 ms may elapse before or after the write; either way the answer is exactly one
    // of the two honest ones.
    assert!(reply.is_ok() || reply.status == "DEADLINE_EXCEEDED");
    let bad = handle.request("echo", json!({}), opts(0));
    assert_eq!(bad.status, "INVALID_DEADLINE");
    assert_eq!(bad.dispatched, Some(Dispatched::No));
    let reserved = handle.request("decision", json!({}), opts(100));
    assert_eq!(reserved.status, "RESERVED_OPERATION");
}

#[test]
fn a_sent_request_cancelled_by_the_caller_is_unknown_and_the_worker_gets_cancel() {
    let sup = supervisor(1);
    let l = launch(&sup, "m1", Hello::default(), echo_handler(), limits());
    let token = CancelToken::new();
    let handle = ok_handle(&l);
    let canceller = {
        let token = token.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            token.cancel();
        })
    };
    let reply = handle.request(
        "block",
        json!({}),
        RequestOptions {
            deadline_ms: 10_000,
            cancel: Some(token),
        },
    );
    canceller.join().unwrap();
    assert_eq!(reply.status, "CANCELLED");
    assert_eq!(reply.dispatched, Some(Dispatched::Unknown));
    assert!(eventually(1000, || l
        .fake
        .kinds()
        .contains(&(Kind::Cancel as u8))));
    let cancel = l
        .fake
        .received
        .lock()
        .unwrap()
        .iter()
        .find(|m| m.kind == Kind::Cancel as u8)
        .cloned()
        .unwrap();
    assert_eq!(cancel.id, 1);
    // The worker stays usable.
    assert!(handle.request("echo", json!({}), opts(1000)).is_ok());
    // Already cancelled before the call: never sent.
    let token = CancelToken::new();
    token.cancel();
    let reply = handle.request(
        "echo",
        json!({}),
        RequestOptions {
            deadline_ms: 1000,
            cancel: Some(token),
        },
    );
    assert_eq!(
        (reply.status.as_str(), reply.dispatched),
        ("CANCELLED", Some(Dispatched::No))
    );
}

#[test]
fn a_request_the_worker_never_answers_becomes_worker_lost_and_the_worker_is_killed() {
    let sup = supervisor(1);
    let l = launch(&sup, "m1", Hello::default(), echo_handler(), limits());
    let handle = ok_handle(&l);
    let started = Instant::now();
    let reply = handle.request("block", json!({}), opts(100));
    assert_eq!(reply.status, "WORKER_LOST");
    assert_eq!(reply.dispatched, Some(Dispatched::Unknown));
    // Deadline 100 ms plus 150 ms grace.
    assert!(started.elapsed() >= Duration::from_millis(240));
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(eventually(2000, || handle.ended() == Some(true)));
    assert_eq!(sup.scheduler().status().0, 0);
    let after = handle.request("echo", json!({}), opts(100));
    assert_eq!(
        (after.status.as_str(), after.dispatched),
        ("WORKER_LOST", Some(Dispatched::No))
    );
}

#[test]
fn the_workers_own_deadline_answers_keep_their_dispatch_evidence() {
    let sup = supervisor(1);
    let l = launch(&sup, "m1", Hello::default(), echo_handler(), limits());
    let handle = ok_handle(&l);
    let positive = handle.request("late_deadline", json!({}), opts(1000));
    assert_eq!(positive.status, "DEADLINE_EXCEEDED");
    assert_eq!(positive.dispatched, Some(Dispatched::No));
    let unknown = handle.request("ran_deadline", json!({}), opts(1000));
    assert_eq!(unknown.dispatched, Some(Dispatched::Unknown));
    let busy = handle.request("busy", json!({}), opts(1000));
    assert_eq!(
        (busy.status.as_str(), busy.dispatched),
        ("BUSY", Some(Dispatched::No))
    );
    assert!(busy.result.is_none());
}

#[test]
fn worker_crash_mid_request_resolves_every_pending_request_exactly_once() {
    let sup = supervisor(1);
    let l = launch(&sup, "m1", Hello::default(), echo_handler(), limits());
    let handle = Arc::new(l.handle.expect("handle"));
    let pending: Vec<_> = (0..3)
        .map(|_| {
            let handle = Arc::clone(&handle);
            thread::spawn(move || handle.request("block", json!({}), opts(10_000)))
        })
        .collect();
    assert!(eventually(1000, || l.fake.requests().len() == 3));
    l.fake.out.die();
    for reply in pending {
        let reply = reply.join().unwrap();
        assert_eq!(reply.status, "WORKER_LOST");
        assert_eq!(reply.dispatched, Some(Dispatched::Unknown));
        assert!(reply.result.is_none());
    }
    assert!(eventually(2000, || handle.ended() == Some(true)));
    assert_eq!(sup.scheduler().status().0, 0);
    assert_eq!(handle.status().pending, 0);
}

#[test]
fn malformed_frames_oversize_payloads_and_future_generations_fail_the_worker() {
    for operation in ["bad_magic", "oversize", "future", "both"] {
        let sup = supervisor(1);
        let l = launch(&sup, "m1", Hello::default(), echo_handler(), limits());
        let handle = ok_handle(&l);
        let reply = handle.request(operation, json!({}), opts(2000));
        assert_eq!(reply.status, "WORKER_LOST", "{operation}");
        assert_eq!(reply.dispatched, Some(Dispatched::Unknown), "{operation}");
        assert!(
            eventually(2000, || handle.ended() == Some(true)),
            "{operation}"
        );
        // The worker was told why: an ERROR frame with a protocol code, then GOODBYE.
        assert!(
            eventually(1000, || l.fake.kinds().contains(&(Kind::Error as u8))),
            "{operation}"
        );
        let error = l
            .fake
            .received
            .lock()
            .unwrap()
            .iter()
            .find(|m| m.kind == Kind::Error as u8)
            .cloned()
            .unwrap();
        let code = error.payload["code"].as_u64().unwrap();
        let expected = match operation {
            "bad_magic" => 1,
            "oversize" => 5,
            "future" => 10,
            _ => 7,
        };
        assert_eq!(code, expected, "{operation}");
    }
}

#[test]
fn stale_generation_frames_are_dropped_and_counted_never_delivered() {
    let sup = supervisor(1);
    let l = launch(&sup, "m1", Hello::default(), echo_handler(), limits());
    let handle = ok_handle(&l);
    let reply = handle.request("stale_then_echo", json!({}), opts(2000));
    assert_eq!(reply.result.unwrap()["value"], "current");
    assert_eq!(handle.status().stale_frames, 1);
}

#[test]
fn a_second_answer_is_a_counted_late_response() {
    let sup = supervisor(1);
    let l = launch(&sup, "m1", Hello::default(), echo_handler(), limits());
    let handle = ok_handle(&l);
    assert!(handle.request("twice", json!({}), opts(2000)).is_ok());
    assert!(eventually(1000, || handle.status().late_responses == 1));
}

#[test]
fn events_arrive_in_order_and_diagnostics_never_carry_content() {
    let sup = supervisor(1);
    let l = launch(&sup, "m1", Hello::default(), echo_handler(), limits());
    let handle = ok_handle(&l);
    assert!(handle.request("events", json!({}), opts(2000)).is_ok());
    let mut seen = Vec::new();
    while let Some(event) = handle.next_event(Duration::from_millis(200)) {
        seen.push((event.name, event.data));
        if seen.len() == 4 {
            break;
        }
    }
    let names: Vec<&str> = seen.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["pages", "diagnostic", "pages", "binding_ended"]);
    assert_eq!(seen[1].1, json!({}));
    assert_eq!(seen[2].1["pageIds"], json!(["a", "b"]));
}

#[test]
fn a_download_is_told_whenever_it_ends_and_only_in_its_own_words() {
    let sup = supervisor(1);
    let l = launch(&sup, "m1", Hello::default(), echo_handler(), limits());
    let handle = ok_handle(&l);
    assert!(handle.request("downloads", json!({}), opts(2000)).is_ok());
    let mut told = Vec::new();
    while let Some(event) = handle.next_event(Duration::from_millis(500)) {
        if event.name == "pages" {
            break;
        }
        assert_eq!(event.name, "download");
        told.push(event.data);
    }
    assert_eq!(
        told,
        [
            json!({"sequence": 1, "phase": "started", "id": null, "status": null}),
            json!({"sequence": 1, "phase": "ready", "id": "0a-1b", "status": null}),
            json!({"sequence": 2, "phase": "failed", "id": null, "status": "ARTIFACT_LIMIT"}),
        ]
    );
}

#[test]
fn a_spool_handle_from_an_unverified_profile_is_a_broken_worker() {
    let sup = supervisor(1);
    let l = launch(&sup, "m1", Hello::default(), echo_handler(), limits());
    let handle = ok_handle(&l);
    let reply = handle.request("spool", json!({}), opts(2000));
    assert_eq!(reply.status, "WORKER_LOST");
    assert!(eventually(2000, || handle.ended() == Some(true)));
}

#[test]
fn credit_back_pressure_queues_in_order_and_flushes_when_credit_returns() {
    let sup = supervisor(1);
    let hello = Hello {
        credit_frames: 1,
        credit_bytes: 1 << 20,
        ..Hello::default()
    };
    let l = launch(&sup, "m1", hello, echo_handler(), limits());
    l.fake
        .out
        .manual_credit
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let handle = Arc::new(l.handle.expect("handle"));
    // The first request uses the only frame of credit and is answered.
    let first = handle.request("echo", json!({ "value": 1 }), opts(5000));
    assert_eq!(first.result.unwrap()["value"], 1);
    assert_eq!(l.fake.requests().len(), 1);
    let queued: Vec<_> = (2..=3)
        .map(|n| {
            let handle = Arc::clone(&handle);
            let waiter =
                thread::spawn(move || handle.request("echo", json!({ "value": n }), opts(5000)));
            thread::sleep(Duration::from_millis(40));
            waiter
        })
        .collect();
    // With no credit left they wait in order and nothing is written.
    assert!(eventually(1000, || handle.status().pending == 2));
    thread::sleep(Duration::from_millis(100));
    assert_eq!(l.fake.requests().len(), 1);
    // A queued request that runs out of time was never dispatched.
    let expired = handle.request("echo", json!({}), opts(80));
    assert_eq!(expired.status, "DEADLINE_EXCEEDED");
    assert_eq!(expired.dispatched, Some(Dispatched::No));
    assert_eq!(l.fake.requests().len(), 1);
    // Credit returns: the queued requests go out in order.
    l.fake.out.send(
        Kind::Credit,
        0,
        &json!({ "frames": "2", "bytes": "100000" }),
    );
    let values: Vec<_> = queued
        .into_iter()
        .map(|w| w.join().unwrap().result.unwrap()["value"].clone())
        .collect();
    assert_eq!(values, [json!(2), json!(3)]);
    let ids: Vec<u64> = l.fake.requests().iter().map(|m| m.id).collect();
    assert_eq!(ids.len(), 3);
    assert!(ids.windows(2).all(|pair| pair[0] < pair[1]));
}

#[test]
fn without_credit_a_request_waits_then_expires_as_not_dispatched() {
    let sup = supervisor(1);
    // Zero byte credit: nothing can be sent.
    let hello = Hello {
        credit_frames: 0,
        credit_bytes: 0,
        ..Hello::default()
    };
    let l = launch(&sup, "m1", hello, echo_handler(), limits());
    let handle = ok_handle(&l);
    let started = Instant::now();
    let reply = handle.request("echo", json!({}), opts(150));
    assert_eq!(reply.status, "DEADLINE_EXCEEDED");
    assert_eq!(reply.dispatched, Some(Dispatched::No));
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(
        l.fake.requests().is_empty(),
        "no frame may have been written"
    );
    // The worker is not blamed for the missing credit.
    assert_eq!(handle.status().pending, 0);
    // Cancel while queued: withdrawn, never sent.
    let token = CancelToken::new();
    let t = token.clone();
    let canceller = thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        t.cancel();
    });
    let reply = handle.request(
        "echo",
        json!({}),
        RequestOptions {
            deadline_ms: 5000,
            cancel: Some(token),
        },
    );
    canceller.join().unwrap();
    assert_eq!(
        (reply.status.as_str(), reply.dispatched),
        ("CANCELLED", Some(Dispatched::No))
    );
    assert!(l.fake.requests().is_empty());
}

#[test]
fn application_concurrency_is_bounded_and_busy_is_not_dispatched() {
    let sup = supervisor(1);
    let mut limits = limits();
    limits.app_limit = 2;
    let l = launch(&sup, "m1", Hello::default(), echo_handler(), limits);
    let handle = Arc::new(l.handle.expect("handle"));
    let held: Vec<_> = (0..2)
        .map(|_| {
            let handle = Arc::clone(&handle);
            thread::spawn(move || handle.request("block", json!({}), opts(400)))
        })
        .collect();
    assert!(eventually(1000, || handle.status().pending == 2));
    let reply = handle.request("echo", json!({}), opts(1000));
    assert_eq!(
        (reply.status.as_str(), reply.dispatched),
        ("BUSY", Some(Dispatched::No))
    );
    for held in held {
        assert_eq!(held.join().unwrap().status, "WORKER_LOST");
    }
}

#[test]
fn two_phase_close_runs_snapshot_then_dispose_then_goodbye() {
    let sup = supervisor(1);
    let l = launch(&sup, "m1", Hello::default(), echo_handler(), limits());
    let handle = ok_handle(&l);
    assert!(handle.request("echo", json!({}), opts(1000)).is_ok());
    assert!(handle.close(CloseMode::Graceful));
    assert_eq!(
        l.fake.operations(),
        ["echo", "close:snapshot", "close:dispose"]
    );
    let kinds = l.fake.kinds();
    assert_eq!(*kinds.last().unwrap(), Kind::Goodbye as u8);
    assert_eq!(handle.ended(), Some(true));
    assert_eq!(sup.scheduler().status().0, 0);
    // New work after close is refused without dispatch, and close is idempotent.
    let after = handle.request("echo", json!({}), opts(100));
    assert_eq!(after.dispatched, Some(Dispatched::No));
    assert!(handle.close(CloseMode::Graceful));
}

#[test]
fn close_of_an_unresponsive_worker_kills_it_after_one_second() {
    let sup = supervisor(1);
    let l = launch(
        &sup,
        "m1",
        Hello::default(),
        Arc::new(|_, _| {}), // never answers anything
        limits(),
    );
    let handle = ok_handle(&l);
    let started = Instant::now();
    assert!(handle.close(CloseMode::Graceful));
    // Two phases share a 1.8 s deadline; the worker is killed at +1 s after GOODBYE,
    // so the whole close is bounded.
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(handle.ended(), Some(true));
    assert_eq!(sup.scheduler().status().0, 0);
}

#[test]
fn immediate_close_and_drop_kill_the_worker_and_release_the_slot() {
    let sup = supervisor(1);
    let l = launch(&sup, "m1", Hello::default(), echo_handler(), limits());
    {
        let handle = ok_handle(&l);
        assert!(handle.close(CloseMode::Immediate));
        assert_eq!(
            handle.request("echo", json!({}), opts(100)).dispatched,
            Some(Dispatched::No)
        );
    }
    assert_eq!(sup.scheduler().status().0, 0);
    // Dropping a live handle kills the worker.
    let l2 = launch(&sup, "m1", Hello::default(), echo_handler(), limits());
    let out = Arc::clone(&l2.fake.out);
    drop(l2.handle);
    assert!(eventually(2000, || sup.scheduler().status().0 == 0));
    let _ = out;
}

struct Policy;

impl DecisionPolicy for Policy {
    fn destination(&self, hostname: &str, port: u16) -> Value {
        if hostname == "ok.test" && port == 443 {
            json!(["203.0.113.7"])
        } else if hostname == "garbage.test" {
            json!("not-an-ip")
        } else {
            Value::Null
        }
    }

    fn registered_origin(&self, origin: &str) -> Value {
        if origin == "https://site.test" {
            json!("site-1")
        } else {
            json!(true) // an invalid value: must leave the worker parked
        }
    }
}

fn decision_supervisor() -> Supervisor<UsageFn> {
    let limits = reach_scheduler::Limits {
        max_workers: 1,
        min_free_memory_bytes: 0,
        max_tree_rss_bytes: None,
        max_open_fds: None,
        max_spool_bytes: None,
        retry_after_seconds: 5,
        cpu: None,
    };
    let scheduler = Arc::new(reach_scheduler::Scheduler::new(limits, usage as UsageFn).unwrap());
    Supervisor::new(
        scheduler,
        SupervisorConfig {
            policy: Some(Arc::new(Policy)),
            ..SupervisorConfig::default()
        },
    )
}

fn decision_event(out: &Arc<Out>, kind: &str, target: Value, correlation: &str, ahead_ms: u64) {
    out.event(
        "decision_required",
        json!({
            "kind": kind,
            "target": target,
            "correlation": correlation,
            "expires": (reach_supervisor::now_ms() + ahead_ms).to_string(),
        }),
    );
}

fn decisions(l: &Launched) -> Vec<Msg> {
    l.fake
        .requests()
        .into_iter()
        .filter(|m| m.payload["operation"] == "decision")
        .collect()
}

#[test]
fn parked_destination_decisions_are_answered_bound_and_single_use() {
    let sup = decision_supervisor();
    let l = launch(&sup, "m1", Hello::default(), echo_handler(), limits());
    let out = Arc::clone(&l.fake.out);
    decision_event(
        &out,
        "destination",
        json!({ "hostname": "ok.test", "port": 443 }),
        "1",
        3000,
    );
    assert!(eventually(2000, || decisions(&l).len() == 1));
    let answer = decisions(&l)[0].clone();
    assert_eq!(answer.payload["args"]["correlation"], "1");
    assert_eq!(answer.payload["args"]["value"], json!(["203.0.113.7"]));
    // Bound to the parked operation's deadline.
    assert!(answer.deadline > reach_supervisor::now_ms());
    assert!(answer.deadline <= reach_supervisor::now_ms() + 4100);

    // Replay of the same or an older correlation is ignored.
    decision_event(
        &out,
        "destination",
        json!({ "hostname": "ok.test", "port": 443 }),
        "1",
        3000,
    );
    // An unknown target is a denial (null), delivered.
    decision_event(
        &out,
        "destination",
        json!({ "hostname": "other.test", "port": 443 }),
        "2",
        3000,
    );
    // A policy value that is not a numeric address becomes a null denial.
    decision_event(
        &out,
        "destination",
        json!({ "hostname": "garbage.test", "port": 443 }),
        "3",
        3000,
    );
    assert!(eventually(2000, || decisions(&l).len() == 3));
    // Each decision is answered by its own thread, so the order of the answers on the wire is not part of the contract;
    // every answer names its correlation and the answers are matched by it.
    let all = decisions(&l);
    let answered = |correlation: &str| -> Vec<Value> {
        all.iter()
            .filter(|message| message.payload["args"]["correlation"] == correlation)
            .map(|message| message.payload["args"]["value"].clone())
            .collect()
    };
    assert_eq!(answered("1"), vec![json!(["203.0.113.7"])]);
    assert_eq!(answered("2"), vec![Value::Null]);
    assert_eq!(answered("3"), vec![Value::Null]);
}

#[test]
fn registered_origin_decision_and_failures_stay_parked() {
    let sup = decision_supervisor();
    let l = launch(&sup, "m1", Hello::default(), echo_handler(), limits());
    let out = Arc::clone(&l.fake.out);
    decision_event(
        &out,
        "registered_origin",
        json!({ "origin": "https://site.test" }),
        "1",
        3000,
    );
    assert!(eventually(2000, || decisions(&l).len() == 1));
    assert_eq!(decisions(&l)[0].payload["args"]["value"], "site-1");
    // A registry callback that fails (invalid value) sends nothing: the worker's own
    // park window ends in a denial.
    decision_event(
        &out,
        "registered_origin",
        json!({ "origin": "https://bad.test" }),
        "2",
        3000,
    );
    thread::sleep(Duration::from_millis(300));
    assert_eq!(decisions(&l).len(), 1);
}

#[test]
fn invalid_expiry_kind_or_target_is_ignored() {
    let sup = decision_supervisor();
    let l = launch(&sup, "m1", Hello::default(), echo_handler(), limits());
    let out = Arc::clone(&l.fake.out);
    // Expired, too far ahead, unknown kind, bad port, oversize host, bad correlation.
    decision_event(
        &out,
        "destination",
        json!({ "hostname": "ok.test", "port": 443 }),
        "1",
        0,
    );
    decision_event(
        &out,
        "destination",
        json!({ "hostname": "ok.test", "port": 443 }),
        "2",
        60_000,
    );
    decision_event(
        &out,
        "teleport",
        json!({ "hostname": "ok.test", "port": 443 }),
        "3",
        3000,
    );
    decision_event(
        &out,
        "destination",
        json!({ "hostname": "ok.test", "port": 0 }),
        "4",
        3000,
    );
    decision_event(
        &out,
        "destination",
        json!({ "hostname": "h".repeat(254), "port": 443 }),
        "5",
        3000,
    );
    decision_event(
        &out,
        "destination",
        json!({ "hostname": "ok.test", "port": 443 }),
        "01",
        3000,
    );
    thread::sleep(Duration::from_millis(300));
    assert!(decisions(&l).is_empty());
    // The link still works afterwards.
    assert!(ok_handle_ref(&l)
        .request("echo", json!({}), opts(1000))
        .is_ok());
}

fn ok_handle_ref(l: &Launched) -> &reach_supervisor::WorkerHandle {
    l.handle.as_ref().expect("worker handle")
}

#[test]
fn heartbeat_pings_an_idle_worker_and_kills_one_that_stops_answering() {
    let sup = supervisor(1);
    let mut lim = limits();
    lim.heartbeat = Some(Duration::from_millis(80));
    let l = launch(&sup, "m1", Hello::default(), echo_handler(), lim.clone());
    let handle = ok_handle(&l);
    // The double answers pings: the worker stays alive across several intervals.
    thread::sleep(Duration::from_millis(500));
    assert!(l.fake.kinds().contains(&(Kind::Ping as u8)));
    assert!(handle.request("echo", json!({}), opts(1000)).is_ok());
    drop(l);

    let sup = supervisor(1);
    let l = launch(&sup, "m1", Hello::default(), echo_handler(), lim);
    l.fake
        .out
        .mute
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let handle = ok_handle(&l);
    assert!(eventually(3000, || handle.ended() == Some(true)));
    assert_eq!(sup.scheduler().status().0, 0);
}

fn profile_fixture(tag: &str) -> (std::path::PathBuf, std::path::PathBuf, String) {
    use reach_supervisor::process_start;
    let root = std::env::temp_dir().join(format!("reach-sup-prof-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let name = "isoc-playwright-Zz9Aa1".to_owned();
    let dir = root.join(&name);
    std::fs::create_dir(&dir).unwrap();
    let pid = std::process::id();
    std::fs::write(
        dir.join(".isoc-owner"),
        format!("{pid} {}\n", process_start(pid).unwrap().unwrap()),
    )
    .unwrap();
    (root, dir, name)
}

fn spool_supervisor(root: &std::path::Path) -> Supervisor<UsageFn> {
    let base = supervisor(1);
    Supervisor::new(
        Arc::clone(base.scheduler()),
        SupervisorConfig {
            profile_root: root.to_owned(),
            ..SupervisorConfig::default()
        },
    )
}

#[test]
fn a_spooled_result_is_read_from_the_verified_profile_once() {
    let (root, dir, name) = profile_fixture("spool");
    let sup = spool_supervisor(&root);
    let big = json!({ "rows": (0..1000).map(|n| format!("row-{n}")).collect::<Vec<_>>() });
    let handler: Handler = {
        let dir = dir.clone();
        let big = big.clone();
        Arc::new(move |out, msg| {
            let generation = out.generation.load(std::sync::atomic::Ordering::SeqCst);
            match msg.payload["operation"].as_str().unwrap_or("") {
                "big" => {
                    let response = reach_supervisor::publish_result(
                        &dir,
                        &big,
                        generation,
                        4096,
                        "0b9f3a1e-2c44-4d7a-9a51-6f0f5c2d8e11",
                    )
                    .unwrap();
                    out.send(Kind::Response, msg.id, &response);
                }
                "stray" => {
                    // A spooled answer for a request nobody waits for.
                    let response = reach_supervisor::publish_result(
                        &dir,
                        &big,
                        generation,
                        4096,
                        "1c0a4b2f-3d55-4e8b-8b62-7a1a6d3e9f22",
                    )
                    .unwrap();
                    out.send(Kind::Response, 999, &response);
                    out.respond(msg.id, "OK", Some(json!({})));
                }
                _ => out.respond(msg.id, "OK", Some(json!({}))),
            }
        })
    };
    let l = launch_as(
        &sup,
        "m1",
        Hello::default(),
        handler,
        limits(),
        reach_supervisor::VirtualProcess::with_id(std::process::id()),
    );
    let out = Arc::clone(&l.fake.out);
    out.event("profile", json!({ "name": name }));
    let handle = ok_handle(&l);
    assert!(eventually(1000, || handle.verified_profile().is_some()));
    let reply = handle.request("big", json!({}), opts(3000));
    assert!(reply.is_ok());
    assert!(reply.result.is_none() && reply.spool.is_some());
    assert_eq!(handle.read_result(&reply).unwrap(), big);
    assert!(!dir.join("0b9f3a1e-2c44-4d7a-9a51-6f0f5c2d8e11").exists());
    // Reading again fails: the file is gone.
    assert!(handle.read_result(&reply).is_err());
    // A late spooled answer is deleted unread and counted.
    assert!(handle.request("stray", json!({}), opts(3000)).is_ok());
    assert!(eventually(1000, || handle.status().late_responses == 1));
    assert!(eventually(1000, || !dir
        .join("1c0a4b2f-3d55-4e8b-8b62-7a1a6d3e9f22")
        .exists()));
    drop(l);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_profile_whose_owner_marker_does_not_match_is_never_trusted() {
    let (root, dir, name) = profile_fixture("mismatch");
    std::fs::write(dir.join(".isoc-owner"), "1 1\n").unwrap();
    let sup = spool_supervisor(&root);
    let l = launch_as(
        &sup,
        "m1",
        Hello::default(),
        echo_handler(),
        limits(),
        reach_supervisor::VirtualProcess::with_id(std::process::id()),
    );
    l.fake.out.event("profile", json!({ "name": name }));
    let handle = ok_handle(&l);
    thread::sleep(Duration::from_millis(200));
    assert!(handle.verified_profile().is_none());
    // A second profile report, and a name outside the pattern, are protocol errors.
    l.fake.out.event("profile", json!({ "name": "../escape" }));
    assert!(eventually(2000, || handle.ended().is_some()));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_browser_worker_neither_takes_credentials_nor_forwards_rdp_events() {
    let sup = supervisor(1);
    let l = launch(&sup, "m1", Hello::default(), echo_handler(), limits());
    let handle = ok_handle(&l);
    l.fake.out.event("status", json!({ "state": "active" }));
    l.fake.out.event("error", json!({ "code": "AUTH_FAILED" }));
    // An event that is forwarded after them proves both were read and dropped.
    l.fake.out.event("diagnostic", json!({}));
    let event = handle
        .next_event(Duration::from_millis(1000))
        .expect("the diagnostic event");
    assert_eq!(event.name, "diagnostic");
    assert!(handle.next_event(Duration::from_millis(50)).is_none());
    // A credential record is refused for any worker but an RDP worker, and nothing is written.
    let before = l.fake.received.lock().unwrap().len();
    assert!(handle.send_secret(vec![0, 0, 0, 2, 3, b'{']).is_err());
    thread::sleep(Duration::from_millis(100));
    assert_eq!(l.fake.received.lock().unwrap().len(), before);
    assert!(handle.status().live);
}

#[test]
fn a_browser_diagnostic_forwards_only_its_fixed_vocabulary() {
    let sup = supervisor(1);
    let l = launch(&sup, "m1", Hello::default(), echo_handler(), limits());
    let handle = ok_handle(&l);
    l.fake.out.event(
        "diagnostic",
        json!({
            "kind": "isolation_denied", "cause": "scan_deadline", "stage": "rescan", "main": "loading",
            "rounds": 2, "attempts": 5, "frames": 3, "ms": 8001,
            // none of these may be forwarded: not a word, not a counter, not a known field
            "url": "https://secret.example/path", "title": "Account Settings", "cause_text": "has SPACES",
            "extra": 7
        }),
    );
    let event = handle
        .next_event(Duration::from_millis(1000))
        .expect("the diagnostic event");
    assert_eq!(event.name, "diagnostic");
    assert_eq!(
        event.data,
        json!({
            "kind": "isolation_denied", "cause": "scan_deadline", "stage": "rescan", "main": "loading",
            "rounds": 2, "attempts": 5, "frames": 3, "ms": 8001
        })
    );
    // A word with an upper-case letter, a space, or a counter that is negative or absurd is dropped.
    l.fake.out.event(
        "diagnostic",
        json!({ "kind": "Bad Kind", "cause": "ok_word", "ms": -1, "frames": 4_000_000_000u64, "rounds": 1 }),
    );
    let event = handle
        .next_event(Duration::from_millis(1000))
        .expect("the second diagnostic event");
    assert_eq!(event.data, json!({ "cause": "ok_word", "rounds": 1 }));
    // Every step of a restore reaches the journal, so that a slow one can be told from the others.
    let steps = json!({
        "kind": "restore_timed", "ms": 24045, "launched": 900, "committed": 60, "identity": 700, "loaded": 1500,
        "watched": 20000, "proven": 3, "handback": 40
    });
    l.fake.out.event("diagnostic", steps.clone());
    let event = handle
        .next_event(Duration::from_millis(1000))
        .expect("the steps of a restore");
    assert_eq!(event.data, steps);
}

#[test]
fn a_refused_request_is_forwarded_as_words_and_counters_only() {
    let sup = supervisor(1);
    let l = launch(&sup, "m1", Hello::default(), echo_handler(), limits());
    let handle = ok_handle(&l);
    l.fake.out.event(
        "diagnostic",
        json!({
            "kind": "request_refused", "source": "upstream", "method": "get", "dest": "empty", "category": "read",
            "asked_as": "ai", "status": 403, "route": 65296, "ms": 41, "reply": "html",
            // none of these may be forwarded
            "path": "/api/v1/cases?token=SECRET", "url": "https://secret.example/x"
        }),
    );
    let event = handle
        .next_event(Duration::from_millis(1000))
        .expect("the diagnostic event");
    assert_eq!(
        event.data,
        json!({
            "kind": "request_refused", "source": "upstream", "method": "get", "dest": "empty", "category": "read",
            "asked_as": "ai", "reply": "html", "status": 403, "route": 65296, "ms": 41
        })
    );
}

// ---- an RDP worker's frames -------------------------------------------------------------------

/// A capture answer: the frame's description and the handle of the PNG the worker wrote, for the request `id`.
fn frame_answer(out: &Arc<common::Out>, id: u64, spool: Value) {
    out.send(
        Kind::Response,
        id,
        &json!({"status": "OK", "result": {"width": 1920}, "spool": spool}),
    );
}

fn frame_handle(id: u64, generation: u64) -> Value {
    json!({"id": format!("{id:016x}"), "ownerGeneration": generation.to_string(),
           "mediaType": "image/png", "sha256": "ab".repeat(32), "byteLength": "10"})
}

/// A worker that answers every request named `operation` with a capture whose handle is made by `handle`.
fn capture_double(operation: &'static str, handle: fn(u64, u64) -> Value) -> common::Handler {
    Arc::new(move |out, msg| {
        if msg.payload["operation"].as_str() == Some(operation) {
            let generation = out.generation.load(std::sync::atomic::Ordering::SeqCst);
            frame_answer(out, msg.id, handle(msg.id, generation));
        }
    })
}

#[test]
fn an_rdp_capture_may_carry_its_description_and_its_frame_handle_for_that_request_only() {
    let sup = supervisor(2);
    let l = launch_rdp(
        &sup,
        "m1",
        capture_double("capture", frame_handle),
        limits(),
    );
    let handle = ok_handle(&l);
    let reply = handle.request("capture", json!({}), opts(2000));
    assert!(reply.is_ok());
    assert_eq!(reply.result.unwrap()["width"], 1920);
    assert_eq!(reply.spool.unwrap()["byteLength"], "10");
    // Anything else about the handle is a worker that cannot be trusted, and ends it.
    type Handle = fn(u64, u64) -> Value;
    let wrong: [(&str, Handle); 3] = [
        ("another request's handle", |id, generation| {
            frame_handle(id + 1, generation)
        }),
        ("another generation's handle", |id, generation| {
            frame_handle(id, generation + 1)
        }),
        ("a handle with another field", |id, generation| {
            let mut handle = frame_handle(id, generation);
            handle["path"] = json!("/etc/passwd");
            handle
        }),
    ];
    for (name, handle_of) in wrong {
        let sup = supervisor(2);
        let l = launch_rdp(&sup, "m1", capture_double("capture", handle_of), limits());
        let handle = ok_handle(&l);
        let reply = handle.request("capture", json!({}), opts(2000));
        assert_eq!(reply.status, "WORKER_LOST", "{name}");
        assert!(reply.result.is_none() && reply.spool.is_none(), "{name}");
        assert!(eventually(2000, || handle.ended() == Some(true)), "{name}");
    }
    // A refusal never carries a frame.
    let sup = supervisor(2);
    let refusing: common::Handler = Arc::new(|out, msg| {
        let generation = out.generation.load(std::sync::atomic::Ordering::SeqCst);
        out.send(
            Kind::Response,
            msg.id,
            &json!({"status": "BUSY", "spool": frame_handle(msg.id, generation)}),
        );
    });
    let l = launch_rdp(&sup, "m1", refusing, limits());
    let handle = ok_handle(&l);
    let reply = handle.request("capture", json!({}), opts(2000));
    assert_eq!(reply.status, "WORKER_LOST");
    assert!(eventually(2000, || handle.ended() == Some(true)));
}

#[test]
fn a_refused_input_keeps_its_reason_and_a_browser_worker_cannot_send_a_description_with_a_handle() {
    let sup = supervisor(2);
    let handler: common::Handler =
        Arc::new(
            |out, msg| match msg.payload["operation"].as_str().unwrap_or("") {
                "input" => out.respond(
                    msg.id,
                    "REJECTED",
                    Some(json!({"reason": "NOT_CONTROLLER"})),
                ),
                "input_text" | "input_key" => {
                    out.respond(msg.id, "UNKNOWN", Some(msg.payload["args"].clone()))
                }
                "refuse" => out.respond(msg.id, "BAD_THING", Some(json!({"reason": "leak"}))),
                _ => {}
            },
        );
    let l = launch_rdp(&sup, "m1", handler, limits());
    let handle = ok_handle(&l);
    let reply = handle.request("input", json!({}), opts(2000));
    assert_eq!(reply.status, "REJECTED");
    assert_eq!(reply.result, Some(json!({"reason": "NOT_CONTROLLER"})));
    let prefix = json!({"typed":8});
    let reply = handle.request("input_text", prefix.clone(), opts(2000));
    assert_eq!(reply.status, "UNKNOWN");
    assert_eq!(reply.result, Some(prefix.clone()));
    for (operation, result) in [
        ("input_key", prefix),
        ("input_text", json!({"typed":-1})),
        ("input_text", json!({"typed":8,"extra":"leak"})),
    ] {
        let reply = handle.request(operation, result, opts(2000));
        assert_eq!(reply.status, "UNKNOWN");
        assert!(reply.result.is_none());
    }
    let reply = handle.request("refuse", json!({}), opts(2000));
    assert_eq!(reply.status, "BAD_THING");
    assert!(reply.result.is_none());
    // A browser worker answers with a result or a handle, never both.
    let sup = supervisor(2);
    let both: common::Handler = Arc::new(|out, msg| {
        let generation = out.generation.load(std::sync::atomic::Ordering::SeqCst);
        frame_answer(out, msg.id, frame_handle(msg.id, generation));
    });
    let l = launch(&sup, "m1", Hello::default(), both, limits());
    let handle = ok_handle(&l);
    let reply = handle.request("capture", json!({}), opts(2000));
    assert_eq!(reply.status, "WORKER_LOST");
    assert!(eventually(2000, || handle.ended() == Some(true)));
}
