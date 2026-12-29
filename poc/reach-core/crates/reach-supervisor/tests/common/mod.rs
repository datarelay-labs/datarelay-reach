//! An in-memory protocol-v1 worker double. It speaks the real wire (the
//! `worker-protocol` crate) over `std::io::pipe`, so the sandbox needs no sockets, no
//! Chromium and no Node.
#![allow(dead_code)]

use reach_scheduler::{Limits, Scheduler, Usage};
use reach_supervisor::{
    Supervisor, SupervisorConfig, VirtualProcess, WorkerHandle, WorkerKind, WorkerLimits,
};
use serde_json::{json, Value};
use std::{
    io::{self, Read, Write},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};
use worker_protocol::{encode_frame, FrameDecoder, Header, Kind};

pub type UsageFn = fn(bool) -> io::Result<Usage>;

pub fn usage(_: bool) -> io::Result<Usage> {
    Ok(Usage {
        mem_available_bytes: u64::MAX,
        tree_rss_bytes: 0,
        open_fds: 0,
        spool_bytes: 0,
        cpu_usage_usec: None,
    })
}

pub fn supervisor(max_workers: usize) -> Supervisor<UsageFn> {
    let limits = Limits {
        max_workers,
        min_free_memory_bytes: 0,
        max_tree_rss_bytes: None,
        max_open_fds: None,
        max_spool_bytes: None,
        retry_after_seconds: 5,
        cpu: None,
    };
    let scheduler = Arc::new(Scheduler::new(limits, usage as UsageFn).expect("scheduler"));
    Supervisor::new(scheduler, SupervisorConfig::default())
}

pub fn limits() -> WorkerLimits {
    WorkerLimits {
        hello_timeout: Duration::from_millis(600),
        deadline_grace: Duration::from_millis(150),
        app_limit: 16,
        heartbeat: None,
    }
}

#[derive(Clone)]
pub struct Hello {
    pub accepted: bool,
    pub version: u64,
    pub kind: &'static str,
    pub clock: &'static str,
    pub capability: &'static str,
    pub credit_frames: u64,
    pub credit_bytes: u64,
    pub max_payload: u64,
    pub respond: bool,
}

impl Default for Hello {
    fn default() -> Self {
        Self {
            accepted: true,
            version: 1,
            kind: "browser",
            clock: "monotonic-ms",
            capability: "public-browser",
            credit_frames: 64,
            credit_bytes: 64 * 4132,
            max_payload: 4096,
            respond: true,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Msg {
    pub kind: u8,
    pub id: u64,
    pub deadline: u64,
    pub generation: u64,
    pub payload: Value,
    pub size: usize,
}

pub struct Out {
    writer: Mutex<Option<io::PipeWriter>>,
    pub generation: AtomicU64,
    pub mute: std::sync::atomic::AtomicBool,
    pub manual_credit: std::sync::atomic::AtomicBool,
    pub process: Arc<VirtualProcess>,
}

impl Out {
    pub fn send_raw(&self, bytes: &[u8]) {
        if let Some(writer) = self.writer.lock().unwrap().as_mut() {
            let _ = writer.write_all(bytes);
            let _ = writer.flush();
        }
    }

    pub fn send_with(&self, kind: u8, id: u64, generation: u64, payload: &Value) {
        let body = serde_json::to_vec(payload).unwrap();
        let bytes = encode_frame(
            Header {
                version: 1,
                kind,
                flags: 0,
                id,
                generation,
                deadline: 0,
            },
            &body,
        )
        .unwrap();
        self.send_raw(&bytes);
    }

    pub fn send(&self, kind: Kind, id: u64, payload: &Value) {
        self.send_with(
            kind as u8,
            id,
            self.generation.load(Ordering::SeqCst),
            payload,
        );
    }

    pub fn respond(&self, id: u64, status: &str, result: Option<Value>) {
        let mut payload = json!({ "status": status });
        if let Some(result) = result {
            payload["result"] = result;
        }
        self.send(Kind::Response, id, &payload);
    }

    pub fn event(&self, name: &str, data: Value) {
        self.send(Kind::Event, 0, &json!({ "event": name, "data": data }));
    }

    /// Drop the pipes: the worker "exits".
    pub fn die(&self) {
        self.writer.lock().unwrap().take();
        self.process.exit();
    }
}

pub type Handler = Arc<dyn Fn(&Arc<Out>, &Msg) + Send + Sync>;

pub struct Fake {
    pub out: Arc<Out>,
    pub received: Arc<Mutex<Vec<Msg>>>,
}

impl Fake {
    pub fn requests(&self) -> Vec<Msg> {
        self.received
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.kind == Kind::Request as u8)
            .cloned()
            .collect()
    }

    pub fn kinds(&self) -> Vec<u8> {
        self.received
            .lock()
            .unwrap()
            .iter()
            .map(|m| m.kind)
            .collect()
    }

    pub fn operations(&self) -> Vec<String> {
        self.requests()
            .iter()
            .map(|m| {
                let op = m.payload["operation"].as_str().unwrap_or("?");
                match m.payload["args"]["phase"].as_str() {
                    Some(phase) => format!("{op}:{phase}"),
                    None => op.to_owned(),
                }
            })
            .collect()
    }
}

pub struct Launched {
    pub handle: Result<WorkerHandle, reach_supervisor::SpawnError>,
    pub fake: Fake,
}

/// Start a double with `handler` for REQUESTs and attach it through the supervisor.
pub fn launch(
    sup: &Supervisor<UsageFn>,
    member: &str,
    hello: Hello,
    handler: Handler,
    limits: reach_supervisor::WorkerLimits,
) -> Launched {
    launch_as(sup, member, hello, handler, limits, VirtualProcess::new())
}

/// Like `launch`, with a chosen stand-in process (for example one that reports this
/// test process's pid so a profile directory can be verified).
pub fn launch_as(
    sup: &Supervisor<UsageFn>,
    member: &str,
    hello: Hello,
    handler: Handler,
    limits: reach_supervisor::WorkerLimits,
    process: Arc<VirtualProcess>,
) -> Launched {
    launch_kind(
        WorkerKind::Browser,
        sup,
        member,
        hello,
        handler,
        limits,
        process,
    )
}

/// An RDP worker double: it says what an RDP worker says in its HELLO.
pub fn launch_rdp(
    sup: &Supervisor<UsageFn>,
    member: &str,
    handler: Handler,
    limits: reach_supervisor::WorkerLimits,
) -> Launched {
    let hello = Hello {
        kind: "rdp",
        capability: "rdp-control",
        ..Hello::default()
    };
    launch_kind(
        WorkerKind::Rdp,
        sup,
        member,
        hello,
        handler,
        limits,
        VirtualProcess::new(),
    )
}

pub fn launch_kind(
    kind: WorkerKind,
    sup: &Supervisor<UsageFn>,
    member: &str,
    hello: Hello,
    handler: Handler,
    limits: reach_supervisor::WorkerLimits,
    process: Arc<VirtualProcess>,
) -> Launched {
    let (c2w_r, c2w_w) = io::pipe().unwrap();
    let (w2c_r, w2c_w) = io::pipe().unwrap();
    let out = Arc::new(Out {
        writer: Mutex::new(Some(w2c_w)),
        generation: AtomicU64::new(0),
        mute: std::sync::atomic::AtomicBool::new(false),
        manual_credit: std::sync::atomic::AtomicBool::new(false),
        process: Arc::clone(&process),
    });
    let received = Arc::new(Mutex::new(Vec::new()));
    {
        let out = Arc::clone(&out);
        let received = Arc::clone(&received);
        thread::spawn(move || worker_loop(c2w_r, out, received, hello, handler));
    }
    let handle = sup.attach(
        kind,
        member,
        limits,
        Box::new(w2c_r),
        Box::new(c2w_w),
        process,
    );
    Launched {
        handle,
        fake: Fake { out, received },
    }
}

fn worker_loop(
    mut input: io::PipeReader,
    out: Arc<Out>,
    received: Arc<Mutex<Vec<Msg>>>,
    hello: Hello,
    handler: Handler,
) {
    let mut decoder = FrameDecoder::default();
    let mut buffer = [0u8; 8192];
    loop {
        let count = match input.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(count) => count,
        };
        let mut frames = Vec::new();
        if decoder
            .feed(&buffer[..count], |frame, size| frames.push((frame, size)))
            .is_err()
        {
            break;
        }
        for (frame, size) in frames {
            let msg = Msg {
                kind: frame.header.kind,
                id: frame.header.id,
                deadline: frame.header.deadline,
                generation: frame.header.generation,
                payload: frame.payload,
                size,
            };
            received.lock().unwrap().push(msg.clone());
            if msg.kind == Kind::Hello as u8 {
                out.generation.store(msg.generation, Ordering::SeqCst);
                if hello.respond {
                    out.send(
                        Kind::HelloAck,
                        0,
                        &json!({
                            "accepted": hello.accepted,
                            "version": hello.version,
                            "workerKind": hello.kind,
                            "capabilities": [hello.capability],
                            "maxPayload": hello.max_payload,
                            "credit": {
                                "frames": hello.credit_frames.to_string(),
                                "bytes": hello.credit_bytes.to_string(),
                            },
                            "clock": hello.clock,
                        }),
                    );
                }
            } else if msg.kind == Kind::Request as u8 {
                // Return the credit the request consumed, as a real worker does once
                // it has taken the frame.
                if !out.manual_credit.load(Ordering::SeqCst) {
                    out.send(
                        Kind::Credit,
                        0,
                        &json!({ "frames": "1", "bytes": msg.size.to_string() }),
                    );
                }
                handler(&out, &msg);
            } else if msg.kind == Kind::Ping as u8 {
                if out.mute.load(Ordering::SeqCst) {
                    continue;
                }
                out.send(Kind::Pong, 0, &json!({ "nonce": msg.payload["nonce"] }));
            } else if msg.kind == Kind::Goodbye as u8 {
                out.send(Kind::Goodbye, 0, &json!({}));
                out.die();
                return;
            }
        }
    }
    out.die();
}

/// Poll `condition` for up to `ms` milliseconds.
pub fn eventually(ms: u64, condition: impl Fn() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(ms) {
        if condition() {
            return true;
        }
        thread::sleep(Duration::from_millis(5));
    }
    condition()
}

pub fn echo_handler() -> Handler {
    Arc::new(|out, msg| {
        let op = msg.payload["operation"].as_str().unwrap_or("");
        match op {
            "echo" => out.respond(
                msg.id,
                "OK",
                Some(json!({ "value": msg.payload["args"]["value"] })),
            ),
            "block" => {}
            "crash" => out.die(),
            "busy" => out.respond(msg.id, "BUSY", None),
            "late_deadline" => out.respond(
                msg.id,
                "DEADLINE_EXCEEDED",
                Some(json!({ "dispatched": false })),
            ),
            "ran_deadline" => out.respond(msg.id, "DEADLINE_EXCEEDED", None),
            "twice" => {
                out.respond(msg.id, "OK", Some(json!({})));
                out.respond(msg.id, "OK", Some(json!({})));
            }
            "events" => {
                out.event("pages", json!({ "pageIds": ["a"] }));
                out.event("diagnostic", json!({ "partial": "must never be returned" }));
                out.event("pages", json!({ "pageIds": ["a", "b"] }));
                out.event("binding_ended", json!({}));
                out.respond(msg.id, "OK", Some(json!({})));
            }
            "downloads" => {
                out.event(
                    "download",
                    json!({"sequence": 1, "phase": "started", "name": "never told"}),
                );
                out.event(
                    "download",
                    json!({"sequence": 1, "phase": "ready", "id": "0a-1b"}),
                );
                out.event(
                    "download",
                    json!({"sequence": 2, "phase": "failed", "status": "ARTIFACT_LIMIT"}),
                );
                // Not what a worker says: none of these is passed on.
                out.event("download", json!({"sequence": 3, "phase": "ready"}));
                out.event(
                    "download",
                    json!({"sequence": 3, "phase": "ready", "id": "../x"}),
                );
                out.event("download", json!({"sequence": "3", "phase": "started"}));
                out.event("download", json!({"sequence": 3, "phase": "other"}));
                out.event("pages", json!({ "pageIds": [] }));
                out.respond(msg.id, "OK", Some(json!({})));
            }
            "spool" => out.send(
                Kind::Response,
                msg.id,
                &json!({ "status": "OK", "spool": { "name": "r" } }),
            ),
            "both" => out.send(
                Kind::Response,
                msg.id,
                &json!({ "status": "OK", "result": {}, "spool": {} }),
            ),
            "stale_then_echo" => {
                let generation = out.generation.load(Ordering::SeqCst);
                out.send_with(
                    Kind::Response as u8,
                    msg.id,
                    generation - 1,
                    &json!({ "status": "OK", "result": { "value": "stale" } }),
                );
                out.respond(msg.id, "OK", Some(json!({ "value": "current" })));
            }
            "future" => {
                let generation = out.generation.load(Ordering::SeqCst);
                out.send_with(
                    Kind::Response as u8,
                    msg.id,
                    generation + 1,
                    &json!({ "status": "OK", "result": {} }),
                );
            }
            "bad_magic" => out.send_raw(&[0u8; 36]),
            "oversize" => {
                let mut header = Vec::new();
                header.extend_from_slice(b"WIPC");
                header.extend([1, Kind::Response as u8, 0, 0]);
                header.extend(msg.id.to_be_bytes());
                header.extend(out.generation.load(Ordering::SeqCst).to_be_bytes());
                header.extend(0u64.to_be_bytes());
                header.extend(5000u32.to_be_bytes());
                out.send_raw(&header);
            }
            "close" => out.respond(msg.id, "OK", Some(json!({}))),
            _ => out.respond(msg.id, "UNKNOWN_OPERATION", None),
        }
    })
}
