//! A registered site through the real Browser Worker (A1-2c, step c): the worker allocates its
//! directory, opens one registered site with its pin, serves the viewer driver on an owner-only
//! socket, asks the Core before it hands control back, reports a snapshot of the signed-in state
//! and, in a second worker, restores that state from a staged handle.
//!
//! Ignored by default: it needs Node, Playwright's Chromium, OpenSSL, a tmpfs `/dev/shm` and
//! loopback. Run with
//! `cargo test -p reach-supervisor --test chromium_registered -- --ignored --nocapture`.

mod common;

use common::{supervisor, UsageFn};
use reach_supervisor::{
    process_environment, CloseMode, DecisionPolicy, Launch, RequestOptions, Supervisor,
    SupervisorConfig, WorkerHandle, WorkerKind, WorkerLimits, ENVIRONMENT_ALLOW_LIST,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    os::unix::{fs::PermissionsExt, net::UnixStream},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

/// What the Core was asked for the registered site's own resources, and what it answered.
struct Policy {
    asked: Mutex<Vec<String>>,
}

impl DecisionPolicy for Policy {
    fn destination(&self, _hostname: &str, _port: u16) -> Value {
        Value::Null
    }

    fn registered_origin(&self, _origin: &str) -> Value {
        Value::Null
    }

    fn site_destination_for(&self, member: &str, hostname: &str) -> Value {
        self.asked
            .lock()
            .unwrap()
            .push(format!("{member}:{hostname}"));
        if hostname == "cdn-fixture.test" {
            json!("127.0.0.1")
        } else {
            Value::Null
        }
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

struct Site {
    port: u16,
    pin: String,
    child: Child,
    _keep_open: ChildStdin,
}

impl Site {
    fn start() -> Site {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/https_site.mjs");
        let mut child = Command::new(node())
            .arg(script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("the fixture site starts");
        let stdin = child.stdin.take().expect("stdin");
        let mut line = String::new();
        BufReader::new(child.stdout.take().expect("stdout"))
            .read_line(&mut line)
            .expect("the fixture reports its port");
        let info: Value = serde_json::from_str(&line).expect("fixture line");
        Site {
            port: info["port"].as_u64().expect("port") as u16,
            pin: info["pin"].as_str().expect("pin").to_owned(),
            child,
            _keep_open: stdin,
        }
    }

    fn origin(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn opts(ms: u64) -> RequestOptions {
    RequestOptions {
        deadline_ms: ms,
        cancel: None,
    }
}

fn worker_supervisor(policy: Arc<Policy>) -> Supervisor<UsageFn> {
    worker_supervisor_with(policy, Arc::clone(supervisor(2).scheduler()))
}

fn worker_supervisor_with(
    policy: Arc<Policy>,
    scheduler: Arc<reach_scheduler::Scheduler<UsageFn>>,
) -> Supervisor<UsageFn> {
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
            policy: Some(policy),
            ..SupervisorConfig::default()
        },
    )
}

fn spawn(sup: &Supervisor<UsageFn>) -> WorkerHandle {
    sup.spawn(
        WorkerKind::Browser,
        "alice",
        WorkerLimits {
            hello_timeout: Duration::from_secs(10),
            deadline_grace: Duration::from_secs(2),
            app_limit: 16,
            heartbeat: None,
        },
    )
    .expect("the worker completes the capability handshake")
}

fn open_arguments(site: &Site, restore: Option<Value>) -> Value {
    let mut args = json!({
        "kind": "registered", "origin": site.origin(), "pin": site.pin,
        "nativeCertificateException": true, "headless": true,
        "locale": "en-US", "timezoneId": "UTC",
        "loginTtlMs": 120_000, "sessionTtlMs": null,
    });
    if let Some(handle) = restore {
        args["restore"] = handle;
    }
    args
}

/// One CALL on the viewer driver socket, and the REPLY value. Wire: type(1) | id(4, BE) |
/// length(4, BE) | payload; CALL is 1, REPLY is 2.
fn viewer_call(path: &Path, method: &str, limit: Duration) -> Result<Value, String> {
    let io = |what: &'static str| move |error: std::io::Error| format!("{what}: {error}");
    let mut socket = UnixStream::connect(path).map_err(io("connect"))?;
    socket
        .set_read_timeout(Some(limit))
        .map_err(io("timeout"))?;
    let payload = serde_json::to_vec(&json!({ "method": method, "args": [] }))
        .map_err(|error| error.to_string())?;
    let mut message = vec![1u8];
    message.extend_from_slice(&7u32.to_be_bytes());
    message.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    message.extend_from_slice(&payload);
    socket.write_all(&message).map_err(io("write"))?;
    loop {
        let mut head = [0u8; 9];
        socket.read_exact(&mut head).map_err(io("read head"))?;
        let length = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) as usize;
        let mut body = vec![0u8; length];
        socket.read_exact(&mut body).map_err(io("read body"))?;
        let id = u32::from_be_bytes([head[1], head[2], head[3], head[4]]);
        if head[0] == 2 && id == 7 {
            let reply: Value = serde_json::from_slice(&body).map_err(|error| error.to_string())?;
            return Ok(reply["value"].clone());
        }
    }
}

fn wait_event(handle: &WorkerHandle, name: &str, limit: Duration, stop: impl Fn() -> bool) -> bool {
    let end = Instant::now() + limit;
    while Instant::now() < end && !stop() {
        if let Some(event) = handle.next_event(Duration::from_millis(200)) {
            if event.name == name {
                return true;
            }
        }
    }
    false
}

/// Signs in "as the person" (nothing to type: the fixture needs no password), then hands
/// control back the way the Core does: the worker announces, the Core asks for the return and
/// delivers the verdict.
fn hand_back(handle: &WorkerHandle, socket: &Path) {
    let path = socket.to_owned();
    let call = thread::spawn(move || viewer_call(&path, "giveBack", Duration::from_secs(60)));
    let announced = wait_event(
        handle,
        "hand_back_requested",
        Duration::from_secs(30),
        || call.is_finished(),
    );
    assert!(
        announced,
        "the worker announces the hand-back to the Core (the viewer call ended early: {:?}; worker {:?} {:?})",
        if call.is_finished() {
            Some(call.join().expect("viewer call"))
        } else {
            None
        },
        handle.status(),
        handle.ended()
    );
    let returned = handle.request("return_control", json!({}), opts(60_000));
    assert_eq!(
        returned.result.as_ref().map(|r| r["returned"].clone()),
        Some(json!(true)),
        "{returned:?}"
    );
    let verdict = handle.request(
        "hand_back_verdict",
        json!({ "granted": true }),
        opts(10_000),
    );
    assert!(verdict.is_ok(), "{verdict:?}");
    assert_eq!(
        call.join().expect("viewer call"),
        Ok(json!(204)),
        "the person's request to return control is answered"
    );
}

fn observe(handle: &WorkerHandle) -> String {
    let pages = handle.request("pages", json!({}), opts(10_000));
    let page = pages.result.expect("pages")["pageIds"][0]
        .as_str()
        .expect("one page after the hand-back")
        .to_owned();
    let observed = handle.request(
        "observe",
        json!({ "pageId": page, "input": { "view": "compact" } }),
        opts(30_000),
    );
    observed.result.expect("observe result").to_string()
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback sockets"]
fn a_registered_site_opens_hands_back_snapshots_and_restores() {
    let site = Site::start();
    let policy = Arc::new(Policy {
        asked: Mutex::new(Vec::new()),
    });
    let sup = worker_supervisor(Arc::clone(&policy));

    // ---- first worker: open, hand back, snapshot, dispose ----
    let first = spawn(&sup);
    let allocated = first.request("allocate", json!({}), opts(30_000));
    assert!(allocated.is_ok(), "allocate: {allocated:?}");
    let directory = first.verified_profile().expect("the directory is verified");

    let open = first.request("open", open_arguments(&site, None), opts(90_000));
    assert!(open.is_ok(), "open: {open:?}");
    let opened = open.result.expect("open result");
    assert_eq!(opened["status"], "OK", "{opened}");
    assert_eq!(opened["viewer"]["socket"], "viewer.sock");
    assert_eq!(opened["pageIds"], json!([]), "no AI page before hand-back");
    let socket = directory.join("viewer.sock");
    let mode = std::fs::metadata(&socket)
        .expect("socket")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "the viewer socket is owner-only");

    // Operations of the AI are refused while the person holds the browser.
    let refused = first.request(
        "observe",
        json!({ "pageId": "none", "input": { "view": "compact" } }),
        opts(10_000),
    );
    assert_eq!(
        refused.result.as_ref().map(|r| r["status"].clone()),
        Some(json!("AUTH_REQUIRED")),
        "{refused:?}"
    );

    hand_back(&first, &socket);
    let text = observe(&first);
    assert!(text.contains("Dashboard anonymous"), "{text}");
    assert!(
        policy
            .asked
            .lock()
            .unwrap()
            .iter()
            .any(|entry| entry == "alice:cdn-fixture.test"),
        "the Core was asked about the site's own resource host: {:?}",
        policy.asked.lock().unwrap()
    );

    let snapshot = first.request("close", json!({ "phase": "snapshot" }), opts(30_000));
    assert!(snapshot.is_ok(), "{snapshot:?}");
    let saved = first.read_result(&snapshot).expect("snapshot result");
    assert_eq!(saved["status"], "OK", "{saved}");
    let state = saved["state"].clone();
    assert!(
        state["cookies"]
            .as_array()
            .is_some_and(|c| c.iter().any(|c| c["name"] == "session")),
        "the session cookie is in the snapshot: {state}"
    );
    assert!(
        state["origins"].to_string().contains("pref"),
        "localStorage is in the snapshot: {state}"
    );
    let disposed = first.request(
        "close",
        json!({ "phase": "dispose", "preserve": true }),
        opts(30_000),
    );
    assert!(disposed.is_ok(), "{disposed:?}");
    assert!(first.close(CloseMode::Graceful));

    // ---- second worker: restore from a staged handle ----
    let second = spawn(&sup);
    assert!(second.request("allocate", json!({}), opts(30_000)).is_ok());
    let handle = second.stage_state(&state).expect("the state is staged");
    let open = second.request(
        "open",
        open_arguments(&site, Some(handle.clone())),
        opts(90_000),
    );
    assert!(open.is_ok(), "open with restore: {open:?}");
    let opened = open.result.expect("open result");
    assert_eq!(opened["restore"]["outcome"], "RESTORED", "{opened}");
    // A restored session needs no sign-in: the binding proved it and the AI already has the page.
    assert_eq!(
        opened["pageIds"].as_array().map(Vec::len),
        Some(1),
        "the restored page is the AI's: {opened}"
    );
    let text = observe(&second);
    assert!(
        text.contains("Dashboard member"),
        "the restored cookie reached the site: {text}"
    );
    // A handle is read once: the staged file is gone.
    let staged = second
        .verified_profile()
        .expect("directory")
        .join(handle["id"].as_str().expect("id"));
    assert!(
        !staged.exists(),
        "the staged state is deleted after the read"
    );
    assert!(second
        .request(
            "close",
            json!({ "phase": "dispose", "preserve": false }),
            opts(30_000)
        )
        .is_ok());
    assert!(second.close(CloseMode::Graceful));
    assert_eq!(sup.scheduler().status().0, 0);
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback sockets"]
fn a_signed_in_browser_is_handed_to_the_person_and_back_with_its_page_and_sign_in() {
    let site = Site::start();
    let policy = Arc::new(Policy {
        asked: Mutex::new(Vec::new()),
    });
    let sup = worker_supervisor(Arc::clone(&policy));
    let worker = spawn(&sup);
    assert!(worker.request("allocate", json!({}), opts(30_000)).is_ok());
    let directory = worker
        .verified_profile()
        .expect("the directory is verified");
    let open = worker.request("open", open_arguments(&site, None), opts(90_000));
    assert!(open.is_ok(), "open: {open:?}");
    let socket = directory.join("viewer.sock");
    hand_back(&worker, &socket);
    let before = observe(&worker);
    assert!(before.contains("Dashboard anonymous"), "{before}");

    // The AI asks the person to take the browser: the same browser, with a viewer for one new lease.
    let handed = worker.request("reauthenticate", json!({}), opts(60_000));
    assert!(handed.is_ok(), "reauthenticate: {handed:?}");
    let answer = handed.result.expect("reauthenticate result");
    assert_eq!(answer["status"], "OK", "{answer}");
    assert_eq!(answer["viewer"]["socket"], "viewer.sock");
    // The AI has no page while the person has the browser, and a second hand-over changes nothing.
    let pages = worker.request("pages", json!({}), opts(10_000));
    assert_eq!(
        pages.result.expect("pages")["pageIds"],
        json!([]),
        "the AI has no page during the hand-over"
    );
    let refused = worker.request(
        "observe",
        json!({ "pageId": "none", "input": { "view": "compact" } }),
        opts(10_000),
    );
    assert_eq!(
        refused.result.as_ref().map(|r| r["status"].clone()),
        Some(json!("AUTH_REQUIRED")),
        "{refused:?}"
    );
    let again = worker.request("reauthenticate", json!({}), opts(60_000));
    assert_eq!(
        again.result.as_ref().map(|r| r["status"].clone()),
        Some(json!("BUSY")),
        "{again:?}"
    );

    // The person returns control the way a first sign-in does; the AI has the page and the sign-in back.
    hand_back(&worker, &socket);
    let after = observe(&worker);
    assert!(after.contains("Dashboard anonymous"), "{after}");
    let snapshot = worker.request("close", json!({ "phase": "snapshot" }), opts(30_000));
    let saved = worker.read_result(&snapshot).expect("snapshot result");
    assert!(
        saved["state"]["cookies"]
            .as_array()
            .is_some_and(|c| c.iter().any(|c| c["name"] == "session")),
        "the sign-in is still there: {saved}"
    );
    // The AI can ask again once it has the browser back.
    let once_more = worker.request("reauthenticate", json!({}), opts(60_000));
    assert_eq!(
        once_more.result.as_ref().map(|r| r["status"].clone()),
        Some(json!("OK")),
        "{once_more:?}"
    );
    assert!(worker
        .request(
            "close",
            json!({ "phase": "dispose", "preserve": false }),
            opts(30_000)
        )
        .is_ok());
    assert!(worker.close(CloseMode::Graceful));
    assert_eq!(sup.scheduler().status().0, 0);
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback sockets"]
fn a_hand_back_the_core_refuses_never_gives_the_ai_the_page() {
    let site = Site::start();
    let policy = Arc::new(Policy {
        asked: Mutex::new(Vec::new()),
    });
    let sup = worker_supervisor(policy);
    let worker = spawn(&sup);
    let open = worker.request("open", open_arguments(&site, None), opts(90_000));
    assert!(open.is_ok(), "open: {open:?}");
    let socket = worker
        .verified_profile()
        .expect("directory")
        .join("viewer.sock");

    // Nothing is waiting for a return yet, so neither answer is accepted.
    for (operation, args) in [
        ("return_control", json!({})),
        ("hand_back_verdict", json!({ "granted": true })),
    ] {
        let early = worker.request(operation, args, opts(10_000));
        assert_eq!(
            early.result.as_ref().map(|r| r["status"].clone()),
            Some(json!("INVALID_STATE")),
            "{operation} before the person asked: {early:?}"
        );
    }

    let path = socket.clone();
    let call = thread::spawn(move || viewer_call(&path, "giveBack", Duration::from_secs(60)));
    assert!(wait_event(
        &worker,
        "hand_back_requested",
        Duration::from_secs(30),
        || call.is_finished()
    ));
    // The Core could not verify the session: it refuses, and the browser stays with nobody.
    let verdict = worker.request(
        "hand_back_verdict",
        json!({ "granted": false }),
        opts(10_000),
    );
    assert!(verdict.is_ok(), "{verdict:?}");
    assert_eq!(
        call.join().expect("viewer call"),
        Ok(json!(409)),
        "the person's request is refused"
    );
    let pages = worker.request("pages", json!({}), opts(10_000));
    assert_eq!(
        pages.result.map(|r| r["pageIds"].clone()),
        Some(json!([])),
        "the AI has no page after a refused hand-back"
    );
    // The Core cannot make the worker return control after refusing.
    let late = worker.request("return_control", json!({}), opts(10_000));
    assert_eq!(
        late.result.as_ref().map(|r| r["status"].clone()),
        Some(json!("INVALID_STATE")),
        "{late:?}"
    );
    assert!(worker.close(CloseMode::Graceful));
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback sockets"]
fn a_registered_site_captures_previews_and_serves_artifact_bytes_by_the_worker() {
    let site = Site::start();
    let policy = Arc::new(Policy {
        asked: Mutex::new(Vec::new()),
    });
    let sup = worker_supervisor(Arc::clone(&policy));
    let worker = spawn(&sup);
    assert!(worker.request("allocate", json!({}), opts(30_000)).is_ok());
    let directory = worker.verified_profile().expect("directory");
    let open = worker.request("open", open_arguments(&site, None), opts(90_000));
    assert!(open.is_ok(), "open: {open:?}");
    let socket = directory.join("viewer.sock");

    // While the person holds the browser the AI has no page, so a capture has nothing to act on.
    let early = worker.request(
        "capture",
        json!({ "pageId": "none", "input": { "kind": "viewport", "resolution": "fhd" } }),
        opts(10_000),
    );
    assert_eq!(
        early.result.as_ref().map(|r| r["status"].clone()),
        Some(json!("AUTH_REQUIRED")),
        "{early:?}"
    );

    hand_back(&worker, &socket);
    let pages = worker.request("pages", json!({}), opts(10_000));
    let page = pages.result.expect("pages")["pageIds"][0]
        .as_str()
        .expect("a page after the hand-back")
        .to_owned();

    let capture = worker.request(
        "capture",
        json!({ "pageId": page, "input": { "kind": "viewport", "resolution": "fhd" } }),
        opts(60_000),
    );
    let result = capture.result.expect("capture result");
    let body = &result["body"];
    assert_eq!(body["status"], "OK", "{result}");
    let id = body["data"]["id"]
        .as_str()
        .or_else(|| body["id"].as_str())
        .unwrap_or_else(|| panic!("an artifact id in {body}"))
        .to_owned();

    let read = worker.request("read_artifact", json!({ "id": id }), opts(30_000));
    let read = worker.read_result(&read).expect("read result");
    assert_eq!(read["body"]["status"], "OK", "{read}");
    let encoded = read["body"]["data"]["bytes_base64"]
        .as_str()
        .unwrap_or_else(|| panic!("bytes in {read}"));
    // 0x89 'P' 'N' 'G' in base64: the stored original is the PNG the page rendered.
    assert!(encoded.starts_with("iVBORw0KGgo"), "{}", &encoded[..16]);

    let preview = worker.request(
        "preview",
        json!({ "pageId": page, "input": {} }),
        opts(30_000),
    );
    let preview = worker.read_result(&preview).expect("preview result");
    assert_eq!(preview["body"]["status"], "OK", "{preview}");
    let image = preview["body"]["image_base64"].as_str().expect("image");
    assert!(image.starts_with("/9j/"), "a JPEG preview");

    // An id that is not a stored artifact is refused, and a malformed one never reaches the store.
    let missing = worker.request(
        "read_artifact",
        json!({ "id": "00000000-0000-4000-8000-000000000000" }),
        opts(10_000),
    );
    assert_ne!(
        missing.result.as_ref().map(|r| r["body"]["status"].clone()),
        Some(json!("OK")),
        "{missing:?}"
    );
    let malformed = worker.request("read_artifact", json!({ "id": "../x" }), opts(10_000));
    assert_eq!(
        malformed
            .result
            .as_ref()
            .map(|r| r["body"]["status"].clone()),
        Some(json!("INVALID_INPUT")),
        "{malformed:?}"
    );
}

/// The artifact store of one binding, authenticated for the test's duration.
struct Open;

impl reach_artifact::Env for Open {
    fn now_ms(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64
    }

    fn new_id(&self) -> String {
        let mut bytes = [0u8; 16];
        std::fs::File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut bytes)
            .unwrap();
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        let h: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        format!(
            "{}-{}-{}-{}-{}",
            &h[0..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..32]
        )
    }

    fn authenticated(&self) -> bool {
        true
    }
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback sockets"]
fn the_core_takes_over_a_registered_workers_capture_without_encoding_and_the_worker_lets_go() {
    use reach_artifact::{
        ArtifactStore, Limits, ReadOptions, ReadOutcome, SharedUsage, StoreConfig,
    };
    let site = Site::start();
    let policy = Arc::new(Policy {
        asked: Mutex::new(Vec::new()),
    });
    let sup = worker_supervisor(Arc::clone(&policy));
    let worker = spawn(&sup);
    assert!(worker.request("allocate", json!({}), opts(30_000)).is_ok());
    let directory = worker.verified_profile().expect("directory");
    let open = worker.request("open", open_arguments(&site, None), opts(90_000));
    assert!(open.is_ok(), "open: {open:?}");
    hand_back(&worker, &directory.join("viewer.sock"));
    let pages = worker.request("pages", json!({}), opts(10_000));
    let page = pages.result.expect("pages")["pageIds"][0]
        .as_str()
        .expect("a page")
        .to_owned();
    let capture = worker.request(
        "capture",
        json!({ "pageId": page, "input": { "kind": "viewport", "resolution": "fhd" } }),
        opts(60_000),
    );
    let result = capture.result.expect("capture result");
    assert_eq!(result["body"]["status"], "OK", "{result}");
    let id = result["body"]["data"]["id"]
        .as_str()
        .expect("an artifact id")
        .to_owned();
    let before: Vec<_> = std::fs::read_dir(&directory)
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();

    // Take it: the description is the worker's own, the bytes are an open file, verified, not base64.
    let mut taken = worker.take_artifact(&id, opts(60_000)).expect("taken");
    assert_eq!(taken.metadata["id"], id.as_str());
    assert_eq!(taken.metadata["bytes"].as_u64(), Some(taken.export.size()));
    assert_eq!(
        taken.metadata["sha256"].as_str(),
        Some(taken.export.sha256())
    );
    // Its own copy is still the worker's until it is released: the worker still reads it.
    let still = worker.request("read_artifact", json!({ "id": id }), opts(30_000));
    assert_eq!(
        worker.read_result(&still).expect("read")["body"]["status"],
        "OK"
    );
    // The Core's store takes it over: its own id, the exact bytes, read back by range.
    let shared = Arc::new(SharedUsage::default());
    let spool = std::env::temp_dir().join(format!("reach-take-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&spool);
    std::fs::create_dir_all(&spool).unwrap();
    let mut store = ArtifactStore::new(
        Open,
        StoreConfig {
            origin: site.origin(),
            evict_delivered: false,
            spool: Some(reach_artifact::Spool::new(spool.clone(), shared.clone())),
            limits: Limits::default(),
            shared,
        },
    );
    let (size, sha) = (taken.export.size(), taken.export.sha256().to_owned());
    let adopted = store.adopt(&taken.metadata, &mut taken.export, size, &sha);
    assert_eq!(adopted.status, "OK", "{adopted:?}");
    drop(taken);
    let data = adopted.data.unwrap();
    let core_id = data["id"].as_str().unwrap().to_owned();
    assert_ne!(core_id, id, "the Core issues its own identity");
    assert_eq!(data["sha256"].as_str(), Some(sha.as_str()));
    assert_eq!(data["mime_type"], "image/png");
    match store.read(&core_id, &ReadOptions::default()) {
        ReadOutcome::Data { bytes, .. } => {
            assert_eq!(bytes[..8], [137, 80, 78, 71, 13, 10, 26, 10]);
            assert_eq!(bytes.len() as u64, size);
            assert_eq!(reach_supervisor::digest_hex(&bytes), sha);
        }
        other => panic!("{other:?}"),
    }
    // The worker lets go; the id is then unknown to it, and the exported file is gone.
    worker.drop_artifact(&id, opts(10_000)).expect("dropped");
    assert_eq!(
        worker.take_artifact(&id, opts(10_000)).err().as_deref(),
        Some("NOT_OBSERVED")
    );
    let gone = worker.request("read_artifact", json!({ "id": id }), opts(30_000));
    assert_ne!(
        worker.read_result(&gone).expect("read")["body"]["status"],
        "OK"
    );
    assert_eq!(
        worker.drop_artifact(&id, opts(10_000)).err().as_deref(),
        Some("NOT_OBSERVED")
    );
    // A malformed id never reaches the store; an unknown one is not observed.
    assert_eq!(
        worker.take_artifact("../x", opts(10_000)).err().as_deref(),
        Some("INVALID_INPUT")
    );
    assert_eq!(
        worker
            .take_artifact("00000000-0000-4000-8000-000000000000", opts(10_000))
            .err()
            .as_deref(),
        Some("NOT_OBSERVED")
    );
    let after: Vec<_> = std::fs::read_dir(&directory)
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert_eq!(
        before, after,
        "no export file stays in the worker's directory"
    );
    let _ = std::fs::remove_dir_all(&spool);
    assert!(worker.close(CloseMode::Graceful));
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback sockets"]
fn the_core_lends_a_file_to_a_registered_worker_which_holds_it_as_a_verified_upload() {
    let site = Site::start();
    let policy = Arc::new(Policy {
        asked: Mutex::new(Vec::new()),
    });
    let sup = worker_supervisor(Arc::clone(&policy));
    let worker = spawn(&sup);
    assert!(worker.request("allocate", json!({}), opts(30_000)).is_ok());
    let directory = worker.verified_profile().expect("directory");
    let open = worker.request("open", open_arguments(&site, None), opts(90_000));
    assert!(open.is_ok(), "open: {open:?}");
    hand_back(&worker, &directory.join("viewer.sock"));
    let before: Vec<_> = std::fs::read_dir(&directory)
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();

    // A file bigger than one chunk, lent from a reader: the worker's own record names a new upload with the same bytes.
    let bytes: Vec<u8> = (0..900_000u32).map(|n| (n % 241) as u8).collect();
    let sha = reach_supervisor::digest_hex(&bytes);
    let record = worker
        .put_artifact(
            "evidence.bin",
            "application/x-evidence",
            &mut bytes.as_slice(),
            bytes.len() as u64,
            &sha,
            opts(60_000),
        )
        .expect("lent");
    let id = record["id"].as_str().expect("an upload id").to_owned();
    assert_eq!(record["kind"], "upload", "{record}");
    assert_eq!(record["name"], "evidence.bin");
    assert_eq!(record["sha256"].as_str(), Some(sha.as_str()));
    assert_eq!(record["bytes"].as_u64(), Some(bytes.len() as u64));
    // The worker reads it back as the same upload.
    let read = worker.request(
        "read_artifact",
        json!({ "id": id, "offset": 0 }),
        opts(30_000),
    );
    let body = worker.read_result(&read).expect("read");
    assert_eq!(body["body"]["status"], "OK", "{body}");
    assert_eq!(body["body"]["data"]["range_start"], 0);
    assert_eq!(
        body["body"]["data"]["metadata"]["sha256"].as_str(),
        Some(sha.as_str())
    );
    // The staged file was consumed: nothing but what was there before stays in the worker's directory.
    let after: Vec<_> = std::fs::read_dir(&directory)
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert_eq!(
        before, after,
        "no staged file stays in the worker's directory"
    );

    // A file that is not what it is described as never reaches the worker and leaves nothing.
    let wrong = worker
        .put_artifact(
            "evidence.bin",
            "application/x-evidence",
            &mut bytes.as_slice(),
            bytes.len() as u64,
            &reach_supervisor::digest_hex(b"other"),
            opts(60_000),
        )
        .err();
    assert_eq!(wrong.as_deref(), Some("UPLOAD_FAILED"));
    assert_eq!(
        std::fs::read_dir(&directory).unwrap().count(),
        before.len(),
        "a refused import leaves no file"
    );

    // The worker lets the upload go when told to.
    worker.drop_artifact(&id, opts(10_000)).expect("dropped");
    let gone = worker.request("read_artifact", json!({ "id": id }), opts(30_000));
    assert_ne!(
        worker.read_result(&gone).expect("read")["body"]["status"],
        "OK"
    );
    assert_eq!(
        worker.drop_artifact(&id, opts(10_000)).err().as_deref(),
        Some("NOT_OBSERVED")
    );
    assert!(worker.close(CloseMode::Graceful));
}

/// The first object under `value` for which `wanted` holds.
fn find<'a>(value: &'a Value, wanted: &dyn Fn(&Value) -> bool) -> Option<&'a Value> {
    if wanted(value) {
        return Some(value);
    }
    match value {
        Value::Array(items) => items.iter().find_map(|item| find(item, wanted)),
        Value::Object(map) => map.values().find_map(|item| find(item, wanted)),
        _ => None,
    }
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback sockets"]
fn a_file_lent_by_the_core_reaches_a_real_page_through_its_file_input_with_the_same_bytes() {
    let site = Site::start();
    let policy = Arc::new(Policy {
        asked: Mutex::new(Vec::new()),
    });
    let sup = worker_supervisor(Arc::clone(&policy));
    let worker = spawn(&sup);
    assert!(worker.request("allocate", json!({}), opts(30_000)).is_ok());
    let directory = worker.verified_profile().expect("directory");
    let open = worker.request("open", open_arguments(&site, None), opts(90_000));
    assert!(open.is_ok(), "open: {open:?}");
    hand_back(&worker, &directory.join("viewer.sock"));

    // The file as the Core holds it, lent to the worker without any bytes in a control frame or an input spool.
    let bytes: Vec<u8> = (0..700_000u32).map(|n| (n % 239) as u8).collect();
    let sha = reach_supervisor::digest_hex(&bytes);
    let record = worker
        .put_artifact(
            "evidence.bin",
            "application/octet-stream",
            &mut bytes.as_slice(),
            bytes.len() as u64,
            &sha,
            opts(60_000),
        )
        .expect("lent");
    let id = record["id"].as_str().expect("an upload id").to_owned();

    let pages = worker.request("pages", json!({}), opts(10_000));
    let page = pages.result.expect("pages")["pageIds"][0]
        .as_str()
        .expect("one page after the hand-back")
        .to_owned();
    let navigated = worker.request(
        "navigate",
        json!({ "pageId": page, "input": { "surface": "page", "url": format!("{}/upload", site.origin()) } }),
        opts(60_000),
    );
    assert!(navigated.is_ok(), "navigate: {navigated:?}");
    let observed = worker.request(
        "observe",
        json!({ "pageId": page, "input": { "view": "interactive" } }),
        opts(30_000),
    );
    let observed = observed.result.expect("observe result");
    let control = find(&observed, &|value| {
        value["role"] == "file" && value["ref"].is_string()
    })
    .unwrap_or_else(|| panic!("the page's file input is observed: {observed}"));
    let revision = find(&observed, &|value| value["revision"].is_string())
        .map(|value| value["revision"].clone())
        .expect("a revision");
    let uploaded = worker.request(
        "act_ref",
        json!({ "pageId": page, "input": {
            "kind": "upload", "ref": control["ref"], "revision": revision, "file_ids": [id],
        } }),
        opts(60_000),
    );
    let answer = uploaded.result.expect("upload result");
    assert!(
        find(&answer, &|value| value["status"] == "OK").is_some(),
        "the page accepted the file: {answer}"
    );

    // What the page itself computed from the file it was given.
    let expected = format!("echo:evidence.bin:{}:{sha}", bytes.len());
    let mut seen = String::new();
    for _ in 0..40 {
        seen = worker
            .request(
                "observe",
                json!({ "pageId": page, "input": { "view": "compact" } }),
                opts(30_000),
            )
            .result
            .map(|value| value.to_string())
            .unwrap_or_default();
        if seen.contains(&expected) {
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }
    assert!(
        seen.contains(&expected),
        "the page saw the same name, size and bytes ({expected}): {seen}"
    );
    assert!(worker.close(CloseMode::Graceful));
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback sockets"]
fn one_member_holds_several_real_browsers_at_once_up_to_its_limit() {
    let site = Site::start();
    let policy = Arc::new(Policy {
        asked: Mutex::new(Vec::new()),
    });
    let scheduler = Arc::new(
        reach_scheduler::Scheduler::new(
            reach_scheduler::Limits {
                max_workers: 4,
                min_free_memory_bytes: 0,
                max_tree_rss_bytes: None,
                max_open_fds: None,
                max_spool_bytes: None,
                retry_after_seconds: 5,
                cpu: None,
            },
            common::usage as UsageFn,
        )
        .expect("scheduler")
        .with_member_workers(2),
    );
    let sup = worker_supervisor_with(policy, scheduler);
    // Two browsers of one member at the same time, each with its own profile, each signed in to the site on its own.
    let workers = [spawn(&sup), spawn(&sup)];
    let mut directories = Vec::new();
    for worker in &workers {
        assert!(worker.request("allocate", json!({}), opts(30_000)).is_ok());
        let directory = worker.verified_profile().expect("directory");
        let open = worker.request("open", open_arguments(&site, None), opts(90_000));
        assert!(open.is_ok(), "open: {open:?}");
        hand_back(worker, &directory.join("viewer.sock"));
        directories.push(directory);
    }
    assert_ne!(
        directories[0], directories[1],
        "each browser has its own profile"
    );
    for worker in &workers {
        let seen = observe(worker);
        assert!(
            !seen.is_empty(),
            "every browser answers while the other is open"
        );
    }
    // The member's own limit is the limit, not the host's: a third is refused, and starts nothing.
    let third = sup.spawn(
        WorkerKind::Browser,
        "alice",
        WorkerLimits {
            hello_timeout: Duration::from_secs(10),
            deadline_grace: Duration::from_secs(2),
            app_limit: 16,
            heartbeat: None,
        },
    );
    assert!(third.is_err(), "a third browser of the member is refused");
    // Closing one gives its place back.
    assert!(workers[0].close(CloseMode::Graceful));
    let again = spawn(&sup);
    assert!(again.close(CloseMode::Graceful));
    assert!(workers[1].close(CloseMode::Graceful));
}
