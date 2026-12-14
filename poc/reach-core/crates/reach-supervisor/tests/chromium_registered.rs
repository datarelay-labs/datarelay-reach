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
    let mut env: BTreeMap<String, String> = process_environment();
    env.retain(|key, _| ENVIRONMENT_ALLOW_LIST.contains(&key.as_str()));
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../worker-host/worker_main.mjs");
    let base = supervisor(2);
    Supervisor::new(
        Arc::clone(base.scheduler()),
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
