use super::*;
use reach_gateway::member::{self, MemberAuth};
use reach_supervisor::VirtualProcess;
use std::{
    cell::Cell,
    io::{Read, Write},
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
use worker_protocol::{encode_frame, FrameDecoder, Header, Kind, HEADER_BYTES};

pub(super) const PIN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const INVITATION: &str = "fixture-invitation-1234567890123456";
const ORIGIN: &str = "https://reach.example";

pub(super) fn records(ids: &[&str]) -> Vec<MemberRecord> {
    ids.iter()
        .map(|id| MemberRecord {
            id: (*id).to_owned(),
            code_hash: member::hash_invitation(&format!("{INVITATION}-{id}")).unwrap(),
        })
        .collect()
}

pub(super) fn target(alias: &str, host: &str, members: &[&str]) -> Value {
    json!({"alias": alias, "host": host, "port": 3389, "certificateSha256": PIN, "members": members})
}

pub(super) fn roster(cidrs: &[&str], targets: Vec<Value>) -> DesktopRoster {
    serde_json::from_value(json!({"allowCidrs": cidrs, "targets": targets})).unwrap()
}

// ---- targets ------------------------------------------------------------------------------------

#[test]
fn targets_isolate_members_and_resolve_by_id_or_alias_without_case() {
    let targets = Targets::new(
        &roster(
            &["10.0.0.0/8"],
            vec![
                target("AT Secu Windows Jumphost", "10.0.0.5", &["rick"]),
                target("Lab", "10.0.0.6", &["rick", "tester2"]),
            ],
        ),
        &records(&["rick", "tester2", "tester3"]),
    )
    .unwrap();
    assert_eq!(targets.for_member("rick").len(), 2);
    assert_eq!(targets.for_member("tester2").len(), 1);
    assert!(targets.for_member("tester3").is_empty());
    assert!(targets.for_member("nobody").is_empty());
    let jump = targets.resolve("rick", "at secu WINDOWS jumphost").unwrap();
    assert_eq!(jump.alias, "AT Secu Windows Jumphost");
    assert_eq!(
        jump.id,
        format!("{:x}", Sha256::digest("at secu windows jumphost"))
    );
    assert!(Arc::ptr_eq(
        &targets.resolve("rick", &jump.id).unwrap(),
        &jump
    ));
    // A member never resolves another member's desktop, by alias or by its ID.
    assert!(targets
        .resolve("tester2", "AT Secu Windows Jumphost")
        .is_none());
    assert!(targets.resolve("tester2", &jump.id).is_none());
    assert_eq!(jump.fingerprint_prefix(), &PIN[..12]);
}

#[test]
fn targets_refuse_every_unsafe_or_malformed_entry() {
    let members = records(&["rick", "tester2"]);
    let allow = ["10.0.0.0/8", "::1/128", "127.0.0.0/8", "fd00::/8"];
    let accepted = |targets: Vec<Value>| Targets::new(&roster(&allow, targets), &members).is_ok();
    assert!(accepted(vec![target("ok", "10.0.0.5", &["rick"])]));
    // The address policy: outside the allow-list, loopback and link-local even when allowed, names, zones.
    for host in [
        "192.168.1.5",
        "127.0.0.1",
        "::1",
        "169.254.1.1",
        "0.0.0.0",
        "224.0.0.1",
        "fe80::1",
        "ff02::1",
        "rdp.example.org",
        "10.0.0.5%eth0",
        "010.0.0.5",
        "",
    ] {
        assert!(
            !accepted(vec![target("t", host, &["rick"])]),
            "host {host:?}"
        );
    }
    // Aliases: empty, blank, control characters, too long.
    for alias in ["", "   ", "a\nb", "tab\there", &"x".repeat(65)] {
        assert!(
            !accepted(vec![target(alias, "10.0.0.5", &["rick"])]),
            "alias {alias:?}"
        );
    }
    assert!(accepted(vec![target(
        &"x".repeat(64),
        "10.0.0.5",
        &["rick"]
    )]));
    // Members: unknown, repeated. A desktop for nobody waits until an administrator chooses who may use it.
    assert!(accepted(vec![target("t", "10.0.0.5", &[])]));
    for list in [&["ghost"][..], &["rick", "rick"][..]] {
        assert!(!accepted(vec![target("t", "10.0.0.5", list)]), "{list:?}");
    }
    // Pins and ports.
    for pin in [&PIN[..63], &PIN.to_uppercase(), "zz"] {
        let mut entry = target("t", "10.0.0.5", &["rick"]);
        entry["certificateSha256"] = json!(pin);
        assert!(!accepted(vec![entry]), "pin {pin:?}");
    }
    let mut entry = target("t", "10.0.0.5", &["rick"]);
    entry["port"] = json!(0);
    assert!(serde_json::from_value::<DesktopRoster>(
        json!({"allowCidrs":["10.0.0.0/8"],"targets":[entry]})
    )
    .is_ok());
    assert!(!accepted(vec![entry]));
    // The same alias twice for one member, even with another case; for different members it is allowed.
    assert!(!accepted(vec![
        target("Lab", "10.0.0.5", &["rick"]),
        target("lab", "10.0.0.6", &["rick"]),
    ]));
    assert!(accepted(vec![
        target("Lab", "10.0.0.5", &["rick"]),
        target("lab", "10.0.0.6", &["tester2"]),
    ]));
    // More targets than are kept, or a malformed block.
    let many: Vec<Value> = (0..=registry::LIMIT)
        .map(|n| target(&format!("t{n}"), "10.0.0.5", &["rick"]))
        .collect();
    assert!(!accepted(many));
    // A new server has no network until an administrator allows one. A desktop of the file that nobody could reach is a mistake.
    assert!(Targets::new(&roster(&[], vec![]), &members).is_ok());
    let nowhere = vec![target("t", "10.0.0.5", &["rick"])];
    assert!(Targets::new(&roster(&[], nowhere), &members).is_err());
    assert!(Targets::new(&roster(&["10.0.0.0/33"], vec![]), &members).is_err());
    assert!(Targets::new(&roster(&["not-a-block"], vec![]), &members).is_err());
}

#[test]
fn unknown_or_credential_like_fields_make_the_roster_unreadable() {
    for extra in ["username", "password", "secret", "token", "domain", "other"] {
        let mut entry = target("t", "10.0.0.5", &["rick"]);
        entry[extra] = json!("x");
        assert!(
            serde_json::from_value::<DesktopRoster>(
                json!({"allowCidrs":["10.0.0.0/8"],"targets":[entry]})
            )
            .is_err(),
            "{extra}"
        );
    }
    assert!(serde_json::from_value::<DesktopRoster>(
        json!({"allowCidrs":["10.0.0.0/8"],"targets":[],"other":1})
    )
    .is_err());
}

#[test]
fn a_mapped_ipv4_block_of_at_least_96_bits_is_that_ipv4_block() {
    let members = records(&["rick"]);
    let reads = |cidr: &str, host: &str| {
        Targets::new(
            &roster(&[cidr], vec![target("t", host, &["rick"])]),
            &members,
        )
        .is_ok()
    };
    assert!(reads("::ffff:10.0.0.0/104", "10.1.2.3"));
    assert!(!reads("::ffff:10.0.0.0/104", "11.1.2.3"));
    // A mapped host is the IPv4 host it carries, so the IPv4 allow-list and forbidden ranges apply to it.
    assert!(reads("10.0.0.0/8", "::ffff:10.1.2.3"));
    assert!(!reads("0.0.0.0/0", "::ffff:127.0.0.1"));
    // A block shorter than /96 is not read as an IPv4 block.
    assert!(!reads("::ffff:0.0.0.0/80", "10.1.2.3"));
}

#[test]
fn the_secret_record_is_the_workers_exact_format_and_refuses_bad_fields() {
    let record = secret_record(b"alice", b"p\"w\\d", b"CORP").unwrap();
    let body = br#"{"username":"alice","password":"p\"w\\d","domain":"CORP"}"#;
    let mut expected = ((body.len() + 1) as u32).to_be_bytes().to_vec();
    expected.push(3);
    expected.extend_from_slice(body);
    assert_eq!(&**record, &expected[..]);
    // An empty domain is allowed; other empty fields and out-of-range sizes are not.
    assert!(secret_record(b"a", b"b", b"").is_some());
    assert!(secret_record(b"", b"b", b"").is_none());
    assert!(secret_record(b"a", b"", b"").is_none());
    assert!(secret_record(&[b'u'; 257], b"b", b"").is_none());
    assert!(secret_record(b"a", &[b'p'; 513], b"").is_none());
    assert!(secret_record(b"a", b"b", &[b'd'; 256]).is_none());
    assert!(secret_record(&[b'u'; 256], &[b'p'; 512], &[b'd'; 255]).is_some());
    // Control characters and invalid UTF-8 are refused; other Unicode passes unescaped.
    assert!(secret_record(b"a\n", b"b", b"").is_none());
    assert!(secret_record(b"a", b"b\0", b"").is_none());
    assert!(secret_record(&[0xff, 0xfe], b"b", b"").is_none());
    assert!(secret_record("용자".as_bytes(), "비밀".as_bytes(), b"").is_some());
    // The whole record stays within 2048 bytes even when every byte needs an escape.
    assert!(secret_record(&[b'"'; 256], &[b'"'; 512], &[b'"'; 255]).is_none());
}

// ---- a worker double ------------------------------------------------------------------------------

/// A protocol-v1 RDP worker on in-memory pipes: it answers HELLO, requests and GOODBYE like the real one and takes
/// the one-use credential record that is not a v1 frame.
struct Probe {
    dir: PathBuf,
    requests: Mutex<Vec<(String, Value)>>,
    secrets: Mutex<Vec<Vec<u8>>>,
    slow_text: AtomicBool,
    typed: AtomicUsize,
    cancelled: AtomicU64,
    writer: Mutex<Option<std::io::PipeWriter>>,
    generation: AtomicU64,
    process: Arc<VirtualProcess>,
    gone: AtomicBool,
    script: Script,
    /// The size of the desktop the worker shows; a resize changes it.
    desktop: Arc<Mutex<(u32, u32)>>,
}

/// What a scripted worker answers to one request.
struct Answer {
    status: String,
    result: Option<Value>,
    spool: Option<Value>,
}

impl Answer {
    fn bare(status: &str) -> Answer {
        Answer {
            status: status.to_owned(),
            result: None,
            spool: None,
        }
    }

    fn with(status: &str, result: Value) -> Answer {
        Answer {
            result: Some(result),
            ..Answer::bare(status)
        }
    }
}

type Handler = Arc<dyn Fn(&Probe, &str, &Value, u64) -> Option<Answer> + Send + Sync>;

#[derive(Clone)]
struct Script {
    connect: Arc<dyn Fn() -> (String, Option<Value>) + Send + Sync>,
    secret: Arc<dyn Fn(&Probe) + Send + Sync>,
    /// Answers to the operations of an active session; `None` leaves the default answer.
    request: Handler,
}

/// A PNG as far as the artifact store looks: its signature and header.
fn png_bytes(width: u32, height: u32) -> Vec<u8> {
    let mut out = vec![7u8; 4096];
    out[..8].copy_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);
    out[8..12].copy_from_slice(&13u32.to_be_bytes());
    out[12..16].copy_from_slice(b"IHDR");
    out[16..20].copy_from_slice(&width.to_be_bytes());
    out[20..24].copy_from_slice(&height.to_be_bytes());
    out
}

/// The answers of a worker that behaves: it takes every input, every hand-over and every resize, and captures a
/// 1920x1080 desktop whose newest revision is 7.
fn well_behaved(probe: &Probe, operation: &str, args: &Value, id: u64) -> Option<Answer> {
    match operation {
        "input_pointer" | "input_key" | "input_text" | "release_held" => {
            Some(Answer::bare("DELIVERED"))
        }
        "set_controller" => Some(Answer::bare("OK")),
        "resize" => {
            *probe.desktop.lock().unwrap() = (
                args["width"].as_u64().unwrap() as u32,
                args["height"].as_u64().unwrap() as u32,
            );
            Some(Answer::bare("OK"))
        }
        // Every input shows: the desktop has one more revision for each that was taken.
        "settle" => {
            let revision = probe.revision();
            let since = args.get("since_revision").and_then(Value::as_u64);
            let changed = since.is_some_and(|since| revision > since);
            let mut result = json!({"state": if changed { "changed" } else { "unchanged" },
                "revision": revision, "painted": revision, "waited_ms": 5});
            if changed {
                result["damage"] = json!({"x": 10, "y": 20, "width": 64, "height": 32});
                result["first_ms"] = json!(1);
                result["still_ms"] = json!(4);
            }
            Some(Answer::with("OK", result))
        }
        "capture" => {
            let desktop = *probe.desktop.lock().unwrap();
            Some(probe.frame(
                id,
                args,
                u64::from(desktop.0),
                u64::from(desktop.1),
                &png_bytes_for(args, desktop),
            ))
        }
        _ => None,
    }
}

/// The picture a capture of `args` holds: the damaged corner when cropped, the whole desktop otherwise.
fn png_bytes_for(args: &Value, desktop: (u32, u32)) -> Vec<u8> {
    let (width, height) = picture_of(args, desktop);
    png_bytes(width, height)
}

/// What the worker's picture measures for `args`: the region (or the damaged corner, or the desktop), then enlarged by `zoom`
/// or reduced so that its longest side is at most `max_edge`.
fn picture_of(args: &Value, desktop: (u32, u32)) -> (u32, u32) {
    let side = |region: &Value, name: &str| region[name].as_u64().unwrap() as u32;
    let (mut width, mut height) = match args.get("region") {
        Some(region) => (side(region, "width"), side(region, "height")),
        None if args.get("damage_only") == Some(&json!(true)) => (64, 32),
        None => desktop,
    };
    if let Some(times) = args.get("zoom").and_then(Value::as_u64) {
        (width, height) = (width * times as u32, height * times as u32);
    }
    if let Some(edge) = args.get("max_edge").and_then(Value::as_u64) {
        let longest = u64::from(width.max(height));
        if longest > edge {
            width = (u64::from(width) * edge / longest).max(1) as u32;
            height = (u64::from(height) * edge / longest).max(1) as u32;
        }
    }
    (width, height)
}

impl Script {
    fn standard() -> Self {
        Script {
            connect: Arc::new(|| ("OK".into(), Some(json!({"state": "auth_required"})))),
            secret: Arc::new(|probe| {
                probe.event("status", json!({"state": "authenticating"}));
                probe.event("status", json!({"state": "active"}));
            }),
            request: Arc::new(well_behaved),
        }
    }

    fn handling(
        mut self,
        handler: impl Fn(&Probe, &str, &Value, u64) -> Option<Answer> + Send + Sync + 'static,
    ) -> Self {
        self.request = Arc::new(handler);
        self
    }

    fn connect(mut self, status: &str, result: Option<Value>) -> Self {
        let status = status.to_owned();
        self.connect = Arc::new(move || (status.clone(), result.clone()));
        self
    }

    fn answering(mut self, answer: fn(&Probe)) -> Self {
        self.secret = Arc::new(answer);
        self
    }
}

impl Probe {
    /// The newest revision of a desktop that shows every input it took.
    fn revision(&self) -> u64 {
        let requests = self.requests.lock().unwrap();
        7 + requests
            .iter()
            .filter(|(operation, _)| operation.starts_with("input_"))
            .count() as u64
    }

    /// The size the worker shows, to be changed later than the request that asks for it.
    fn desktop_handle(&self) -> Arc<Mutex<(u32, u32)>> {
        self.desktop.clone()
    }

    fn send(&self, kind: Kind, id: u64, payload: &Value) {
        let bytes = encode_frame(
            Header {
                version: 1,
                kind: kind as u8,
                flags: 0,
                id,
                generation: self.generation.load(Ordering::SeqCst),
                deadline: 0,
            },
            &serde_json::to_vec(payload).unwrap(),
        )
        .unwrap();
        if let Some(writer) = self.writer.lock().unwrap().as_mut() {
            let _ = writer.write_all(&bytes);
            let _ = writer.flush();
        }
    }

    fn event(&self, name: &str, data: Value) {
        self.send(Kind::Event, 0, &json!({"event": name, "data": data}));
    }

    /// Writes `png` as the frame file of request `id` and answers as the worker does for a capture.
    fn frame(&self, id: u64, args: &Value, width: u64, height: u64, png: &[u8]) -> Answer {
        use std::os::unix::fs::PermissionsExt;
        if args.get("since_revision").and_then(Value::as_u64) == Some(7) {
            return Answer::bare("NOT_MODIFIED");
        }
        let cropped = args.get("damage_only") == Some(&json!(true));
        let damage = if cropped {
            json!({"x": 10, "y": 20, "width": 64, "height": 32})
        } else {
            json!({"x": 0, "y": 0, "width": width, "height": height})
        };
        let name = format!("{id:016x}");
        let path = self.dir.join("frames").join(&name);
        std::fs::write(&path, png).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        // A picture to work with is a JPEG here, and shows the newest revision. Evidence is a PNG.
        let working = args["format"] == "working";
        let newest = if working { self.revision() } else { 7 };
        let mut result = json!({"width": width, "height": height,
            "format": if working { "jpeg" } else { "png" },
            "capturedAt": "2026-12-15T01:02:03.004Z",
            "revision": args.get("revision").and_then(Value::as_u64).unwrap_or(newest),
            "damage": damage});
        if cropped {
            result["region"] = damage;
        }
        if let Some(region) = args.get("region") {
            result["region"] = region.clone();
        }
        if args.get("zoom").is_some() || args.get("max_edge").is_some() {
            let (picture_width, picture_height) = picture_of(args, (width as u32, height as u32));
            result["image"] = json!({"width": picture_width, "height": picture_height});
        }
        Answer {
            status: "OK".into(),
            result: Some(result),
            spool: Some(json!({"id": name,
                "ownerGeneration": self.generation.load(Ordering::SeqCst).to_string(),
                "mediaType": if working { "image/jpeg" } else { "image/png" },
                "sha256": format!("{:x}", Sha256::digest(png)),
                "byteLength": png.len().to_string()})),
        }
    }

    fn die(&self) {
        self.writer.lock().unwrap().take();
        self.process.exit();
        self.gone.store(true, Ordering::SeqCst);
    }

    fn secret_count(&self) -> usize {
        self.secrets.lock().unwrap().len()
    }

    fn operations(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .map(|(op, _)| op.clone())
            .collect()
    }
}

fn worker_loop(mut input: std::io::PipeReader, probe: Arc<Probe>) {
    loop {
        let mut head = [0u8; 5];
        if input.read_exact(&mut head).is_err() {
            break;
        }
        let size = u32::from_be_bytes(head[..4].try_into().unwrap()) as usize;
        if head[4] == 3 && head[0] == 0 {
            let mut rest = vec![0u8; size - 1];
            if input.read_exact(&mut rest).is_err() {
                break;
            }
            let mut record = head.to_vec();
            record.extend_from_slice(&rest);
            probe.secrets.lock().unwrap().push(record);
            (probe.script.secret.clone())(&probe);
            continue;
        }
        let mut header = [0u8; HEADER_BYTES];
        header[..5].copy_from_slice(&head);
        if input.read_exact(&mut header[5..]).is_err() {
            break;
        }
        let length = u32::from_be_bytes(header[32..].try_into().unwrap()) as usize;
        let mut frame = header.to_vec();
        frame.resize(HEADER_BYTES + length, 0);
        if input.read_exact(&mut frame[HEADER_BYTES..]).is_err() {
            break;
        }
        let mut frames = Vec::new();
        if FrameDecoder::default()
            .feed(&frame, |frame, size| frames.push((frame, size)))
            .is_err()
        {
            break;
        }
        for (frame, size) in frames {
            let kind = frame.header.kind;
            if kind == Kind::Hello as u8 {
                probe
                    .generation
                    .store(frame.header.generation, Ordering::SeqCst);
                probe.send(
                    Kind::HelloAck,
                    0,
                    &json!({"accepted": true, "version": 1, "workerKind": "rdp",
                            "capabilities": ["rdp-control"], "maxPayload": 4096,
                            "credit": {"frames": "64", "bytes": (64 * 4132).to_string()},
                            "clock": "monotonic-ms"}),
                );
            } else if kind == Kind::Cancel as u8 {
                probe.cancelled.store(frame.header.id, Ordering::SeqCst);
            } else if kind == Kind::Request as u8 {
                probe.send(
                    Kind::Credit,
                    0,
                    &json!({"frames": "1", "bytes": size.to_string()}),
                );
                let operation = frame.payload["operation"]
                    .as_str()
                    .unwrap_or("?")
                    .to_owned();
                let args = frame.payload["args"].clone();
                probe
                    .requests
                    .lock()
                    .unwrap()
                    .push((operation.clone(), args.clone()));
                if operation == "input_text" && probe.slow_text.load(Ordering::SeqCst) {
                    let probe = probe.clone();
                    let id = frame.header.id;
                    let count = args["text"].as_str().unwrap().chars().count();
                    std::thread::spawn(move || {
                        for sent in (0..count).step_by(8) {
                            if probe.cancelled.load(Ordering::SeqCst) == id {
                                probe.send(
                                    Kind::Response,
                                    id,
                                    &json!({"status":"UNKNOWN","result":{"typed":sent}}),
                                );
                                return;
                            }
                            std::thread::sleep(Duration::from_millis(25));
                            probe.typed.fetch_add(8.min(count - sent), Ordering::SeqCst);
                        }
                        probe.send(Kind::Response, id, &json!({"status":"DELIVERED"}));
                    });
                    continue;
                }
                let scripted = (probe.script.request)(&probe, &operation, &args, frame.header.id);
                let (status, result, spool) = if let Some(answer) = scripted {
                    (answer.status, answer.result, answer.spool)
                } else if operation == "connect" {
                    let (status, result) = (probe.script.connect)();
                    (status, result, None)
                } else {
                    (
                        "OK".to_owned(),
                        Some(json!({"state": "disconnected"})),
                        None,
                    )
                };
                let mut payload = json!({"status": status});
                if let Some(result) = result {
                    payload["result"] = result;
                }
                if let Some(spool) = spool {
                    payload["spool"] = spool;
                }
                probe.send(Kind::Response, frame.header.id, &payload);
            } else if kind == Kind::Goodbye as u8 {
                probe.send(Kind::Goodbye, 0, &json!({}));
                probe.die();
                return;
            }
        }
    }
    probe.die();
}

struct Fake {
    /// One private directory per worker, as the real spawner makes them.
    root: tempfile::TempDir,
    script: Mutex<Script>,
    probes: Mutex<Vec<Arc<Probe>>>,
    refuse: Mutex<Option<Failure>>,
    spawned: AtomicUsize,
}

impl Fake {
    fn new() -> Arc<Self> {
        Arc::new(Fake {
            root: tempfile::tempdir().unwrap(),
            script: Mutex::new(Script::standard()),
            probes: Mutex::default(),
            refuse: Mutex::default(),
            spawned: AtomicUsize::new(0),
        })
    }

    fn script(&self, script: Script) {
        *self.script.lock().unwrap() = script;
    }

    fn probe(&self, index: usize) -> Arc<Probe> {
        self.probes.lock().unwrap()[index].clone()
    }

    fn last(&self) -> Arc<Probe> {
        self.probes.lock().unwrap().last().unwrap().clone()
    }
}

impl Spawner for Fake {
    fn spawn(&self, member: &str) -> Result<Arc<Live>, Failure> {
        if let Some(failure) = self.refuse.lock().unwrap().take() {
            return Err(failure);
        }
        let (c2w_r, c2w_w) = std::io::pipe().unwrap();
        let (w2c_r, w2c_w) = std::io::pipe().unwrap();
        let process = VirtualProcess::new();
        let dir = self
            .root
            .path()
            .join(self.spawned.load(Ordering::SeqCst).to_string());
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(dir.join("frames"))
            .unwrap();
        let probe = Arc::new(Probe {
            dir: dir.clone(),
            requests: Mutex::default(),
            secrets: Mutex::default(),
            slow_text: AtomicBool::default(),
            typed: AtomicUsize::default(),
            cancelled: AtomicU64::default(),
            writer: Mutex::new(Some(w2c_w)),
            generation: AtomicU64::new(0),
            process: process.clone(),
            gone: AtomicBool::new(false),
            script: self.script.lock().unwrap().clone(),
            desktop: Arc::new(Mutex::new((1920, 1080))),
        });
        self.probes.lock().unwrap().push(probe.clone());
        self.spawned.fetch_add(1, Ordering::SeqCst);
        {
            let probe = probe.clone();
            std::thread::spawn(move || worker_loop(c2w_r, probe));
        }
        let scheduler = Scheduler::new(
            Limits {
                max_workers: 1,
                min_free_memory_bytes: 0,
                max_tree_rss_bytes: None,
                max_open_fds: None,
                max_spool_bytes: None,
                retry_after_seconds: 5,
                cpu: None,
            },
            LinuxUsageReader,
        )
        .unwrap();
        let supervisor = Supervisor::new(Arc::new(scheduler), SupervisorConfig::default());
        let handle = supervisor
            .attach(
                WorkerKind::Rdp,
                member,
                WorkerLimits {
                    hello_timeout: Duration::from_secs(3),
                    ..WorkerLimits::default()
                },
                Box::new(w2c_r),
                Box::new(c2w_w),
                process,
            )
            .map_err(|_| Failure::Hello)?;
        Ok(Live::new(handle, Some(dir)))
    }
}

thread_local! {
    static NOW: Cell<u64> = const { Cell::new(0) };
}

fn clock() -> u64 {
    NOW.with(Cell::get)
}

fn advance(ms: u64) {
    NOW.with(|now| now.set(now.get() + ms));
}

struct Harness {
    fake: Arc<Fake>,
    manager: Arc<Manager>,
    desktop: Desktop,
    targets: Arc<Targets>,
    auth: MemberAuth,
}

fn harness(capacity: usize, member_capacity: usize) -> Harness {
    harness_with(
        capacity,
        member_capacity,
        Arc::new(super::policy::MemoryLedger::default()),
    )
}

/// A harness whose failed-attempt record is `store`, which a second harness may share (a restart).
fn harness_with(
    capacity: usize,
    member_capacity: usize,
    store: Arc<dyn super::policy::LedgerStore>,
) -> Harness {
    NOW.with(|now| now.set(0));
    let targets = Arc::new(
        Targets::new(
            &roster(
                &["10.0.0.0/8"],
                vec![
                    target("Jump", "10.0.0.5", &["rick"]),
                    target("Lab", "10.0.0.6", &["rick", "tester2"]),
                    target("Third", "10.0.0.7", &["rick"]),
                    target("Fourth", "10.0.0.8", &["rick"]),
                ],
            ),
            &records(&["rick", "tester2"]),
        )
        .unwrap(),
    );
    let fake = Fake::new();
    let manager = Manager::with_ledger(
        targets.clone(),
        fake.clone(),
        capacity,
        member_capacity,
        clock,
        Policies::builtin(),
        store,
    );
    // The members' sign-ins keep the same time as the sessions, so that a viewer that is left expires with them.
    let auth = MemberAuth::new(
        member::Config {
            clock,
            ..member::Config::new(ORIGIN.to_owned())
        },
        &records(&["rick", "tester2"]),
    )
    .unwrap();
    let desktop = Desktop::new(auth.clone(), targets.clone(), manager.clone());
    Harness {
        fake,
        manager,
        desktop,
        targets,
        auth,
    }
}

fn credentials(user: &[u8], password: &[u8]) -> Credentials {
    Credentials::from_parts(user, password, b"")
}

async fn eventually(mut condition: impl FnMut() -> bool) {
    for _ in 0..300 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("condition not reached");
}

impl Harness {
    fn row(&self, member: &str, alias: &str) -> Arc<Row> {
        self.targets.resolve(member, alias).unwrap()
    }

    async fn login(&self, member: &str, alias: &str) -> Outcome {
        self.manager
            .begin_login(member, &self.row(member, alias))
            .await
    }

    async fn submit(&self, member: &str, alias: &str, user: &[u8], password: &[u8]) -> Outcome {
        self.manager
            .submit(
                member,
                &self.row(member, alias),
                credentials(user, password),
            )
            .await
    }

    async fn submit_in(
        &self,
        member: &str,
        alias: &str,
        user: &[u8],
        password: &[u8],
        domain: &[u8],
    ) -> Outcome {
        self.manager
            .submit(
                member,
                &self.row(member, alias),
                Credentials::from_parts(user, password, domain),
            )
            .await
    }

    fn state(&self, member: &str, alias: &str) -> (&'static str, Option<&'static str>) {
        self.manager.state(member, &self.row(member, alias))
    }
}

/// A record that cannot be written.
struct Unwritable;

impl super::policy::LedgerStore for Unwritable {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        Ok(None)
    }

    fn save(&self, _: Vec<u8>) -> std::io::Result<()> {
        Err(std::io::Error::other("disk full"))
    }
}

#[test]
fn one_name_for_several_places_is_several_desktops() {
    let roster = roster(
        &["10.0.0.0/8"],
        vec![
            target("Lab", "10.0.0.6", &["rick"]),
            target("lab", "10.0.0.7", &["tester2"]),
            target("Jump", "10.0.0.5", &["rick", "tester2"]),
        ],
    );
    let targets = Targets::new(&roster, &records(&["rick", "tester2"])).unwrap();
    let row = |member: &str, name: &str| targets.resolve(member, name).unwrap();
    let (mine, theirs) = (row("rick", "Lab"), row("tester2", "lab"));
    assert_ne!(mine.id, theirs.id);
    assert_eq!(
        (mine.host.as_str(), theirs.host.as_str()),
        ("10.0.0.6", "10.0.0.7")
    );
    assert!(targets.resolve("rick", &theirs.id).is_none());
    assert_eq!(row("rick", "Jump").id, row("tester2", "Jump").id);
}

#[tokio::test]
async fn a_link_signs_in_only_at_the_place_it_was_made_for() {
    let h = harness(4, 2);
    let target = target_of(&h, "Jump");
    let moved = desktop_login::Target {
        authority: "another place".into(),
        ..target.clone()
    };
    let issue = |target| h.desktop.login.issue("rick", target);
    assert!(matches!(
        issue(moved).await,
        desktop_login::Issue::Status(_)
    ));
    assert!(matches!(
        issue(target).await,
        desktop_login::Issue::Login { .. }
    ));
}

#[tokio::test]
async fn what_cannot_be_cleaned_up_keeps_its_place_and_gives_it_back_when_it_can() {
    use std::os::unix::fs::PermissionsExt;
    let h = harness(1, 1);
    let row = active(&h, "Jump").await;
    let root = h.fake.root.path();
    let may = |mode| std::fs::set_permissions(root, std::fs::Permissions::from_mode(mode)).unwrap();
    // The worker's directory cannot be taken out of the one it is in.
    may(0o500);
    let (one, two) = tokio::join!(h.manager.close("rick", &row), h.manager.close("rick", &row));
    assert_eq!(
        (one, two),
        ("CLEANUP_FAILED", "CLEANUP_FAILED"),
        "nobody is told OK"
    );
    assert_eq!(h.manager.close("rick", &row).await, "CLEANUP_FAILED");
    assert_eq!(h.login("rick", "Lab").await.status, "SESSION_LIMIT");
    may(0o700);
    h.manager.tick().await;
    assert_eq!(h.manager.close("rick", &row).await, "OK");
    assert_eq!(h.login("rick", "Lab").await.status, "AUTH_REQUIRED");
}

#[tokio::test]
async fn an_old_end_does_not_take_a_new_session_with_it() {
    let h = harness(2, 2);
    let row = active(&h, "Jump").await;
    let key = ("rick".to_owned(), row.key());
    let old = h.manager.lock().sessions[&key].clone();
    assert_eq!(h.manager.close("rick", &row).await, "OK");
    active(&h, "Jump").await;
    assert!(h.manager.end_entries(vec![(key.clone(), old)]).await);
    assert_eq!(h.state("rick", "Jump").0, "active");
}

struct Damaged;

impl super::policy::LedgerStore for Damaged {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        Ok(Some(b"not a record".to_vec()))
    }
    fn save(&self, _: Vec<u8>) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn nobody_signs_in_on_a_record_that_could_not_be_read() {
    let h = harness_with(2, 2, Arc::new(Damaged));
    let answer = h.login("rick", "Jump").await;
    assert_eq!(answer.status, "RETRY_LATER");
    assert!(answer.retry_in_s.is_some_and(|wait| wait >= 30 * 60));
}

// ---- an active session: input, control, capture, resize, budget -------------------------------------

use super::control::{Actor, Controller, Input};
use super::drive::{CaptureRequest, Captured, Delivery};

/// A session that is active, with its row.
async fn active(h: &Harness, alias: &str) -> Arc<Row> {
    assert_eq!(h.login("rick", alias).await.status, "AUTH_REQUIRED");
    assert_eq!(
        h.submit("rick", alias, b"alice", b"pw").await.status,
        "ACTIVE"
    );
    h.row("rick", alias)
}

fn pointer(x: u64, y: u64) -> Input {
    Input::from_json(&json!({"type": "input_pointer", "action": "move", "x": x, "y": y})).unwrap()
}

fn keystroke() -> Input {
    Input::from_json(
        &json!({"type": "input_key", "action": "press", "key": "Enter", "modifiers": []}),
    )
    .unwrap()
}

fn typing() -> Input {
    Input::from_json(&json!({"type": "input_text", "text": "hello"})).unwrap()
}

fn requests_of(probe: &Probe, operation: &str) -> Vec<Value> {
    probe
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|(op, _)| op == operation)
        .map(|(_, args)| args.clone())
        .collect()
}

async fn first_frame(h: &Harness, row: &Arc<Row>) {
    let Captured::Stored { .. } = h
        .manager
        .capture("rick", row, CaptureRequest::default())
        .await
    else {
        panic!("the first capture should be kept");
    };
}

#[tokio::test]
async fn a_full_input_queue_reports_busy_without_sending() {
    let h = harness(4, 2);
    let row = active(&h, "Jump").await;
    first_frame(&h, &row).await;
    let entry = h.manager.lock().sessions.values().next().unwrap().clone();
    entry
        .waiting
        .store(super::MAX_PENDING_INPUTS, Ordering::Release);
    let Delivery::Rejected(reason) = h
        .manager
        .input("rick", &row, Actor::Ai, 0, pointer(5, 5))
        .await
    else {
        panic!()
    };
    assert_eq!(reason.name(), "SESSION_BUSY");
    assert!(requests_of(&h.fake.probe(0), "input_pointer").is_empty());
}

#[tokio::test]
async fn inputs_wait_for_the_first_frame_and_then_reach_the_worker_under_the_controllers_epoch() {
    let h = harness(4, 2);
    let row = active(&h, "Jump").await;
    let probe = h.fake.probe(0);
    // The desktop's size is not known before a frame: nothing is let through.
    assert_eq!(
        h.manager
            .input("rick", &row, Actor::Ai, 0, pointer(5, 5))
            .await,
        Delivery::Rejected(control::Rejection::NotReady)
    );
    assert!(requests_of(&probe, "input_pointer").is_empty());
    first_frame(&h, &row).await;
    assert_eq!(
        h.manager.controller("rick", &row),
        Some(Controller {
            owner: Actor::Ai,
            epoch: 0
        })
    );
    assert_eq!(
        h.manager
            .input("rick", &row, Actor::Ai, 0, pointer(100, 200))
            .await,
        Delivery::Delivered
    );
    assert_eq!(
        requests_of(&probe, "input_pointer"),
        [
            json!({"action": "move", "x": 100, "y": 200, "desktop_size": [1920, 1080], "controller": {"owner": "ai", "epoch": 0}})
        ]
    );
    assert_eq!(
        h.manager
            .input("rick", &row, Actor::Ai, 0, keystroke())
            .await,
        Delivery::Delivered
    );
    assert_eq!(
        h.manager.input("rick", &row, Actor::Ai, 0, typing()).await,
        Delivery::Delivered
    );
    assert_eq!(
        requests_of(&probe, "input_text"),
        [json!({"text": "hello", "controller": {"owner": "ai", "epoch": 0}})]
    );
    // Outside the desktop, from the wrong party, or at the wrong epoch: refused here, never sent.
    let sent = probe.operations().len();
    assert_eq!(
        h.manager
            .input("rick", &row, Actor::Ai, 0, pointer(1920, 0))
            .await,
        Delivery::Rejected(control::Rejection::OutOfBounds)
    );
    assert_eq!(
        h.manager
            .input("rick", &row, Actor::Human, 0, pointer(1, 1))
            .await,
        Delivery::Rejected(control::Rejection::NotController)
    );
    assert_eq!(
        h.manager
            .input("rick", &row, Actor::Ai, 1, pointer(1, 1))
            .await,
        Delivery::Rejected(control::Rejection::NotController)
    );
    assert_eq!(probe.operations().len(), sent);
    // Another member never reaches this member's desktop.
    assert_eq!(
        h.manager
            .input("tester2", &row, Actor::Ai, 0, pointer(1, 1))
            .await,
        Delivery::Rejected(control::Rejection::NotReady)
    );
    assert_eq!(h.state("rick", "Jump").0, "active");
}

#[tokio::test]
async fn control_moves_at_the_next_epoch_and_the_old_controller_is_refused() {
    let h = harness(4, 2);
    let row = active(&h, "Jump").await;
    first_frame(&h, &row).await;
    let probe = h.fake.probe(0);
    assert_eq!(
        h.manager.transfer("rick", &row, Actor::Human).await,
        Ok(Controller {
            owner: Actor::Human,
            epoch: 1
        })
    );
    // The worker was told first.
    assert_eq!(
        requests_of(&probe, "set_controller"),
        [json!({"owner": "human", "epoch": 1})]
    );
    assert_eq!(
        h.manager
            .input("rick", &row, Actor::Ai, 0, pointer(1, 1))
            .await,
        Delivery::Rejected(control::Rejection::NotController)
    );
    assert_eq!(
        h.manager
            .input("rick", &row, Actor::Human, 1, pointer(1, 1))
            .await,
        Delivery::Delivered
    );
    assert_eq!(
        requests_of(&probe, "input_pointer"),
        [json!({"action": "move", "x": 1, "y": 1, "controller": {"owner": "human", "epoch": 1}})]
    );
    assert_eq!(
        h.manager
            .input("rick", &row, Actor::Ai, 1, pointer(1, 1))
            .await,
        Delivery::Rejected(control::Rejection::NotController)
    );
    // Asking for what is already so changes nothing and tells the worker nothing.
    assert_eq!(
        h.manager.transfer("rick", &row, Actor::Human).await,
        Ok(Controller {
            owner: Actor::Human,
            epoch: 1
        })
    );
    assert_eq!(requests_of(&probe, "set_controller").len(), 1);
    assert_eq!(
        h.manager.transfer("rick", &row, Actor::Ai).await,
        Ok(Controller {
            owner: Actor::Ai,
            epoch: 2
        })
    );
    assert_eq!(
        h.manager
            .input("rick", &row, Actor::Ai, 2, keystroke())
            .await,
        Delivery::Delivered
    );
    // A session that is not active has nobody to hand control to.
    assert_eq!(
        h.manager
            .transfer("rick", &h.row("rick", "Lab"), Actor::Human)
            .await,
        Err("NOT_READY")
    );
}

#[tokio::test]
async fn a_hand_over_the_worker_cannot_confirm_ends_the_session_but_a_busy_worker_keeps_it() {
    let h = harness(4, 2);
    h.fake
        .script(Script::standard().handling(|probe, operation, args, id| {
            if operation == "set_controller" {
                return Some(Answer::bare(if args["epoch"] == 1 {
                    "BUSY"
                } else {
                    "BAD_CONTROL"
                }));
            }
            well_behaved(probe, operation, args, id)
        }));
    let row = active(&h, "Jump").await;
    first_frame(&h, &row).await;
    // Refused before it was dispatched: control stays where it was and the session goes on.
    assert_eq!(
        h.manager.transfer("rick", &row, Actor::Human).await,
        Err("NOT_READY")
    );
    assert_eq!(
        h.manager.controller("rick", &row),
        Some(Controller {
            owner: Actor::Ai,
            epoch: 0
        })
    );
    assert_eq!(h.state("rick", "Jump").0, "active");
    // After the epoch moves on in the worker's answers it is no longer "busy": the answer is not known to be sound,
    // so the desktop is not kept.
    h.fake
        .script(Script::standard().handling(|probe, operation, args, id| {
            if operation == "set_controller" {
                return Some(Answer::bare("WORKER_FAULT"));
            }
            well_behaved(probe, operation, args, id)
        }));
    let other = active(&h, "Lab").await;
    first_frame(&h, &other).await;
    assert_eq!(
        h.manager.transfer("rick", &other, Actor::Human).await,
        Err("BAD_CONTROL")
    );
    assert_eq!(
        h.state("rick", "Lab"),
        ("disconnected", Some("BAD_CONTROL"))
    );
    eventually(|| h.fake.probe(1).gone.load(Ordering::SeqCst)).await;
    assert_eq!(
        h.manager
            .input("rick", &other, Actor::Ai, 0, pointer(1, 1))
            .await,
        Delivery::Rejected(control::Rejection::NotReady)
    );
}

#[tokio::test]
async fn what_the_worker_says_about_an_input_is_reported_as_it_is_and_never_guessed() {
    let h = harness(4, 2);
    h.fake.script(
        Script::standard().handling(|probe, operation, args, id| match operation {
            "input_key" => Some(Answer::bare("UNKNOWN")),
            "input_text" => Some(Answer::with("REJECTED", json!({"reason": "UNSUPPORTED"}))),
            "input_pointer" => Some(match args["x"].as_u64() {
                Some(1) => Answer::bare("BUSY"),
                Some(2) => Answer::bare("DEADLINE_EXCEEDED"),
                Some(3) => Answer::with("REJECTED", json!({"reason": "NOT_CONTROLLER"})),
                _ => Answer::with("REJECTED", json!({"reason": "because"})),
            }),
            _ => well_behaved(probe, operation, args, id),
        }),
    );
    let row = active(&h, "Jump").await;
    first_frame(&h, &row).await;
    let send = |input: Input| h.manager.input("rick", &row, Actor::Ai, 0, input);
    assert_eq!(send(keystroke()).await, Delivery::Unknown);
    assert_eq!(
        send(typing()).await,
        Delivery::Rejected(control::Rejection::Unsupported)
    );
    // Refused before dispatch is a refusal; a deadline may have followed effects, so it is unknown.
    assert_eq!(
        send(pointer(1, 0)).await,
        Delivery::Rejected(control::Rejection::NotReady)
    );
    assert_eq!(send(pointer(2, 0)).await, Delivery::Unknown);
    assert_eq!(
        send(pointer(3, 0)).await,
        Delivery::Rejected(control::Rejection::NotController)
    );
    assert_eq!(h.state("rick", "Jump").0, "active");
    // A refusal that gives no reason the worker may give is a worker that cannot be trusted.
    assert_eq!(send(pointer(4, 0)).await, Delivery::Unknown);
    assert_eq!(
        h.state("rick", "Jump"),
        ("disconnected", Some("BAD_CONTROL"))
    );
}

#[tokio::test]
async fn a_capture_is_checked_against_what_was_asked_and_the_file_the_worker_wrote() {
    let h = harness(4, 2);
    let row = active(&h, "Jump").await;
    let probe = h.fake.probe(0);
    let Captured::Stored {
        frame,
        stored,
        delivery,
    } = h
        .manager
        .capture("rick", &row, CaptureRequest::default())
        .await
    else {
        panic!("kept");
    };
    assert_eq!((frame.width, frame.height, frame.revision), (1920, 1080, 7));
    assert_eq!((stored.status, delivery), ("OK", "capture"));
    assert!(stored.data.is_some());
    assert_eq!(requests_of(&probe, "capture"), [json!({"format": "png"})]);
    // The file was consumed: a frame is read once.
    assert!(std::fs::read_dir(probe.dir.join("frames"))
        .unwrap()
        .next()
        .is_none());
    // Nothing newer than revision 7.
    assert!(matches!(
        h.manager
            .capture(
                "rick",
                &row,
                CaptureRequest {
                    since: Some(7),
                    ..CaptureRequest::default()
                }
            )
            .await,
        Captured::NotModified
    ));
    // The damaged part alone.
    let Captured::Stored { frame, stored, .. } = h
        .manager
        .capture(
            "rick",
            &row,
            CaptureRequest {
                revision: Some(9),
                damage_only: true,
                ..CaptureRequest::default()
            },
        )
        .await
    else {
        panic!("kept");
    };
    assert_eq!(stored.status, "OK");
    assert_eq!(frame.revision, 9);
    assert_eq!(
        requests_of(&probe, "capture")[2],
        json!({"format": "png", "revision": 9, "damage_only": true})
    );
    assert_eq!(
        frame.region.map(|region| (region.width, region.height)),
        Some((64, 32))
    );
    // A request that contradicts itself never reaches the worker.
    let sent = probe.operations().len();
    for bad in [
        CaptureRequest {
            revision: Some(1),
            since: Some(1),
            ..CaptureRequest::default()
        },
        CaptureRequest {
            revision: Some(0),
            ..CaptureRequest::default()
        },
        CaptureRequest {
            since: Some(1 << 54),
            ..CaptureRequest::default()
        },
    ] {
        assert!(matches!(
            h.manager.capture("rick", &row, bad).await,
            Captured::Failed("BAD_CONTROL")
        ));
    }
    assert_eq!(probe.operations().len(), sent);
    assert_eq!(h.state("rick", "Jump").0, "active");
}

#[tokio::test]
async fn a_frame_that_is_not_what_the_worker_announced_ends_the_session() {
    // Each of these is a worker saying something it may not say.
    type Tamper = fn(&Probe, &Value, u64) -> Answer;
    let tampers: [(&str, Tamper); 3] = [
        ("a different digest", |probe, args, id| {
            let mut answer = probe.frame(id, args, 1920, 1080, &png_bytes(1920, 1080));
            answer.spool.as_mut().unwrap()["sha256"] = json!("00".repeat(32));
            answer
        }),
        ("a file of another size", |probe, args, id| {
            let mut answer = probe.frame(id, args, 1920, 1080, &png_bytes(1920, 1080));
            answer.spool.as_mut().unwrap()["byteLength"] = json!("4095");
            answer
        }),
        (
            "a picture of another size than it said",
            |probe, args, id| probe.frame(id, args, 1920, 1080, &png_bytes(800, 600)),
        ),
    ];
    // A handle that is not this request's or this worker's is refused by the link itself, which drops the worker.
    let foreign: [(&str, Tamper); 2] = [
        ("a handle of another request", |probe, args, id| {
            let mut answer = probe.frame(id, args, 1920, 1080, &png_bytes(1920, 1080));
            answer.spool.as_mut().unwrap()["id"] = json!(format!("{:016x}", id + 1));
            answer
        }),
        ("another worker's generation", |probe, args, id| {
            let mut answer = probe.frame(id, args, 1920, 1080, &png_bytes(1920, 1080));
            answer.spool.as_mut().unwrap()["ownerGeneration"] = json!("999999");
            answer
        }),
    ];
    for (what, tamper) in foreign {
        let h = harness(4, 2);
        h.fake.script(
            Script::standard().handling(move |probe, operation, args, id| {
                if operation == "capture" {
                    return Some(tamper(probe, args, id));
                }
                well_behaved(probe, operation, args, id)
            }),
        );
        let row = active(&h, "Jump").await;
        assert!(
            matches!(
                h.manager
                    .capture("rick", &row, CaptureRequest::default())
                    .await,
                Captured::Failed(_)
            ),
            "{what}"
        );
        eventually(|| h.state("rick", "Jump").0 == "disconnected").await;
        eventually(|| h.fake.probe(0).gone.load(Ordering::SeqCst)).await;
    }
    for (what, tamper) in tampers {
        let h = harness(4, 2);
        h.fake.script(
            Script::standard().handling(move |probe, operation, args, id| {
                if operation == "capture" {
                    return Some(tamper(probe, args, id));
                }
                well_behaved(probe, operation, args, id)
            }),
        );
        let row = active(&h, "Jump").await;
        let probe = h.fake.probe(0);
        assert!(
            matches!(
                h.manager
                    .capture("rick", &row, CaptureRequest::default())
                    .await,
                Captured::Failed("BAD_FRAME")
            ),
            "{what}"
        );
        assert_eq!(
            h.state("rick", "Jump"),
            ("disconnected", Some("BAD_FRAME")),
            "{what}"
        );
        eventually(|| probe.gone.load(Ordering::SeqCst)).await;
    }
    // The worker answered a capture it was not asked to answer with "not modified".
    let h = harness(4, 2);
    h.fake
        .script(Script::standard().handling(|probe, operation, args, id| {
            if operation == "capture" {
                return Some(Answer::bare("NOT_MODIFIED"));
            }
            well_behaved(probe, operation, args, id)
        }));
    let row = active(&h, "Jump").await;
    assert!(matches!(
        h.manager
            .capture("rick", &row, CaptureRequest::default())
            .await,
        Captured::Failed("BAD_FRAME")
    ));
    assert_eq!(h.state("rick", "Jump"), ("disconnected", Some("BAD_FRAME")));
    // A revision other than the one asked for.
    let h = harness(4, 2);
    h.fake
        .script(Script::standard().handling(|probe, operation, args, id| {
            if operation == "capture" {
                let mut answer = probe.frame(id, args, 1920, 1080, &png_bytes(1920, 1080));
                answer.result.as_mut().unwrap()["revision"] = json!(3);
                return Some(answer);
            }
            well_behaved(probe, operation, args, id)
        }));
    let row = active(&h, "Jump").await;
    assert!(matches!(
        h.manager
            .capture(
                "rick",
                &row,
                CaptureRequest {
                    revision: Some(4),
                    ..CaptureRequest::default()
                }
            )
            .await,
        Captured::Failed("BAD_FRAME")
    ));
}

#[tokio::test]
async fn a_frame_over_the_capture_limit_is_kept_as_a_file_in_the_session() {
    let h = harness(4, 2);
    h.fake
        .script(Script::standard().handling(|probe, operation, args, id| {
            if operation == "capture" {
                let mut big = png_bytes(1920, 1080);
                big.resize(9 * 1024 * 1024, 5);
                return Some(probe.frame(id, args, 1920, 1080, &big));
            }
            well_behaved(probe, operation, args, id)
        }));
    let row = active(&h, "Jump").await;
    let probe = h.fake.probe(0);
    let Captured::Stored {
        stored, delivery, ..
    } = h
        .manager
        .capture("rick", &row, CaptureRequest::default())
        .await
    else {
        panic!("kept");
    };
    assert_eq!((stored.status, delivery), ("OK", "file"));
    assert!(std::fs::read_dir(probe.dir.join("artifacts"))
        .unwrap()
        .next()
        .is_some());
    // The session's files go with the session.
    assert_eq!(h.manager.close("rick", &row).await, "OK");
    assert!(!probe.dir.exists());
    assert!(matches!(
        h.manager
            .capture("rick", &row, CaptureRequest::default())
            .await,
        Captured::Failed("NOT_READY")
    ));
}

#[tokio::test]
async fn a_resize_is_validated_spaced_and_leaves_the_gate_to_the_next_frame() {
    let h = harness(4, 2);
    let row = active(&h, "Jump").await;
    first_frame(&h, &row).await;
    let probe = h.fake.probe(0);
    for (width, height) in [
        (639, 480),
        (641, 480),
        (640, 479),
        (3842, 480),
        (640, 2162),
        (0, 0),
    ] {
        assert_eq!(
            h.manager.resize("rick", &row, width, height).await,
            Err("BAD_CONTROL"),
            "{width}x{height}"
        );
    }
    assert!(requests_of(&probe, "resize").is_empty());
    assert_eq!(h.manager.resize("rick", &row, 1280, 720).await, Ok(()));
    assert_eq!(
        requests_of(&probe, "resize"),
        [json!({"width": 1280, "height": 720})]
    );
    assert_eq!(
        h.manager.resize("rick", &row, 1024, 768).await,
        Err("RETRY_LATER")
    );
    assert_eq!(requests_of(&probe, "resize").len(), 1);
    advance(1_000);
    assert_eq!(h.manager.resize("rick", &row, 1024, 768).await, Ok(()));
    // Until a frame says otherwise the desktop is the size the gate last saw.
    assert_eq!(
        h.manager
            .input("rick", &row, Actor::Ai, 0, pointer(1919, 1079))
            .await,
        Delivery::Delivered
    );
    // A server that ended the session while the resize was on its way.
    h.fake
        .script(Script::standard().handling(|probe, operation, args, id| {
            if operation == "resize" {
                return Some(Answer::bare("DISCONNECTED_BY_SERVER"));
            }
            well_behaved(probe, operation, args, id)
        }));
    let other = active(&h, "Lab").await;
    assert_eq!(
        h.manager.resize("rick", &other, 1280, 720).await,
        Err("DISCONNECTED_BY_SERVER")
    );
    assert_eq!(
        h.state("rick", "Lab"),
        ("disconnected", Some("DISCONNECTED_BY_SERVER"))
    );
}

#[tokio::test]
async fn input_and_capture_keep_a_session_from_going_idle_but_not_past_its_lifetime() {
    let h = harness(4, 2);
    let row = active(&h, "Jump").await;
    first_frame(&h, &row).await;
    advance(IDLE - 1);
    assert_eq!(
        h.manager
            .input("rick", &row, Actor::Ai, 0, pointer(1, 1))
            .await,
        Delivery::Delivered
    );
    advance(IDLE - 1);
    first_frame(&h, &row).await;
    advance(IDLE - 1);
    h.manager.tick().await;
    assert_eq!(h.state("rick", "Jump").0, "active");
    // Left alone it goes idle ...
    advance(1);
    h.manager.tick().await;
    assert_eq!(h.state("rick", "Jump").0, "disconnected");
    // ... and however busy, it does not outlive its lifetime.
    let row = active(&h, "Lab").await;
    first_frame(&h, &row).await;
    let mut elapsed = 0;
    while elapsed + IDLE - 1 < LIFETIME {
        advance(IDLE - 1);
        elapsed += IDLE - 1;
        first_frame(&h, &row).await;
        h.manager.tick().await;
        assert_eq!(h.state("rick", "Lab").0, "active");
    }
    advance(LIFETIME - elapsed);
    h.manager.tick().await;
    assert_eq!(h.state("rick", "Lab").0, "disconnected");
}

#[tokio::test]
async fn a_deployment_says_how_long_a_desktop_may_go_unused_and_how_long_it_may_last() {
    let h = harness(4, 2);
    h.manager
        .limit_sessions(Some(30 * MINUTE), Some(8 * 60 * MINUTE));
    active(&h, "Jump").await;
    advance(30 * MINUTE - 1);
    h.manager.tick().await;
    assert_eq!(h.state("rick", "Jump").0, "active");
    advance(1);
    h.manager.tick().await;
    assert_eq!(h.state("rick", "Jump").0, "disconnected");
    let row = active(&h, "Lab").await;
    for _ in 0..16 {
        advance(29 * MINUTE);
        first_frame(&h, &row).await;
        h.manager.tick().await;
        assert_eq!(h.state("rick", "Lab").0, "active");
    }
    advance(16 * MINUTE);
    h.manager.tick().await;
    assert_eq!(h.state("rick", "Lab").0, "disconnected");
}

struct Gauge {
    over: AtomicBool,
    seen: Mutex<Vec<(Option<u32>, Vec<PathBuf>)>>,
}

impl budget::Meter for Gauge {
    fn measure(&self, pid: Option<u32>, spool: &[PathBuf]) -> budget::Usage {
        self.seen.lock().unwrap().push((pid, spool.to_vec()));
        budget::Usage {
            memory: Some(if self.over.load(Ordering::SeqCst) {
                budget::MEMORY_BYTES + 1
            } else {
                1
            }),
            files: Some(3),
            spool: 0,
        }
    }
}

#[tokio::test]
async fn a_session_over_its_budget_is_ended_by_the_tick_and_the_others_are_not() {
    let h = harness(4, 2);
    let gauge = Arc::new(Gauge {
        over: AtomicBool::new(false),
        seen: Mutex::default(),
    });
    h.manager.set_meter(gauge.clone());
    let row = active(&h, "Jump").await;
    // A session still waiting for its credentials is not measured: it holds no desktop yet.
    h.login("rick", "Lab").await;
    h.manager.tick().await;
    assert_eq!(h.state("rick", "Jump").0, "active");
    {
        let seen = gauge.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].1.len(), 2);
        assert!(seen[0].1[0].ends_with("frames") && seen[0].1[1].ends_with("artifacts"));
    }
    gauge.over.store(true, Ordering::SeqCst);
    h.manager.tick().await;
    assert_eq!(
        h.state("rick", "Jump"),
        ("disconnected", Some("SESSION_LIMIT"))
    );
    assert_eq!(h.state("rick", "Lab").0, "auth_required");
    eventually(|| h.fake.probe(0).gone.load(Ordering::SeqCst)).await;
    assert_eq!(
        h.manager
            .input("rick", &row, Actor::Ai, 0, pointer(1, 1))
            .await,
        Delivery::Rejected(control::Rejection::NotReady)
    );
    // The slot is free again.
    assert_eq!(h.login("rick", "Jump").await.status, "AUTH_REQUIRED");
}

// ---- sessions -----------------------------------------------------------------------------------

#[tokio::test]
async fn a_login_reaches_active_and_the_worker_gets_exactly_one_credential_record() {
    let h = harness(4, 2);
    assert_eq!(h.state("rick", "Jump"), ("none", None));
    let began = h.login("rick", "Jump").await;
    assert_eq!((began.status, began.retry_in_s), ("AUTH_REQUIRED", None));
    assert_eq!(
        h.state("rick", "Jump"),
        ("auth_required", Some("AUTH_REQUIRED"))
    );
    // The worker was told to verify the pinned endpoint and nothing else yet.
    let probe = h.fake.probe(0);
    assert_eq!(probe.operations(), ["connect"]);
    assert_eq!(
        probe.requests.lock().unwrap()[0].1,
        json!({"host": "10.0.0.5", "port": 3389, "certificateSha256": PIN})
    );
    assert_eq!(probe.secret_count(), 0);
    // A second login while waiting reuses the session.
    assert_eq!(h.login("rick", "Jump").await.status, "AUTH_REQUIRED");
    assert_eq!(h.fake.spawned.load(Ordering::SeqCst), 1);

    assert_eq!(
        h.submit("rick", "Jump", b"alice", b"p\"w").await.status,
        "ACTIVE"
    );
    assert_eq!(h.state("rick", "Jump"), ("active", Some("ACTIVE")));
    let secrets = probe.secrets.lock().unwrap().clone();
    let body = br#"{"username":"alice","password":"p\"w","domain":""}"#;
    assert_eq!(secrets.len(), 1);
    assert_eq!(&secrets[0][4..5], [3]);
    assert_eq!(&secrets[0][5..], &body[..]);
    // An active session is reported as such, without another worker or another credential.
    assert_eq!(h.login("rick", "Jump").await.status, "ACTIVE");
    assert_eq!(h.fake.spawned.load(Ordering::SeqCst), 1);
    assert_eq!(
        h.submit("rick", "Jump", b"alice", b"x").await.status,
        "NOT_AUTHENTICATING"
    );
    assert_eq!(probe.secret_count(), 1);
}

#[tokio::test]
async fn a_wrong_password_ends_the_session_and_a_typo_may_be_corrected_at_once() {
    let h = harness(4, 2);
    h.fake.script(Script::standard().answering(|probe| {
        probe.event("status", json!({"state": "authenticating"}));
        probe.event("error", json!({"code": "AUTH_FAILED"}));
    }));
    h.login("rick", "Jump").await;
    let first = h.submit("rick", "Jump", b"alice", b"wrong").await;
    assert_eq!(first.status, "AUTH_FAILED");
    let budget = first.budget.unwrap();
    assert_eq!(
        (budget.left, budget.of, budget.window_s, budget.shared),
        (1, 2, 1800, false)
    );
    assert_eq!(
        h.state("rick", "Jump"),
        ("disconnected", Some("AUTH_FAILED"))
    );
    eventually(|| h.fake.probe(0).gone.load(Ordering::SeqCst)).await;
    // The allowance is not spent: a new form is available at once, with no fixed cooldown.
    assert_eq!(h.login("rick", "Jump").await.status, "AUTH_REQUIRED");
    advance(60_000);
    let second = h.submit("rick", "Jump", b"alice", b"wrong again").await;
    assert_eq!(second.status, "AUTH_FAILED");
    assert_eq!(second.budget.unwrap().left, 0);
    eventually(|| h.fake.probe(1).gone.load(Ordering::SeqCst)).await;
    // Now the account waits until its oldest failure leaves the window, for this account only.
    let wait = h.login("rick", "Jump").await;
    assert_eq!((wait.status, wait.retry_in_s), ("RETRY_LATER", Some(1740)));
    assert_eq!(h.login("rick", "Lab").await.status, "AUTH_REQUIRED");
    advance(1_739_000);
    assert_eq!(h.login("rick", "Jump").await.retry_in_s, Some(1));
    advance(1_001);
    assert_eq!(h.login("rick", "Jump").await.status, "AUTH_REQUIRED");
}

#[tokio::test]
async fn worker_codes_map_to_the_fixed_vocabulary_and_only_a_known_lockout_makes_the_account_wait()
{
    for (sent, expected, waits) in [
        ("ACCOUNT_LOCKED", "ACCOUNT_LOCKED", true),
        ("ACCOUNT_DISABLED", "ACCOUNT_DISABLED", false),
        ("PASSWORD_EXPIRED", "PASSWORD_EXPIRED", false),
        ("ACCOUNT_RESTRICTED", "ACCOUNT_RESTRICTED", false),
        ("CERTIFICATE_MISMATCH", "CERTIFICATE_MISMATCH", false),
        ("SESSION_LIMIT", "SESSION_LIMIT", false),
        // The worker's answer is not one that is known, after the credentials were sent: not known to be refused.
        ("SOMETHING_ELSE", "AUTH_RESULT_UNKNOWN", false),
        ("BAD_SECRET", "AUTH_RESULT_UNKNOWN", false),
    ] {
        let h = harness(4, 2);
        h.fake.script(Script::standard().answering(match sent {
            "ACCOUNT_LOCKED" => |p| p.event("error", json!({"code": "ACCOUNT_LOCKED"})),
            "ACCOUNT_DISABLED" => |p| p.event("error", json!({"code": "ACCOUNT_DISABLED"})),
            "PASSWORD_EXPIRED" => |p| p.event("error", json!({"code": "PASSWORD_EXPIRED"})),
            "ACCOUNT_RESTRICTED" => |p| p.event("error", json!({"code": "ACCOUNT_RESTRICTED"})),
            "CERTIFICATE_MISMATCH" => |p| p.event("error", json!({"code": "CERTIFICATE_MISMATCH"})),
            "SESSION_LIMIT" => |p| p.event("error", json!({"code": "SESSION_LIMIT"})),
            "SOMETHING_ELSE" => |p| p.event("error", json!({"code": "SOMETHING_ELSE"})),
            _ => |p| p.event("error", json!({"code": "BAD_SECRET"})),
        }));
        h.login("rick", "Jump").await;
        assert_eq!(
            h.submit("rick", "Jump", b"a", b"b").await.status,
            expected,
            "{sent}"
        );
        let retried = h.login("rick", "Jump").await;
        assert_eq!(retried.status == "RETRY_LATER", waits, "{sent}");
        if waits {
            // A confirmed lockout is honoured for the configured hold.
            assert_eq!(retried.retry_in_s, Some(1800), "{sent}");
            advance(1_800_001);
            assert_eq!(h.login("rick", "Jump").await.status, "AUTH_REQUIRED");
        }
    }
}

#[tokio::test]
async fn a_capture_refusal_during_the_attempt_does_not_end_it() {
    let h = harness(4, 2);
    h.fake.script(Script::standard().answering(|probe| {
        probe.event("error", json!({"code": "NOT_READY"}));
        probe.event("status", json!({"state": "authenticating"}));
        probe.event("status", json!({"state": "active"}));
    }));
    h.login("rick", "Jump").await;
    assert_eq!(h.submit("rick", "Jump", b"a", b"b").await.status, "ACTIVE");
}

#[tokio::test]
async fn a_member_has_an_allowance_of_submissions_that_no_account_can_extend() {
    let h = harness(8, 4);
    // A refusal that is not about the password does not touch any account's budget, but it is still a submission.
    h.fake.script(Script::standard().answering(|probe| {
        probe.event("error", json!({"code": "CERTIFICATE_MISMATCH"}));
    }));
    for n in 0..12u8 {
        assert_eq!(h.login("rick", "Jump").await.status, "AUTH_REQUIRED", "{n}");
        let out = h.submit("rick", "Jump", &[b'a', b'a' + n], b"b").await;
        assert_eq!(out.status, "CERTIFICATE_MISMATCH", "{n}");
        assert_eq!(out.budget.unwrap().left, 2, "{n}");
        advance(1_000);
    }
    let wait = h.login("rick", "Lab").await;
    assert_eq!(wait.status, "RETRY_LATER");
    assert!(wait.retry_in_s.unwrap() > 3_000);
    // The other member has their own allowance.
    assert_eq!(h.login("tester2", "Lab").await.status, "AUTH_REQUIRED");
    advance(60 * 60_000);
    assert_eq!(h.login("rick", "Lab").await.status, "AUTH_REQUIRED");
}

#[tokio::test]
async fn a_worker_that_gives_up_an_active_session_ends_it_in_the_code_it_gave() {
    // A worker reports an error of its own accord only when the session cannot go on. The session must end in that code, not
    // stay "active" with a worker that is gone (every later tool call then fails as NOT_READY and says nothing of why).
    let h = harness(4, 2);
    h.login("rick", "Jump").await;
    h.submit("rick", "Jump", b"a", b"b").await;
    let probe = h.fake.probe(0);
    probe.event(
        "diagnostic",
        json!({"kind": "session_failed", "cause": "protocol_rejected", "stage": "reactivation_stage"}),
    );
    probe.event("error", json!({"code": "PROTOCOL_REJECTED"}));
    eventually(|| h.state("rick", "Jump").0 == "disconnected").await;
    assert_eq!(
        h.state("rick", "Jump"),
        ("disconnected", Some("PROTOCOL_REJECTED"))
    );
    eventually(|| probe.gone.load(Ordering::SeqCst)).await;
}

#[tokio::test]
async fn a_session_that_ends_under_a_step_says_so_in_the_word_it_ended_with() {
    // The worker takes the resize and then gives up the session (the server refused the new size): the capture that
    // follows is not told to wait (NOT_READY again and again); it is told the session is gone and why.
    let h = harness(4, 2);
    h.fake
        .script(Script::standard().handling(|probe, operation, args, id| {
            if operation == "resize" {
                probe.event("error", json!({"code": "PROTOCOL_REJECTED"}));
                // The session hears of it before the step is answered.
                std::thread::sleep(Duration::from_millis(400));
                return Some(Answer::bare("OK"));
            }
            well_behaved(probe, operation, args, id)
        }));
    let _ = active(&h, "Jump").await;
    let answer = drive(
        &h,
        "browser_capture",
        json!({"site_id": "Jump", "kind": "viewport", "resolution": "qhd"}),
    )
    .await;
    assert_eq!(answer["status"], "AUTH_REQUIRED", "{answer}");
    assert_eq!(answer["ended_by"], "PROTOCOL_REJECTED", "{answer}");
    assert_eq!(
        h.state("rick", "Jump"),
        ("disconnected", Some("PROTOCOL_REJECTED"))
    );
    // Later calls say the same, and the same cause stays in the session's state.
    let again = drive(
        &h,
        "browser_capture",
        json!({"site_id": "Jump", "kind": "viewport"}),
    )
    .await;
    assert_eq!(again["status"], "AUTH_REQUIRED", "{again}");
}

#[tokio::test]
async fn an_active_session_whose_worker_is_gone_without_a_word_does_not_go_on_saying_it_was_active()
{
    let h = harness(4, 2);
    let _ = active(&h, "Jump").await;
    assert_eq!(h.state("rick", "Jump"), ("active", Some("ACTIVE")));
    // A desktop that is open is what a restart of the Core would end: the deploy asks about it first.
    assert_eq!(h.manager.live_count(), 1);
    h.fake.probe(0).die();
    eventually(|| h.state("rick", "Jump").0 == "disconnected").await;
    assert_eq!(
        h.state("rick", "Jump"),
        ("disconnected", Some("CONNECT_FAILED"))
    );
    assert_eq!(h.manager.live_count(), 0);
}

#[tokio::test]
async fn a_server_side_disconnect_ends_an_active_session_and_removes_its_worker() {
    let h = harness(4, 2);
    h.login("rick", "Jump").await;
    h.submit("rick", "Jump", b"a", b"b").await;
    let probe = h.fake.probe(0);
    probe.event("error", json!({"code": "DISCONNECTED_BY_SERVER"}));
    eventually(|| h.state("rick", "Jump").0 == "disconnected").await;
    assert_eq!(
        h.state("rick", "Jump"),
        ("disconnected", Some("DISCONNECTED_BY_SERVER"))
    );
    eventually(|| probe.gone.load(Ordering::SeqCst)).await;
    // A new connection needs a fresh worker and a fresh human login.
    assert_eq!(h.login("rick", "Jump").await.status, "AUTH_REQUIRED");
    assert_eq!(h.fake.spawned.load(Ordering::SeqCst), 2);
    assert_eq!(h.fake.last().secret_count(), 0);
}

#[tokio::test]
async fn a_worker_that_dies_takes_its_session_down_without_a_status_of_success() {
    let h = harness(4, 2);
    h.login("rick", "Jump").await;
    h.fake.probe(0).die();
    eventually(|| h.state("rick", "Jump").0 == "disconnected").await;
    assert_eq!(h.state("rick", "Jump").1, Some("AUTH_REQUIRED"));
    // The same worker dying during the credential attempt is a failed attempt.
    h.fake
        .script(Script::standard().answering(|probe| probe.die()));
    h.login("rick", "Lab").await;
    assert_eq!(
        h.submit("rick", "Lab", b"a", b"b").await.status,
        "AUTH_RESULT_UNKNOWN"
    );
    assert_eq!(
        h.state("rick", "Lab"),
        ("disconnected", Some("AUTH_RESULT_UNKNOWN"))
    );
}

#[tokio::test]
async fn closing_ends_the_worker_and_is_safe_to_repeat() {
    let h = harness(4, 2);
    assert_eq!(h.manager.close("rick", &h.row("rick", "Jump")).await, "OK");
    h.login("rick", "Jump").await;
    h.submit("rick", "Jump", b"a", b"b").await;
    let probe = h.fake.probe(0);
    assert_eq!(h.manager.close("rick", &h.row("rick", "Jump")).await, "OK");
    assert_eq!(h.state("rick", "Jump").0, "disconnected");
    eventually(|| probe.gone.load(Ordering::SeqCst)).await;
    assert_eq!(h.manager.close("rick", &h.row("rick", "Jump")).await, "OK");
    // Another member's row is not this member's to close.
    assert_eq!(
        h.manager.close("tester2", &h.row("rick", "Jump")).await,
        "CONNECT_FAILED"
    );
}

#[tokio::test]
async fn capacity_is_kept_per_member_and_in_total_and_freed_when_a_session_ends() {
    let h = harness(2, 1);
    assert_eq!(h.login("rick", "Jump").await.status, "AUTH_REQUIRED");
    assert_eq!(h.login("rick", "Lab").await.status, "SESSION_LIMIT");
    assert_eq!(h.login("tester2", "Lab").await.status, "AUTH_REQUIRED");
    assert_eq!(h.fake.spawned.load(Ordering::SeqCst), 2);
    // The total is full for everyone until a worker is gone.
    let full = harness(1, 1);
    assert_eq!(full.login("rick", "Jump").await.status, "AUTH_REQUIRED");
    assert_eq!(full.login("tester2", "Lab").await.status, "SESSION_LIMIT");
    assert_eq!(
        full.manager.close("rick", &full.row("rick", "Jump")).await,
        "OK"
    );
    assert_eq!(full.login("tester2", "Lab").await.status, "AUTH_REQUIRED");
}

#[tokio::test]
async fn an_endpoint_that_does_not_verify_fails_closed_with_the_workers_code() {
    for (status, result, expected) in [
        ("CERTIFICATE_MISMATCH", None, "CERTIFICATE_MISMATCH"),
        ("CONNECT_TIMEOUT", None, "CONNECT_TIMEOUT"),
        ("PROTOCOL_REJECTED", None, "PROTOCOL_REJECTED"),
        ("UNHEARD_OF", None, "CONNECT_FAILED"),
        ("OK", Some(json!({"state": "idle"})), "CONNECT_FAILED"),
        ("OK", None, "CONNECT_FAILED"),
    ] {
        let h = harness(4, 2);
        h.fake.script(Script::standard().connect(status, result));
        assert_eq!(h.login("rick", "Jump").await.status, expected, "{status}");
        assert_eq!(h.state("rick", "Jump"), ("disconnected", Some(expected)));
        eventually(|| h.fake.probe(0).gone.load(Ordering::SeqCst)).await;
        assert_eq!(h.fake.probe(0).secret_count(), 0);
    }
}

#[tokio::test]
async fn a_worker_that_cannot_start_maps_to_a_fixed_result_and_frees_its_slot() {
    for (failure, expected) in [
        (Failure::Refused, "SESSION_LIMIT"),
        (Failure::Hello, "CONNECT_TIMEOUT"),
        (Failure::Binary, "CONNECT_FAILED"),
        (Failure::Launch, "CONNECT_FAILED"),
    ] {
        let h = harness(1, 1);
        *h.fake.refuse.lock().unwrap() = Some(failure);
        assert_eq!(h.login("rick", "Jump").await.status, expected);
        assert_eq!(h.state("rick", "Jump"), ("disconnected", Some(expected)));
        // The failure did not hold the only slot, and starting is not counted as an attempt.
        assert_eq!(h.login("rick", "Jump").await.status, "AUTH_REQUIRED");
    }
}

#[tokio::test]
async fn credentials_without_a_login_or_with_bad_fields_never_reach_a_worker() {
    let h = harness(4, 2);
    assert_eq!(
        h.submit("rick", "Jump", b"a", b"b").await.status,
        "NOT_AUTHENTICATING"
    );
    h.login("rick", "Jump").await;
    assert_eq!(
        h.submit("rick", "Jump", b"a\nb", b"b").await.status,
        "BAD_SECRET"
    );
    assert_eq!(h.fake.probe(0).secret_count(), 0);
    assert_eq!(
        h.state("rick", "Jump"),
        ("disconnected", Some("BAD_SECRET"))
    );
    eventually(|| h.fake.probe(0).gone.load(Ordering::SeqCst)).await;
    // A member cannot hand credentials to another member's session.
    h.login("rick", "Lab").await;
    let foreign = h
        .manager
        .submit("tester2", &h.row("tester2", "Lab"), credentials(b"a", b"b"))
        .await;
    assert_eq!(foreign.status, "NOT_AUTHENTICATING");
    assert_eq!(h.fake.last().secret_count(), 0);
    assert_eq!(h.state("rick", "Lab").0, "auth_required");
}

#[tokio::test]
async fn an_attempt_that_never_ends_is_reported_as_unknown_counted_and_closed() {
    let h = harness(4, 2);
    h.fake.script(Script::standard().answering(|_| ()));
    h.manager.set_auth_wait(Duration::from_millis(300));
    h.login("rick", "Jump").await;
    let started = std::time::Instant::now();
    assert_eq!(
        h.submit("rick", "Jump", b"a", b"b").await.status,
        "AUTH_RESULT_UNKNOWN"
    );
    assert!(started.elapsed() >= Duration::from_millis(300));
    assert_eq!(
        h.state("rick", "Jump"),
        ("disconnected", Some("AUTH_RESULT_UNKNOWN"))
    );
    eventually(|| h.fake.probe(0).gone.load(Ordering::SeqCst)).await;
}

#[tokio::test]
async fn an_idle_session_is_closed_by_the_tick_and_a_busy_one_is_not() {
    let h = harness(4, 2);
    h.login("rick", "Jump").await;
    advance(IDLE - 1);
    h.manager.tick().await;
    assert_eq!(h.state("rick", "Jump").0, "auth_required");
    advance(1);
    h.manager.tick().await;
    assert_eq!(h.state("rick", "Jump").0, "disconnected");
    eventually(|| h.fake.probe(0).gone.load(Ordering::SeqCst)).await;
    // An active session counts from its last touch (the credential hand-over), not from its start.
    h.login("rick", "Lab").await;
    advance(IDLE - 1);
    h.submit("rick", "Lab", b"a", b"b").await;
    advance(IDLE - 1);
    h.manager.tick().await;
    assert_eq!(h.state("rick", "Lab").0, "active");
    advance(1);
    h.manager.tick().await;
    assert_eq!(h.state("rick", "Lab").0, "disconnected");
}

#[tokio::test]
async fn remote_desktop_is_turned_off_and_on_while_everything_else_runs() {
    let h = harness(6, 3);
    let live = crate::operating::Live::installed(Value::Null);
    h.manager.bind_operating(live.clone());
    active(&h, "Jump").await;
    h.login("tester2", "Lab").await;
    assert_eq!(h.manager.live_count(), 2);

    live.decide(json!({"generation": 1, "desktop": {"enabled": false}}));
    // Nothing is opened from that moment on, and what is open ends with the next round and says why.
    assert_eq!(h.login("rick", "Lab").await.status, "DESKTOP_OFF");
    h.manager.tick().await;
    assert_eq!(h.manager.live_count(), 0);
    let listed = h.desktop.tool("rick", "desktop_list", &json!({})).await;
    assert_eq!(listed["status"], "DESKTOP_OFF", "{listed}");
    assert_eq!(
        h.submit("tester2", "Lab", b"a", b"b").await.status,
        "DESKTOP_OFF"
    );
    // Who has which desktop did not change.
    assert_eq!(h.row("rick", "Jump").alias, "Jump");

    live.decide(json!({"generation": 2}));
    active(&h, "Jump").await;
    assert_eq!(h.manager.live_count(), 1);
}

#[tokio::test]
async fn a_new_time_holds_for_open_desktops_and_one_desktop_can_have_its_own() {
    let h = harness(6, 3);
    let live = crate::operating::Live::installed(Value::Null);
    h.manager.bind_operating(live.clone());
    active(&h, "Jump").await;
    active(&h, "Lab").await;
    let jump = h.row("rick", "Jump").id.clone();
    advance(4 * MINUTE);
    live.decide(
        json!({"generation": 1, "desktop": {"idle_ms": 3 * MINUTE, "targets": {jump: {"idle_ms": 30 * MINUTE}}}}),
    );
    h.manager.tick().await;
    assert_eq!(h.state("rick", "Lab").0, "disconnected");
    assert_eq!(h.state("rick", "Jump").0, "active");
    // Somebody looks on all the time, as the viewer does. That is no use of the desktop, and it ends all the same.
    let cookie = sign_in(&h, "rick");
    let ask = || Ask {
        cookie: Some(&cookie),
        ..Ask::default()
    };
    let watch = format!(
        "/native-login/desktop-view/watch/{}",
        h.row("rick", "Jump").key()
    );
    let place = view(&h, "GET", &watch, ask()).await;
    let path = place.headers["location"].to_str().unwrap().to_owned();
    let proof = proof_of(&view(&h, "GET", &path, ask()).await);
    for minute in 4..30 {
        assert_eq!(
            h.state("rick", "Jump").0,
            "active",
            "after {minute} minutes"
        );
        advance(MINUTE);
        let frame = format!("{path}/frame");
        let seen = view(&h, "GET", &frame, asking(&cookie, &proof, None)).await;
        assert_eq!(seen.code, 200);
        h.manager.tick().await;
    }
    assert_eq!(h.state("rick", "Jump").0, "disconnected");
}

/// The number the deploy asks for before it restarts the Core is the number of sessions a restart would end. It follows every
/// way a session ends, for every member, and leaves nothing behind that would block a deploy for good.
#[tokio::test]
async fn the_count_the_deploy_asks_for_follows_every_way_a_desktop_session_ends() {
    let h = harness(6, 3);
    h.login("rick", "Jump").await;
    h.login("rick", "Lab").await;
    h.login("tester2", "Lab").await;
    assert_eq!(h.manager.live_count(), 3);
    // The person closes one.
    assert_eq!(h.manager.close("rick", &h.row("rick", "Jump")).await, "OK");
    assert_eq!(h.manager.live_count(), 2);
    // The server ends one that is signed in.
    h.submit("rick", "Lab", b"a", b"b").await;
    h.fake
        .probe(1)
        .event("error", json!({"code": "DISCONNECTED_BY_SERVER"}));
    eventually(|| h.manager.live_count() == 1).await;
    // Nobody touches the last one: it ends with its idle time, and nothing stale is left counting.
    advance(IDLE);
    h.manager.tick().await;
    assert_eq!(h.manager.live_count(), 0);
    // A session that begins afterwards counts again, and a shutdown ends it.
    h.login("rick", "Jump").await;
    assert_eq!(h.manager.live_count(), 1);
    assert!(h.manager.shutdown().await);
    assert_eq!(h.manager.live_count(), 0);
}

#[tokio::test]
async fn shutdown_ends_every_worker_and_refuses_new_sessions() {
    let h = harness(4, 2);
    h.login("rick", "Jump").await;
    h.login("tester2", "Lab").await;
    assert!(h.manager.shutdown().await);
    for index in 0..2 {
        eventually(|| h.fake.probe(index).gone.load(Ordering::SeqCst)).await;
    }
    assert_eq!(h.login("rick", "Lab").await.status, "CONNECT_FAILED");
    assert_eq!(
        h.submit("rick", "Jump", b"a", b"b").await.status,
        "NOT_AUTHENTICATING"
    );
    assert_eq!(h.fake.spawned.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_network_that_is_taken_away_ends_only_what_is_open_there_and_one_that_is_added_ends_nothing(
) {
    use reach_gateway::member::console::portal::{NetworkChange, NetworkImpact};
    let h = harness(4, 2);
    let root = tempfile::tempdir().unwrap();
    let store = reach_state::StateStore::open(root.path().join("state")).unwrap();
    h.targets
        .attach(store.clone(), Arc::new(registry::tests::Names(vec![])))
        .unwrap();
    active(&h, "Jump").await;
    active(&h, "Lab").await;
    h.login("tester2", "Lab").await;
    let change = |change| h.manager.change_networks("boss", 7, change, None);
    let add = |text: &str| NetworkChange::Add(text.into());
    for network in ["10.0.0.5", "192.0.2.0/24"] {
        let done = change(add(network)).await.unwrap();
        assert_eq!(done.impact, NetworkImpact::default());
    }
    assert_eq!(h.manager.live_count(), 3);
    // The narrow network goes on holding Jump. The two sessions on Lab are out of reach.
    let wide = NetworkChange::Remove("10.0.0.0/8".into());
    let impact = NetworkImpact {
        desktops: ["Lab", "Third", "Fourth"].map(String::from).to_vec(),
        sessions: 2,
        review: String::new(),
    };
    let mut seen = h.manager.network_impact(&wide).await.unwrap();
    let review = std::mem::take(&mut seen.review);
    assert_eq!(seen, impact);
    // A session ends after it was looked at: what was agreed to is not what would happen, and nothing does.
    let close = h.row("tester2", "Lab");
    assert_eq!(h.manager.close("tester2", &close).await, "OK");
    let agreed = |review: String| {
        let change = NetworkChange::Remove("10.0.0.0/8".into());
        h.manager.change_networks("boss", 7, change, Some(review))
    };
    assert_eq!(
        agreed(review.clone()).await,
        Err(reach_gateway::member::console::portal::NetworkRefusal::Changed)
    );
    assert_eq!(h.manager.live_count(), 2, "nothing else ended");
    h.login("tester2", "Lab").await;
    assert_eq!(
        h.manager.network_impact(&wide).await.unwrap().review,
        review
    );
    assert_eq!(h.manager.live_count(), 3, "looking ends nothing");
    let done = agreed(review).await.unwrap();
    assert_eq!((done.impact, done.clean), (impact, true));
    assert_eq!(h.state("rick", "Jump").0, "active");
    assert_eq!(h.manager.live_count(), 1);
    // Whoever still has it is refused by the network, and gets in again once it is allowed again.
    assert_eq!(h.login("rick", "Lab").await.status, "CONNECT_FAILED");
    change(add("10.0.0.6")).await.unwrap();
    assert_eq!(h.login("rick", "Lab").await.status, "AUTH_REQUIRED");
    assert_eq!(h.state("rick", "Jump").0, "active");
    let told = reach_gateway::member::journal::events(&store).unwrap();
    assert!(told.iter().any(|e| e.action == "desktop_sessions_ended"
        && e.target == "10.0.0.0/8"
        && e.summary.starts_with("2 open desktop sessions ended")));
}

#[tokio::test]
async fn a_file_read_again_ends_what_it_changed_and_nothing_else() {
    let h = harness(4, 3);
    active(&h, "Jump").await;
    active(&h, "Lab").await;
    active(&h, "Third").await;
    h.login("tester2", "Lab").await;
    let members = records(&["rick", "tester2"]);
    // Jump moved, Lab is not tester2's any more, Third stays as it is, Fourth is gone and a fifth is new.
    let next = roster(
        &["10.0.0.0/8", "192.0.2.0/24"],
        vec![
            target("Jump", "192.0.2.5", &["rick"]),
            target("Lab", "10.0.0.6", &["rick"]),
            target("Third", "10.0.0.7", &["rick"]),
            target("Fifth", "10.0.0.9", &["rick"]),
        ],
    );
    let others = h
        .targets
        .adopt(h.targets.read_file(&next, &members).unwrap());
    assert_eq!(others.len(), 2);
    assert_eq!(h.manager.end_what_changed(&others).await, (2, true));
    assert_eq!(h.manager.live_count(), 2);
    for alias in ["Lab", "Third"] {
        assert_eq!(h.state("rick", alias).0, "active", "{alias}");
    }
    assert_eq!(h.login("rick", "Jump").await.status, "AUTH_REQUIRED");
    assert!(h.targets.resolve("tester2", "Lab").is_none());
    assert!(h.targets.resolve("rick", "Fifth").is_some());
    // What cannot be used is refused as a whole.
    let wrong = roster(
        &["10.0.0.0/8"],
        vec![target("Jump", "192.0.2.5", &["rick"])],
    );
    assert!(h.targets.read_file(&wrong, &members).is_err());
}

#[tokio::test]
async fn closing_a_member_closes_only_that_members_desktops() {
    let h = harness(4, 2);
    h.login("rick", "Lab").await;
    h.login("tester2", "Lab").await;
    assert!(h.manager.close_member("rick").await);
    assert_eq!(h.state("rick", "Lab").0, "disconnected");
    assert_eq!(h.state("tester2", "Lab").0, "auth_required");
}

// ---- tools --------------------------------------------------------------------------------------

#[tokio::test]
async fn the_tools_list_log_in_and_close_a_members_desktops() {
    let h = harness(4, 2);
    let listed = h.desktop.tool("rick", "desktop_list", &json!({})).await;
    assert_eq!(listed["status"], "OK");
    let rows = listed["desktops"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    assert_eq!(
        rows[0],
        json!({"target_id": h.row("rick", "Jump").id, "alias": "Jump", "state": "none",
               "last_result": null, "control": "none"})
    );
    assert_eq!(
        h.desktop.tool("rick", "desktop_list", &Value::Null).await["status"],
        "OK"
    );
    assert_eq!(
        h.desktop.tool("tester2", "desktop_list", &json!({})).await["desktops"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        h.desktop
            .tool("rick", "desktop_list", &json!({"extra": 1}))
            .await,
        json!({"status": "INVALID_INPUT"})
    );

    let login = h
        .desktop
        .tool("rick", "desktop_login", &json!({"target": "jump"}))
        .await;
    assert_eq!(login["status"], "AUTH_REQUIRED");
    assert_eq!(login["expires_in_s"], 1800);
    let url = login["login_url"].as_str().unwrap();
    assert!(
        url.starts_with("https://reach.example/native-login/desktop/"),
        "{url}"
    );
    assert_eq!(
        url.len(),
        "https://reach.example/native-login/desktop/".len() + 43
    );
    // A link starts nothing: no session exists until the person submits, and the list says how far the link has come.
    assert_eq!(h.state("rick", "Jump").0, "none");
    assert_eq!(h.fake.spawned.load(Ordering::SeqCst), 0);
    let listed = h.desktop.tool("rick", "desktop_list", &json!({})).await;
    assert_eq!(listed["desktops"][0]["state"], "none");
    assert_eq!(listed["desktops"][0]["login"], "link_pending");
    assert_eq!(listed["desktops"][1]["login"], Value::Null);

    assert_eq!(
        h.desktop
            .tool("rick", "desktop_close", &json!({"target": "Jump"}))
            .await,
        json!({"status": "OK"})
    );
    assert_eq!(h.state("rick", "Jump").0, "none");
    let listed = h.desktop.tool("rick", "desktop_list", &json!({})).await;
    assert_eq!(listed["desktops"][0]["login"], Value::Null);
    // The closed desktop's login link is gone with it.
    assert_eq!(
        h.desktop
            .tool(
                "rick",
                "desktop_login",
                &json!({"target": h.row("rick", "Jump").id})
            )
            .await["status"],
        "AUTH_REQUIRED"
    );
}

#[tokio::test]
async fn the_tools_refuse_bad_input_unknown_targets_and_other_members_desktops() {
    let h = harness(4, 2);
    for (name, arguments) in [
        ("desktop_login", json!({})),
        ("desktop_login", Value::Null),
        ("desktop_login", json!({"target": ""})),
        ("desktop_login", json!({"target": "x".repeat(65)})),
        ("desktop_login", json!({"target": 5})),
        ("desktop_login", json!({"target": "Jump", "extra": true})),
        ("desktop_close", json!({"alias": "Jump"})),
        ("desktop_close", json!([])),
    ] {
        assert_eq!(
            h.desktop.tool("rick", name, &arguments).await,
            json!({"status": "INVALID_INPUT"}),
            "{name} {arguments}"
        );
    }
    for name in ["desktop_login", "desktop_close"] {
        assert_eq!(
            h.desktop
                .tool("rick", name, &json!({"target": "Nowhere"}))
                .await,
            json!({"status": "TARGET_UNAVAILABLE"})
        );
        // `Jump` exists, but not for this member.
        assert_eq!(
            h.desktop
                .tool("tester2", name, &json!({"target": "Jump"}))
                .await,
            json!({"status": "TARGET_UNAVAILABLE"})
        );
    }
    assert_eq!(h.fake.spawned.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_limited_login_reports_when_to_try_again() {
    let h = harness(4, 2);
    h.fake.script(
        Script::standard().answering(|probe| probe.event("error", json!({"code": "AUTH_FAILED"}))),
    );
    for _ in 0..2 {
        h.login("rick", "Jump").await;
        h.submit("rick", "Jump", b"a", b"b").await;
    }
    let reply = h
        .desktop
        .tool("rick", "desktop_login", &json!({"target": "Jump"}))
        .await;
    assert_eq!(reply, json!({"status": "RETRY_LATER", "retry_in_s": 1800}));
}

#[tokio::test]
async fn the_gateway_backend_acts_only_on_the_members_own_desktops() {
    use desktop_login::Backend as _;
    let h = harness(4, 2);
    let backend = super::Backend {
        targets: h.targets.clone(),
        manager: h.manager.clone(),
    };
    let jump = h.row("rick", "Jump");
    let shown = desktop_login::Target {
        id: jump.id.clone(),
        alias: jump.alias.clone(),
        session: None,
        fingerprint_prefix: jump.fingerprint_prefix().to_owned(),
        authority: jump.authority(),
    };
    assert_eq!(
        backend.begin("tester2", &shown).await.status,
        "CONNECT_FAILED"
    );
    assert_eq!(
        backend.check("tester2", &shown).await.status,
        "CONNECT_FAILED"
    );
    // A check starts nothing: no worker, no slot, no state.
    assert_eq!(backend.check("rick", &shown).await.status, "AUTH_REQUIRED");
    assert_eq!(h.fake.spawned.load(Ordering::SeqCst), 0);
    assert_eq!(h.state("rick", "Jump").0, "none");
    assert_eq!(backend.begin("rick", &shown).await.status, "AUTH_REQUIRED");
    assert_eq!(h.state("rick", "Jump").0, "auth_required");
    assert_eq!(
        backend
            .submit("tester2", &shown, credentials(b"a", b"b"))
            .await
            .status,
        "NOT_AUTHENTICATING"
    );
    assert_eq!(h.fake.probe(0).secret_count(), 0);
    assert!(backend.close_member("rick").await);
    assert_eq!(h.state("rick", "Jump").0, "disconnected");
}

// ---- real worker processes --------------------------------------------------------------------

fn spawner(root: &Path, script: &str, sha: Option<&str>) -> WorkerSpawner {
    let worker = root.join("worker.sh");
    fs::write(&worker, script).unwrap();
    fs::set_permissions(&worker, fs::Permissions::from_mode(0o755)).unwrap();
    let digest = sha256_file(&worker).unwrap();
    WorkerSpawner::new(DesktopRuntime {
        worker,
        worker_sha256: sha.map_or(digest, str::to_owned),
        directory: root.join("run"),
        capacity: 4,
        member_capacity: 2,
        idle_ms: None,
        lifetime_ms: None,
        auth_policy: None,
    })
    .unwrap()
    .with_hello(Duration::from_millis(400))
}

#[test]
fn a_replaced_or_unreadable_binary_is_refused_before_anything_starts() {
    let root = tempfile::tempdir().unwrap();
    let wrong = spawner(root.path(), "#!/bin/sh\nexit 0\n", Some(&"0".repeat(64)));
    assert_eq!(wrong.spawn("rick").err(), Some(Failure::Binary));
    assert_eq!(fs::read_dir(root.path().join("run")).unwrap().count(), 0);
    let good = spawner(root.path(), "#!/bin/sh\nexit 0\n", None);
    fs::remove_file(root.path().join("worker.sh")).unwrap();
    assert_eq!(good.spawn("rick").err(), Some(Failure::Binary));
}

#[test]
fn a_worker_that_never_connects_times_out_is_killed_and_leaves_nothing() {
    let root = tempfile::tempdir().unwrap();
    let marker = root.path().join("started");
    let script = format!("#!/bin/sh\necho $$ > {}\nexec sleep 30\n", marker.display());
    let spawner = spawner(root.path(), &script, None);
    assert_eq!(spawner.spawn("rick").err(), Some(Failure::Hello));
    assert_eq!(fs::read_dir(root.path().join("run")).unwrap().count(), 0);
    let pid: i32 = fs::read_to_string(&marker).unwrap().trim().parse().unwrap();
    // The process group was killed and reaped, not left to finish its sleep.
    for _ in 0..100 {
        if unsafe { libc::kill(pid, 0) } != 0 {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("the worker is still running");
}

fn host_budget(
    max_workers: usize,
) -> Arc<reach_scheduler::Scheduler<reach_scheduler::LinuxUsageReader>> {
    Arc::new(
        reach_scheduler::Scheduler::new(
            reach_scheduler::Limits {
                max_workers,
                min_free_memory_bytes: 0,
                max_tree_rss_bytes: None,
                max_open_fds: None,
                max_spool_bytes: None,
                retry_after_seconds: 5,
                cpu: None,
            },
            reach_scheduler::LinuxUsageReader,
        )
        .unwrap()
        .with_member_workers(max_workers),
    )
}

#[test]
fn a_desktop_worker_is_admitted_from_the_hosts_budget_before_anything_starts() {
    let root = tempfile::tempdir().unwrap();
    let marker = root.path().join("started");
    let script = format!("#!/bin/sh\necho $$ > {}\nexec sleep 30\n", marker.display());
    let budget = host_budget(1);
    // The budget is spent: another member's browser holds the only slot.
    let mut browser = budget.admit("bob").unwrap();
    let spawner = spawner(root.path(), &script, None).with_scheduler(budget.clone());
    assert_eq!(spawner.spawn("rick").err(), Some(Failure::Refused));
    // Nothing was started or left behind, and the refusal is the budget's, counted there.
    assert!(!marker.exists());
    assert_eq!(fs::read_dir(root.path().join("run")).unwrap().count(), 0);
    assert_eq!(budget.status(), (1, 1, 1));
    // When the browser's slot is free again the desktop worker gets as far as starting (this one never connects).
    browser.release();
    assert_eq!(spawner.spawn("rick").err(), Some(Failure::Hello));
    assert!(marker.exists());
    // A worker that did not start gives its slot back.
    assert_eq!(budget.status(), (0, 1, 1));
}

#[test]
fn a_member_holds_a_desktop_beside_the_browser_and_both_count_toward_the_budget() {
    let root = tempfile::tempdir().unwrap();
    let budget = host_budget(2);
    let mut browser = budget.admit("rick").unwrap();
    // The member's own browser does not stand in the desktop's way, as the browser's own rule would have it.
    let spawner =
        spawner(root.path(), "#!/bin/sh\nexec sleep 30\n", None).with_scheduler(budget.clone());
    assert_eq!(spawner.spawn("rick").err(), Some(Failure::Hello));
    assert_eq!(budget.status(), (1, 2, 0));
    // With one slot left for the two of them, the second desktop of the member is the one refused.
    let extra = budget.admit_additional("rick").unwrap();
    assert_eq!(spawner.spawn("rick").err(), Some(Failure::Refused));
    drop(extra);
    browser.release();
}

#[test]
fn the_worker_gets_an_empty_environment_a_private_socket_and_a_private_spool() {
    let root = tempfile::tempdir().unwrap();
    let dump = root.path().join("dump");
    let script = format!(
        "#!/bin/sh\n/usr/bin/env > {d}.env\nstat -c '%a' \"$1\" \"$(dirname \"$1\")\" \"$(dirname \"$1\")/frames\" > {d}.modes\nexec sleep 30\n",
        d = dump.display()
    );
    let spawner = spawner(root.path(), &script, None);
    let _ = spawner.spawn("rick");
    for _ in 0..100 {
        if dump.with_extension("modes").exists()
            && fs::read_to_string(dump.with_extension("modes"))
                .is_ok_and(|text| text.lines().count() == 3)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let environment = fs::read_to_string(dump.with_extension("env")).unwrap();
    assert!(
        environment.lines().all(|line| line.starts_with("PWD=")
            || line.starts_with("SHLVL=")
            || line.starts_with("_=")),
        "{environment}"
    );
    assert_eq!(
        fs::read_to_string(dump.with_extension("modes"))
            .unwrap()
            .trim(),
        "600\n700\n700"
    );
}

#[test]
fn startup_removes_only_directories_of_launchers_that_are_gone() {
    let root = tempfile::tempdir().unwrap();
    let run = root.path().join("run");
    fs::DirBuilder::new().mode(0o700).create(&run).unwrap();
    let own = std::process::id();
    let start = process_start(own).unwrap().unwrap();
    let boot = boot_prefix().unwrap();
    let make = |name: String, mode: u32| {
        let path = run.join(name);
        fs::DirBuilder::new().mode(mode).create(&path).unwrap();
        fs::write(path.join("frames"), b"x").unwrap();
        path
    };
    let live = make(format!("r-{own}-{start}-{boot}-abc123"), 0o700);
    let other_boot = make(format!("r-{own}-{start}-ffffffff-abc123"), 0o700);
    let dead = make(format!("r-4194300-1-{boot}-abc123"), 0o700);
    let reused = make(format!("r-{own}-1-{boot}-abc123"), 0o700);
    let loose = make(format!("r-4194301-1-{boot}-abc123"), 0o755);
    let foreign = make("keep-me".to_owned(), 0o700);
    let file = run.join(format!("r-4194302-1-{boot}-abc123"));
    fs::write(&file, b"x").unwrap();
    let runtime = DesktopRuntime {
        worker: PathBuf::from("/bin/true"),
        worker_sha256: "0".repeat(64),
        directory: run.clone(),
        capacity: 1,
        member_capacity: 1,
        idle_ms: None,
        lifetime_ms: None,
        auth_policy: None,
    };
    let found = WorkerSpawner::new(runtime.clone()).unwrap();
    assert!(found
        .prefix
        .starts_with(&format!("r-{own}-{start}-{boot}-")));
    assert!(live.exists() && loose.exists() && foreign.exists() && file.exists());
    assert!(!other_boot.exists() && !dead.exists() && !reused.exists());
}

#[test]
fn directory_names_are_read_strictly() {
    assert_eq!(
        directory_identity("r-123-456-0123abcd-Ab12Zz"),
        Some((123, "456", "0123abcd"))
    );
    for name in [
        "r-0-1-0123abcd-abc123",
        "r-123-456-0123abcd-abc12",
        "r-123-456-0123abcd-abc1234",
        "r-123-456-0123abcg-abc123",
        "r-123-456-0123abc-abc123",
        "r-123--0123abcd-abc123",
        "r-123-456-0123abcd-abc123-x",
        "x-123-456-0123abcd-abc123",
        "r-12345678901-456-0123abcd-abc123",
        "r-123-456-0123abcd-abc_23",
        "",
    ] {
        assert_eq!(directory_identity(name), None, "{name}");
    }
}

#[test]
fn the_runtime_directory_must_be_private() {
    let root = tempfile::tempdir().unwrap();
    let run = root.path().join("run");
    fs::DirBuilder::new().mode(0o755).create(&run).unwrap();
    let runtime = DesktopRuntime {
        worker: PathBuf::from("/bin/true"),
        worker_sha256: "0".repeat(64),
        directory: run,
        capacity: 1,
        member_capacity: 1,
        idle_ms: None,
        lifetime_ms: None,
        auth_policy: None,
    };
    assert!(WorkerSpawner::new(runtime).is_err());
}

/// The Core's launcher against the REAL IronRDP worker binary, not a fake: the digest pin, the private directory, the
/// capability HELLO and the supervisor's RDP rules all meet the actual process. Run it after building the worker
/// (`cd poc/rdp/worker && cargo build --release --locked`); `REACH_RDP_WORKER` names another build.
#[test]
#[ignore = "needs the built IronRDP worker (poc/rdp/worker/target/release/reach-rdp-worker or REACH_RDP_WORKER)"]
fn the_real_worker_starts_answers_hello_refuses_a_swapped_binary_and_retires_cleanly() {
    let worker = std::env::var_os("REACH_RDP_WORKER").map_or_else(
        || {
            PathBuf::from(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../../rdp/worker/target/release/reach-rdp-worker"
            ))
        },
        PathBuf::from,
    );
    let root = tempfile::tempdir().unwrap();
    let run = root.path().join("run");
    fs::DirBuilder::new().mode(0o700).create(&run).unwrap();
    let runtime = |digest: String| DesktopRuntime {
        worker: worker.clone(),
        worker_sha256: digest,
        directory: run.clone(),
        capacity: 2,
        member_capacity: 1,
        idle_ms: None,
        lifetime_ms: None,
        auth_policy: None,
    };

    // A binary that is not the pinned build is refused before anything starts.
    let wrong = WorkerSpawner::new(runtime("0".repeat(64))).unwrap();
    assert!(matches!(wrong.spawn("alice"), Err(Failure::Binary)));

    let spawner = WorkerSpawner::new(runtime(sha256_file(&worker).unwrap())).unwrap();
    let live = match spawner.spawn("alice") {
        Ok(live) => live,
        Err(failure) => panic!("the real worker did not start: {failure:?}"),
    };
    assert!(live.alive());
    assert!(live.pid.is_some());
    let dir = live.dir.clone().unwrap();
    assert!(dir.join("frames").is_dir());

    // Before any session exists the worker answers the Core's operations with a refusal and stays up: the operation
    // names and arguments the Core sends are ones the worker understands.
    for (operation, args) in [
        ("capture", json!({"format": "png"})),
        ("set_controller", json!({"owner": "ai", "epoch": 1})),
        ("resize", json!({"width": 1280, "height": 720})),
    ] {
        let reply = live.handle.request(
            operation,
            args,
            RequestOptions {
                deadline_ms: 2_000,
                cancel: None,
            },
        );
        assert_ne!(reply.status, "OK", "{operation} before a session");
        assert!(live.alive(), "{operation} must not end the worker");
    }

    assert!(live.retire(true), "the worker must be confirmed gone");
    assert!(!dir.exists(), "its directory must be removed");
}

// ---- the public tools on a desktop -------------------------------------------------------------------

use crate::tools::Plane;
use reach_gateway::mcp::BindingReply;

/// What a tool says when it names the desktop; `None` when the tool is not a desktop's.
async fn routed(h: &Harness, member: &str, name: &str, arguments: Value) -> Option<Value> {
    h.desktop
        .route(member, name, &arguments, None)
        .await
        .map(|reply| match reply {
            BindingReply::Status(body) | BindingReply::Result(body) => body,
        })
}

async fn drive(h: &Harness, name: &str, arguments: Value) -> Value {
    routed(h, "rick", name, arguments)
        .await
        .expect("a desktop's tool")
}

/// An active desktop that the AI has looked at once: the alias to name it by and the revision it saw.
async fn observed_desktop(h: &Harness) -> (Arc<Row>, String, String) {
    let row = active(h, "Jump").await;
    let seen = drive(
        h,
        "browser_observe",
        json!({"site_id": "Jump", "view": "compact"}),
    )
    .await;
    assert_eq!(seen["status"], "OK", "{seen}");
    let revision = seen["revision"].as_str().unwrap().to_owned();
    let surface = seen["controls"][0]["ref"].as_str().unwrap().to_owned();
    (row, revision, surface)
}

fn controller_of(owner: &str, epoch: u64) -> Value {
    json!({"owner": owner, "epoch": epoch})
}

#[tokio::test]
async fn a_tool_names_a_desktop_only_by_an_explicit_site_id_of_the_members_own() {
    let h = harness(4, 2);
    let shut = json!({"site_id": "Jump", "kind": "viewport"});
    assert!(
        routed(&h, "rick", "browser_capture", json!({"kind": "viewport"}))
            .await
            .is_none()
    );
    assert!(routed(
        &h,
        "rick",
        "browser_capture",
        json!({"site_id": "Docs", "kind": "viewport"})
    )
    .await
    .is_none());
    assert!(routed(&h, "rick", "browser_capture", json!([1]))
        .await
        .is_none());
    assert!(routed(&h, "rick", "browser_capture", json!({"site_id": 5}))
        .await
        .is_none());
    // Not a tool a desktop has, and not another member's desktop.
    assert!(routed(&h, "rick", "site_list", json!({"site_id": "Jump"}))
        .await
        .is_none());
    assert!(routed(&h, "tester2", "browser_capture", shut.clone())
        .await
        .is_none());
    assert!(routed(&h, "rick", "browser_capture", shut).await.is_some());
    // The ID names it as well as the alias does.
    let id = h.row("rick", "Jump").id.clone();
    assert_eq!(
        drive(
            &h,
            "browser_capture",
            json!({"site_id": id, "kind": "viewport"})
        )
        .await["status"],
        "AUTH_REQUIRED"
    );
}

#[tokio::test]
async fn a_name_that_is_a_desktop_and_a_browser_site_is_ambiguous_and_reaches_neither() {
    use crate::tools::tests::{site, Fake};
    use reach_gateway::sites::Kind;
    let h = harness(4, 2);
    let row = active(&h, "Jump").await;
    first_frame(&h, &row).await;
    let probe = h.fake.probe(0);
    let browser = Fake::new(vec![site(
        "Jump",
        "https://jump.example",
        Kind::Generic,
        None,
    )]);
    let plane: &dyn Plane = &browser;
    let reply = h
        .desktop
        .route(
            "rick",
            "browser_scroll",
            &json!({"site_id": "jump", "pixels": 100}),
            Some(plane),
        )
        .await
        .expect("answered");
    let BindingReply::Status(body) = reply else {
        panic!("a status");
    };
    assert_eq!(body, json!({"status": "AMBIGUOUS_SITE"}));
    assert!(requests_of(&probe, "input_pointer").is_empty());
    // A browser that has no such site leaves the desktop alone.
    let other = Fake::new(vec![site(
        "Docs",
        "https://docs.example",
        Kind::Generic,
        None,
    )]);
    let plane: &dyn Plane = &other;
    let reply = h
        .desktop
        .route(
            "rick",
            "browser_scroll",
            &json!({"site_id": "jump", "pixels": 100}),
            Some(plane),
        )
        .await
        .expect("answered");
    let BindingReply::Status(body) = reply else {
        panic!("a status");
    };
    assert_eq!(body["status"], "OK");
}

#[tokio::test]
async fn a_desktop_that_is_not_signed_in_asks_for_sign_in_and_nothing_reaches_a_worker() {
    let h = harness(4, 2);
    let revision = uuid::Uuid::new_v4().to_string();
    for (name, arguments) in [
        (
            "browser_capture",
            json!({"site_id": "Jump", "kind": "viewport"}),
        ),
        (
            "browser_observe",
            json!({"site_id": "Jump", "view": "compact"}),
        ),
        ("browser_snapshot", json!({"site_id": "Jump"})),
        ("browser_scroll", json!({"site_id": "Jump", "pixels": 10})),
        ("auth_status", json!({"site_id": "Jump"})),
        (
            "browser_act_point",
            json!({"site_id": "Jump", "revision": revision, "x": 1, "y": 1, "kind": "click"}),
        ),
    ] {
        assert_eq!(
            drive(&h, name, arguments).await["status"],
            "AUTH_REQUIRED",
            "{name}"
        );
    }
    // A sign-in is asked for with the tools the browser has, and it is the Native Login link.
    let login = drive(&h, "authenticate", json!({"site_id": "Jump"})).await;
    assert_eq!(login["status"], "AUTH_REQUIRED");
    assert!(login["login_url"]
        .as_str()
        .unwrap()
        .starts_with("https://reach.example/native-login/desktop/"));
    // The link holds no worker: the sign-in starts when the person submits it.
    assert_eq!(h.state("rick", "Jump").0, "none");
    assert_eq!(h.fake.spawned.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn the_ai_observes_a_desktop_and_points_at_it_under_the_controllers_epoch() {
    let h = harness(4, 2);
    let (row, revision, _) = observed_desktop(&h).await;
    let probe = h.fake.probe(0);
    // The first look at a desktop is a frame.
    assert_eq!(requests_of(&probe, "capture").len(), 1);
    let seen = drive(
        &h,
        "browser_observe",
        json!({"site_id": "Jump", "view": "interactive"}),
    )
    .await;
    assert_eq!(seen["width"], 1920);
    assert_eq!(seen["height"], 1080);
    assert_eq!(seen["control"], "ai");
    assert_eq!(seen["controls"][0]["role"], "desktop");
    assert_eq!(
        requests_of(&probe, "capture").len(),
        1,
        "a known size needs no new frame"
    );
    let who = controller_of("ai", 0);
    for (kind, action, button) in [
        ("click", "click", Some("left")),
        ("dblclick", "double_click", Some("left")),
        ("contextclick", "click", Some("right")),
        ("hover", "move", None),
    ] {
        let sent = requests_of(&probe, "input_pointer").len();
        let done = drive(
            &h,
            "browser_act_point",
            json!({"site_id": "Jump", "revision": revision, "x": 100, "y": 200, "kind": kind}),
        )
        .await;
        assert_eq!(done["status"], "OK", "{kind}: {done}");
        assert_eq!(done["outcome"], "DELIVERED");
        let requests = requests_of(&probe, "input_pointer");
        let mut expected = json!({"action": action, "x": 100, "y": 200, "desktop_size": [1920, 1080], "controller": who});
        if let Some(button) = button {
            expected["button"] = json!(button);
        }
        assert_eq!(requests[sent..], [expected], "{kind}");
    }
    let sent = requests_of(&probe, "input_pointer").len();
    let done = drive(
        &h,
        "browser_act_point",
        json!({"site_id": "Jump", "revision": revision, "x": 10, "y": 20, "kind": "drag",
               "to": {"x": 300, "y": 400}}),
    )
    .await;
    assert_eq!(done["status"], "OK", "{done}");
    let drag: Vec<(Value, Value)> = requests_of(&probe, "input_pointer")[sent..]
        .iter()
        .map(|args| (args["action"].clone(), json!([args["x"], args["y"]])))
        .collect();
    assert_eq!(
        drag[..2],
        [
            (json!("move"), json!([10, 20])),
            (json!("down"), json!([10, 20])),
        ]
    );
    // The button is held along the way, not only at its two ends.
    let way = &drag[2..drag.len() - 1];
    assert_eq!(way.len(), 8);
    assert!(way.iter().all(|(action, _)| action == "move"));
    assert_eq!(way.last().unwrap().1, json!([300, 400]));
    assert_eq!(*drag.last().unwrap(), (json!("up"), json!([300, 400])));
    assert_eq!(h.state("rick", "Jump").0, "active");
    let _ = row;
}

#[tokio::test]
async fn a_revision_the_session_did_not_issue_and_a_point_outside_the_desktop_never_reach_the_worker(
) {
    let h = harness(4, 2);
    let (_, revision, _) = observed_desktop(&h).await;
    let probe = h.fake.probe(0);
    let point = |revision: &str, x: Value, y: Value, kind: &str| json!({"site_id": "Jump", "revision": revision, "x": x, "y": y, "kind": kind});
    let strange = uuid::Uuid::new_v4().to_string();
    assert_eq!(
        drive(
            &h,
            "browser_act_point",
            point(&strange, json!(5), json!(5), "click")
        )
        .await["status"],
        "NOT_OBSERVED"
    );
    for (x, y) in [(json!(1920), json!(0)), (json!(0), json!(1080))] {
        assert_eq!(
            drive(&h, "browser_act_point", point(&revision, x, y, "click")).await["status"],
            "INVALID_INPUT"
        );
    }
    for (x, y) in [
        (json!(-1), json!(0)),
        (json!(1.5), json!(0)),
        (json!("1"), json!(0)),
    ] {
        assert_eq!(
            drive(&h, "browser_act_point", point(&revision, x, y, "click")).await["status"],
            "INVALID_INPUT"
        );
    }
    // A drag needs where to, the others do not take it, and nothing else is a field.
    let mut bad = point(&revision, json!(1), json!(1), "drag");
    assert_eq!(
        drive(&h, "browser_act_point", bad.clone()).await["status"],
        "INVALID_INPUT"
    );
    bad = point(&revision, json!(1), json!(1), "click");
    bad["to"] = json!({"x": 1, "y": 1});
    assert_eq!(
        drive(&h, "browser_act_point", bad).await["status"],
        "INVALID_INPUT"
    );
    let mut bad = point(&revision, json!(1), json!(1), "click");
    bad["expect"] = json!({"witnesses": [{"role": "button", "name": "OK"}]});
    assert_eq!(
        drive(&h, "browser_act_point", bad).await["status"],
        "INVALID_INPUT"
    );
    assert_eq!(
        drive(
            &h,
            "browser_act_point",
            point(&revision, json!(1), json!(1), "teleport")
        )
        .await["status"],
        "INVALID_INPUT"
    );
    assert!(requests_of(&probe, "input_pointer").is_empty());
    // An observation does not outlive ten minutes.
    advance(10 * 60 * 1000 + 1);
    assert_eq!(
        drive(
            &h,
            "browser_act_point",
            point(&revision, json!(5), json!(5), "click")
        )
        .await["status"],
        "REVISION_CHANGED"
    );
    assert!(requests_of(&probe, "input_pointer").is_empty());
}

#[tokio::test]
async fn text_and_keys_go_to_the_surface_the_ai_observed() {
    let h = harness(4, 2);
    let (_, revision, surface) = observed_desktop(&h).await;
    let probe = h.fake.probe(0);
    let act = |extra: Value| {
        let mut body = json!({"site_id": "Jump", "revision": revision, "ref": surface});
        for (key, value) in extra.as_object().unwrap() {
            body[key] = value.clone();
        }
        body
    };
    assert_eq!(
        drive(
            &h,
            "browser_act_ref",
            act(json!({"kind": "type", "text": "dir c:\\"}))
        )
        .await["status"],
        "OK"
    );
    assert_eq!(
        requests_of(&probe, "input_text"),
        [json!({"text": "dir c:\\", "controller": controller_of("ai", 0)})]
    );
    // Modifiers are put in the one order the worker accepts.
    assert_eq!(
        drive(
            &h,
            "browser_act_ref",
            act(json!({"kind": "press", "key": "KeyA", "modifiers": ["Shift", "Control"]}))
        )
        .await["status"],
        "OK"
    );
    assert_eq!(
        requests_of(&probe, "input_key"),
        [
            json!({"action": "press", "key": "KeyA", "modifiers": ["Control", "Shift"],
                "controller": controller_of("ai", 0)})
        ]
    );
    // A letter and a digit are written as the public tool writes them, and are the same keys.
    for (key, code) in [
        ("a", "KeyA"),
        ("z", "KeyZ"),
        ("0", "Digit0"),
        ("9", "Digit9"),
    ] {
        assert_eq!(
            drive(
                &h,
                "browser_act_ref",
                act(json!({"kind": "press", "key": key, "modifiers": ["Meta"]}))
            )
            .await["status"],
            "OK",
            "{key}"
        );
        let last = requests_of(&probe, "input_key").pop().unwrap();
        assert_eq!(last["key"], code);
        assert_eq!(last["modifiers"], json!(["Meta"]));
    }
    let sent = probe.operations().len();
    for bad in [
        act(json!({"kind": "press", "key": "A"})),
        act(json!({"kind": "press", "key": "ab"})),
        act(json!({"kind": "press", "key": ""})),
        act(json!({"kind": "press", "key": "가"})),
        act(json!({"kind": "click"})),
        act(json!({"kind": "type"})),
        act(json!({"kind": "type", "text": "a", "key": "KeyA"})),
        act(json!({"kind": "press", "key": "Hyper"})),
        act(json!({"kind": "press", "key": "KeyA", "modifiers": ["Shift", "Shift"]})),
        act(json!({"kind": "press", "key": "KeyA", "modifiers": [1]})),
        act(json!({"kind": "press", "key": "KeyA", "text": "a"})),
        act(json!({"kind": "fill", "text": "a"})),
    ] {
        assert_eq!(
            drive(&h, "browser_act_ref", bad.clone()).await["status"],
            "INVALID_INPUT",
            "{bad}"
        );
    }
    // A reference that is not this desktop's surface is stale.
    let mut other = act(json!({"kind": "type", "text": "a"}));
    other["ref"] = json!(uuid::Uuid::new_v4().to_string());
    assert_eq!(
        drive(&h, "browser_act_ref", other).await["status"],
        "STALE_REFERENCE"
    );
    assert_eq!(probe.operations().len(), sent);
}

#[tokio::test]
async fn scrolling_turns_the_wheel_at_the_middle_in_steps_the_worker_accepts() {
    let h = harness(4, 2);
    let _ = observed_desktop(&h).await;
    let probe = h.fake.probe(0);
    assert_eq!(
        drive(
            &h,
            "browser_scroll",
            json!({"site_id": "Jump", "pixels": 300})
        )
        .await["status"],
        "OK"
    );
    let deltas: Vec<i64> = requests_of(&probe, "input_pointer")
        .iter()
        .map(|args| args["delta"].as_i64().unwrap())
        .collect();
    // Down is toward the user: negative wheel units, 360 of them for 300 pixels.
    assert_eq!(deltas, [-255, -105]);
    assert!(requests_of(&probe, "input_pointer")
        .iter()
        .all(|args| args["action"] == "wheel" && args["x"] == 960 && args["y"] == 540));
    let before = requests_of(&probe, "input_pointer").len();
    assert_eq!(
        drive(
            &h,
            "browser_scroll",
            json!({"site_id": "Jump", "pixels": -2000})
        )
        .await["status"],
        "OK"
    );
    let up: i64 = requests_of(&probe, "input_pointer")[before..]
        .iter()
        .map(|args| args["delta"].as_i64().unwrap())
        .sum();
    assert_eq!(up, 2400);
    for bad in [json!(0), json!(2001), json!(-2001), json!("5"), json!(1.5)] {
        assert_eq!(
            drive(
                &h,
                "browser_scroll",
                json!({"site_id": "Jump", "pixels": bad})
            )
            .await["status"],
            "INVALID_INPUT"
        );
    }
    assert_eq!(
        drive(
            &h,
            "browser_scroll",
            json!({"site_id": "Jump", "pixels": 5, "page_id": "x"})
        )
        .await["status"],
        "INVALID_INPUT"
    );
}

#[tokio::test]
async fn scrolling_turns_the_wheel_where_the_pointer_is() {
    let h = harness(4, 2);
    let (_, revision, _) = observed_desktop(&h).await;
    let probe = h.fake.probe(0);
    let point = |x: u64, y: u64, kind: &str| json!({"site_id": "Jump", "revision": revision, "x": x, "y": y, "kind": kind});
    let scroll = || {
        drive(
            &h,
            "browser_scroll",
            json!({"site_id": "Jump", "pixels": 100}),
        )
    };
    let wheel_at = || {
        let last = requests_of(&probe, "input_pointer").pop().unwrap();
        assert_eq!(last["action"], "wheel");
        (last["x"].as_u64().unwrap(), last["y"].as_u64().unwrap())
    };
    let mut drag = point(300, 200, "drag");
    drag["to"] = json!({"x": 640, "y": 480});
    for (act, at) in [
        (point(1500, 70, "hover"), (1500, 70)),
        (point(12, 1000, "click"), (12, 1000)),
        (drag, (640, 480)),
    ] {
        assert_eq!(drive(&h, "browser_act_point", act).await["status"], "OK");
        assert_eq!(scroll().await["status"], "OK");
        assert_eq!(wheel_at(), at);
        // Scrolling does not move it.
        assert_eq!(scroll().await["status"], "OK");
        assert_eq!(wheel_at(), at);
    }
}

#[tokio::test]
async fn a_capture_is_a_frame_kept_as_an_artifact_the_artifact_tools_read() {
    let h = harness(4, 2);
    let row = active(&h, "Jump").await;
    let probe = h.fake.probe(0);
    let capture = drive(
        &h,
        "browser_capture",
        json!({"site_id": "Jump", "kind": "viewport"}),
    )
    .await;
    assert_eq!(capture["status"], "OK", "{capture}");
    assert_eq!(capture["control"], "ai");
    let data = &capture["data"];
    assert_eq!(data["kind"], "desktop");
    assert_eq!(data["mime_type"], "image/png");
    assert_eq!(data["width"], 1920);
    let id = data["id"].as_str().unwrap().to_owned();
    assert!(data["uri"]
        .as_str()
        .unwrap()
        .starts_with(&format!("isoc-artifact://capture/{}/", row.id)));
    assert_eq!(capture["site_id"], json!(row.id));
    // The revision it gives is one an action accepts.
    let revision = capture["revision"].as_str().unwrap();
    assert_eq!(
        drive(
            &h,
            "browser_act_point",
            json!({"site_id": "Jump", "revision": revision, "x": 1, "y": 1, "kind": "hover"})
        )
        .await["status"],
        "OK"
    );
    let listed = drive(&h, "artifact_list", json!({"site_id": "Jump"})).await;
    assert_eq!(listed["status"], "OK", "{listed}");
    assert_eq!(listed["data"]["artifacts"].as_array().unwrap().len(), 1);
    let fetched = routed(
        &h,
        "rick",
        "artifact_fetch",
        json!({"site_id": "Jump", "id": id}),
    )
    .await
    .unwrap();
    assert_eq!(fetched["isError"], false, "{fetched}");
    assert_eq!(fetched["structuredContent"]["status"], "OK");
    assert_eq!(fetched["structuredContent"]["mime_type"], "image/png");
    let viewed = routed(
        &h,
        "rick",
        "artifact_view",
        json!({"site_id": "Jump", "id": id}),
    )
    .await
    .unwrap();
    assert_eq!(viewed["content"][0]["type"], "image");
    // Keeping a frame is routed to the desktop it names, not to the browser's artifact store
    // (a real session answered SITE_UNAVAILABLE for it): it lasts as long as the session.
    let kept = drive(&h, "artifact_retain", json!({"site_id": "Jump", "id": id})).await;
    assert_eq!(kept["status"], "OK", "{kept}");
    assert_eq!(kept["data"]["preserved"], "session", "{kept}");
    assert_eq!(
        drive(
            &h,
            "artifact_retain",
            json!({"site_id": "Jump", "id": id, "x": 1})
        )
        .await["status"],
        "INVALID_INPUT"
    );
    // A desktop's frames are that desktop's: the same ID asked of another site reads nothing.
    assert_eq!(
        routed(
            &h,
            "rick",
            "artifact_fetch",
            json!({"site_id": "Lab", "id": id})
        )
        .await
        .unwrap()["status"],
        "ARTIFACT_UNAVAILABLE"
    );
    // Only a viewport, only what the tool's schema allows.
    for bad in [
        json!({"site_id": "Jump", "kind": "full_page"}),
        json!({"site_id": "Jump", "kind": "region"}),
        json!({"site_id": "Jump", "kind": "region", "rect": {"x": 1900, "y": 0, "width": 50, "height": 5}}),
        json!({"site_id": "Jump", "kind": "region", "rect": {"x": 0, "y": 0, "width": 0, "height": 5}}),
        json!({"site_id": "Jump", "kind": "region", "rect": {"x": 0, "y": 0, "width": 5, "height": 5, "z": 1}}),
        json!({"site_id": "Jump", "kind": "region", "resolution": "fhd", "rect": {"x": 0, "y": 0, "width": 5, "height": 5}}),
        json!({"site_id": "Jump", "kind": "viewport", "rect": {"x": 0, "y": 0, "width": 5, "height": 5}}),
        json!({"site_id": "Jump", "kind": "viewport", "resolution": "8k"}),
        json!({"site_id": "Jump", "kind": "viewport", "page_id": "x"}),
        json!({"site_id": "Jump"}),
    ] {
        assert_eq!(
            drive(&h, "browser_capture", bad.clone()).await["status"],
            "INVALID_INPUT",
            "{bad}"
        );
    }
    assert_eq!(requests_of(&probe, "capture").len(), 1);
    assert_eq!(requests_of(&probe, "resize").len(), 0);
}

#[tokio::test]
async fn a_frame_kept_on_request_outlives_the_desktop_session_in_the_members_evidence() {
    let h = harness(4, 2);
    h.manager
        .share_evidence(crate::evidence::EvidenceVault::new(
            h.manager.artifact_usage(),
            None,
        ));
    let row = active(&h, "Jump").await;
    let kept_id = {
        let capture = drive(
            &h,
            "browser_capture",
            json!({"site_id": "Jump", "kind": "viewport"}),
        )
        .await;
        capture["data"]["id"].as_str().unwrap().to_owned()
    };
    advance(1);
    let other_id = {
        let capture = drive(
            &h,
            "browser_capture",
            json!({"site_id": "Jump", "kind": "viewport"}),
        )
        .await;
        capture["data"]["id"].as_str().unwrap().to_owned()
    };
    let kept = drive(
        &h,
        "artifact_retain",
        json!({"site_id": "Jump", "id": kept_id}),
    )
    .await;
    assert_eq!(kept["status"], "OK", "{kept}");
    // A frame that fits in memory moves into the member's evidence: it no longer depends on this session.
    assert_eq!(kept["data"]["preserved"], "member", "{kept}");
    let listed = drive(&h, "artifact_list", json!({"site_id": "Jump"})).await;
    assert_eq!(
        listed["data"]["artifacts"].as_array().unwrap().len(),
        2,
        "{listed}"
    );
    // The session ends.
    let _ = h
        .desktop
        .tool("rick", "desktop_close", &json!({"target": row.id}))
        .await;
    // What was kept is still listed and read in full; what was not kept is gone with the session.
    let after = drive(&h, "artifact_list", json!({"site_id": "Jump"})).await;
    let items = after["data"]["artifacts"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{after}");
    assert_eq!(items[0]["id"], json!(kept_id));
    assert_eq!(items[0]["retained"], true);
    assert_eq!(items[0]["site_id"], json!(row.id));
    let fetched = drive(
        &h,
        "artifact_fetch",
        json!({"site_id": "Jump", "id": kept_id}),
    )
    .await;
    assert_eq!(fetched["isError"], false, "{fetched}");
    assert_eq!(fetched["structuredContent"]["status"], "OK");
    assert_eq!(
        drive(
            &h,
            "artifact_fetch",
            json!({"site_id": "Jump", "id": other_id})
        )
        .await["status"],
        "ARTIFACT_UNAVAILABLE"
    );
    // Keeping it again changes nothing, and it is the member's alone.
    let again = drive(
        &h,
        "artifact_retain",
        json!({"site_id": "Jump", "id": kept_id}),
    )
    .await;
    assert_eq!(again["status"], "OK", "{again}");
    assert_eq!(again["data"]["preserved"], "member");
    assert_eq!(
        routed(&h, "tester2", "artifact_list", json!({"site_id": "Lab"}))
            .await
            .map(|reply| reply["data"]["artifacts"].as_array().map_or(0, Vec::len)),
        Some(0)
    );
}

#[tokio::test]
async fn a_frame_over_the_capture_limit_kept_on_request_outlives_the_desktop_session() {
    let h = harness(4, 2);
    let root = tempfile::tempdir().unwrap();
    let vault_root = root.path().join("evidence");
    h.manager
        .share_evidence(crate::evidence::EvidenceVault::new(
            h.manager.artifact_usage(),
            Some(crate::evidence::Durable::new(vault_root.clone(), &[7; 32])),
        ));
    h.fake
        .script(Script::standard().handling(|probe, operation, args, id| {
            if operation == "capture" {
                let mut big = png_bytes(1920, 1080);
                big.resize(9 * 1024 * 1024, 5);
                return Some(probe.frame(id, args, 1920, 1080, &big));
            }
            well_behaved(probe, operation, args, id)
        }));
    let row = active(&h, "Jump").await;
    let Captured::Stored {
        stored, delivery, ..
    } = h
        .manager
        .capture("rick", &row, CaptureRequest::default())
        .await
    else {
        panic!("kept");
    };
    assert_eq!((stored.status, delivery), ("OK", "file"));
    let id = stored.data.as_ref().unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let sha = stored.data.as_ref().unwrap()["sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    // Keeping a frame that is a file in the session's spool moves it to the member's evidence: it is not a promise that
    // lasts only as long as the session.
    let kept = drive(&h, "artifact_retain", json!({"site_id": "Jump", "id": id})).await;
    assert_eq!(kept["status"], "OK", "{kept}");
    assert_eq!(kept["data"]["preserved"], "member", "{kept}");
    // The periodic upkeep of the evidence store runs while the session is still open (a file is something a member holds,
    // not an empty store to be forgotten): what was kept is listed and readable at once, and still after the session.
    h.manager.evidence().unwrap().tick();
    let during = drive(&h, "artifact_list", json!({"site_id": "Jump"})).await;
    assert_eq!(
        during["data"]["artifacts"].as_array().unwrap().len(),
        1,
        "{during}"
    );
    assert_eq!(
        drive(&h, "artifact_fetch", json!({"site_id": "Jump", "id": id})).await["isError"],
        false
    );
    assert_eq!(h.manager.close("rick", &row).await, "OK");
    h.manager.evidence().unwrap().tick();
    let after = drive(&h, "artifact_list", json!({"site_id": "Jump"})).await;
    let items = after["data"]["artifacts"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{after}");
    assert_eq!(items[0]["id"], json!(id));
    assert_eq!(items[0]["retained"], true);
    assert_eq!(items[0]["sha256"], json!(sha));
    assert_eq!(items[0]["bytes"], json!(9 * 1024 * 1024));
    let fetched = drive(&h, "artifact_fetch", json!({"site_id": "Jump", "id": id})).await;
    assert_eq!(fetched["isError"], false, "{fetched}");
    assert_eq!(fetched["structuredContent"]["sha256"], json!(sha));
}

/// A desktop worker that answers every capture with a frame over the capture limit (so that it is a file in the session).
fn big_frames() -> Script {
    Script::standard().handling(|probe, operation, args, id| {
        if operation == "capture" {
            let mut big = png_bytes(1920, 1080);
            big.resize(9 * 1024 * 1024, 5);
            return Some(probe.frame(id, args, 1920, 1080, &big));
        }
        well_behaved(probe, operation, args, id)
    })
}

fn files_under(directory: &std::path::Path) -> usize {
    std::fs::read_dir(directory).map_or(0, |entries| {
        entries
            .flatten()
            .map(|entry| {
                let path = entry.path();
                if path.is_dir() {
                    files_under(&path)
                } else {
                    1
                }
            })
            .sum()
    })
}

#[tokio::test]
async fn a_kept_frame_stays_whole_when_the_worker_dies_and_it_is_the_members_alone() {
    let h = harness(4, 2);
    let root = tempfile::tempdir().unwrap();
    let vault_root = root.path().join("evidence");
    h.manager
        .share_evidence(crate::evidence::EvidenceVault::new(
            h.manager.artifact_usage(),
            Some(crate::evidence::Durable::new(vault_root.clone(), &[7; 32])),
        ));
    h.fake.script(big_frames());
    let row = active(&h, "Jump").await;
    let probe = h.fake.probe(0);
    let mut taken = Vec::new();
    for _ in 0..2 {
        let Captured::Stored { stored, .. } = h
            .manager
            .capture("rick", &row, CaptureRequest::default())
            .await
        else {
            panic!("kept");
        };
        let data = stored.data.unwrap();
        taken.push((
            data["id"].as_str().unwrap().to_owned(),
            data["sha256"].as_str().unwrap().to_owned(),
        ));
        advance(1);
    }
    let (kept, sha) = taken[0].clone();
    let other = taken[1].0.clone();
    let reply = drive(
        &h,
        "artifact_retain",
        json!({"site_id": "Jump", "id": kept}),
    )
    .await;
    assert_eq!(reply["data"]["preserved"], "member", "{reply}");

    // The worker dies without a word: the session ends, its spool goes, and what was kept is still there, whole.
    probe.die();
    eventually(|| h.state("rick", "Jump").0 == "disconnected").await;
    eventually(|| !probe.dir.exists()).await;
    let after = drive(&h, "artifact_list", json!({"site_id": "Jump"})).await;
    let items = after["data"]["artifacts"].as_array().unwrap();
    assert_eq!(items.len(), 1, "{after}");
    assert_eq!(items[0]["id"], json!(kept));
    assert_eq!(items[0]["sha256"], json!(sha));
    assert_eq!(
        files_under(&vault_root),
        2,
        "a sealed file and its sealed record"
    );
    let fetched = drive(&h, "artifact_fetch", json!({"site_id": "Jump", "id": kept})).await;
    assert_eq!(fetched["isError"], false, "{fetched}");
    assert_eq!(fetched["structuredContent"]["sha256"], json!(sha));
    // What was only looked at went with the session, and is said to be gone rather than missing a promise.
    assert_eq!(
        drive(
            &h,
            "artifact_fetch",
            json!({"site_id": "Jump", "id": other})
        )
        .await["status"],
        "ARTIFACT_UNAVAILABLE"
    );
    // Another member reaches none of it, by the id or by the desktop.
    let theirs = routed(
        &h,
        "tester2",
        "artifact_fetch",
        json!({"site_id": "Lab", "id": kept}),
    )
    .await;
    assert!(
        theirs.as_ref().is_none_or(
            |reply| reply["status"] != "OK" && reply["structuredContent"]["status"] != "OK"
        ),
        "{theirs:?}"
    );
}

#[tokio::test]
async fn sessions_that_come_and_go_leave_no_directory_worker_or_byte_behind() {
    let h = harness(4, 2);
    h.fake.script(big_frames());
    for round in 0..12 {
        let row = active(&h, "Jump").await;
        let probe = h.fake.probe(round);
        let Captured::Stored { delivery, .. } = h
            .manager
            .capture("rick", &row, CaptureRequest::default())
            .await
        else {
            panic!("kept in round {round}");
        };
        assert_eq!(delivery, "file");
        assert_eq!(h.manager.live_count(), 1);
        assert_eq!(h.manager.close("rick", &row).await, "OK");
        eventually(|| probe.gone.load(Ordering::SeqCst) && !probe.dir.exists()).await;
        assert_eq!(h.manager.live_count(), 0, "round {round}");
        assert_eq!(
            h.manager.artifact_usage().held_bytes(),
            0,
            "bytes held after round {round}"
        );
        advance(1);
    }
}

#[tokio::test]
async fn a_region_is_taken_at_its_own_size_and_a_small_one_is_enlarged_with_the_way_back_to_the_desktop(
) {
    let h = harness(4, 2);
    let _ = active(&h, "Jump").await;
    let probe = h.fake.probe(0);
    // The desktop's size is known from its first frame.
    let whole = drive(
        &h,
        "browser_capture",
        json!({"site_id": "Jump", "kind": "viewport"}),
    )
    .await;
    assert_eq!(whole["status"], "OK", "{whole}");
    // A large region is taken as it is.
    let large = drive(
        &h,
        "browser_capture",
        json!({"site_id": "Jump", "kind": "region",
               "rect": {"x": 100, "y": 200, "width": 800, "height": 600}}),
    )
    .await;
    assert_eq!(large["status"], "OK", "{large}");
    assert_eq!(large["data"]["width"], 800);
    assert_eq!(large["data"]["height"], 600);
    assert_eq!(large["data"]["zoom"], 1);
    assert_eq!(
        large["data"]["picture_to_desktop"],
        json!({"origin_x": 100, "origin_y": 200, "divisor": 1})
    );
    // A small one is enlarged so that its detail can be read, and the answer says by how much and where it lies.
    let small = drive(
        &h,
        "browser_capture",
        json!({"site_id": "Jump", "kind": "region",
               "rect": {"x": 1000, "y": 500, "width": 160, "height": 90}}),
    )
    .await;
    assert_eq!(small["status"], "OK", "{small}");
    assert_eq!(small["data"]["zoom"], 4);
    assert_eq!(small["data"]["width"], 640);
    assert_eq!(small["data"]["height"], 360);
    assert_eq!(
        small["data"]["region"],
        json!({"x": 1000, "y": 500, "width": 160, "height": 90})
    );
    assert_eq!(
        small["data"]["picture_to_desktop"],
        json!({"origin_x": 1000, "origin_y": 500, "divisor": 4})
    );
    let requests = requests_of(&probe, "capture");
    assert_eq!(requests.len(), 3);
    assert_eq!(
        requests[2]["region"],
        json!({"x": 1000, "y": 500, "width": 160, "height": 90})
    );
    assert_eq!(requests[2]["zoom"], 4);
    assert!(requests[1].get("zoom").is_none());
    // The revision the region answer gives is one an action accepts, in desktop pixels.
    let revision = small["revision"].as_str().unwrap();
    assert_eq!(
        drive(
            &h,
            "browser_act_point",
            json!({"site_id": "Jump", "revision": revision, "x": 1080, "y": 545, "kind": "hover"})
        )
        .await["status"],
        "OK"
    );
}

#[tokio::test]
async fn a_desktop_preview_is_the_whole_desktop_reduced_to_a_picture_read_at_a_glance() {
    let h = harness(4, 2);
    let _ = active(&h, "Jump").await;
    let probe = h.fake.probe(0);
    let preview = routed(&h, "rick", "browser_preview", json!({"site_id": "Jump"}))
        .await
        .unwrap();
    assert_eq!(preview["content"][0]["type"], "image", "{preview}");
    assert_eq!(preview["content"][0]["mimeType"], "image/jpeg");
    let requests = requests_of(&probe, "capture");
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["format"], "working");
    assert_eq!(requests[0]["max_edge"], 1280);
    assert!(requests[0].get("region").is_none());
    // A page is not something a desktop has.
    assert_eq!(
        drive(
            &h,
            "browser_preview",
            json!({"site_id": "Jump", "page_id": "x"})
        )
        .await["status"],
        "INVALID_INPUT"
    );
}

#[tokio::test]
async fn a_frame_is_linked_by_the_answer_that_names_it_and_read_by_resource_for_its_member_only() {
    let h = harness(4, 2);
    let row = active(&h, "Jump").await;
    let capture = drive(
        &h,
        "browser_capture",
        json!({"site_id": "Jump", "kind": "viewport"}),
    )
    .await;
    assert_eq!(capture["status"], "OK", "{capture}");
    let uri = capture["data"]["uri"].as_str().unwrap().to_owned();
    let id = capture["data"]["id"].as_str().unwrap().to_owned();
    // The answer that names the frame links it for a client that follows links.
    let linked = crate::artifacts::linked("browser_capture", BindingReply::Status(capture.clone()));
    let BindingReply::Result(linked) = linked else {
        panic!("a capture names a frame, which is linked")
    };
    assert_eq!(linked["content"][1]["type"], "resource_link");
    assert_eq!(linked["content"][1]["uri"], json!(uri));
    assert_eq!(linked["content"][1]["mimeType"], "image/png");
    // The link is read as the desktop's own frame.
    let read = |member: &'static str, uri: String| {
        let h = &h;
        async move {
            let wanted = crate::artifacts::parse_resource(&uri)?;
            let site = wanted.site.clone()?;
            h.desktop
                .resource(member, &site, &wanted, &uri, None)
                .await
                .flatten()
        }
    };
    let frame = read("rick", uri.clone()).await.expect("the frame");
    assert_eq!(frame["contents"][0]["uri"], json!(uri));
    assert_eq!(frame["contents"][0]["mimeType"], "image/png");
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(frame["contents"][0]["blob"].as_str().unwrap())
        .unwrap();
    assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");
    // By the desktop's name as well as its ID.
    let by_name = format!("isoc-artifact://capture/Jump/{id}");
    assert!(read("rick", by_name).await.is_some());
    // Another member, another desktop, or another kind of artifact reads nothing of it.
    assert!(read("tester2", uri.clone()).await.is_none());
    let other = format!("isoc-artifact://capture/Lab/{id}");
    assert!(read("rick", other).await.is_none());
    let download = format!("isoc-artifact://download/{}/{id}", row.id);
    assert!(read("rick", download).await.is_none());
    // A name that is also a browser site is ambiguous: it reads nothing, where the desktop alone would have read the frame.
    let browser = crate::tools::tests::Fake::new(vec![crate::tools::tests::site(
        "Jump",
        "https://jump.example",
        reach_gateway::sites::Kind::Generic,
        None,
    )]);
    let plane: &dyn Plane = &browser;
    let wanted =
        crate::artifacts::parse_resource(&format!("isoc-artifact://capture/Jump/{id}")).unwrap();
    assert_eq!(
        h.desktop
            .resource("rick", "Jump", &wanted, "x", Some(plane))
            .await,
        Some(None)
    );
    assert!(h
        .desktop
        .resource("rick", "Jump", &wanted, "x", None)
        .await
        .flatten()
        .is_some());
    // A site that is not a desktop of the member is not this desktop's to answer.
    let wanted = crate::artifacts::parse_resource(&format!(
        "isoc-artifact://capture/33333333-3333-4333-8333-333333333333/{id}"
    ))
    .unwrap();
    assert!(h
        .desktop
        .resource("rick", wanted.site.as_deref().unwrap(), &wanted, "x", None)
        .await
        .is_none());
}

#[tokio::test]
async fn a_resolution_resizes_the_desktop_before_the_frame_is_taken() {
    let h = harness(4, 2);
    let _ = active(&h, "Jump").await;
    let probe = h.fake.probe(0);
    let capture = drive(
        &h,
        "browser_capture",
        json!({"site_id": "Jump", "kind": "viewport", "resolution": "qhd"}),
    )
    .await;
    assert_eq!(capture["status"], "OK", "{capture}");
    assert_eq!(
        requests_of(&probe, "resize"),
        [json!({"width": 2560, "height": 1440})]
    );
    let ops = probe.operations();
    let resize = ops.iter().position(|op| op == "resize").unwrap();
    let frame = ops.iter().position(|op| op == "capture").unwrap();
    assert!(resize < frame);
    // Twice within a second is refused by the desktop's own spacing.
    let again = drive(
        &h,
        "browser_capture",
        json!({"site_id": "Jump", "kind": "viewport", "resolution": "uhd"}),
    )
    .await;
    assert_eq!(again["status"], "RETRY_LATER");
    assert_eq!(requests_of(&probe, "resize").len(), 1);
}

#[tokio::test]
async fn a_capture_after_a_resolution_waits_for_the_desktop_to_have_it() {
    // The worker takes the resize at once; the server applies it a moment later, and until then the desktop still has
    // the old size. The frame that comes back is the new size, not the old one.
    let h = harness(4, 2);
    h.fake
        .script(Script::standard().handling(|probe, operation, args, id| {
            if operation == "resize" {
                let (width, height) = (
                    args["width"].as_u64().unwrap() as u32,
                    args["height"].as_u64().unwrap() as u32,
                );
                let probe_after = probe.desktop_handle();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(150));
                    *probe_after.lock().unwrap() = (width, height);
                });
                return Some(Answer::bare("OK"));
            }
            well_behaved(probe, operation, args, id)
        }));
    let _ = active(&h, "Jump").await;
    let capture = drive(
        &h,
        "browser_capture",
        json!({"site_id": "Jump", "kind": "viewport", "resolution": "qhd"}),
    )
    .await;
    assert_eq!(capture["status"], "OK", "{capture}");
    assert_eq!(capture["data"]["desktop_width"], 2560, "{capture}");
    assert_eq!(capture["data"]["desktop_height"], 1440, "{capture}");
    assert_eq!(capture["data"]["resolution_applied"], true, "{capture}");
    assert_eq!(capture["data"]["resolution_painted"], true, "{capture}");
}

#[tokio::test]
async fn a_capture_after_a_resolution_waits_for_the_server_to_have_painted_the_new_desktop() {
    // After a resize the server repaints the whole screen over a moment: the desktop has its size at once, and the
    // picture keeps changing (its revision moves) until the repaint is done. The capture comes after that.
    // Looks 1 to 3 see revisions 8, 9 and 10; look 4 sees 10 again a quiet time after look 3: four looks at least.
    let h = harness(4, 2);
    let looks = Arc::new(AtomicU64::new(0));
    let counted = looks.clone();
    h.fake.script(
        Script::standard().handling(move |probe, operation, args, id| {
            if operation == "resize" {
                let (width, height) = (
                    args["width"].as_u64().unwrap() as u32,
                    args["height"].as_u64().unwrap() as u32,
                );
                *probe.desktop_handle().lock().unwrap() = (width, height);
                return Some(Answer::bare("OK"));
            }
            let mut answer = well_behaved(probe, operation, args, id);
            if operation == "capture" && args.get("max_edge").is_some() {
                // The look number n sees revision 7 + min(n, 3): still painting for three looks, then still.
                let n = counted.fetch_add(1, Ordering::SeqCst) + 1;
                if let Some(result) = answer.as_mut().and_then(|answer| answer.result.as_mut()) {
                    result["revision"] = json!(7 + n.min(3));
                }
            }
            answer
        }),
    );
    let _ = active(&h, "Jump").await;
    let capture = drive(
        &h,
        "browser_capture",
        json!({"site_id": "Jump", "kind": "viewport", "resolution": "qhd"}),
    )
    .await;
    assert_eq!(capture["data"]["resolution_applied"], true, "{capture}");
    assert_eq!(capture["data"]["resolution_painted"], true, "{capture}");
    assert!(
        looks.load(Ordering::SeqCst) >= 4,
        "the capture did not wait for the repaint: {} looks",
        looks.load(Ordering::SeqCst)
    );
}

#[tokio::test]
async fn a_desktop_that_keeps_its_size_is_told_as_it_is_not_made_to_wait_for_ever() {
    let h = harness(4, 2);
    h.fake
        .script(Script::standard().handling(|probe, operation, args, id| {
            if operation == "resize" {
                // The server took the request and kept its own size.
                return Some(Answer::bare("OK"));
            }
            well_behaved(probe, operation, args, id)
        }));
    let _ = active(&h, "Jump").await;
    let capture = drive(
        &h,
        "browser_capture",
        json!({"site_id": "Jump", "kind": "viewport", "resolution": "qhd"}),
    )
    .await;
    assert_eq!(capture["status"], "OK", "{capture}");
    assert_eq!(capture["data"]["desktop_width"], 1920, "{capture}");
    assert_eq!(capture["data"]["resolution_applied"], false, "{capture}");
    assert_eq!(capture["data"]["resolution_painted"], false, "{capture}");
}

#[tokio::test]
async fn a_desktop_that_is_still_being_repainted_when_the_time_is_over_says_so() {
    // The server has the size but never stops painting (every look sees a new revision): the capture does not wait
    // for ever, and it says the picture may be incomplete instead of presenting it as settled.
    let h = harness(4, 2);
    let looks = Arc::new(AtomicU64::new(0));
    let counted = looks.clone();
    h.fake.script(
        Script::standard().handling(move |probe, operation, args, id| {
            if operation == "resize" {
                let (width, height) = (
                    args["width"].as_u64().unwrap() as u32,
                    args["height"].as_u64().unwrap() as u32,
                );
                *probe.desktop_handle().lock().unwrap() = (width, height);
                return Some(Answer::bare("OK"));
            }
            let mut answer = well_behaved(probe, operation, args, id);
            if operation == "capture" && args.get("max_edge").is_some() {
                let n = counted.fetch_add(1, Ordering::SeqCst) + 1;
                if let Some(result) = answer.as_mut().and_then(|answer| answer.result.as_mut()) {
                    result["revision"] = json!(7 + n);
                }
            }
            answer
        }),
    );
    let _ = active(&h, "Jump").await;
    let capture = drive(
        &h,
        "browser_capture",
        json!({"site_id": "Jump", "kind": "viewport", "resolution": "qhd"}),
    )
    .await;
    assert_eq!(capture["status"], "OK", "{capture}");
    assert_eq!(capture["data"]["desktop_width"], 2560, "{capture}");
    assert_eq!(capture["data"]["resolution_applied"], true, "{capture}");
    assert_eq!(capture["data"]["resolution_painted"], false, "{capture}");
}

#[tokio::test]
async fn while_the_person_has_control_the_ai_may_look_but_not_act_and_old_revisions_are_stale_after_it(
) {
    let h = harness(4, 2);
    let (row, revision, surface) = observed_desktop(&h).await;
    let probe = h.fake.probe(0);
    let taken = drive(&h, "site_request_control", json!({"site_id": "Jump"})).await;
    assert_eq!(taken["status"], "OK", "{taken}");
    assert_eq!(
        h.manager.controller("rick", &row),
        Some(Controller {
            owner: Actor::Human,
            epoch: 1
        })
    );
    let sent = requests_of(&probe, "input_pointer").len() + requests_of(&probe, "input_text").len();
    for (name, arguments) in [
        (
            "browser_act_point",
            json!({"site_id": "Jump", "revision": revision, "x": 1, "y": 1, "kind": "click"}),
        ),
        (
            "browser_act_ref",
            json!({"site_id": "Jump", "revision": revision, "ref": surface, "kind": "type", "text": "x"}),
        ),
        ("browser_scroll", json!({"site_id": "Jump", "pixels": 50})),
        (
            "browser_capture",
            json!({"site_id": "Jump", "kind": "viewport", "resolution": "fhd"}),
        ),
    ] {
        assert_eq!(
            drive(&h, name, arguments).await["status"],
            "HUMAN_CONTROL",
            "{name}"
        );
    }
    assert_eq!(
        requests_of(&probe, "input_pointer").len() + requests_of(&probe, "input_text").len(),
        sent
    );
    assert!(requests_of(&probe, "resize").is_empty());
    let capture = drive(
        &h,
        "browser_capture",
        json!({"site_id": "Jump", "kind": "viewport"}),
    )
    .await;
    assert_eq!(capture["status"], "OK");
    assert_eq!(capture["control"], "human");
    assert_eq!(
        drive(&h, "auth_status", json!({"site_id": "Jump"})).await["control"],
        "human"
    );
    let listed = h.desktop.tool("rick", "desktop_list", &json!({})).await;
    assert_eq!(listed["desktops"][0]["control"], "human");
    // Control comes back at the next epoch: what the AI saw before is not what it sees now.
    assert_eq!(
        h.manager.transfer("rick", &row, Actor::Ai).await,
        Ok(Controller {
            owner: Actor::Ai,
            epoch: 2
        })
    );
    assert_eq!(
        drive(
            &h,
            "browser_act_point",
            json!({"site_id": "Jump", "revision": revision, "x": 1, "y": 1, "kind": "click"})
        )
        .await["status"],
        "REVISION_CHANGED"
    );
    let fresh = drive(
        &h,
        "browser_observe",
        json!({"site_id": "Jump", "view": "compact"}),
    )
    .await;
    assert_eq!(fresh["control"], "ai");
    assert_eq!(
        drive(
            &h,
            "browser_act_point",
            json!({"site_id": "Jump", "revision": fresh["revision"], "x": 1, "y": 1, "kind": "click"})
        )
        .await["status"],
        "OK"
    );
    assert_eq!(
        requests_of(&probe, "input_pointer").last().unwrap()["controller"],
        controller_of("ai", 2)
    );
}

#[tokio::test]
async fn an_input_the_worker_may_not_have_taken_is_reported_unknown_and_a_held_button_is_released()
{
    let h = harness(4, 2);
    // The third pointer input of a drag (the move to the destination) is not answered with a delivery.
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    h.fake.script(
        Script::standard().handling(move |probe, operation, args, id| {
            if operation == "input_pointer" && counted.fetch_add(1, Ordering::SeqCst) == 2 {
                return Some(Answer::bare("UNKNOWN"));
            }
            well_behaved(probe, operation, args, id)
        }),
    );
    let (_, revision, _) = observed_desktop(&h).await;
    let done = drive(
        &h,
        "browser_act_point",
        json!({"site_id": "Jump", "revision": revision, "x": 10, "y": 20, "kind": "drag",
               "to": {"x": 30, "y": 40}}),
    )
    .await;
    assert_eq!(done["status"], "OUTCOME_UNKNOWN");
    let actions: Vec<Value> = requests_of(&h.fake.probe(0), "input_pointer")
        .iter()
        .map(|args| args["action"].clone())
        .collect();
    // move, down, the move that was not answered, and the release of the button that went down.
    assert_eq!(
        actions,
        [json!("move"), json!("down"), json!("move"), json!("up")]
    );
}

#[tokio::test]
async fn the_tools_a_desktop_has_no_use_for_say_so_and_taking_control_hands_the_person_the_viewer()
{
    let h = harness(4, 2);
    let _ = active(&h, "Jump").await;
    for name in [
        "browser_navigate",
        "browser_ready",
        "browser_inspect_ref",
        "browser_dialog",
        "file_put",
        "site_update",
        "site_remove",
    ] {
        assert_eq!(
            drive(&h, name, json!({"site_id": "Jump"})).await,
            json!({"status": "NOT_IMPLEMENTED", "data": {"effect": "none", "reason": "not_offered_for_a_desktop"}}),
            "{name}"
        );
    }
    let taken = drive(&h, "site_request_control", json!({"site_id": "Jump"})).await;
    assert_eq!(taken["status"], "OK", "{taken}");
    assert_eq!(taken["control"], "human");
    assert!(taken["control_url"]
        .as_str()
        .unwrap()
        .starts_with("https://reach.example/native-login/desktop-view/"));
    // A view the desktop cannot give is refused, not approximated.
    for view in ["text", "content", "rows", "region", "target"] {
        assert_eq!(
            drive(
                &h,
                "browser_observe",
                json!({"site_id": "Jump", "view": view})
            )
            .await["status"],
            "INVALID_INPUT"
        );
    }
    assert_eq!(
        drive(
            &h,
            "browser_observe",
            json!({"site_id": "Jump", "view": "compact", "since": "x"})
        )
        .await["status"],
        "INVALID_INPUT"
    );
}

#[tokio::test]
async fn status_sign_in_and_close_work_on_a_desktop_as_they_do_on_a_site() {
    let h = harness(4, 2);
    let _ = active(&h, "Jump").await;
    let ready = drive(&h, "auth_status", json!({"site_id": "Jump"})).await;
    assert_eq!(ready["status"], "OK");
    assert_eq!(ready["auth_state"], "ready");
    assert_eq!(ready["control"], "ai");
    // Already signed in: no new link, no new session.
    let again = drive(&h, "site_login", json!({"site_id": "Jump"})).await;
    assert_eq!(again["status"], "OK");
    assert_eq!(again["auth_state"], "ready");
    assert!(again.get("login_url").is_none());
    assert_eq!(h.state("rick", "Jump").0, "active");
    assert_eq!(
        drive(&h, "auth_status", json!({"site_id": "Jump", "x": 1})).await["status"],
        "INVALID_INPUT"
    );
    let closed = drive(&h, "site_close", json!({"site_id": "Jump"})).await;
    assert_eq!(closed["status"], "OK");
    assert_eq!(h.state("rick", "Jump").0, "disconnected");
    assert_eq!(
        drive(&h, "auth_status", json!({"site_id": "Jump"})).await["status"],
        "AUTH_REQUIRED"
    );
    // A forced sign-in ends a session that is up and asks for the Native Login again.
    let _ = active(&h, "Lab").await;
    let forced = drive(&h, "site_login", json!({"site_id": "Lab", "force": true})).await;
    assert_eq!(forced["status"], "AUTH_REQUIRED", "{forced}");
    assert!(forced["login_url"].is_string());
    assert_eq!(
        drive(&h, "logout", json!({"site_id": "Lab"})).await["status"],
        "OK"
    );
}

#[tokio::test]
async fn the_statuses_a_desktop_gives_are_the_catalogues_own() {
    // Every status below must be one a client already knows how to read.
    let catalog: Value =
        serde_json::from_str(include_str!("../../../../contract/gateway_catalog.json")).unwrap();
    let known = |status: &str| matches!(status, "OK") || catalog["statuses"].get(status).is_some();
    let h = harness(4, 2);
    let revision = uuid::Uuid::new_v4().to_string();
    let mut seen = Vec::new();
    for (name, arguments) in [
        (
            "browser_capture",
            json!({"site_id": "Jump", "kind": "viewport"}),
        ),
        (
            "browser_capture",
            json!({"site_id": "Jump", "kind": "tile"}),
        ),
        ("browser_scroll", json!({"site_id": "Jump", "pixels": 0})),
        (
            "browser_act_point",
            json!({"site_id": "Jump", "revision": revision, "x": 1, "y": 1, "kind": "click"}),
        ),
        ("site_request_control", json!({"site_id": "Jump"})),
        ("browser_navigate", json!({"site_id": "Jump"})),
        (
            "artifact_fetch",
            json!({"site_id": "Jump", "id": "nothing"}),
        ),
    ] {
        seen.push((name, drive(&h, name, arguments).await));
    }
    let _ = active(&h, "Jump").await;
    for (name, arguments) in [
        (
            "browser_act_point",
            json!({"site_id": "Jump", "revision": revision, "x": 1, "y": 1, "kind": "click"}),
        ),
        (
            "browser_observe",
            json!({"site_id": "Jump", "view": "text"}),
        ),
        ("auth_status", json!({"site_id": "Jump"})),
    ] {
        seen.push((name, drive(&h, name, arguments).await));
    }
    for (name, body) in seen {
        let status = body["status"].as_str().unwrap_or("");
        assert!(known(status), "{name} gave {status}: {body}");
    }
}

#[tokio::test]
async fn a_desktop_claims_every_tool_the_catalogue_binds_to_a_site_and_no_other() {
    // The catalogue is the one list of tools. A tool that takes a `site_id` and is missing from the desktop's routed
    // names goes to the browser's store with a desktop's name and answers SITE_UNAVAILABLE (`artifact_retain` did, in
    // a real session). A routed name no tool takes would be a stale entry.
    let catalog: Value =
        serde_json::from_str(include_str!("../../../../contract/gateway_catalog.json")).unwrap();
    let mut bound = std::collections::BTreeSet::new();
    let mut unbound = std::collections::BTreeSet::new();
    for tools in catalog["profiles"].as_object().unwrap().values() {
        for tool in tools.as_array().unwrap() {
            let name = tool["name"].as_str().unwrap().to_owned();
            // A schema may give `site_id` under `anyOf`, as `site_login` does (a site or an origin).
            let takes_site = tool["inputSchema"].to_string().contains("\"site_id\"");
            if takes_site {
                bound.insert(name);
            } else {
                unbound.insert(name);
            }
        }
    }
    assert!(
        bound.contains("artifact_retain"),
        "the catalogue still binds it to a site"
    );
    let h = harness(4, 2);
    for name in &bound {
        let claimed = routed(&h, "rick", name, json!({"site_id": "Jump"})).await;
        assert!(
            claimed.is_some(),
            "{name} takes a site_id but a desktop does not claim it"
        );
    }
    for name in super::mcp::ROUTED {
        assert!(
            bound.contains(name),
            "{name} is routed to a desktop but no catalogue tool takes a site_id by that name"
        );
    }
    // Tools that take no site in any profile are never a desktop's (a profile with one site only has no `site_id`).
    unbound.retain(|name| !bound.contains(name));
    for name in unbound {
        assert!(
            routed(&h, "rick", &name, json!({"site_id": "Jump"}))
                .await
                .is_none(),
            "{name} has no site_id in the catalogue but a desktop claims it"
        );
    }
}

// ---- the person's viewer ------------------------------------------------------------------------

use axum::{
    body::{to_bytes, Body},
    http::{header, HeaderMap, HeaderValue, Request, StatusCode},
};
use reach_gateway::member::SignIn;
use tower::ServiceExt;

fn sign_in(h: &Harness, member: &str) -> String {
    let mut headers = HeaderMap::new();
    headers.insert(header::ORIGIN, HeaderValue::from_static(ORIGIN));
    match h
        .auth
        .sign_in(&headers, member, &format!("{INVITATION}-{member}"))
    {
        SignIn::Accepted(cookie) => cookie
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned(),
        _ => panic!("the member signs in"),
    }
}

struct Seen {
    code: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

#[derive(Default)]
struct Ask<'a> {
    cookie: Option<&'a str>,
    proof: Option<&'a str>,
    body: Option<Value>,
    /// A request the page itself makes: from this origin, as fetch says so.
    same_origin: bool,
    input: Option<&'a str>,
}

async fn view(h: &Harness, method: &str, path: &str, ask: Ask<'_>) -> Seen {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(cookie) = ask.cookie {
        request = request.header(header::COOKIE, cookie);
    }
    if let Some(proof) = ask.proof {
        request = request.header("x-viewer-proof", proof);
    }
    if let Some(input) = ask.input {
        request = request.header("x-reach-input", input);
    }
    if ask.same_origin {
        request = request
            .header(header::ORIGIN, ORIGIN)
            .header("sec-fetch-site", "same-origin");
    }
    let body = match ask.body {
        Some(value) => {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = h
        .desktop
        .view
        .router()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let (parts, body) = response.into_parts();
    Seen {
        code: parts.status,
        headers: parts.headers,
        body: to_bytes(body, 1 << 24).await.unwrap().to_vec(),
    }
}

/// The path of the link the AI gave the person, and the proof of the page they opened with it.
async fn opened(h: &Harness, cookie: &str) -> (String, String) {
    let taken = drive(h, "site_request_control", json!({"site_id": "Jump"})).await;
    assert_eq!(taken["status"], "OK", "{taken}");
    let path = taken["control_url"]
        .as_str()
        .unwrap()
        .strip_prefix(ORIGIN)
        .unwrap()
        .to_owned();
    let page = view(
        h,
        "GET",
        &path,
        Ask {
            cookie: Some(cookie),
            ..Ask::default()
        },
    )
    .await;
    assert_eq!(page.code, 200);
    let text = String::from_utf8(page.body).unwrap();
    let proof = text
        .split("name=\"viewer-proof\" content=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned();
    (path, proof)
}

fn asking<'a>(cookie: &'a str, proof: &'a str, body: Option<Value>) -> Ask<'a> {
    Ask {
        cookie: Some(cookie),
        proof: Some(proof),
        body,
        same_origin: true,
        input: None,
    }
}

#[tokio::test]
async fn the_person_sees_and_drives_the_desktop_in_their_viewer_and_hands_it_back() {
    let h = harness(4, 2);
    let row = active(&h, "Jump").await;
    let probe = h.fake.probe(0);
    let cookie = sign_in(&h, "rick");
    let (path, first) = opened(&h, &cookie).await;
    assert_eq!(path.len(), "/native-login/desktop-view/".len() + 43);
    assert!(h.desktop.view.holds("rick", &row.id));
    // Opening the page again (a reload) gives it a fresh proof, and the old one is no longer good.
    let page = view(
        &h,
        "GET",
        &path,
        Ask {
            cookie: Some(&cookie),
            ..Ask::default()
        },
    )
    .await;
    let policy = page.headers["content-security-policy"].to_str().unwrap();
    assert!(policy.contains("script-src 'self'") && policy.contains("frame-ancestors 'none'"));
    assert!(!policy.contains("unsafe-inline"));
    assert_eq!(page.headers["cache-control"], "no-store");
    let proof = proof_of(&page);
    assert_ne!(proof, first);
    let stale = view(
        &h,
        "GET",
        &format!("{path}/frame"),
        asking(&cookie, &first, None),
    )
    .await;
    assert_eq!(stale.code, 400);
    // The picture: whole, with what it shows and who controls the desktop.
    let frame = view(
        &h,
        "GET",
        &format!("{path}/frame"),
        asking(&cookie, &proof, None),
    )
    .await;
    assert_eq!(frame.code, 200, "{}", String::from_utf8_lossy(&frame.body));
    assert_eq!(frame.headers["content-type"], "image/png");
    assert!(!frame.body.is_empty());
    for (name, value) in [
        ("x-frame-revision", "7"),
        ("x-frame-width", "1920"),
        ("x-frame-height", "1080"),
        ("x-controller-owner", "human"),
        ("x-controller-epoch", "1"),
    ] {
        assert_eq!(frame.headers[name], value, "{name}");
    }
    let same = view(
        &h,
        "GET",
        &format!("{path}/frame?since=7"),
        asking(&cookie, &proof, None),
    )
    .await;
    assert_eq!(same.code, 204);
    // The person's input reaches the desktop as the human controller of the epoch the picture showed.
    let typed = view(
        &h,
        "POST",
        &format!("{path}/input"),
        asking(
            &cookie,
            &proof,
            Some(json!({"epoch": 1, "input": {"type": "input_text", "text": "a"}})),
        ),
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<Value>(&typed.body).unwrap(),
        json!({"status": "OK"})
    );
    assert_eq!(
        requests_of(&probe, "input_text"),
        vec![json!({"text": "a", "controller": controller_of("human", 1)})]
    );
    // A browser whose connection broke before the answer sends the same request once more by itself. The desktop is asked once.
    let input = format!("{path}/input");
    for said in ["OK", "UNKNOWN"] {
        let ask = Ask {
            input: Some("6f1d1c9e-3a53-4b52-9a40-0c5c3c1f7a10"),
            ..asking(
                &cookie,
                &proof,
                Some(json!({"epoch": 1, "input": {"type": "input_text", "text": "z"}})),
            )
        };
        let seen = view(&h, "POST", &input, ask).await;
        assert_eq!(
            serde_json::from_slice::<Value>(&seen.body).unwrap()["status"],
            said
        );
    }
    let sent = requests_of(&probe, "input_text");
    assert_eq!(sent.iter().filter(|input| input["text"] == "z").count(), 1);
    // A page that saw an older epoch, or an input the vocabulary does not have, reaches nothing.
    for (message, said) in [
        (
            json!({"epoch": 0, "input": {"type": "input_text", "text": "b"}}),
            "NOT_CONTROLLER",
        ),
        (
            json!({"epoch": 1, "input": {"type": "input_text", "text": "b", "owner": "ai"}}),
            "INVALID_INPUT",
        ),
        (
            json!({"epoch": 1, "input": {"type": "input_pointer", "action": "move", "x": 5000, "y": 0}}),
            "OUT_OF_BOUNDS",
        ),
    ] {
        let refused = view(
            &h,
            "POST",
            &format!("{path}/input"),
            asking(&cookie, &proof, Some(message)),
        )
        .await;
        assert_eq!(
            serde_json::from_slice::<Value>(&refused.body).unwrap(),
            json!({"status": said})
        );
    }
    assert_eq!(requests_of(&probe, "input_text").len(), 2);
    // While the person has the desktop the AI may not act.
    assert_eq!(
        drive(
            &h,
            "browser_scroll",
            json!({"site_id": "Jump", "pixels": 50})
        )
        .await["status"],
        "HUMAN_CONTROL"
    );
    // Handing it back gives the desktop to the AI at the next epoch, and the same viewer goes on watching.
    let back = view(
        &h,
        "POST",
        &format!("{path}/return"),
        asking(&cookie, &proof, None),
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<Value>(&back.body).unwrap(),
        json!({"status": "OK"})
    );
    assert_eq!(
        h.manager.controller("rick", &row),
        Some(Controller {
            owner: Actor::Ai,
            epoch: 2
        })
    );
    assert!(!h.desktop.view.holds("rick", &row.id));
    let watched = view(
        &h,
        "GET",
        &format!("{path}/frame"),
        asking(&cookie, &proof, None),
    )
    .await;
    assert_eq!(watched.code, 200);
    // To look on renews nobody's session.
    assert!(!watched.headers.contains_key("set-cookie"));
    // It acts no more, at the old epoch or the new one, and the desktop is not even asked.
    for epoch in [1, 2] {
        let refused = view(
            &h,
            "POST",
            &format!("{path}/input"),
            asking(
                &cookie,
                &proof,
                Some(json!({"epoch": epoch, "input": {"type": "input_text", "text": "late"}})),
            ),
        )
        .await;
        assert_eq!(
            serde_json::from_slice::<Value>(&refused.body).unwrap(),
            json!({"status": "NOT_CONTROLLER"})
        );
    }
    assert_eq!(requests_of(&probe, "input_text").len(), 2);
    assert_ne!(
        drive(
            &h,
            "browser_scroll",
            json!({"site_id": "Jump", "pixels": 50})
        )
        .await["status"],
        "HUMAN_CONTROL"
    );
}

fn proof_of(page: &Seen) -> String {
    String::from_utf8(page.body.clone())
        .unwrap()
        .split("name=\"viewer-proof\" content=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn a_link_alone_opens_nothing_and_only_the_member_it_was_made_for_can_use_it() {
    let h = harness(4, 2);
    let row = active(&h, "Jump").await;
    let probe = h.fake.probe(0);
    let rick = sign_in(&h, "rick");
    let other = sign_in(&h, "tester2");
    let (path, proof) = opened(&h, &rick).await;
    let frame = format!("{path}/frame");
    let input = format!("{path}/input");
    let message = json!({"epoch": 1, "input": {"type": "input_text", "text": "x"}});
    // Without the member's session, the link opens nothing (not even the page).
    for (method, target) in [("GET", path.as_str()), ("GET", frame.as_str())] {
        let seen = view(&h, method, target, Ask::default()).await;
        assert!(
            seen.code == StatusCode::BAD_REQUEST || seen.code == StatusCode::OK,
            "{target}"
        );
        assert!(
            !String::from_utf8_lossy(&seen.body).contains("viewer-proof"),
            "{target}"
        );
    }
    // Another member, with the link, gets nothing.
    let page = view(
        &h,
        "GET",
        &path,
        Ask {
            cookie: Some(&other),
            ..Ask::default()
        },
    )
    .await;
    assert_eq!(page.code, 400);
    for (method, target, body) in [
        ("GET", frame.as_str(), None),
        ("POST", input.as_str(), Some(message.clone())),
    ] {
        let seen = view(&h, method, target, asking(&other, &proof, body)).await;
        assert_eq!(seen.code, 400, "{target}");
    }
    // The same member in another console session is not the console the page was opened in.
    let second = sign_in(&h, "rick");
    assert_ne!(second, rick);
    let seen = view(&h, "GET", &frame, asking(&second, &proof, None)).await;
    assert_eq!(seen.code, 400);
    // The member, but without the proof the page was given, or with another, or from another site, or not as JSON.
    let other_proof = "A".repeat(43);
    let cases: Vec<(&str, String, Ask)> = vec![
        (
            "GET",
            frame.clone(),
            Ask {
                cookie: Some(&rick),
                same_origin: true,
                ..Ask::default()
            },
        ),
        ("GET", frame.clone(), asking(&rick, &other_proof, None)),
        ("GET", frame.clone(), asking(&rick, "short", None)),
        (
            "POST",
            input.clone(),
            Ask {
                cookie: Some(&rick),
                proof: Some(&proof),
                body: Some(message.clone()),
                same_origin: false,
                input: None,
            },
        ),
        (
            "POST",
            format!("{}/{}", path.rsplit_once('/').unwrap().0, "A".repeat(43)) + "/input",
            asking(&rick, &proof, Some(message.clone())),
        ),
        ("POST", input.clone(), asking(&rick, &proof, None)),
    ];
    for (index, (method, target, ask)) in cases.into_iter().enumerate() {
        let seen = view(&h, method, &target, ask).await;
        assert_eq!(seen.code, 400, "case {index}");
    }
    assert!(requests_of(&probe, "input_text").is_empty());
    // A request for a picture that names no revision properly is refused, not guessed at.
    for query in ["?since=x", "?since=", "?since=1&since=2", "?other=1"] {
        let seen = view(
            &h,
            "GET",
            &format!("{frame}{query}"),
            asking(&rick, &proof, None),
        )
        .await;
        assert_eq!(seen.code, 400, "{query}");
    }
    // Asking for control again makes a new link, and control goes with it: the page of the old one only watches.
    let (newer, _) = opened(&h, &rick).await;
    assert_ne!(newer, path);
    let seen = view(&h, "GET", &frame, asking(&rick, &proof, None)).await;
    assert_eq!(seen.code, 200);
    let seen = view(
        &h,
        "POST",
        &input,
        asking(&rick, &proof, Some(message.clone())),
    )
    .await;
    assert_eq!(
        serde_json::from_slice::<Value>(&seen.body).unwrap()["status"],
        "NOT_CONTROLLER"
    );
    assert!(requests_of(&probe, "input_text").is_empty());
    assert!(h.desktop.view.holds("rick", &row.id));
    // Closing the desktop ends the viewer with it.
    let _ = h
        .desktop
        .tool("rick", "desktop_close", &json!({"target": row.id}))
        .await;
    assert!(!h.desktop.view.holds("rick", &row.id));
}

#[tokio::test]
async fn control_the_person_never_used_or_left_goes_back_to_the_ai() {
    let h = harness(4, 2);
    // The viewer's own clock is what is looked at here, on a desktop that stays open longer.
    h.manager.limit_sessions(Some(60 * MINUTE), None);
    let row = active(&h, "Jump").await;
    first_frame(&h, &row).await;
    // Not signed in, or not yet active: there is nothing to take.
    assert_eq!(
        drive(
            &h,
            "site_request_control",
            json!({"site_id": "Jump", "x": 1})
        )
        .await["status"],
        "INVALID_INPUT"
    );
    // A link nobody opened: when it expires the AI has the desktop again, the next time it acts or looks.
    let taken = drive(&h, "site_request_control", json!({"site_id": "Jump"})).await;
    assert_eq!(taken["status"], "OK", "{taken}");
    assert_eq!(taken["expires_in_s"], 600);
    advance(599_000);
    assert_eq!(
        drive(
            &h,
            "browser_scroll",
            json!({"site_id": "Jump", "pixels": 50})
        )
        .await["status"],
        "HUMAN_CONTROL"
    );
    advance(2_000);
    let listed = h.desktop.tool("rick", "desktop_list", &json!({})).await;
    assert_eq!(listed["desktops"][0]["control"], "ai", "{listed}");
    assert_eq!(
        h.manager.controller("rick", &row),
        Some(Controller {
            owner: Actor::Ai,
            epoch: 2
        })
    );
    // A viewer that is being used does not expire: each request of the page keeps it.
    let cookie = sign_in(&h, "rick");
    let (path, proof) = opened(&h, &cookie).await;
    for _ in 0..3 {
        advance(400_000);
        let seen = view(
            &h,
            "GET",
            &format!("{path}/frame?since=7"),
            asking(&cookie, &proof, None),
        )
        .await;
        assert_eq!(seen.code, 204);
    }
    assert!(h.desktop.view.holds("rick", &row.id));
    // A page that went without a word had control: the AI does not get it for that. Only the person gives it back.
    advance(601_000);
    let listed = h.desktop.tool("rick", "desktop_list", &json!({})).await;
    assert_eq!(listed["desktops"][0]["control"], "human", "{listed}");
    assert_eq!(
        drive(
            &h,
            "browser_scroll",
            json!({"site_id": "Jump", "pixels": 50})
        )
        .await["status"],
        "HUMAN_CONTROL"
    );
    // They come back by the way the Portal shows, to the control they had, and return it there.
    let place = view(
        &h,
        "GET",
        &format!("/native-login/desktop-view/watch/{}", row.key()),
        Ask {
            cookie: Some(&cookie),
            ..Ask::default()
        },
    )
    .await;
    assert_eq!(place.code, 303);
    let path = place.headers["location"].to_str().unwrap().to_owned();
    let page = view(
        &h,
        "GET",
        &path,
        Ask {
            cookie: Some(&cookie),
            ..Ask::default()
        },
    )
    .await;
    let proof = proof_of(&page);
    let state = |seen: Seen| serde_json::from_slice::<Value>(&seen.body).unwrap();
    let now = state(
        view(
            &h,
            "GET",
            &format!("{path}/state"),
            asking(&cookie, &proof, None),
        )
        .await,
    );
    assert_eq!(
        (&now["control"], &now["mine"]),
        (&json!("person"), &json!(true))
    );
    let back = state(
        view(
            &h,
            "POST",
            &format!("{path}/return"),
            asking(&cookie, &proof, None),
        )
        .await,
    );
    assert_eq!(back["status"], "OK");
    let now = state(
        view(
            &h,
            "GET",
            &format!("{path}/state"),
            asking(&cookie, &proof, None),
        )
        .await,
    );
    assert_eq!(
        (&now["control"], &now["mine"], &now["working"]),
        (&json!("ai"), &json!(false), &json!(false))
    );
    // Looking on keeps nobody's desktop open: it is as unused as it was.
    let left = now["keeps_s"].as_u64().unwrap();
    for _ in 0..4 {
        advance(60_000);
        assert!(
            view(
                &h,
                "GET",
                &format!("{path}/frame"),
                asking(&cookie, &proof, None)
            )
            .await
            .code
                == 200
        );
    }
    let now = state(
        view(
            &h,
            "GET",
            &format!("{path}/state"),
            asking(&cookie, &proof, None),
        )
        .await,
    );
    assert_eq!(now["keeps_s"].as_u64().unwrap(), left - 240);
    // The desktop ending while the person looks is said, once, and the viewer is not a way back to it.
    h.manager.close("rick", &row).await;
    let ended = view(
        &h,
        "GET",
        &format!("{path}/frame"),
        asking(&cookie, &proof, None),
    )
    .await;
    assert_eq!(ended.code, 409);
    assert_eq!(
        serde_json::from_slice::<Value>(&ended.body).unwrap()["status"],
        "NOT_READY"
    );
}

#[tokio::test]
async fn a_desktop_that_is_not_active_has_nothing_to_hand_over() {
    let h = harness(4, 2);
    let shut = drive(&h, "site_request_control", json!({"site_id": "Jump"})).await;
    assert_eq!(shut, json!({"status": "AUTH_REQUIRED"}));
    assert!(!h.desktop.view.holds("rick", &h.row("rick", "Jump").id));
}

// ---- the authentication attempt policy ----------------------------------------------------------------------

#[tokio::test]
async fn a_domain_account_shares_its_budget_across_desktops_and_a_local_one_does_not() {
    let h = harness(4, 2);
    h.fake.script(
        Script::standard().answering(|probe| probe.event("error", json!({"code": "AUTH_FAILED"}))),
    );
    h.login("rick", "Jump").await;
    let first = h.submit_in("rick", "Jump", b"alice", b"x", b"CORP").await;
    let budget = first.budget.unwrap();
    assert_eq!((budget.left, budget.shared), (1, true));
    h.login("rick", "Jump").await;
    // The same account in another spelling of the realm is the same account.
    assert_eq!(
        h.submit_in("rick", "Jump", b"ALICE", b"y", b"corp")
            .await
            .budget
            .unwrap()
            .left,
        0
    );
    // Another desktop has no form wait of its own, but the account's failures follow it there.
    assert_eq!(h.login("rick", "Lab").await.status, "AUTH_REQUIRED");
    let blocked = h.submit_in("rick", "Lab", b"alice", b"z", b"CORP").await;
    assert_eq!(
        (blocked.status, blocked.retry_in_s),
        ("RETRY_LATER", Some(1800))
    );
    assert_eq!(
        h.fake.last().secret_count(),
        0,
        "credentials never left Core"
    );
    assert_eq!(
        h.state("rick", "Lab"),
        ("disconnected", Some("RETRY_LATER"))
    );
    // A local account of that desktop (no realm) is a different account.
    assert_eq!(h.login("rick", "Lab").await.status, "AUTH_REQUIRED");
    let local = h.submit("rick", "Lab", b"alice", b"z").await;
    assert_eq!(local.status, "AUTH_FAILED");
    let budget = local.budget.unwrap();
    assert_eq!((budget.left, budget.shared), (1, false));
}

#[tokio::test]
async fn an_attempt_that_cannot_be_recorded_is_never_sent() {
    let h = harness_with(4, 2, Arc::new(Unwritable));
    h.login("rick", "Jump").await;
    let out = h.submit("rick", "Jump", b"a", b"b").await;
    assert_eq!(out.status, "CONNECT_FAILED");
    assert_eq!(h.fake.last().secret_count(), 0);
    assert_eq!(h.state("rick", "Jump").0, "disconnected");
}

#[tokio::test]
async fn the_budget_survives_a_restart_of_the_core() {
    let store: Arc<dyn super::policy::LedgerStore> =
        Arc::new(super::policy::MemoryLedger::default());
    let before = harness_with(4, 2, store.clone());
    before.fake.script(
        Script::standard().answering(|probe| probe.event("error", json!({"code": "AUTH_FAILED"}))),
    );
    for _ in 0..2 {
        before.login("rick", "Jump").await;
        before.submit("rick", "Jump", b"alice", b"x").await;
    }
    drop(before);
    let after = harness_with(4, 2, store);
    let wait = after.login("rick", "Jump").await;
    assert_eq!((wait.status, wait.retry_in_s), ("RETRY_LATER", Some(1800)));
}

#[tokio::test]
async fn a_record_that_cannot_be_read_makes_everybody_wait_once_and_not_after_every_restart() {
    use super::policy::LedgerStore;
    let store = Arc::new(super::policy::MemoryLedger::default());
    store.save(b"{ half a rec".to_vec()).unwrap();
    let h = harness_with(4, 2, store.clone());
    let wait = h.login("rick", "Jump").await;
    assert_eq!((wait.status, wait.retry_in_s), ("RETRY_LATER", Some(1800)));
    // Twenty minutes later Reach starts again: ten are left, not another thirty.
    advance(20 * MINUTE);
    let again = Manager::with_ledger(
        h.targets.clone(),
        h.fake.clone(),
        4,
        2,
        clock,
        super::policy::Policies::builtin(),
        store,
    );
    let wait = again.begin_login("rick", &h.row("rick", "Jump")).await;
    assert_eq!((wait.status, wait.retry_in_s), ("RETRY_LATER", Some(600)));
}

#[tokio::test]
async fn a_second_submission_while_one_is_in_flight_is_refused_and_sends_nothing() {
    let h = harness(4, 2);
    h.fake.script(Script::standard().answering(|_| ()));
    h.manager.set_auth_wait(Duration::from_millis(300));
    h.login("rick", "Jump").await;
    let (a, b) = tokio::join!(
        h.submit("rick", "Jump", b"alice", b"one"),
        h.submit("rick", "Jump", b"alice", b"two")
    );
    let mut statuses = [a.status, b.status];
    statuses.sort_unstable();
    assert_eq!(statuses, ["AUTH_RESULT_UNKNOWN", "NOT_AUTHENTICATING"]);
    assert_eq!(h.fake.probe(0).secret_count(), 1);
}

#[tokio::test]
async fn concurrent_attempts_on_one_account_cannot_overspend_its_budget() {
    let h = harness(4, 4);
    h.fake.script(Script::standard().answering(|_| ()));
    h.manager.set_auth_wait(Duration::from_millis(200));
    h.login("rick", "Jump").await;
    h.login("rick", "Lab").await;
    h.login("rick", "Third").await;
    let (a, b, c) = tokio::join!(
        h.submit_in("rick", "Jump", b"alice", b"1", b"CORP"),
        h.submit_in("rick", "Lab", b"alice", b"2", b"CORP"),
        h.submit_in("rick", "Third", b"alice", b"3", b"CORP")
    );
    let mut sent = [a, b, c]
        .iter()
        .filter(|out| out.status != "RETRY_LATER")
        .count();
    assert_eq!(sent, 2, "two attempts fit the budget of two");
    sent = 0;
    for n in 0..3 {
        sent += h.fake.probe(n).secret_count();
    }
    assert_eq!(sent, 2, "and only two credential records left Core");
}

// ---- the life of a sign-in, line by line -------------------------------------------------------------

/// The lines of one kind that one desktop left in `events`.
fn lines_of(events: &Arc<Mutex<Vec<String>>>, kind: &str, target: &str) -> Vec<String> {
    events
        .lock()
        .unwrap()
        .iter()
        .filter(|line| {
            line.contains(&format!("event {kind} ")) && line.contains(&format!(" target={target} "))
        })
        .cloned()
        .collect()
}

/// A session that ended left exactly one line, in the phase and for the reason that are named, and nothing is left to say
/// `unspecified`.
fn ended_once(events: &Arc<Mutex<Vec<String>>>, target: &str, phase: &str, reason: &str) -> String {
    let ended = lines_of(events, "desktop_ended", target);
    assert_eq!(ended.len(), 1, "one line for {target}: {ended:?}");
    assert!(
        ended[0].contains(&format!(" phase={phase} reason={reason} ")),
        "{phase}/{reason}: {}",
        ended[0]
    );
    assert!(
        !events
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.contains("reason=unspecified")),
        "every way out names its reason"
    );
    ended[0].clone()
}

#[tokio::test]
async fn every_way_a_session_ends_leaves_exactly_one_line_and_says_why() {
    // Nobody came for a worker that waited for credentials; the tick (and later closes) add no second line.
    {
        let h = harness(4, 2);
        let events = h.manager.record_events();
        h.login("rick", "Jump").await;
        advance(IDLE);
        h.manager.tick().await;
        h.manager.tick().await;
        h.manager.close("rick", &h.row("rick", "Jump")).await;
        ended_once(&events, "Jump", "auth_required", "prepared_idle");
        assert_eq!(lines_of(&events, "desktop_reclaimed", "Jump").len(), 1);
    }
    // A signed-in desktop that was left alone, and one that lived out its lifetime.
    for (wait, reason) in [(IDLE, "idle"), (60 * MINUTE, "lifetime")] {
        let h = harness(4, 2);
        let events = h.manager.record_events();
        let _ = active(&h, "Jump").await;
        advance(wait);
        h.manager.tick().await;
        h.manager.tick().await;
        ended_once(&events, "Jump", "active", reason);
        let reclaimed = lines_of(&events, "desktop_reclaimed", "Jump");
        assert_eq!(reclaimed.len(), 1, "{reclaimed:?}");
        assert!(reclaimed[0].contains(" clean=true"), "{}", reclaimed[0]);
    }
    // The person (or the AI) closes it, and closes it again.
    {
        let h = harness(4, 2);
        let events = h.manager.record_events();
        let row = active(&h, "Jump").await;
        assert_eq!(h.manager.close("rick", &row).await, "OK");
        assert_eq!(h.manager.close("rick", &row).await, "OK");
        ended_once(&events, "Jump", "active", "closed");
        assert_eq!(lines_of(&events, "desktop_reclaimed", "Jump").len(), 1);
    }
    // The Core stops.
    {
        let h = harness(4, 2);
        let events = h.manager.record_events();
        let _ = active(&h, "Jump").await;
        h.login("rick", "Lab").await;
        assert!(h.manager.shutdown().await);
        ended_once(&events, "Jump", "active", "core_shutdown");
        ended_once(&events, "Lab", "auth_required", "core_shutdown");
    }
    // The desktop hangs up on an active session, and the worker's word is the one the line keeps.
    {
        let h = harness(4, 2);
        let events = h.manager.record_events();
        h.login("rick", "Jump").await;
        h.submit("rick", "Jump", b"a", b"b").await;
        h.fake
            .probe(0)
            .event("error", json!({"code": "DISCONNECTED_BY_SERVER"}));
        eventually(|| lines_of(&events, "desktop_reclaimed", "Jump").len() == 1).await;
        let line = ended_once(&events, "Jump", "active", "worker_error");
        assert!(line.contains(" how=DISCONNECTED_BY_SERVER "), "{line}");
        assert!(
            line.contains(" last=error:DISCONNECTED_BY_SERVER "),
            "{line}"
        );
    }
    // The worker dies without a word.
    {
        let h = harness(4, 2);
        let events = h.manager.record_events();
        let _ = active(&h, "Jump").await;
        h.fake.probe(0).die();
        eventually(|| h.state("rick", "Jump").0 == "disconnected").await;
        eventually(|| lines_of(&events, "desktop_reclaimed", "Jump").len() == 1).await;
        let line = ended_once(&events, "Jump", "active", "worker_gone");
        assert!(line.contains(" how=CONNECT_FAILED "), "{line}");
    }
    // The credentials were handed over and the desktop never answered: the wait that ran out is named.
    {
        let h = harness(4, 2);
        let events = h.manager.record_events();
        h.fake.script(Script::standard().answering(|_| ()));
        h.manager.set_auth_wait(Duration::from_millis(300));
        h.login("rick", "Jump").await;
        assert_eq!(
            h.submit("rick", "Jump", b"a", b"b").await.status,
            "AUTH_RESULT_UNKNOWN"
        );
        let line = ended_once(&events, "Jump", "authenticating", "auth_wait_expired");
        assert!(line.contains(" how=AUTH_RESULT_UNKNOWN "), "{line}");
    }
    // The desktop did not accept the password.
    {
        let h = harness(4, 2);
        let events = h.manager.record_events();
        h.fake.script(Script::standard().answering(|probe| {
            probe.event("status", json!({"state": "authenticating"}));
            probe.event("error", json!({"code": "AUTH_FAILED"}));
        }));
        h.login("rick", "Jump").await;
        assert_eq!(
            h.submit("rick", "Jump", b"a", b"wrong").await.status,
            "AUTH_FAILED"
        );
        ended_once(&events, "Jump", "authenticating", "auth_rejected");
    }
    // A worker that could not start, and a slot that is not there.
    {
        let h = harness(1, 1);
        let events = h.manager.record_events();
        *h.fake.refuse.lock().unwrap() = Some(Failure::Launch);
        assert_eq!(h.login("rick", "Jump").await.status, "CONNECT_FAILED");
        ended_once(&events, "Jump", "connecting", "spawn_failed");
        assert_eq!(h.login("rick", "Lab").await.status, "AUTH_REQUIRED");
        assert_eq!(h.login("rick", "Third").await.status, "SESSION_LIMIT");
        ended_once(&events, "Third", "connecting", "session_limit");
    }
}

#[tokio::test]
async fn a_session_leaves_a_line_for_every_state_it_enters() {
    let h = harness(4, 2);
    let events = h.manager.record_events();
    let _ = active(&h, "Jump").await;
    let steps: Vec<String> = events
        .lock()
        .unwrap()
        .iter()
        .filter(|line| line.contains("event desktop_state ") && line.contains(" target=Jump "))
        .map(|line| {
            let word = |key: &str| {
                line.split(&format!(" {key}="))
                    .nth(1)
                    .unwrap()
                    .split(' ')
                    .next()
                    .unwrap()
                    .to_owned()
            };
            format!("{}>{}", word("from"), word("to"))
        })
        .collect();
    assert_eq!(
        steps,
        [
            "none>connecting",
            "connecting>auth_required",
            "auth_required>authenticating",
            "authenticating>active"
        ]
    );
    // Nothing a person typed or the worker was given is in any line.
    assert!(events
        .lock()
        .unwrap()
        .iter()
        .all(|line| !line.contains("pw") && !line.contains("alice")));
}

fn target_of(h: &Harness, alias: &str) -> desktop_login::Target {
    let row = h.row("rick", alias);
    desktop_login::Target {
        id: row.id.clone(),
        alias: row.alias.clone(),
        session: None,
        fingerprint_prefix: row.fingerprint_prefix().to_owned(),
        authority: row.authority(),
    }
}

async fn login_call(
    h: &Harness,
    method: &str,
    path: &str,
    cookie: &str,
    form: Option<&str>,
) -> (StatusCode, String) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::COOKIE, cookie);
    let body = match form {
        Some(form) => {
            request = request
                .header(header::ORIGIN, ORIGIN)
                .header("sec-fetch-site", "same-origin")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            Body::from(form.to_owned())
        }
        None => Body::empty(),
    };
    let response = h
        .desktop
        .login
        .router()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let (parts, body) = response.into_parts();
    (
        parts.status,
        String::from_utf8(to_bytes(body, 1 << 20).await.unwrap().to_vec()).unwrap(),
    )
}

fn csrf_of(page: &str) -> String {
    page.split("name=\"csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned()
}

async fn link_of(h: &Harness, alias: &str) -> String {
    match h.desktop.login.issue("rick", target_of(h, alias)).await {
        Issue::Login { url, .. } => url.strip_prefix(ORIGIN).unwrap().to_owned(),
        Issue::Status(out) => panic!("no link: {}", out.status),
    }
}

#[tokio::test]
async fn a_login_link_holds_no_worker_and_no_slot_until_the_person_submits() {
    let h = harness(1, 1);
    let events = h.manager.record_events();
    let path = link_of(&h, "Jump").await;
    assert_eq!(h.fake.spawned.load(Ordering::SeqCst), 0);
    assert_eq!(h.manager.live_count(), 0);
    assert_eq!(h.state("rick", "Jump").0, "none");
    // The only slot is still free for something else; while it is taken a new link says so instead of promising it.
    assert_eq!(h.login("rick", "Lab").await.status, "AUTH_REQUIRED");
    match h.desktop.login.issue("rick", target_of(&h, "Third")).await {
        Issue::Status(out) => assert_eq!(out.status, "SESSION_LIMIT"),
        Issue::Login { .. } => panic!("a link for a desktop that cannot be given a slot"),
    }
    assert_eq!(h.manager.close("rick", &h.row("rick", "Lab")).await, "OK");
    // Opening the page starts nothing either; the submit does.
    let cookie = sign_in(&h, "rick");
    let (code, page) = login_call(&h, "GET", &path, &cookie, None).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(
        h.fake.spawned.load(Ordering::SeqCst),
        1,
        "only Lab's worker so far"
    );
    let form = format!("csrf={}&username=alice&password=pw", csrf_of(&page));
    let (code, page) = login_call(&h, "POST", &path, &cookie, Some(&form)).await;
    assert_eq!(code, StatusCode::OK);
    assert!(page.contains("<h1>Connected</h1>"), "{page}");
    assert_eq!(h.fake.spawned.load(Ordering::SeqCst), 2);
    assert_eq!(h.fake.last().secret_count(), 1);
    assert_eq!(h.state("rick", "Jump").0, "active");
    let life: Vec<String> = lines_of(&events, "desktop_login", "Jump")
        .iter()
        .map(|line| line.rsplit("what=").next().unwrap().to_owned())
        .collect();
    assert_eq!(life, ["link_issued", "form_opened", "form_submitted"]);
}

#[tokio::test]
async fn the_form_is_good_for_ten_minutes_from_the_first_time_it_is_opened() {
    let h = harness(4, 2);
    let events = h.manager.record_events();
    let path = link_of(&h, "Jump").await;
    // The person was away for twenty-five minutes: the link is good for thirty.
    advance(25 * MINUTE);
    let (code, page) = login_call(&h, "GET", &path, &sign_in(&h, "rick"), None).await;
    assert_eq!(code, StatusCode::OK);
    assert!(page.contains("<form"), "{page}");
    // Ten minutes from that first opening the form is still there (past the thirty of the link), and a second opening
    // does not start the ten minutes again.
    advance(10 * MINUTE - 1_000);
    let (code, page) = login_call(&h, "GET", &path, &sign_in(&h, "rick"), None).await;
    assert_eq!(code, StatusCode::OK);
    assert!(page.contains("<form"), "{page}");
    advance(2_000);
    let (code, page) = login_call(&h, "GET", &path, &sign_in(&h, "rick"), None).await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "{page}");
    assert!(!page.contains("<form"));
    let life: Vec<String> = lines_of(&events, "desktop_login", "Jump")
        .iter()
        .map(|line| line.rsplit("what=").next().unwrap().to_owned())
        .collect();
    assert_eq!(life, ["link_issued", "form_opened", "form_expired"]);
    assert_eq!(
        h.fake.spawned.load(Ordering::SeqCst),
        0,
        "nothing was ever started"
    );
}

#[tokio::test]
async fn a_preview_does_not_start_the_ten_minutes_and_a_link_nobody_opens_expires_in_the_journal() {
    let h = harness(4, 2);
    let events = h.manager.record_events();
    let path = link_of(&h, "Jump").await;
    // A HEAD (a preview of the link) is not the person.
    let (code, _) = login_call(&h, "HEAD", &path, &sign_in(&h, "rick"), None).await;
    assert_eq!(code, StatusCode::OK);
    advance(11 * MINUTE);
    let (code, page) = login_call(&h, "GET", &path, &sign_in(&h, "rick"), None).await;
    assert_eq!(code, StatusCode::OK, "{page}");
    // A link that is not opened for thirty minutes ends, and the journal says it without anyone coming by.
    let second = link_of(&h, "Lab").await;
    advance(30 * MINUTE + 1);
    h.desktop.login.sweep();
    h.desktop.login.sweep();
    let lab: Vec<String> = lines_of(&events, "desktop_login", "Lab")
        .iter()
        .map(|line| line.rsplit("what=").next().unwrap().to_owned())
        .collect();
    assert_eq!(lab, ["link_issued", "link_expired"]);
    let (code, _) = login_call(&h, "GET", &second, &sign_in(&h, "rick"), None).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    // A new link for the same desktop replaces the old one, and says so.
    let _ = link_of(&h, "Third").await;
    let _ = link_of(&h, "Third").await;
    let third: Vec<String> = lines_of(&events, "desktop_login", "Third")
        .iter()
        .map(|line| line.rsplit("what=").next().unwrap().to_owned())
        .collect();
    assert_eq!(third, ["link_issued", "link_replaced", "link_issued"]);
}

#[tokio::test]
async fn the_corners_of_every_resolution_are_pointable_and_one_past_them_is_not() {
    // The pixel a person or an AI points at is the pixel the desktop gets, at the size the desktop has now: a click at
    // the last column or row is delivered as it is, one past it never reaches the worker.
    for (resolution, width, height) in [
        ("fhd", 1920u64, 1080u64),
        ("qhd", 2560, 1440),
        ("uhd", 3840, 2160),
    ] {
        let h = harness(4, 2);
        let _ = active(&h, "Jump").await;
        let probe = h.fake.probe(0);
        let captured = drive(
            &h,
            "browser_capture",
            json!({"site_id": "Jump", "kind": "viewport", "resolution": resolution}),
        )
        .await;
        assert_eq!(captured["status"], "OK", "{resolution}: {captured}");
        assert_eq!(captured["data"]["desktop_width"], width, "{resolution}");
        let seen = drive(
            &h,
            "browser_observe",
            json!({"site_id": "Jump", "view": "compact"}),
        )
        .await;
        assert_eq!(seen["status"], "OK", "{resolution}: {seen}");
        let revision = seen["revision"].as_str().unwrap().to_owned();
        for (x, y) in [
            (0, 0),
            (width - 1, 0),
            (0, height - 1),
            (width - 1, height - 1),
        ] {
            let sent = requests_of(&probe, "input_pointer").len();
            let done = drive(
                &h,
                "browser_act_point",
                json!({"site_id": "Jump", "revision": revision, "x": x, "y": y, "kind": "click"}),
            )
            .await;
            assert_eq!(done["status"], "OK", "{resolution} {x},{y}: {done}");
            let requests = requests_of(&probe, "input_pointer");
            assert!(requests.len() > sent, "{resolution} {x},{y}");
            for request in &requests[sent..] {
                assert_eq!(
                    (request["x"].as_u64(), request["y"].as_u64()),
                    (Some(x), Some(y)),
                    "{resolution} {x},{y}: {request}"
                );
            }
        }
        let sent = requests_of(&probe, "input_pointer").len();
        for (x, y) in [(width, 0), (0, height), (width, height)] {
            let done = drive(
                &h,
                "browser_act_point",
                json!({"site_id": "Jump", "revision": revision, "x": x, "y": y, "kind": "click"}),
            )
            .await;
            assert_eq!(done["status"], "INVALID_INPUT", "{resolution} {x},{y}");
        }
        assert_eq!(
            requests_of(&probe, "input_pointer").len(),
            sent,
            "{resolution}: a point past the desktop reached the worker"
        );
    }
}

#[test]
fn desktop_tickets_are_work_and_generation_bound() {
    let targets = Targets::new(
        &roster(
            &["10.0.0.0/8"],
            vec![target("Lab", "10.0.0.6", &["rick", "tester2"])],
        ),
        &records(&["rick", "tester2"]),
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let registry = Arc::new(
        reach_lease::work::WorkRegistry::new(
            reach_state::StateStore::open(dir.path().join("state")).unwrap(),
            4,
            None,
        )
        .unwrap(),
    );
    assert!(targets.works.set(registry.clone()).is_ok());
    let row = targets.resolve("rick", "Lab").unwrap();
    let a = registry.open("rick", "one", "a").unwrap();
    let b = registry.open("rick", "one", "b").unwrap();
    let key = |r: &reach_lease::work::Record| row.bind(Some(&r.into())).key();
    assert_ne!(key(&a), key(&b));
    assert!(targets.ticket_row("rick", &row.id).is_none());
    assert!(targets.ticket_row("rick", &key(&a)).is_some());
    assert!(targets.ticket_row("tester2", &key(&a)).is_none());
    registry.close("rick", "one", &a.id).unwrap();
    assert!(targets.ticket_row("rick", &key(&a)).is_none());
    assert!(targets.ticket_row("rick", &key(&b)).is_some());
    registry.renew_all().unwrap();
    assert!(targets.ticket_row("rick", &key(&b)).is_none());
}

#[tokio::test]
async fn portal_desktop_files_belong_to_the_work_that_opened_the_session() {
    use reach_gateway::member::console::portal::{Actor, Scope as PortalScope};
    let h = harness(4, 4);
    let dir = tempfile::tempdir().unwrap();
    let registry = Arc::new(
        reach_lease::work::WorkRegistry::new(
            reach_state::StateStore::open(dir.path().join("state")).unwrap(),
            4,
            None,
        )
        .unwrap(),
    );
    assert!(h.targets.works.set(registry.clone()).is_ok());
    let a = registry.open("rick", "one", "a").unwrap();
    let b = registry.open("rick", "one", "b").unwrap();
    let (scope_a, scope_b) = (
        reach_lease::work::Scope::from(&a),
        reach_lease::work::Scope::from(&b),
    );
    let lab = h.row("rick", "Lab");
    let in_a = lab.bind(Some(&scope_a));
    let in_b = lab.bind(Some(&scope_b));
    assert_eq!(
        h.manager.begin_login("rick", &in_a).await.status,
        "AUTH_REQUIRED"
    );
    assert_eq!(
        h.manager
            .submit("rick", &in_a, credentials(b"alice", b"pw"))
            .await
            .status,
        "ACTIVE"
    );
    // The session exists for Work a only: the same target in Work b, and the unbound target, have none.
    assert_eq!(h.manager.state("rick", &in_a).0, "active");
    assert_eq!(h.manager.state("rick", &in_b).0, "none");
    assert_eq!(h.manager.state("rick", &lab).0, "none");
    let actor = Actor {
        member: "rick".into(),
        fingerprint: "synthetic".into(),
        cancelled: Default::default(),
    };
    let vault = crate::evidence::EvidenceVault::new(h.manager.artifact_usage(), None);
    let listed = |scope: &PortalScope, work: &reach_lease::work::Scope| {
        h.desktop.portal_file(
            &vault,
            &actor,
            scope,
            crate::runtime::portal::Operation::List,
            work,
        )
    };
    let wanted = |work: &reach_lease::work::Record| PortalScope {
        work: work.id.clone(),
        generation: work.generation,
        site: lab.id.clone(),
        id: String::new(),
        desktop: true,
    };
    assert!(listed(&wanted(&a), &scope_a).is_ok());
    assert_eq!(listed(&wanted(&b), &scope_b).err(), Some("DENIED"));
    // A scope that names one Work cannot be read through another Work's allocation.
    assert_eq!(listed(&wanted(&a), &scope_b).err(), Some("DENIED"));
    let mut stale = wanted(&a);
    stale.generation += 1;
    assert_eq!(listed(&stale, &scope_a).err(), Some("DENIED"));
}

#[tokio::test]
async fn a_hand_over_is_not_said_to_wait_longer_than_the_desktop_does() {
    for (idle, told) in [
        (None, 300),
        (Some(2 * MINUTE), 120),
        (Some(60 * MINUTE), 600),
    ] {
        let h = harness(4, 2);
        h.manager.limit_sessions(idle, None);
        active(&h, "Jump").await;
        let taken = drive(&h, "site_request_control", json!({"site_id": "Jump"})).await;
        assert_eq!(taken["status"], "OK", "{taken}");
        assert_eq!(taken["expires_in_s"], told, "{taken}");
    }
}

/// The link of a Work that has ended cannot sign anybody in. The person is told so, on opening it where that is possible
/// and not after typing a password, and never that the desktop was out of reach: nobody tried to reach it.
#[tokio::test]
async fn a_link_whose_work_has_ended_says_so() {
    let h = harness(4, 4);
    let dir = tempfile::tempdir().unwrap();
    let registry = Arc::new(
        reach_lease::work::WorkRegistry::new(
            reach_state::StateStore::open(dir.path().join("state")).unwrap(),
            4,
            None,
        )
        .unwrap(),
    );
    assert!(h.targets.works.set(registry.clone()).is_ok());
    let cookie = sign_in(&h, "rick");
    let lab = h.row("rick", "Lab");
    for typed in [false, true] {
        let work = registry.open("rick", "one", "a").unwrap();
        let row = lab.bind(Some(&reach_lease::work::Scope::from(&work)));
        let desktop_login::Issue::Login { url, .. } = h
            .desktop
            .login
            .issue(
                "rick",
                desktop_login::Target {
                    id: row.key(),
                    alias: "Lab".into(),
                    session: None,
                    fingerprint_prefix: "0123456789ab".into(),
                    authority: row.authority(),
                },
            )
            .await
        else {
            panic!("a link");
        };
        let path = &url[url.find("/native-login").unwrap()..];
        let form = if typed {
            let (_, page) = login_call(&h, "GET", path, &cookie, None).await;
            Some(format!(
                "csrf={}&username=alice&password=pw",
                csrf_of(&page)
            ))
        } else {
            None
        };
        registry.close("rick", "one", &work.id).unwrap();
        let method = if typed { "POST" } else { "GET" };
        let (status, page) = login_call(&h, method, path, &cookie, form.as_deref()).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert!(
            page.contains("the work that asked for it has ended"),
            "{page}"
        );
        assert!(
            !page.contains("in time") && !page.contains("<form"),
            "{page}"
        );
    }
}

#[tokio::test]
async fn team_removal_closes_active_desktop_and_pending_ticket() {
    use member::team::Directory;
    let h = harness(4, 2);
    let tmp = tempfile::tempdir().unwrap();
    let store = reach_state::StateStore::open(tmp.path().join("metadata")).unwrap();
    let roster = records(&["rick", "tester2"]);
    for (id, team, add) in [
        ("tester2", "red", false),
        ("rick", "red", true),
        ("rick", "blue", false),
    ] {
        Directory::bootstrap(&store, &roster, team, id, add)
            .unwrap()
            .unwrap();
    }
    h.auth.attach(store).unwrap();
    let cookie = sign_in(&h, "rick");
    active(&h, "Jump").await;
    let path = link_of(&h, "Lab").await;
    let (status, page) = login_call(&h, "GET", &path, &cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    let form = format!("csrf={}&username=alice&password=pw", csrf_of(&page));
    assert_eq!(h.login("tester2", "Lab").await.status, "AUTH_REQUIRED");
    assert_eq!(
        h.submit("tester2", "Lab", b"other", b"pw").await.status,
        "ACTIVE"
    );
    let grade = member::accounts::Grade::Member;
    let ended = crate::team_tests::place(&h.auth, "rick", "blue", grade).remove(0);
    assert!(h.desktop.login.revoke_member(&ended).await);
    assert_eq!(h.state("rick", "Jump").0, "disconnected");
    assert_eq!(h.state("tester2", "Lab").0, "active");
    // A signed-out GET is a 200 sign-in redirect. Check the authenticated
    // ticket and the old form submission at the actual authorization boundary.
    let (_, bounce) = login_call(&h, "GET", &path, &cookie, None).await;
    assert!(bounce.contains("Opening the sign-in") && !bounce.contains("name=\"csrf\""));
    assert_eq!(
        login_call(&h, "POST", &path, &cookie, Some(&form)).await.0,
        StatusCode::BAD_REQUEST
    );
    let blue = sign_in(&h, "rick");
    assert_eq!(
        login_call(&h, "GET", &path, &blue, None).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(h.fake.spawned.load(Ordering::SeqCst), 2);
    assert!(h.auth.access("rick", Some("blue")).is_some());
}

#[tokio::test]
async fn live_desktop_target_ends_with_its_session() {
    use reach_gateway::desktop_viewer::{Backend, Standing};
    let h = harness(4, 2);
    let row = active(&h, "Jump").await;
    let backend = view::ViewBackend::new(h.targets.clone(), h.manager.clone());
    let target = backend.target("rick", &row.key()).unwrap();
    assert_eq!(h.manager.close("rick", &row).await, "OK");
    active(&h, "Jump").await;
    assert!(matches!(
        backend.standing("rick", &target),
        Standing::Ended("closed")
    ));
    assert!(matches!(
        backend.frame("rick", &target, None, false).await,
        reach_gateway::desktop_viewer::Frame::Failed("NOT_READY")
    ));
    assert!(backend.give_back("rick", &target).await.is_err());
    assert_eq!(
        backend
            .input(
                "rick",
                &target,
                0,
                &json!({"type":"input_text","text":"old"})
            )
            .await,
        "NOT_READY"
    );
    assert!(backend
        .take(tokio_util::sync::CancellationToken::new(), "rick", &target)
        .await
        .is_err());
}

#[tokio::test]
async fn live_desktop_new_window_invalidates_the_previous_epoch() {
    use reach_gateway::desktop_viewer::Backend;
    let h = harness(4, 2);
    let row = active(&h, "Jump").await;
    first_frame(&h, &row).await;
    let backend = view::ViewBackend::new(h.targets.clone(), h.manager.clone());
    let target = backend.target("rick", &row.key()).unwrap();
    let first = backend
        .take(tokio_util::sync::CancellationToken::new(), "rick", &target)
        .await
        .unwrap();
    let next = backend
        .take(tokio_util::sync::CancellationToken::new(), "rick", &target)
        .await
        .unwrap();
    assert!(next.epoch > first.epoch);
    assert_eq!(
        h.manager
            .input("rick", &row, Actor::Human, first.epoch, pointer(1, 1))
            .await,
        Delivery::Rejected(control::Rejection::NotController)
    );
}

#[tokio::test]
async fn live_desktop_take_waits_for_the_whole_request() {
    use reach_gateway::desktop_viewer::Backend;
    let h = harness(4, 2);
    let row = active(&h, "Jump").await;
    first_frame(&h, &row).await;
    let backend = view::ViewBackend::new(h.targets.clone(), h.manager.clone());
    let target = backend.target("rick", &row.key()).unwrap();
    let running = h.manager.asked("rick", &row).unwrap();
    let take = backend.take(tokio_util::sync::CancellationToken::new(), "rick", &target);
    tokio::pin!(take);
    assert!(tokio::time::timeout(Duration::from_millis(100), &mut take)
        .await
        .is_err());
    assert_eq!(
        h.manager
            .input("rick", &row, Actor::Ai, 0, pointer(1, 1))
            .await,
        Delivery::Delivered
    );
    assert_eq!(
        backend.standing("rick", &target),
        reach_gateway::desktop_viewer::Standing::Taking
    );
    assert_eq!(
        h.desktop
            .tool("rick", "desktop_close", &json!({"target":"Jump"}))
            .await["status"],
        "HUMAN_CONTROL"
    );
    for name in ["browser_observe", "site_request_control"] {
        assert_eq!(
            drive(&h, name, json!({"site_id":"Jump"})).await["status"],
            "HUMAN_CONTROL"
        );
    }
    drop(running);
    assert!(take.await.is_ok());
}

#[tokio::test]
async fn live_desktop_withdrawal_does_not_interrupt_the_ai_or_move_control() {
    use reach_gateway::desktop_viewer::Backend;
    let h = harness(4, 2);
    let row = active(&h, "Jump").await;
    first_frame(&h, &row).await;
    let backend = view::ViewBackend::new(h.targets.clone(), h.manager.clone());
    let target = backend.target("rick", &row.key()).unwrap();
    let running = h.manager.asked("rick", &row).unwrap().unwrap();
    let withdraw = tokio_util::sync::CancellationToken::new();
    let take = backend.take(withdraw.clone(), "rick", &target);
    tokio::pin!(take);
    assert!(tokio::time::timeout(Duration::from_millis(50), &mut take)
        .await
        .is_err());
    withdraw.cancel();
    assert_eq!(take.await, Err("WITHDRAWN"));
    assert_eq!(
        h.manager
            .input("rick", &row, Actor::Ai, 0, pointer(1, 1))
            .await,
        Delivery::Delivered
    );
    drop(running);
    let link = drive(&h, "site_request_control", json!({"site_id":"Jump"})).await;
    assert_eq!(link["status"], "OK");
}

#[tokio::test]
async fn live_desktop_admission_never_follows_a_replacement() {
    let h = harness(4, 2);
    let row = active(&h, "Jump").await;
    let admitted = h.manager.asked("rick", &row).unwrap().unwrap();
    let old = admitted.0.id;
    assert_eq!(h.manager.close("rick", &row).await, "OK");
    active(&h, "Jump").await;
    first_frame(&h, &row).await;
    for session in [Some(old), None] {
        ADMITTED
            .scope(session, async {
                let controller = h.manager.controller("rick", &row);
                let input = h
                    .manager
                    .input("rick", &row, Actor::Ai, 0, pointer(1, 1))
                    .await;
                assert_eq!(
                    (controller, input),
                    (None, Delivery::Rejected(control::Rejection::NotReady))
                );
            })
            .await;
    }
}

// ---- a step and the look after it, several steps in one call -------------------------------------------

fn harness_with_handler(
    handler: impl Fn(&Probe, &str, &Value, u64) -> Option<Answer> + Send + Sync + 'static,
) -> Harness {
    let h = harness(4, 2);
    h.fake.script(Script::standard().handling(handler));
    h
}

/// The body of an answer that may carry a picture, and what the picture is.
fn seen_of(answer: &Value) -> (Value, Option<Value>) {
    let content = answer["content"]
        .as_array()
        .expect("an answer with content");
    let text = content.last().unwrap()["text"].as_str().unwrap();
    let picture = (content.len() == 2).then(|| content[0].clone());
    (serde_json::from_str(text).unwrap(), picture)
}

fn actions_of(probe: &Probe) -> Vec<String> {
    probe
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|(operation, _)| operation.starts_with("input_"))
        .map(|(operation, args)| {
            let what = args["action"]
                .as_str()
                .or(args["text"].as_str())
                .unwrap_or("");
            format!("{}:{what}", operation.trim_start_matches("input_"))
        })
        .collect()
}

#[tokio::test]
async fn a_step_and_the_picture_of_what_came_of_it_are_one_call() {
    let h = harness(4, 2);
    let (row, revision, surface) = observed_desktop(&h).await;
    let probe = h.fake.probe(0);
    let click = |then: Value| json!({"site_id": "Jump", "revision": revision, "x": 100, "y": 200, "kind": "click", "then_observe": then});
    let answer = drive(&h, "browser_act_point", click(json!({"view": "preview"}))).await;
    assert_eq!(answer["isError"], false);
    let (body, picture) = seen_of(&answer);
    assert_eq!(body["status"], "OK", "{body}");
    assert_eq!(body["outcome"], "DELIVERED");
    assert_eq!(body["screen"]["state"], "changed");
    assert_eq!(body["screen"]["control"], "ai");
    // What the next text or key needs is all there: no look of its own is needed for the reference.
    assert_eq!(body["screen"]["ref"], json!(surface));
    assert_eq!(body["screen"]["desktop_width"], 1920);
    assert_eq!(body["screen"]["picture"]["width"], 1280);
    assert_eq!(
        body["screen"]["picture_to_desktop"],
        json!({"origin_x": 0, "origin_y": 0, "scale_x": 1.5, "scale_y": 1.5})
    );
    assert_eq!(picture.unwrap()["mimeType"], "image/jpeg");
    // The watch asks about what is newer than the desktop was before the click.
    let watches = requests_of(&probe, "settle");
    assert_eq!(watches[0]["max_ms"], 0);
    assert_eq!(watches[1]["since_revision"], 7);
    // The revision it gives is one the next step takes.
    let next = body["screen"]["revision"].as_str().unwrap().to_owned();
    let answer = drive(
        &h,
        "browser_act_ref",
        json!({"site_id": "Jump", "revision": next, "ref": surface, "kind": "type", "text": "가나다", "then_observe": {"view": "changes", "wait_ms": 1500, "quiet_ms": 200}}),
    )
    .await;
    let (body, picture) = seen_of(&answer);
    assert_eq!(body["screen"]["state"], "changed", "{body}");
    // Only where it changed, with something around it, at its own size.
    assert_eq!(
        body["screen"]["picture"]["region"],
        json!({"x": 0, "y": 0, "width": 320, "height": 160})
    );
    assert_eq!(body["screen"]["picture_to_desktop"]["scale_x"], 1.0);
    assert!(picture.is_some());
    let last = requests_of(&probe, "settle");
    assert!(last
        .iter()
        .any(|args| args["max_ms"] == 1500 && args["quiet_ms"] == 50));
    // What is left of the rest that was asked for passes while the picture is taken.
    let rest = last.last().unwrap();
    assert!(
        (1..=150).contains(&rest["change_ms"].as_u64().unwrap()),
        "{rest}"
    );
    // None of this was kept: there is nothing to keep it for.
    assert_eq!(h.manager.artifact_usage().held_bytes(), 0);
    assert!(h.state("rick", "Jump").0 == "active");
    let _ = row;
}

#[tokio::test]
async fn a_desktop_that_moves_while_its_picture_is_taken_is_shown_as_it_is_afterwards() {
    // It draws once more while the first picture is taken, and then rests.
    let h = harness_with_handler(|probe, operation, args, id| {
        let taken = requests_of(probe, "capture")
            .iter()
            .filter(|args| args["format"] == "working")
            .count() as u64;
        let clicked = !requests_of(probe, "input_pointer").is_empty();
        let newest = if clicked { 8 + taken.min(1) } else { 7 };
        match operation {
            "settle" => {
                let changed = args["since_revision"]
                    .as_u64()
                    .is_some_and(|since| newest > since);
                let mut result = json!({"state": if changed { "changed" } else { "unchanged" },
                    "revision": newest, "painted": newest, "waited_ms": 1});
                if changed {
                    result["damage"] = json!({"x": 1, "y": 1, "width": 9, "height": 9});
                    result["first_ms"] = json!(0);
                    result["still_ms"] = json!(1);
                }
                Some(Answer::with("OK", result))
            }
            "capture" if args["format"] == "working" => {
                let mut args = args.clone();
                // The request itself is counted already.
                args["revision"] = json!(if taken == 1 { 8 } else { 9 });
                well_behaved(probe, operation, &args, id)
            }
            _ => well_behaved(probe, operation, args, id),
        }
    });
    let (row, revision, _) = observed_desktop(&h).await;
    let click = json!({"site_id": "Jump", "revision": revision, "x": 5, "y": 6, "kind": "click", "then_observe": {"view": "preview"}});
    let (body, picture) = seen_of(&drive(&h, "browser_act_point", click).await);
    assert_eq!(body["screen"]["state"], "changed", "{body}");
    assert!(picture.is_some());
    let probe = h.fake.probe(0);
    assert_eq!(requests_of(&probe, "input_pointer").len(), 1);
    assert_eq!(h.manager.last_shown("rick", &row).unwrap().frame, 9);
}

#[tokio::test]
async fn a_picture_that_would_show_nothing_new_is_not_sent_again() {
    // Nothing on this desktop answers an input.
    let h = harness_with_handler(|probe, operation, args, id| {
        if operation == "settle" {
            return Some(Answer::with(
                "OK",
                json!({"state": "unchanged", "revision": 7, "painted": 7, "waited_ms": 700}),
            ));
        }
        if operation == "capture" && args["format"] == "working" {
            let mut args = args.clone();
            args["revision"] = json!(7);
            return well_behaved(probe, operation, &args, id);
        }
        well_behaved(probe, operation, args, id)
    });
    let (_, revision, _) = observed_desktop(&h).await;
    let probe = h.fake.probe(0);
    let (seen, first) = seen_of(&drive(&h, "browser_preview", json!({"site_id": "Jump"})).await);
    assert!(first.is_some());
    let taken = requests_of(&probe, "capture").len();
    let click = json!({"site_id": "Jump", "revision": revision, "x": 1, "y": 1, "kind": "click", "then_observe": {"view": "preview"}});
    let (body, picture) = seen_of(&drive(&h, "browser_act_point", click).await);
    assert_eq!(body["outcome"], "DELIVERED");
    assert_eq!(body["screen"]["state"], "unchanged");
    assert_eq!(
        body["screen"]["picture_omitted"],
        "nothing_new_since_the_last_picture"
    );
    assert!(picture.is_none());
    let revision = body["screen"]["revision"].as_str().unwrap();
    // The same for a look of its own.
    let (body, picture) = seen_of(
        &drive(
            &h,
            "browser_preview",
            json!({"site_id": "Jump", "since": revision}),
        )
        .await,
    );
    assert_eq!(
        body["screen"]["picture_omitted"], "unchanged_since_that_revision",
        "{body}"
    );
    assert!(picture.is_none());
    assert_eq!(requests_of(&probe, "capture").len(), taken);
    // One who asks without a condition gets the picture.
    let (_, picture) = seen_of(&drive(&h, "browser_preview", json!({"site_id": "Jump"})).await);
    assert!(picture.is_some());
    let _ = seen;
}

#[tokio::test]
async fn a_look_a_desktop_cannot_give_is_refused_before_anything_is_sent() {
    let h = harness(4, 2);
    let (_, revision, _) = observed_desktop(&h).await;
    let probe = h.fake.probe(0);
    let sent = probe.operations().len();
    for then in [
        json!(null),
        json!("preview"),
        json!({}),
        json!({"view": "interactive"}),
        json!({"view": "preview", "limit": 5}),
        json!({"view": "preview", "since": revision}),
        json!({"view": "preview", "wait_ms": 10001}),
        json!({"view": "preview", "wait_ms": -1}),
        json!({"view": "preview", "quiet_ms": 2001}),
        json!({"view": "preview", "quiet_ms": "5"}),
    ] {
        for (name, arguments) in [
            (
                "browser_act_point",
                json!({"revision": revision, "x": 1, "y": 1, "kind": "click"}),
            ),
            ("browser_scroll", json!({"pixels": 100})),
            (
                "browser_batch",
                json!({"steps": [{"op": "scroll", "args": {"pixels": 100}}]}),
            ),
        ] {
            let mut arguments = arguments;
            arguments["site_id"] = json!("Jump");
            arguments["then_observe"] = then.clone();
            let body = drive(&h, name, arguments).await;
            assert_eq!(body["status"], "INVALID_INPUT", "{name} {then}");
            if matches!(then["view"].as_str(), Some("interactive" | "compact")) {
                assert_eq!(body["data"]["allowed"], json!(["preview", "changes"]));
                assert_eq!(body["data"]["reason"], "this_is_a_desktop");
            }
        }
    }
    for arguments in [
        json!({"rect": {"x": 0, "y": 0, "width": 0, "height": 5}}),
        json!({"rect": {"x": 1900, "y": 0, "width": 100, "height": 5}}),
        json!({"rect": {"x": 0, "y": 0, "width": 10}}),
        json!({"wait_ms": 10001}),
        json!({"kind": "viewport"}),
    ] {
        let mut arguments = arguments;
        arguments["site_id"] = json!("Jump");
        assert_eq!(
            drive(&h, "browser_preview", arguments.clone()).await["status"],
            "INVALID_INPUT",
            "{arguments}"
        );
    }
    assert_eq!(
        drive(
            &h,
            "browser_preview",
            json!({"site_id": "Jump", "since": uuid::Uuid::new_v4().to_string()})
        )
        .await["status"],
        "NOT_OBSERVED"
    );
    assert_eq!(probe.operations().len(), sent);
}

#[tokio::test]
async fn a_batch_sends_its_steps_in_order_and_waits_only_where_the_next_one_needs_it() {
    let h = harness(4, 2);
    let (_, revision, surface) = observed_desktop(&h).await;
    let probe = h.fake.probe(0);
    let key = |key: &str| json!({"op": "act_ref", "args": {"revision": revision, "ref": surface, "kind": "press", "key": key}});
    let text = |text: &str| json!({"op": "act_ref", "args": {"revision": revision, "ref": surface, "kind": "type", "text": text}});
    let click =
        json!({"op": "act_point", "args": {"revision": revision, "x": 5, "y": 6, "kind": "click"}});
    let steps = json!([click, text("Ada"), key("Tab"), text("Bonn"), key("Enter"), {"op": "scroll", "args": {"pixels": 100}}]);
    let answer = drive(
        &h,
        "browser_batch",
        json!({"site_id": "Jump", "steps": steps, "then_observe": {"view": "preview"}}),
    )
    .await;
    let (body, picture) = seen_of(&answer);
    assert_eq!(body["status"], "OK", "{body}");
    assert_eq!(body["data"]["complete"], true);
    assert_eq!(body["data"]["results"].as_array().unwrap().len(), 6);
    assert!(picture.is_some());
    assert_eq!(
        actions_of(&probe),
        [
            "pointer:click",
            "text:Ada",
            "key:press",
            "text:Bonn",
            "key:press",
            "pointer:wheel"
        ]
    );
    // Waited for: the click before the text, the Enter before the wheel. Not: what a keyboard sends one after another.
    let operations = probe.operations();
    let first = operations
        .iter()
        .position(|name| name.starts_with("input_"))
        .unwrap();
    assert_eq!(
        operations[first..],
        [
            "input_pointer",
            "settle",
            "settle",
            "input_text",
            "input_key",
            "input_text",
            "input_key",
            "settle",
            "settle",
            "input_pointer",
            "settle",
            "capture",
            "settle"
        ]
    );
    assert_eq!(body["data"]["results"][0]["screen"], "changed");
    assert_eq!(body["data"]["results"][1].get("screen"), None);
}

#[tokio::test]
async fn a_batch_with_a_step_that_is_not_one_sends_nothing_at_all() {
    let h = harness(4, 2);
    let (_, revision, surface) = observed_desktop(&h).await;
    let probe = h.fake.probe(0);
    let good = json!({"op": "act_ref", "args": {"revision": revision, "ref": surface, "kind": "type", "text": "a"}});
    let sent = probe.operations().len();
    for bad in [
        json!({"op": "navigate", "args": {"url": "https://x"}}),
        json!({"op": "act_target", "args": {"target": {"role": "button", "name": "OK"}, "kind": "click"}}),
        json!({"op": "capture", "args": {"kind": "viewport"}}),
        json!({"op": "scroll", "args": {"pixels": 0}}),
        json!({"op": "scroll", "args": {"pixels": 100}, "expect": {"surface": "page"}}),
        json!({"op": "act_point", "args": {"revision": revision, "x": -1, "y": 0, "kind": "click"}}),
        json!({"op": "act_ref", "args": {"revision": revision, "ref": surface, "kind": "fill", "text": "a"}}),
        json!({"op": "act_ref", "args": {"revision": revision, "ref": surface, "kind": "type", "text": "a", "then_observe": {"view": "preview"}}}),
        json!("scroll"),
        json!(null),
    ] {
        let answer = drive(
            &h,
            "browser_batch",
            json!({"site_id": "Jump", "steps": [good, bad]}),
        )
        .await;
        assert_eq!(answer["status"], "INVALID_INPUT", "{bad}");
        assert_eq!(answer["data"]["step"], 1, "{bad}");
        assert_eq!(answer["data"]["effect"], "none");
    }
    let long = json!({"op": "act_ref", "args": {"revision": revision, "ref": surface, "kind": "type", "text": "a".repeat(3334)}});
    for steps in [
        json!([]),
        json!(vec![good.clone(); 13]),
        json!(vec![long; 3]),
        json!({}),
        json!(null),
    ] {
        assert_eq!(
            drive(
                &h,
                "browser_batch",
                json!({"site_id": "Jump", "steps": steps})
            )
            .await["status"],
            "INVALID_INPUT"
        );
    }
    // A revision that is not this session's, or another surface, in the first step: refused like a call of its own.
    let mut strange = good.clone();
    strange["args"]["revision"] = json!(uuid::Uuid::new_v4().to_string());
    assert_eq!(
        drive(
            &h,
            "browser_batch",
            json!({"site_id": "Jump", "steps": [strange, good]})
        )
        .await["status"],
        "NOT_OBSERVED"
    );
    assert_eq!(probe.operations().len(), sent);
}

#[tokio::test]
async fn a_person_who_takes_over_during_a_batch_ends_it_and_nothing_more_is_sent() {
    use reach_gateway::desktop_viewer::Backend;
    let h = harness_with_handler(|probe, operation, args, id| {
        if operation == "input_pointer" {
            std::thread::sleep(Duration::from_millis(150));
        }
        well_behaved(probe, operation, args, id)
    });
    let (row, revision, surface) = observed_desktop(&h).await;
    let probe = h.fake.probe(0);
    let backend = view::ViewBackend::new(h.targets.clone(), h.manager.clone());
    let target = backend.target("rick", &row.key()).unwrap();
    let watcher = {
        let probe = probe.clone();
        tokio::spawn(async move {
            while !probe
                .operations()
                .iter()
                .any(|name| name == "input_pointer")
            {
                tokio::task::yield_now().await;
            }
            let began = std::time::Instant::now();
            backend
                .take(tokio_util::sync::CancellationToken::new(), "rick", &target)
                .await
                .unwrap();
            began.elapsed()
        })
    };
    let click =
        json!({"op": "act_point", "args": {"revision": revision, "x": 5, "y": 6, "kind": "click"}});
    let text = json!({"op": "act_ref", "args": {"revision": revision, "ref": surface, "kind": "type", "text": "secret"}});
    let mut steps = vec![click; 7];
    steps.push(text);
    let answer = drive(
        &h,
        "browser_batch",
        json!({"site_id": "Jump", "steps": steps,"then_observe":{"view":"preview"}}),
    )
    .await;
    let waited = watcher.await.unwrap();
    eprintln!("Desktop takeover waited {waited:?}");
    assert!(waited < Duration::from_millis(450));
    assert_eq!(requests_of(&probe, "input_pointer").len(), 1);
    assert_eq!(requests_of(&probe, "settle").len(), 1);
    assert_eq!(answer["status"], "PARTIAL", "{answer}");
    assert_eq!(answer["data"]["complete"], false, "{answer}");
    assert_eq!(answer["data"]["stop_reason"], "HUMAN_CONTROL");
    let at = answer["data"]["stopped_at"].as_u64().unwrap() as usize;
    let results = answer["data"]["results"].as_array().unwrap();
    assert_eq!(results.len(), at + 1);
    assert_eq!(results[at]["dispatched"], false);
    assert_eq!(answer["data"]["not_executed"], json!(8 - at));
    assert!(
        requests_of(&probe, "input_text").is_empty(),
        "what the person must not get typed was not typed"
    );
    assert_eq!(requests_of(&probe, "input_pointer").len(), at);
}

#[tokio::test]
async fn a_step_that_may_have_been_taken_in_part_ends_the_batch_and_is_not_repeated() {
    let h = harness_with_handler(|probe, operation, args, id| {
        if operation == "input_text" && args["text"] == "two" {
            return Some(Answer::bare("OUTCOME_UNKNOWN"));
        }
        well_behaved(probe, operation, args, id)
    });
    let (_, revision, surface) = observed_desktop(&h).await;
    let probe = h.fake.probe(0);
    let text = |text: &str| json!({"op": "act_ref", "args": {"revision": revision, "ref": surface, "kind": "type", "text": text}});
    let answer = drive(&h, "browser_batch", json!({"site_id": "Jump", "steps": [text("one"), text("two"), text("three")], "then_observe": {"view": "preview"}})).await;
    let (body, _) = seen_of(&answer);
    assert_eq!(answer["isError"], true);
    assert_eq!(body["status"], "PARTIAL");
    assert_eq!(body["data"]["complete"], false, "{body}");
    assert_eq!(body["data"]["stopped_at"], 1);
    assert_eq!(body["status"], "PARTIAL");
    assert_eq!(body["data"]["results"][0]["data"]["delivered"], 3);
    assert_eq!(body["data"]["results"][1]["data"]["delivered_at_least"], 0);
    assert_eq!(body["data"]["results"][1]["data"]["delivered_at_most"], 3);
    assert_eq!(body["data"]["stop_reason"], "OUTCOME_UNKNOWN");
    assert_eq!(body["data"]["results"][1]["dispatched"], "unknown");
    assert_eq!(body["data"]["not_executed"], 1);
    assert!(body["data"]["recovery"]
        .as_str()
        .unwrap()
        .contains("do not repeat"));
    assert_eq!(
        actions_of(&probe),
        ["text:one", "text:two"],
        "nothing twice, and not the third"
    );
}

#[tokio::test]
async fn a_batch_whose_caller_has_gone_sends_no_further_step() {
    let h = harness(4, 2);
    let (_, revision, _) = observed_desktop(&h).await;
    let probe = h.fake.probe(0);
    let gone = tokio_util::sync::CancellationToken::new();
    gone.cancel();
    let click =
        json!({"op": "act_point", "args": {"revision": revision, "x": 5, "y": 6, "kind": "click"}});
    let steps = json!([click, click, click]);
    let reply = h
        .desktop
        .clone()
        .until(gone)
        .route(
            "rick",
            "browser_batch",
            &json!({"site_id": "Jump", "steps": steps}),
            None,
        )
        .await
        .unwrap();
    let (BindingReply::Status(body) | BindingReply::Result(body)) = reply;
    assert_eq!(body["data"]["stop_reason"], "CANCELLED", "{body}");
    assert_eq!(body["data"]["not_executed"], 3);
    assert!(requests_of(&probe, "settle").is_empty());
    assert!(requests_of(&probe, "input_pointer").is_empty());
}

#[tokio::test]
async fn a_step_on_a_desktop_that_changed_its_size_under_the_batch_is_not_sent() {
    let h = harness_with_handler(|probe, operation, args, id| {
        // The first click makes the desktop another size, which the look between the steps shows.
        if operation == "input_pointer" {
            *probe.desktop.lock().unwrap() = (1280, 720);
        }
        well_behaved(probe, operation, args, id)
    });
    let (row, revision, _) = observed_desktop(&h).await;
    let probe = h.fake.probe(0);
    let click = json!({"site_id": "Jump", "revision": revision, "x": 5, "y": 6, "kind": "click", "then_observe": {"view": "preview"}});
    let (body, _) = seen_of(&drive(&h, "browser_act_point", click).await);
    assert_eq!(body["screen"]["desktop_width"], 1280);
    let step =
        json!({"op": "act_point", "args": {"revision": revision, "x": 5, "y": 6, "kind": "click"}});
    let answer = drive(
        &h,
        "browser_batch",
        json!({"site_id": "Jump", "steps": [step]}),
    )
    .await;
    assert_eq!(answer["status"], "REVISION_CHANGED", "{answer}");
    assert_eq!(requests_of(&probe, "input_pointer").len(), 1);
    let _ = row;
}

#[tokio::test]
async fn evidence_is_the_pixels_as_they_are_whatever_is_looked_at_meanwhile() {
    let h = harness(4, 2);
    let _ = observed_desktop(&h).await;
    let probe = h.fake.probe(0);
    let _ = drive(&h, "browser_preview", json!({"site_id": "Jump"})).await;
    let kept = drive(
        &h,
        "browser_capture",
        json!({"site_id": "Jump", "kind": "viewport"}),
    )
    .await;
    assert_eq!(kept["status"], "OK", "{kept}");
    assert_eq!(kept["data"]["mime_type"], "image/png");
    let asked = requests_of(&probe, "capture").pop().unwrap();
    assert_eq!(asked["format"], "png");
}

#[tokio::test]
async fn a_worker_whose_watch_says_what_it_cannot_say_is_ended() {
    let h = harness_with_handler(|probe, operation, args, id| {
        if operation == "settle" {
            return Some(Answer::with(
                "OK",
                json!({"state": "changed", "revision": 9, "painted": 9, "waited_ms": 1}),
            ));
        }
        well_behaved(probe, operation, args, id)
    });
    let (_, revision, _) = observed_desktop(&h).await;
    let click = json!({"site_id": "Jump", "revision": revision, "x": 5, "y": 6, "kind": "click", "then_observe": {"view": "preview"}});
    let answer = drive(&h, "browser_act_point", click).await;
    assert_ne!(answer["status"], "OK", "{answer}");
    assert_eq!(h.state("rick", "Jump").0, "disconnected");
}

#[tokio::test]
async fn a_step_that_can_set_something_off_is_given_longer_to_rest_than_a_text() {
    let h = harness(4, 2);
    let (_, revision, surface) = observed_desktop(&h).await;
    let probe = h.fake.probe(0);
    let rest = |probe: &Probe| {
        requests_of(probe, "settle").pop().unwrap()["change_ms"]
            .as_u64()
            .unwrap()
    };
    let mut step = json!({"site_id": "Jump", "revision": revision, "x": 5, "y": 6, "kind": "click", "then_observe": {"view": "preview"}});
    drive(&h, "browser_act_point", step.clone()).await;
    assert!((200..=350).contains(&rest(&probe)), "{}", rest(&probe));
    // A caller who says how long is taken at its word, and a text is its own result.
    step["then_observe"]["quiet_ms"] = json!(100);
    drive(&h, "browser_act_point", step).await;
    assert!(rest(&probe) <= 50);
    let text = json!({"site_id": "Jump", "revision": revision, "ref": surface, "kind": "type", "text": "a", "then_observe": {"view": "preview"}});
    drive(&h, "browser_act_ref", text).await;
    assert!(rest(&probe) <= 70);
}

#[tokio::test]
async fn a_batch_writes_the_revision_once_and_every_step_is_checked_with_it() {
    let h = harness(4, 2);
    let (_, revision, surface) = observed_desktop(&h).await;
    let probe = h.fake.probe(0);
    let batch = |steps: Value| json!({"site_id": "Jump", "steps": steps});
    let click = |more: Value| {
        let mut args = json!({"x": 5, "y": 6, "kind": "click"});
        args.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        json!({"op": "act_point", "args": args})
    };
    let text = json!({"op": "act_ref", "args": {"kind": "type", "text": "Ada"}});
    let enter = json!({"op": "act_ref", "args": {"kind": "press", "key": "Enter"}});
    // Nobody named one: nothing is sent, and the answer says what is missing.
    for steps in [
        json!([click(json!({})), text]),
        json!([text, click(json!({"revision": revision}))]),
    ] {
        let body = drive(&h, "browser_batch", batch(steps)).await;
        assert_eq!(body["status"], "INVALID_INPUT", "{body}");
        assert_eq!(body["data"]["step"], 0);
        assert_eq!(body["data"]["field"], "steps[0].args.revision");
        assert_eq!(
            body["data"]["reason"],
            "the_first_step_that_acts_names_the_revision"
        );
    }
    assert!(actions_of(&probe).is_empty());
    let steps = json!([click(json!({"revision": revision})), text, enter]);
    let body = drive(&h, "browser_batch", batch(steps)).await;
    assert_eq!(body["data"]["complete"], true, "{body}");
    assert_eq!(
        actions_of(&probe),
        ["pointer:click", "text:Ada", "key:press"]
    );
    // One that is not known any more is refused in the step that takes it over, as if it had been written there; so is a wrong ref.
    let old = uuid::Uuid::new_v4().to_string();
    let steps = json!([
        click(json!({"revision": revision})),
        click(json!({"revision": old})),
        text
    ]);
    let body = drive(&h, "browser_batch", batch(steps)).await;
    assert_eq!(body["data"]["stopped_at"], 1, "{body}");
    let wrong = json!({"op": "act_ref", "args": {"ref": old, "kind": "type", "text": "no"}});
    let steps = json!([click(json!({"revision": revision})), wrong]);
    let body = drive(&h, "browser_batch", batch(steps)).await;
    assert_eq!(body["data"]["stop_reason"], "STALE_REFERENCE", "{body}");
    assert_eq!(actions_of(&probe).len(), 5);
    let _ = surface;
}

#[tokio::test]
async fn a_step_aimed_at_a_place_waits_until_what_lies_there_is_still() {
    let h = harness(4, 2);
    let (_, revision, surface) = observed_desktop(&h).await;
    let probe = h.fake.probe(0);
    let press = json!({"op": "act_ref", "args": {"revision": revision, "ref": surface, "kind": "press", "key": "Home", "modifiers": ["Control"]}});
    let point = |kind: &str| json!({"op": "act_point", "args": {"revision": revision, "x": 5, "y": 6, "kind": kind}});
    let text = json!({"op": "act_ref", "args": {"revision": revision, "ref": surface, "kind": "type", "text": "Line"}});
    let steps = json!([press, point("dblclick"), text]);
    let body = drive(
        &h,
        "browser_batch",
        json!({"site_id": "Jump", "steps": steps}),
    )
    .await;
    assert_eq!(body["data"]["complete"], true, "{body}");
    let waits: Vec<(u64, u64)> = requests_of(&probe, "settle")
        .iter()
        .map(|args| {
            (
                args["change_ms"].as_u64().unwrap(),
                args["quiet_ms"].as_u64().unwrap(),
            )
        })
        .collect();
    // Before the double click the view that Home moves has to have come to rest; a text goes where the caret is.
    assert_eq!(waits[1], (700, 250), "{waits:?}");
    assert_eq!(waits[2], (250, 80), "{waits:?}");
}

#[tokio::test]
async fn after_the_second_part_of_an_answer_the_long_rest_is_not_asked_for_again() {
    // Only by itself: a caller who says how long it has to be still gets that, after the second part as well.
    for asked in [None, Some(1_000)] {
        // The click is answered at once; the program draws the rest of its answer after a pause, while the first picture is held.
        let h = harness_with_handler(|probe, operation, args, id| {
            let clicked = !requests_of(probe, "input_pointer").is_empty();
            if operation == "capture" && clicked {
                let mut args = args.clone();
                let first = requests_of(probe, "settle").len() == 2;
                args["revision"] = json!(if first { 8 } else { 9 });
                return well_behaved(probe, operation, &args, id);
            }
            if operation != "settle" {
                return well_behaved(probe, operation, args, id);
            }
            // Where it stands, the wait for an answer, and then the rest while the picture is held: from there on the second part shows.
            let second = clicked && requests_of(probe, "settle").len() > 2;
            let newest = 7 + u64::from(clicked) + u64::from(second);
            let changed = args["since_revision"]
                .as_u64()
                .is_some_and(|since| newest > since);
            if changed && second && args["quiet_ms"] == 0 {
                std::thread::sleep(Duration::from_millis(180));
            }
            let mut result = json!({"state": if changed { "changed" } else { "unchanged" },
            "revision": newest, "painted": newest, "waited_ms": 1});
            if changed {
                result["damage"] = json!({"x": 1, "y": 1, "width": 9, "height": 9});
                result["first_ms"] = json!(0);
                result["still_ms"] = json!(50);
            }
            Some(Answer::with("OK", result))
        });
        let (_, revision, _) = observed_desktop(&h).await;
        let mut click = json!({"site_id": "Jump", "revision": revision, "x": 5, "y": 6, "kind": "click", "then_observe": {"view": "preview"}});
        if let Some(quiet) = asked {
            click["then_observe"]["quiet_ms"] = json!(quiet);
        }
        drive(&h, "browser_act_point", click).await;
        let rests: Vec<u64> = requests_of(&h.fake.probe(0), "settle")
            .iter()
            .filter(|args| args["quiet_ms"] == 0 && args["max_ms"] != 0)
            .map(|args| args["change_ms"].as_u64().unwrap())
            .collect();
        // The first rest is the long one. The one after the second part is what is left of 200 milliseconds.
        if asked.is_some() {
            assert!(rests.iter().all(|rest| *rest > 500), "{rests:?}");
            continue;
        }
        assert!((200..=350).contains(&rests[0]), "{rests:?}");
        assert!(*rests.last().unwrap() <= 150, "{rests:?}");
        assert_eq!(rests.len(), 2, "{rests:?}");
    }
}

#[tokio::test]
async fn a_picture_from_before_control_went_away_and_came_back_is_nothing_to_act_on() {
    // Control moves while the worker says what the desktop did, or while it takes the picture: within its answer, and not some
    // milliseconds after the call, which on a busy machine is after the answer.
    for (what, look) in [("settle", json!({"wait_ms": 50})), ("capture", json!({}))] {
        let moves: Arc<Mutex<Option<Arc<Entry>>>> = Arc::default();
        let meanwhile = moves.clone();
        let h = harness_with_handler(move |probe, operation, args, id| {
            if operation == what && (what == "settle" || args["format"] == "working") {
                if let Some(entry) = meanwhile.lock().unwrap().take() {
                    entry.session().gate.advance(Actor::Human);
                    entry.session().gate.advance(Actor::Ai);
                }
            }
            well_behaved(probe, operation, args, id)
        });
        let (row, revision, _) = observed_desktop(&h).await;
        let mut look = look;
        look["site_id"] = json!("Jump");
        if what == "settle" {
            look["since"] = json!(revision);
        }
        let (entry, _) = h.manager.active("rick", &row).unwrap();
        *moves.lock().unwrap() = Some(entry.clone());
        let answer = drive(&h, "browser_preview", look).await;
        assert!(moves.lock().unwrap().is_none(), "{what}: control moved");
        assert_eq!(entry.session().gate.controller().unwrap().epoch, 2);
        assert_eq!(answer["status"], "NOT_READY", "{what}: {answer}");
        assert!(answer.get("content").is_none());
    }
}

#[tokio::test]
async fn a_picture_given_just_before_control_went_away_and_came_back_is_nothing_to_act_on() {
    // The answer was right when it was given. What it handed out is not good for anything once control has moved.
    for unchanged in [true, false] {
        let h = harness(4, 2);
        let (row, revision, _) = observed_desktop(&h).await;
        let mut look = json!({"site_id": "Jump", "wait_ms": 50});
        if unchanged {
            look["since"] = json!(revision);
        }
        let answer = drive(&h, "browser_preview", look).await;
        let (said, _) = seen_of(&answer);
        let screen = &said["screen"];
        assert_eq!(screen["picture"].is_null(), unchanged, "{answer}");
        let given = screen["revision"].as_str().unwrap().to_owned();
        for to in [Actor::Human, Actor::Ai] {
            h.manager.transfer("rick", &row, to).await.unwrap();
        }
        let click = json!({"site_id": "Jump", "revision": given, "x": 5, "y": 6, "kind": "click"});
        let refused = drive(&h, "browser_act_point", click).await;
        assert_eq!(refused["status"], "REVISION_CHANGED", "{refused}");
        assert!(actions_of(&h.fake.probe(0)).is_empty());
    }
}

#[tokio::test]
async fn a_picture_made_while_control_moves_is_nobodys() {
    let h = harness(4, 2);
    let moves: Arc<Mutex<Option<Arc<Entry>>>> = Arc::default();
    let seen = moves.clone();
    h.fake.script(
        Script::standard().handling(move |probe, operation, args, id| {
            if operation == "capture" {
                if let Some(entry) = seen.lock().unwrap().take() {
                    entry.session().gate.advance(Actor::Human);
                }
            }
            well_behaved(probe, operation, args, id)
        }),
    );
    let row = active(&h, "Jump").await;
    let (entry, live) = h.manager.active("rick", &row).unwrap();
    *moves.lock().unwrap() = Some(entry.clone());
    let view = || h.manager.view((entry.clone(), live.clone()), None, false);
    assert!(matches!(view().await, drive::View::Failed("BUSY")));
    let drive::View::Frame(seen) = view().await else {
        panic!("the next picture is made");
    };
    assert_eq!(seen.controller, entry.session().gate.controller());
}

#[tokio::test]
async fn a_crop_that_missed_a_later_change_is_replaced_by_a_full_picture() {
    let h = harness_with_handler(|probe, op, args, id| {
        if op == "capture" && !requests_of(probe, "input_pointer").is_empty() {
            let mut args = args.clone();
            args["revision"] = json!(9);
            return well_behaved(probe, op, &args, id);
        }
        well_behaved(probe, op, args, id)
    });
    let (row, revision, _) = observed_desktop(&h).await;
    drive(&h, "browser_preview", json!({"site_id":"Jump"})).await;
    let answer=drive(&h,"browser_act_point",json!({"site_id":"Jump","revision":revision,"x":5,"y":6,"kind":"click","then_observe":{"view":"changes"}})).await;
    let (body, picture) = seen_of(&answer);
    assert!(picture.is_some());
    assert!(body["screen"]["picture"]["region"].is_null(), "{body}");
    assert_eq!(h.manager.last_shown("rick", &row).unwrap().frame, 9);
}

#[tokio::test]
async fn cancellation_during_a_drag_stops_after_the_first_move() {
    let gone = tokio_util::sync::CancellationToken::new();
    let stop = gone.clone();
    let h = harness_with_handler(move |probe, op, args, id| {
        if op == "input_pointer" {
            stop.cancel();
        }
        well_behaved(probe, op, args, id)
    });
    let (_, revision, _) = observed_desktop(&h).await;
    let step = json!({"op":"act_point","args":{"revision":revision,"kind":"drag","x":10,"y":20,"to":{"x":30,"y":40}}});
    let reply = h
        .desktop
        .clone()
        .until(gone)
        .route(
            "rick",
            "browser_batch",
            &json!({"site_id":"Jump","steps":[step],"then_observe":{"view":"preview"}}),
            None,
        )
        .await
        .unwrap();
    assert_eq!(requests_of(&h.fake.probe(0), "input_pointer").len(), 1);
    let BindingReply::Status(body) = reply else {
        panic!("unexpected observation")
    };
    assert_eq!(body["data"]["results"][0]["data"]["inputs_delivered"], 1);
    assert_eq!(body["data"]["stop_reason"], "CANCELLED");
}

#[tokio::test]
async fn desktop_text_counts_the_confirmed_prefix_and_never_replays_a_lost_part() {
    for lost in [false, true] {
        let h = harness(4, 2);
        h.fake.script(
            Script::standard().handling(move |probe, operation, args, id| {
                if operation == "input_text" && args["text"].as_str()?.starts_with('b') {
                    return Some(if lost {
                        Answer::bare("UNKNOWN")
                    } else {
                        Answer::with("REJECTED", json!({"reason":"NOT_CONTROLLER"}))
                    });
                }
                well_behaved(probe, operation, args, id)
            }),
        );
        let (_, revision, surface) = observed_desktop(&h).await;
        let act = |text: String| json!({"site_id":"Jump","revision":revision,"ref":surface,"kind":"type","text":text});
        let probe = h.fake.probe(0);
        for text in ["한".repeat(10001), "a\tb".into()] {
            let reply = drive(&h, "browser_act_ref", act(text.clone())).await;
            assert_eq!(reply["status"], "INVALID_INPUT");
            assert_eq!(reply["data"]["characters"], text.chars().count());
            assert_eq!(reply["data"]["delivered"], 0);
        }
        assert!(requests_of(&probe, "input_text").is_empty());
        let reply = drive(
            &h,
            "browser_act_ref",
            act("😀".repeat(512) + &"b".repeat(600)),
        )
        .await;
        assert_eq!(reply["data"]["characters"], 1112, "{reply}");
        if lost {
            assert_eq!(reply["status"], "OUTCOME_UNKNOWN");
            assert_eq!(reply["data"]["delivered_at_least"], 512);
            assert_eq!(reply["data"]["delivered_at_most"], 1024);
        } else {
            assert_eq!(reply["status"], "PARTIAL");
            assert_eq!(reply["data"]["delivered"], 512);
        }
        assert_eq!(requests_of(&probe, "input_text").len(), 2);
    }
}

#[tokio::test]
async fn dispatch_uses_the_rights_and_limits_after_reservation_and_refunds_unsent_attempts() {
    #[derive(Default)]
    struct OnSave {
        change: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        saved: Mutex<Vec<u8>>,
    }
    impl policy::LedgerStore for OnSave {
        fn load(&self) -> io::Result<Option<Vec<u8>>> {
            Ok(None)
        }
        fn save(&self, bytes: Vec<u8>) -> io::Result<()> {
            *self.saved.lock().unwrap() = bytes;
            if let Some(change) = self.change.lock().unwrap().take() {
                change();
            }
            Ok(())
        }
    }
    for (change, expected) in [
        (json!({"enabled":false}), "DESKTOP_OFF"),
        (json!({"max_submissions":1}), "RETRY_LATER"),
        (json!({"max_failures":1}), "RETRY_LATER"),
        (Value::Null, "NOT_AUTHENTICATING"),
    ] {
        let store = Arc::new(OnSave::default());
        let h = harness_with(4, 2, store.clone());
        let live = crate::operating::Live::installed(Value::Null);
        h.manager.bind_operating(live.clone());
        h.fake.script(Script::standard().answering(|probe| {
            probe.event("error", json!({"code":"AUTH_FAILED"}));
        }));
        h.login("rick", "Jump").await;
        assert_eq!(
            h.submit("rick", "Jump", b"a", b"b").await.status,
            "AUTH_FAILED"
        );
        h.fake.script(Script::standard());
        assert_eq!(h.login("rick", "Jump").await.status, "AUTH_REQUIRED");
        let before = h.manager.ledger.lock().unwrap().save().unwrap();
        let manager = h.manager.clone();
        *store.change.lock().unwrap() = Some(Box::new(move || {
            if change.is_null() {
                let file = OfFile::read(
                    &roster(
                        &["10.0.0.0/8"],
                        vec![target("Lab", "10.0.0.6", &["tester2"])],
                    ),
                    &records(&["rick", "tester2"]),
                    None,
                )
                .unwrap();
                *manager.targets.file.write().unwrap() = Arc::new(file);
            } else {
                manager.review(&live.get(), |_| {
                    live.decide(json!({"generation":1,"desktop":change}))
                });
            }
        }));
        assert_eq!(h.submit("rick", "Jump", b"a", b"b").await.status, expected);
        assert_eq!(h.fake.probe(1).secret_count(), 0);
        assert_eq!(h.manager.ledger.lock().unwrap().save().unwrap(), before);
        assert_eq!(*store.saved.lock().unwrap(), before);
    }
}

#[tokio::test]
async fn expiry_is_rechecked_after_a_touch_or_a_longer_idle_limit_while_waiting_for_input() {
    let h = harness(4, 2);
    let row = active(&h, "Jump").await;
    let entry = h.manager.entry("rick", &row).unwrap();
    advance(IDLE);
    for step in 0..3 {
        let guard = entry.order.lock().await;
        let tick = h.manager.tick();
        tokio::pin!(tick);
        tokio::select! {
            biased;
            _ = &mut tick => panic!("tick did not wait for input"),
            _ = tokio::task::yield_now() => {}
        }
        match step {
            0 => entry.session().touched = clock(),
            1 => h.manager.limit_sessions(Some(IDLE + 1), None),
            _ => advance(LIFETIME),
        }
        drop(guard);
        tick.await;
        if step < 2 {
            assert_eq!(entry.session().state, "active");
            advance(IDLE);
        }
    }
    assert_eq!(entry.session().state, "disconnected");
    assert_eq!(entry.session().reason, Some("lifetime"));
}

#[tokio::test]
async fn taking_control_stops_a_slow_text_at_the_current_piece_and_returns_the_confirmed_count() {
    use reach_gateway::desktop_viewer::Backend;
    let h = harness(4, 2);
    let (row, revision, surface) = observed_desktop(&h).await;
    let probe = h.fake.probe(0);
    probe.slow_text.store(true, Ordering::SeqCst);
    let backend = view::ViewBackend::new(h.targets.clone(), h.manager.clone());
    let target = backend.target("rick", &row.key()).unwrap();
    let take = async {
        eventually(|| probe.typed.load(Ordering::SeqCst) >= 16).await;
        tokio::time::timeout(
            Duration::from_millis(500),
            backend.take(Default::default(), "rick", &target),
        )
        .await
        .unwrap()
        .unwrap();
        probe.typed.load(Ordering::SeqCst)
    };
    let (sent, answer) = tokio::join!(
        take,
        drive(
            &h,
            "browser_act_ref",
            json!({"site_id":"Jump","revision":revision,"ref":surface,"kind":"type","text":"x".repeat(3000)})
        )
    );
    assert_eq!(answer["status"], "PARTIAL", "{answer}");
    assert_eq!(answer["data"]["delivered"], sent, "{answer}");
    assert!((16..512).contains(&sent));
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(probe.typed.load(Ordering::SeqCst), sent);
    assert_eq!(requests_of(&probe, "input_text").len(), 1);
}

#[tokio::test]
async fn cancellation_and_deadline_stop_in_flight_ai_input_and_keep_the_workers_answer() {
    for cancel in [true, false] {
        let h = harness(4, 2);
        let row = active(&h, "Jump").await;
        first_frame(&h, &row).await;
        let probe = h.fake.probe(0);
        probe.slow_text.store(true, Ordering::SeqCst);
        let token = tokio_util::sync::CancellationToken::new();
        let asked = h.manager.asked("rick", &row).unwrap();
        let time = if cancel {
            Duration::from_secs(5)
        } else {
            Duration::from_millis(250)
        };
        let call = drive::AiCall::new(token.clone(), asked.as_ref(), time);
        let input = h
            .manager
            .input("rick", &row, Actor::Ai, 0, Input::Text("x".repeat(512)));
        let stop = async {
            eventually(|| probe.typed.load(Ordering::SeqCst) > 0).await;
            if cancel {
                token.cancel();
            }
        };
        let (answer, ()) = tokio::join!(drive::AI_CALL.scope(call, input), stop);
        let sent = probe.typed.load(Ordering::SeqCst);
        assert!((1..512).contains(&sent));
        assert_eq!(answer, Delivery::Partial(sent as u64));
    }
}

#[tokio::test]
async fn an_unconfirmed_drag_release_only_clears_held_input_without_moving_the_pointer() {
    let h = harness_with_handler(|probe, op, args, id| {
        if op == "input_pointer" && args["action"] == "up" {
            return Some(Answer::bare("UNKNOWN"));
        }
        well_behaved(probe, op, args, id)
    });
    let (_, revision, _) = observed_desktop(&h).await;
    let answer = drive(&h, "browser_act_point", json!({"site_id":"Jump","revision":revision,"kind":"drag","x":10,"y":20,"to":{"x":30,"y":40}})).await;
    assert_eq!(answer["status"], "OUTCOME_UNKNOWN");
    let probe = h.fake.probe(0);
    let pointers = requests_of(&probe, "input_pointer");
    assert_eq!(pointers.len(), 4);
    assert_eq!(pointers[3]["action"], "up");
    assert_eq!(pointers[3]["x"], 30);
    assert_eq!(
        requests_of(&probe, "release_held"),
        [json!({"controller":pointers[3]["controller"]})]
    );
}
