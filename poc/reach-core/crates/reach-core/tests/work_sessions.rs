//! Real Core, real Gateway, real Chromium: independent AI work sessions of one member.
//!
//! The Core binary serves one pinned HTTPS fixture site. A member signs in to its console and registers the site, and
//! `support/work_sessions_driver.mjs` then does what a client does: it approves OAuth connections, speaks MCP over HTTP,
//! signs in once as the person (the viewer's hand-back) and drives several work sessions on the same site. The driver
//! holds the assertions; this file boots the world and fails when the driver does.
use reach_gateway::member::hash_invitation;
use serde_json::json;
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

const ORIGIN: &str = "https://reach.example";
const INVITATION: &str = "synthetic-invitation-for-work-session-smoke";

struct Process(Child);

fn terminate(child: &mut Child) -> bool {
    if child.try_wait().is_ok_and(|exit| exit.is_some()) {
        return true;
    }
    // SAFETY: The test owns the child and has not reaped it.
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) == 0 }
}

impl Drop for Process {
    fn drop(&mut self) {
        if terminate(&mut self.0) {
            let deadline = Instant::now() + Duration::from_secs(20);
            while Instant::now() < deadline {
                if self.0.try_wait().is_ok_and(|exit| exit.is_some()) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn private_file(path: &Path, contents: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(contents).unwrap();
}

fn send(addr: SocketAddr, method: &str, path: &str, cookie: &str, body: &str) -> String {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(80)))
        .unwrap();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nOrigin: {ORIGIN}\r\nCookie: {cookie}\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

fn status(response: &str, expected: &str) {
    let line = response.lines().next().unwrap();
    assert_eq!(
        line.split_whitespace().nth(1),
        Some(expected),
        "HTTP status mismatch: {} {}",
        line,
        response
            .split("\r\n\r\n")
            .nth(1)
            .map_or("", |body| &body[..body.len().min(300)])
    );
}

/// Starts the Core on the fixture site and returns what the driver needs. `restart` boots it again over the same state.
struct World {
    core: Option<Process>,
    _site: Process,
    config: std::path::PathBuf,
    address: SocketAddr,
    cookie: String,
    site_id: String,
    /// Every member's cookie and the id of the site they registered, for the runs that use several members.
    members: Vec<(String, String)>,
    fixture_origin: String,
    log: Option<std::path::PathBuf>,
    _dir: tempfile::TempDir,
}

fn start_core(config: &Path, log: &Option<std::path::PathBuf>) -> (Process, SocketAddr) {
    // `REACH_CORE_BIN` runs another build of the Core (the one that predates work sessions, for a baseline).
    let binary = std::env::var("REACH_CORE_BIN")
        .ok()
        .filter(|path| !path.is_empty())
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_reach-core").to_owned());
    start(Path::new(&binary), config, log)
}

fn start(program: &Path, config: &Path, log: &Option<std::path::PathBuf>) -> (Process, SocketAddr) {
    let mut command = Command::new(program);
    command.arg(config).stdout(Stdio::piped());
    // Where systemd would let it keep its report of what a restart ends.
    command.env("RUNTIME_DIRECTORY", config.parent().unwrap());
    if let Some(log) = log {
        let file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log)
            .unwrap();
        command.stderr(Stdio::from(file));
    }
    let mut core = Process(command.spawn().unwrap());
    let mut line = String::new();
    BufReader::new(core.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let address = line
        .trim()
        .strip_prefix("Reach Core listening on ")
        .expect("Core did not start")
        .parse()
        .unwrap();
    (core, address)
}

/// What every member of a test chooses.
const PASSWORD: &str = "fixture-password-of-its-own";

/// Signs in with the password, and the first time with the earlier code, which leads to choosing one.
fn sign_in(address: SocketAddr, member: &str) -> String {
    let enter = |given: &str| {
        send(
            address,
            "POST",
            "/native-login/member/session",
            "",
            &format!("member={member}&password={given}"),
        )
    };
    let cookie = |reply: &str| {
        reply
            .lines()
            .find_map(|line| line.strip_prefix("set-cookie: "))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned()
    };
    let known = enter(PASSWORD);
    if known.starts_with("HTTP/1.1 303") {
        return cookie(&known);
    }
    let first = enter(&invitation(member));
    status(&first, "303");
    let cookie = cookie(&first);
    let chosen = send(
        address,
        "POST",
        "/native-login/member/password",
        &cookie,
        &format!(
            "current={}&new={PASSWORD}&again={PASSWORD}",
            invitation(member)
        ),
    );
    status(&chosen, "303");
    cookie
}

/// A member's invitation: every member has one of their own.
fn invitation(member: &str) -> String {
    if member == "alice" {
        INVITATION.to_owned()
    } else {
        format!("{INVITATION}-{member}")
    }
}

/// The first member is `alice`, as in every other run; the others are `m1`, `m2`, ….
fn member_name(index: usize) -> String {
    if index == 0 {
        "alice".to_owned()
    } else {
        format!("m{index}")
    }
}

fn boot(extra: serde_json::Value) -> World {
    boot_members(extra, 1)
}

fn boot_members(extra: serde_json::Value, count: usize) -> World {
    let project = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fixture = project.join("../reach-supervisor/tests/support/https_site.mjs");
    let mut site = Process(
        Command::new("node")
            .arg(fixture)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let first = {
        let mut reader = BufReader::new(site.0.stdout.take().unwrap());
        let mut first = String::new();
        reader.read_line(&mut first).unwrap();
        // The fixture writes one line per document it serves; this reader keeps draining them.
        std::thread::spawn(move || {
            let mut next = String::new();
            while reader.read_line(&mut next).is_ok_and(|read| read > 0) {
                next.clear();
            }
        });
        serde_json::from_str::<serde_json::Value>(&first).expect("HTTPS fixture did not start")
    };
    let port = first["port"].as_u64().unwrap();
    let fixture_origin = format!("https://127.0.0.1:{port}");
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let (key, roster, secret, pin, data) = (
        dir.path().join("key"),
        dir.path().join("members"),
        dir.path().join("secret"),
        dir.path().join("pin"),
        dir.path().join("state"),
    );
    private_file(&key, &[29; 32]);
    private_file(&secret, b"synthetic-owner-secret-for-work-session-smoke");
    private_file(&pin, first["pin"].as_str().unwrap().as_bytes());
    private_file(
        &roster,
        json!((0..count)
            .map(|index| json!({"id": member_name(index), "code_hash": hash_invitation(&invitation(&member_name(index))).unwrap()}))
            .collect::<Vec<_>>())
        .to_string()
        .as_bytes(),
    );
    let mut settings = json!({
        "listen":"127.0.0.1:0","origin":ORIGIN,"state_dir":data,
        "state_key_file":key,"members_file":roster,"node":"/usr/bin/node","openssl":"/usr/bin/openssl",
        "worker_script":project.join("../../../worker-host/worker_main.mjs"),
        "owner":{"secret_file":secret,"target_origin":fixture_origin,"target_pin_file":pin,"account":"owner"},
        "network":{"allow_cidrs":["127.0.0.1/32"],"approved_pins":[{"address":format!("127.0.0.1:{port}"),"pin_file":pin}]}
    });
    // A test may ask for limits (a small member, to see what a full member does).
    for (name, value) in extra.as_object().into_iter().flatten() {
        settings[name] = value.clone();
    }
    let config = dir.path().join("config.json");
    fs::write(&config, settings.to_string()).unwrap();
    // The Core's journal is kept in every run: some scenarios say what the journal must show.
    let log = Some(
        std::env::var("REACH_TEST_CORE_LOG")
            .ok()
            .map_or_else(|| dir.path().join("core.log"), std::path::PathBuf::from),
    );
    let (core, address) = start_core(&config, &log);
    let members: Vec<(String, String)> = (0..count)
        .map(|index| {
            let cookie = sign_in(address, &member_name(index));
            let registration = send(
                address,
                "POST",
                "/native-login/member/batch",
                &cookie,
                &format!("origins=https%3A%2F%2F127.0.0.1%3A{port}"),
            );
            status(&registration, "303");
            let list = send(address, "GET", "/native-login/member/", &cookie, "");
            let site_id = list
                .split("name=\"site_id\" value=\"")
                .nth(1)
                .unwrap()
                .split('"')
                .next()
                .unwrap()
                .to_owned();
            (cookie, site_id)
        })
        .collect();
    let (cookie, site_id) = members[0].clone();
    World {
        core: Some(core),
        _site: site,
        config,
        address,
        cookie,
        site_id,
        members,
        fixture_origin,
        log,
        _dir: dir,
    }
}

impl World {
    fn driver(&self, scenario: &str, more: &[(&str, String)]) -> std::process::ExitStatus {
        let driver =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/work_sessions_driver.mjs");
        Command::new("node")
            .arg(driver)
            .envs(more.iter().map(|(name, value)| (*name, value)))
            .env("REACH_ADDR", self.address.to_string())
            .env("REACH_ORIGIN", ORIGIN)
            .env("REACH_COOKIE", &self.cookie)
            .env("REACH_PASSWORD", PASSWORD)
            .env("REACH_SITE_ID", &self.site_id)
            .env("REACH_FIXTURE_ORIGIN", &self.fixture_origin)
            .env(
                "REACH_RESTART_REPORT",
                self.config.with_file_name("restart.json"),
            )
            .env(
                "REACH_CORE_PID",
                self.core.as_ref().map_or(0, |core| core.0.id()).to_string(),
            )
            .env(
                "REACH_MEMBERS",
                json!(self
                    .members
                    .iter()
                    .map(|(cookie, site)| json!({"cookie": cookie, "site": site}))
                    .collect::<Vec<_>>())
                .to_string(),
            )
            .env("REACH_SCENARIO", scenario)
            .status()
            .expect("node ran")
    }

    /// Stops the Core the way a restart does (its state stays) and starts it again. The member stays signed in, unless
    /// what they may do changed meanwhile.
    fn restart(&mut self) {
        self.restart_with(Path::new(env!("CARGO_BIN_EXE_reach-core")));
        let home = send(
            self.address,
            "GET",
            "/native-login/member/",
            &self.cookie,
            "",
        );
        if !home.contains("Signed in as") {
            self.cookie = sign_in(self.address, &member_name(0));
        }
    }

    /// The same with another build of the Core.
    fn restart_with(&mut self, program: &Path) {
        drop(self.core.take());
        let (core, address) = start(program, &self.config, &self.log);
        self.address = address;
        self.core = Some(core);
    }
}

/// Shows the Core's journal when a scenario failed: what it did is what the failure is about.
fn journal(world: &World) {
    if let Some(log) = &world.log {
        let text = fs::read_to_string(log).unwrap_or_default();
        let tail: Vec<&str> = text.lines().rev().take(60).collect();
        eprintln!("--- Core journal (last lines) ---");
        for line in tail.iter().rev() {
            eprintln!("{line}");
        }
    }
}

fn run(scenario: &str, config: serde_json::Value, more: &[(&str, String)]) {
    let world = boot(config);
    let status = world.driver(scenario, more);
    if !status.success() {
        journal(&world);
    }
    assert!(status.success(), "scenario {scenario} failed");
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn viewer_isolation_across_two_chats() {
    run("viewer_isolation", json!({}), &[]);
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn independent_work_sessions_share_nothing_but_the_saved_sign_in() {
    run("isolation", json!({}), &[]);
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn a_work_session_is_refused_what_belongs_to_another_and_closing_one_leaves_the_others() {
    // Its last part is about the default work session, which only a deployment that names it has.
    run("boundaries", json!({"work_binding": "default"}), &[]);
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn moving_and_closing_one_work_session_leave_the_page_and_sign_in_of_another_on_the_same_site() {
    run("sibling_interference", json!({}), &[]);
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn a_full_member_refuses_a_new_browser_and_closes_none_of_its_open_ones() {
    run(
        "limits",
        json!({"member_contexts": 3, "work_sessions": 4}),
        &[],
    );
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn where_a_work_session_is_required_a_call_without_one_is_refused_and_a_named_one_works() {
    let world = boot(json!({"work_binding": "required", "work_audit": "calls"}));
    let record = world._dir.path().join("client-calls.json");
    let status = world.driver(
        "required",
        &[("REACH_CALL_RECORD", record.to_string_lossy().into_owned())],
    );
    if !status.success() {
        journal(&world);
    }
    assert!(status.success(), "scenario required failed");
    // What a person who runs the deployment can learn from the journal, and nothing more than the start of an identifier.
    let text = fs::read_to_string(world.log.as_ref().unwrap()).unwrap();
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| {
            line.contains("work_binding")
                || line.contains("work_opened")
                || line.contains("work_closed")
        })
        .collect();
    for needle in [
        "work_binding connection=",
        "how=refused",
        "how=named",
        "how=refused_work_session_forbidden",
        "work_opened connection=",
        "work_closed connection=",
    ] {
        assert!(
            lines.iter().any(|line| line.contains(needle)),
            "the journal has no `{needle}`:\n{}",
            lines.join("\n")
        );
    }
    assert!(
        lines.iter().all(|line| !line.contains("ws_")),
        "a journal line names a whole work session:\n{}",
        lines.join("\n")
    );
    // Request-level evidence: the client's own record of every work-scoped call and the server's `work_call` lines agree
    // call by call (the method a real client run uses, docs/WORK_BINDING_ROLLOUT.md section 2b).
    let reconcile =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/reconcile_work_calls.mjs");
    let output = Command::new("node")
        .arg(reconcile)
        .arg(&record)
        .arg(world.log.as_ref().unwrap())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("RECONCILE PASS"));
    // The reconciliation is not vacuous: the record has calls, and the journal lines name the tool and the way.
    let calls: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("work_call "))
        .collect();
    assert!(
        calls.len() >= 8,
        "too few work_call lines:\n{}",
        calls.join("\n")
    );
    for needle in [
        "tool=browser_navigate",
        "how=named",
        "how=refused_work_session_forbidden",
    ] {
        assert!(
            calls.iter().any(|line| line.contains(needle)),
            "no work_call line has `{needle}`:\n{}",
            calls.join("\n")
        );
    }
    // A call that named no work session (the first of the scenario is `site_list`) is refused and no work session took it.
    assert!(
        calls
            .iter()
            .any(|line| line.contains("work=none") && line.contains("tool=site_list")),
        "no refused call is recorded without a work session:\n{}",
        calls.join("\n")
    );
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn work_sessions_that_end_together_leave_one_whole_saved_sign_in() {
    run("snapshot_race", json!({}), &[]);
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm, loopback and a public network"]
fn work_sessions_of_one_person_keep_their_own_public_browsers_and_pages() {
    run("public_web", json!({}), &[]);
}

fn members(count: usize) {
    // The Core serves four OAuth grants unless `max_grants` says more, so five or ten members, each with a connection,
    // need it; below that nothing is set and the same test can drive an older Core build for a comparison.
    let extra = if count > 4 {
        json!({"max_workers": 40})
    } else {
        json!({})
    };
    let world = boot_members(extra, count);
    let status = world.driver("members", &[]);
    if !status.success() {
        journal(&world);
    }
    assert!(status.success(), "scenario members failed");
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn one_member_opens_and_works() {
    members(1);
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn two_members_open_and_work_at_once() {
    members(2);
}

// Four members is what the default Core serves (`max_grants` 4); a baseline Core of that build can be driven with it.
#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn four_members_open_and_work_at_once() {
    members(4);
}

// Five and ten independent members are separate from five and ten work sessions of one member: each member has its own
// invitation, OAuth connection, saved sign-in and browsers. They need `max_grants` raised, which `members` does.
#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn five_members_open_and_work_at_once() {
    members(5);
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn ten_members_open_and_work_at_once() {
    members(10);
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn ten_people_fill_the_server_an_eleventh_waits_for_room_and_one_who_is_disabled_is_out() {
    let mut world = boot_members(json!({"max_workers": 10}), 11);
    drop(world.core.take());
    let team = ["team", "bootstrap", "--config"];
    let first = ["--team", "red", "--member", "m1"];
    for words in [&team[..], &["account", "grant-admin"][..]] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_reach-core"));
        command.args(words).arg(&world.config);
        if words == team {
            command.args(first);
        } else {
            command.arg("m1");
        }
        assert!(command.status().unwrap().success());
    }
    world.restart();
    let admin = sign_in(world.address, "m1");
    let status = world.driver("eleven", &[("REACH_TEST_ADMIN", admin)]);
    if !status.success() {
        journal(&world);
    }
    assert!(status.success(), "scenario eleven failed");
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn a_browser_nobody_uses_ends_by_itself_and_comes_back_signed_in() {
    let world = boot_members(json!({"idle_ms": 20_000}), 2);
    let status = world.driver("idle_end", &[("REACH_IDLE_MS", "20000".into())]);
    if !status.success() {
        journal(&world);
    }
    assert!(status.success(), "scenario idle_end failed");
}

fn concurrent(count: usize) {
    run(
        "concurrency",
        json!({}),
        &[("REACH_WORKS", count.to_string())],
    );
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn two_work_sessions_open_and_work_at_once() {
    concurrent(2);
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn five_work_sessions_open_and_work_at_once() {
    concurrent(5);
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn ten_work_sessions_open_and_work_at_once() {
    concurrent(10);
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn work_sessions_survive_a_reconnect_and_a_core_restart_without_mixing() {
    let mut world = boot(json!({}));
    let state = world._dir.path().join("driver-state.json");
    let more = [("REACH_STATE_FILE", state.to_string_lossy().into_owned())];
    let before = world.driver("before_restart", &more);
    if !before.success() {
        journal(&world);
    }
    assert!(before.success(), "scenario before_restart failed");
    let signed_in = world.cookie.clone();
    world.restart();
    assert_eq!(world.cookie, signed_in, "the restart signed the member out");
    let after = world.driver("after_restart", &more);
    if !after.success() {
        journal(&world);
    }
    assert!(after.success(), "scenario after_restart failed");
}

/// The save of a sign-in takes a moment after the person has handed the browser back. A Work that asks for the site in that
/// moment waits for it and does not begin a sign-in of its own.
#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn a_sign_in_handed_back_a_moment_ago_is_not_asked_for_again() {
    let worker = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/slow_save_worker.mjs");
    run("handed_back", json!({"worker_script": worker}), &[]);
}

/// One person with several browsers and AI clients: `works` Works at once, then what ends one sign-in, one connection or
/// one Work, and what a restart keeps.
fn one_person_everywhere(works: usize) {
    let mut world = boot(json!({"max_grants_per_member": 5}));
    let state = world._dir.path().join("driver-state.json");
    let more = [
        ("REACH_STATE_FILE", state.to_string_lossy().into_owned()),
        ("REACH_WORKS", works.to_string()),
    ];
    for scenario in ["identity", "identity_restarted"] {
        let result = world.driver(scenario, &more);
        if !result.success() {
            journal(&world);
        }
        assert!(result.success(), "scenario {scenario} failed");
        world.restart_with(Path::new(env!("CARGO_BIN_EXE_reach-core")));
    }
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn one_person_on_three_browsers_and_three_clients_with_one_work() {
    one_person_everywhere(1);
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn one_person_on_three_browsers_and_three_clients_with_five_works() {
    one_person_everywhere(5);
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn one_person_on_three_browsers_and_three_clients_with_ten_works() {
    one_person_everywhere(10);
}

/// The build that ran before this one leaves its state: connections, Works and saved target sign-ins go on, and going back
/// to it and forth again loses nothing. `REACH_PREVIOUS_CORE` names that build, `REACH_PREVIOUS_WORKER` its worker script.
#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm, loopback and REACH_PREVIOUS_CORE"]
fn an_upgrade_from_the_previous_core_keeps_connections_works_and_target_sign_ins() {
    let named = |name| std::env::var_os(name).map(std::path::PathBuf::from);
    let (Some(previous), Some(worker)) =
        (named("REACH_PREVIOUS_CORE"), named("REACH_PREVIOUS_WORKER"))
    else {
        panic!("NOT RUN: REACH_PREVIOUS_CORE and REACH_PREVIOUS_WORKER name no build");
    };
    let mut world = boot(json!({"work_binding": "required"}));
    let state = world._dir.path().join("driver-state.json");
    let more = [("REACH_STATE_FILE", state.to_string_lossy().into_owned())];
    let current = Path::new(env!("CARGO_BIN_EXE_reach-core"));
    let mut own_worker = None;
    for (step, program, scenario) in [
        ("previous", previous.as_path(), "before_restart"),
        ("upgraded", current, "after_restart"),
        ("rolled back", previous.as_path(), "after_restart"),
        ("upgraded again", current, "after_restart"),
    ] {
        // A build runs with the worker it was made with, as a deployment installs them together.
        let mut config: serde_json::Value =
            serde_json::from_slice(&fs::read(&world.config).unwrap()).unwrap();
        if program == previous {
            own_worker.get_or_insert_with(|| config["worker_script"].clone());
            config["worker_script"] = json!(worker);
        } else if let Some(own) = &own_worker {
            config["worker_script"] = own.clone();
        }
        fs::write(&world.config, config.to_string()).unwrap();
        world.restart_with(program);
        world.cookie = sign_in(world.address, &member_name(0));
        let result = world.driver(scenario, &more);
        if !result.success() {
            journal(&world);
        }
        assert!(result.success(), "{step}: scenario {scenario} failed");
        match step {
            "upgraded" => a_write_is_opened_beside_the_core(&world, &state),
            "upgraded again" => what_was_opened_is_still_there(&world),
            _ => {}
        }
    }
}

/// `reach-core native-writes`, as the operator runs it while the Core serves: the rows it prints, or `None` when refused.
fn native_writes(world: &World, words: &[&str]) -> Option<Vec<serde_json::Value>> {
    let output = Command::new(env!("CARGO_BIN_EXE_reach-core"))
        .arg("native-writes")
        .arg(&world.config)
        .args(words)
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    output.status.success().then(|| {
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    })
}

fn a_write_is_opened_beside_the_core(world: &World, state: &Path) {
    let saved: serde_json::Value = serde_json::from_slice(&fs::read(state).unwrap()).unwrap();
    let config: serde_json::Value =
        serde_json::from_slice(&fs::read(&world.config).unwrap()).unwrap();
    let sites = Path::new(config["state_dir"].as_str().unwrap()).join("metadata/registered-sites");
    let registered = fs::read_dir(sites).unwrap().find_map(|entry| {
        let text = fs::read_to_string(entry.unwrap().path()).unwrap();
        let at = text.find("\"site_id\"")?;
        text[at..].split('"').nth(3).map(str::to_owned)
    });
    let (work, site) = (saved["a"].as_str().unwrap(), registered.unwrap());
    let open = |site: &str, operation: &str| {
        let words = ["open", work, site, "tenant-1", operation, "case:1", "60"];
        native_writes(world, &words)
    };
    let stranger = "00000000-0000-4000-8000-000000000001";
    assert!(open(stranger, "case.comment").is_none());
    assert!(open(&site, "case.delete").is_none());
    let row = open(&site, "case.comment").unwrap().remove(0);
    assert_eq!(
        (&row["work"], &row["state"]),
        (&json!(work), &json!("open"))
    );
    assert_eq!(row["member"], member_name(0), "taken from the Work");
    assert!(!row["connection"].as_str().unwrap().is_empty());
}

fn what_was_opened_is_still_there(world: &World) {
    let row = native_writes(world, &["list"]).unwrap().remove(0);
    assert_eq!((&row["state"], &row["used"]), (&json!("open"), &json!(0)));
    let id = row["id"].as_str().unwrap();
    let row = native_writes(world, &["withdraw", id]).unwrap().remove(0);
    assert_eq!(row["state"], "withdrawn");
    assert_eq!(
        native_writes(world, &["list"]).unwrap()[0]["state"],
        "withdrawn"
    );
    assert_eq!(native_writes(world, &["history"]).unwrap().len(), 0);
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn a_site_without_a_sign_in_opens_at_once_and_the_person_comes_in_only_for_an_account() {
    run("public_site", json!({}), &[]);
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn a_person_watches_the_ai_takes_control_and_returns_it_in_one_viewer() {
    let world = boot_members(json!({}), 2);
    let result = world.driver("live_viewer", &[]);
    journal(&world);
    let log = fs::read_to_string(world.log.as_ref().unwrap()).unwrap();
    // Every move of control has a line, with who, where, of what and to whom, and nothing of what was on the screen.
    for (action, least) in [
        ("control_taken", 4),
        ("control_returned", 4),
        ("control_kept", 1),
    ] {
        let count = log.lines().filter(|line| line.contains(action)).count();
        assert!(count >= least, "{action}: {count}");
    }
    assert!(!log.contains("Holds hello"));
    assert!(result.success());
}

#[test]
#[ignore = "a measurement: calls, time and bytes of the same jobs, asked for in different ways"]
fn what_the_same_jobs_cost() {
    run("task_cost", json!({}), &[]);
}

#[test]
#[ignore = "a measurement: what a viewer costs the AI's calls"]
fn what_a_watcher_costs_the_ai() {
    run("live_viewer_cost", json!({}), &[]);
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn team_stop_access_retires_live_browser_and_grant() {
    let mut world = boot_members(json!({}), 2);
    drop(world.core.take());
    for (team, member, add) in [
        ("red", "m1", false),
        ("red", "alice", true),
        ("blue", "alice", false),
    ] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_reach-core"));
        cmd.args(["team", "bootstrap", "--config"])
            .arg(&world.config)
            .args(["--team", team, "--member", member]);
        if add {
            cmd.arg("--add-admin");
        }
        assert!(cmd.status().unwrap().success());
    }
    // Only a platform administrator manages somebody of two teams.
    let granted = Command::new(env!("CARGO_BIN_EXE_reach-core"))
        .args(["account", "grant-admin"])
        .arg(&world.config)
        .arg("m1")
        .status()
        .unwrap();
    assert!(granted.success());
    world.restart();
    let admin = sign_in(world.address, "m1");
    let result = world.driver("team_stop", &[("REACH_TEST_ADMIN", admin)]);
    assert!(result.success());
    world.restart();
    let list = send(
        world.address,
        "GET",
        "/native-login/member/",
        &world.cookie,
        "",
    );
    status(&list, "200");
    assert!(!list.contains(&world.site_id));
}
