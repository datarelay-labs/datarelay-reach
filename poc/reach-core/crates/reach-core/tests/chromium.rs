use reach_gateway::member::hash_invitation;
use serde_json::{json, Value};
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
const INVITATION: &str = "synthetic-invitation-for-chromium-smoke";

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
            let deadline = Instant::now() + Duration::from_secs(10);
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
    ).unwrap();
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

fn line(process: &mut Process) -> String {
    let mut line = String::new();
    BufReader::new(process.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    line
}

#[test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, a tmpfs /dev/shm and loopback"]
fn binary_serves_health_refuses_owner_and_opens_and_closes_a_worker() {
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
    let site: Value = serde_json::from_str(&line(&mut site)).expect("HTTPS fixture did not start");
    let port = site["port"].as_u64().unwrap();
    let fixture_origin = format!("https://127.0.0.1:{port}");
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let key = dir.path().join("key");
    let roster = dir.path().join("members");
    let secret = dir.path().join("secret");
    let pin = dir.path().join("pin");
    let data = dir.path().join("state");
    private_file(&key, &[29; 32]);
    private_file(&secret, b"synthetic-owner-secret-for-chromium-smoke");
    private_file(&pin, site["pin"].as_str().unwrap().as_bytes());
    private_file(
        &roster,
        json!([{"id":"alice","code_hash":hash_invitation(INVITATION).unwrap()}])
            .to_string()
            .as_bytes(),
    );
    let config = dir.path().join("config.json");
    fs::write(&config, json!({
        "listen":"127.0.0.1:0","origin":ORIGIN,"state_dir":data,
        "state_key_file":key,"members_file":roster,"node":"/usr/bin/node","openssl":"/usr/bin/openssl",
        "worker_script":project.join("../../../worker-host/worker_main.mjs"),
        "owner":{"secret_file":secret,"target_origin":fixture_origin,"target_pin_file":pin,"account":"owner"},
        "network":{"allow_cidrs":["127.0.0.1/32"],"approved_pins":[{"address":format!("127.0.0.1:{port}"),"pin_file":pin}]}
    }).to_string()).unwrap();

    let mut core = Process(
        Command::new(env!("CARGO_BIN_EXE_reach-core"))
            .arg(config)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let address = line(&mut core)
        .trim()
        .strip_prefix("Reach Core listening on ")
        .expect("Core did not start")
        .parse()
        .unwrap();
    status(&send(address, "GET", "/health", "", ""), "200");
    status(
        &send(address, "POST", "/native-login/owner/session", "", ""),
        "403",
    );

    let login = send(
        address,
        "POST",
        "/native-login/member/session",
        "",
        &format!("member=alice&code={INVITATION}"),
    );
    status(&login, "303");
    let cookie = login
        .lines()
        .find_map(|line| line.strip_prefix("set-cookie: "))
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let registration = send(
        address,
        "POST",
        "/native-login/member/batch",
        cookie,
        &format!("origins=https%3A%2F%2F127.0.0.1%3A{port}"),
    );
    status(&registration, "303");
    let list = send(address, "GET", "/native-login/member/", cookie, "");
    let site_id = list
        .split("name=\"site_id\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let open = send(
        address,
        "POST",
        "/native-login/member/sites",
        cookie,
        &format!("site_id={site_id}&action=login"),
    );
    status(&open, "303");
    let view = open
        .lines()
        .find_map(|line| line.strip_prefix("location: "))
        .unwrap()
        .strip_prefix(ORIGIN)
        .unwrap();
    status(&send(address, "GET", view, cookie, ""), "200");
    let close = send(
        address,
        "POST",
        "/native-login/member/sites",
        cookie,
        &format!("site_id={site_id}&action=close"),
    );
    status(&close, "303");
    status(&send(address, "GET", view, cookie, ""), "404");

    assert!(terminate(&mut core.0));
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(exit) = core.0.try_wait().unwrap() {
            assert!(exit.success());
            break;
        }
        assert!(Instant::now() < deadline, "Core did not finish shutdown");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(fs::read_dir(data.join("artifacts")).unwrap().count(), 0);
}
