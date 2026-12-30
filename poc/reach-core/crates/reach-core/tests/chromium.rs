use reach_gateway::member::hash_invitation;
use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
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

/// The TCP ports `pid` listens on (sockets it holds, in the LISTEN state).
fn listening_ports(pid: u32) -> Vec<u16> {
    let held: std::collections::HashSet<String> = fs::read_dir(format!("/proc/{pid}/fd"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| fs::read_link(entry.path()).ok())
        .filter_map(|target| {
            let target = target.to_string_lossy().into_owned();
            target
                .strip_prefix("socket:[")
                .and_then(|inode| inode.strip_suffix(']'))
                .map(str::to_owned)
        })
        .collect();
    let mut ports: Vec<u16> = ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .filter_map(|table| fs::read_to_string(table).ok())
        .flat_map(|text| text.lines().skip(1).map(str::to_owned).collect::<Vec<_>>())
        .filter_map(|row| {
            let fields: Vec<&str> = row.split_whitespace().collect();
            (fields.get(3) == Some(&"0A") && held.contains(*fields.get(9)?))
                .then(|| u16::from_str_radix(fields[1].rsplit(':').next()?, 16).ok())
                .flatten()
        })
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// Every `--proxy-server=http://127.0.0.1:<port>` some process on this host was started with.
fn browser_proxy_ports() -> Vec<u16> {
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| fs::read(entry.path().join("cmdline")).ok())
        .flat_map(|bytes| {
            bytes
                .split(|byte| *byte == 0)
                .filter_map(|arg| std::str::from_utf8(arg).ok())
                .filter_map(|arg| arg.strip_prefix("--proxy-server=http://127.0.0.1:"))
                .filter_map(|port| port.parse().ok())
                .collect::<Vec<u16>>()
        })
        .collect()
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
    let documents = Arc::new(AtomicUsize::new(0));
    let site: Value = {
        let mut reader = BufReader::new(site.0.stdout.take().unwrap());
        let mut first = String::new();
        reader.read_line(&mut first).unwrap();
        let count = documents.clone();
        std::thread::spawn(move || {
            let mut next = String::new();
            while reader.read_line(&mut next).is_ok_and(|read| read > 0) {
                count.fetch_add(1, Ordering::SeqCst);
                next.clear();
            }
        });
        serde_json::from_str(&first).expect("HTTPS fixture did not start")
    };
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
        &format!("member=alice&password={INVITATION}"),
    );
    status(&login, "303");
    let cookie = login
        .lines()
        .find_map(|line| line.strip_prefix("set-cookie: "))
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let chosen = send(
        address,
        "POST",
        "/native-login/member/password",
        cookie,
        &format!("current={INVITATION}&new=fixture-password-of-its-own&again=fixture-password-of-its-own"),
    );
    status(&chosen, "303");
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

    // The site's browser reaches the network only through a proxy the Core itself runs for it.
    let listening = listening_ports(core.0.id());
    let proxies: Vec<u16> = listening
        .iter()
        .copied()
        .filter(|port| *port != address.port())
        .collect();
    assert_eq!(
        proxies.len(),
        1,
        "the Core listens on its own address and one proxy: {listening:?}"
    );
    assert!(
        browser_proxy_ports().contains(&proxies[0]),
        "Chromium was started with the Core's proxy {} (found {:?})",
        proxies[0],
        browser_proxy_ports()
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while documents.load(Ordering::SeqCst) == 0 {
        assert!(
            Instant::now() < deadline,
            "the pinned site was never reached through the proxy"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let close = send(
        address,
        "POST",
        "/native-login/member/sites",
        cookie,
        &format!("site_id={site_id}&action=close"),
    );
    status(&close, "303");
    status(&send(address, "GET", view, cookie, ""), "404");
    let deadline = Instant::now() + Duration::from_secs(10);
    while listening_ports(core.0.id()) != vec![address.port()] {
        assert!(
            Instant::now() < deadline,
            "the proxy ends with its worker: {:?}",
            listening_ports(core.0.id())
        );
        std::thread::sleep(Duration::from_millis(50));
    }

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
