//! What this service asks of the machine: the commands it runs and what listens on a port.
use std::{
    collections::HashSet,
    fs, io,
    io::Read,
    net::{Ipv4Addr, SocketAddrV4, TcpListener},
    os::unix::process::CommandExt,
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// So much of what a command says is kept.
const SAID: usize = 256 * 1024;
/// So long what a command said is waited for after its end. Something it started may keep the stream open for good.
const LAST_WORDS: Duration = Duration::from_secs(1);

pub struct Outcome {
    pub ok: bool,
    /// What the command said, for the operator. Bounded.
    pub text: String,
}

/// Runs a command to its end or for `limit`, whichever comes first. What it started ends with it when its time is over.
pub fn run(command: &mut Command, limit: Duration) -> io::Result<Outcome> {
    let mut child = command
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // Read beside it, so that a command that says much does not wait for somebody to listen.
    let gather = |stream: Option<Box<dyn Read + Send>>| {
        let said = Arc::new(Mutex::new(Vec::new()));
        let heard = said.clone();
        let reader = std::thread::spawn(move || {
            let Some(mut stream) = stream else { return };
            let mut part = [0; 8192];
            while let Ok(read @ 1..) = stream.read(&mut part) {
                let mut said = heard.lock().unwrap_or_else(|e| e.into_inner());
                let room = SAID.saturating_sub(said.len()).min(read);
                said.extend_from_slice(&part[..room]);
            }
        });
        (reader, said)
    };
    let out = gather(child.stdout.take().map(|s| Box::new(s) as Box<_>));
    let err = gather(child.stderr.take().map(|s| Box::new(s) as Box<_>));
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if started.elapsed() > limit {
            // SAFETY: the group is the child's own, and the child was not waited for, so its number is still its own.
            unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let ended = Instant::now();
    while !(out.0.is_finished() && err.0.is_finished()) && ended.elapsed() < LAST_WORDS {
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut text = std::mem::take(&mut *out.1.lock().unwrap_or_else(|e| e.into_inner()));
    text.append(&mut err.1.lock().unwrap_or_else(|e| e.into_inner()));
    let mut text = String::from_utf8_lossy(&text).into_owned();
    if status.is_none() {
        text.push_str("\nended: it took too long");
    }
    Ok(Outcome {
        ok: status.is_some_and(|status| status.success()),
        text,
    })
}

pub fn words(words: &[String]) -> Command {
    let mut command = Command::new(&words[0]);
    command.args(&words[1..]);
    command
}

#[derive(Debug, PartialEq, Eq)]
pub enum Port {
    Free,
    /// The web server this service configures listens there already, for this Reach or for another site.
    WebServer,
    Taken,
}

/// Who has a TCP port on this machine now.
pub fn port(port: u16) -> Port {
    let free = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)).is_ok();
    let listening = listeners(port);
    if free && listening.is_empty() {
        return Port::Free;
    }
    if !listening.is_empty() && held_by_nginx(&listening) {
        return Port::WebServer;
    }
    Port::Taken
}

/// The sockets that listen on the port, by inode.
fn listeners(port: u16) -> HashSet<u64> {
    let mut found = HashSet::new();
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(text) = fs::read_to_string(table) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let cells: Vec<_> = line.split_whitespace().collect();
            let (Some(local), Some(state), Some(inode)) =
                (cells.get(1), cells.get(3), cells.get(9))
            else {
                continue;
            };
            let here = local
                .rsplit_once(':')
                .and_then(|(_, port)| u16::from_str_radix(port, 16).ok());
            if *state == "0A" && here == Some(port) {
                found.extend(inode.parse::<u64>());
            }
        }
    }
    found
}

fn held_by_nginx(sockets: &HashSet<u64>) -> bool {
    let mut held = HashSet::new();
    let Ok(processes) = fs::read_dir("/proc") else {
        return false;
    };
    for process in processes.flatten() {
        let path = process.path();
        if fs::read_to_string(path.join("comm")).map_or(true, |name| name.trim() != "nginx") {
            continue;
        }
        let Ok(files) = fs::read_dir(path.join("fd")) else {
            continue;
        };
        for file in files.flatten() {
            let Ok(target) = fs::read_link(file.path()) else {
                continue;
            };
            let inode = target
                .to_str()
                .and_then(|text| text.strip_prefix("socket:["))
                .and_then(|text| text.strip_suffix(']'))
                .and_then(|text| text.parse::<u64>().ok());
            held.extend(inode.filter(|inode| sockets.contains(inode)));
        }
    }
    held == *sockets
}

/// Whether the name leads anywhere, and whether to this machine as far as it can tell.
pub fn resolves(host: &str) -> (bool, bool) {
    use std::net::{IpAddr, ToSocketAddrs, UdpSocket};
    let Ok(found) = (host, 443).to_socket_addrs() else {
        return (false, false);
    };
    let found: Vec<IpAddr> = found.map(|address| address.ip()).collect();
    // An address is this machine's own when a socket can be bound to it.
    let here = found
        .iter()
        .any(|address| UdpSocket::bind((*address, 0)).is_ok());
    (!found.is_empty(), here)
}

/// Asks this machine's own web server for a page of the address, whatever the name resolves to.
pub fn page(curl: &Path, host: &str, port: u16, path: &str) -> io::Result<(u16, String)> {
    let outcome = run(
        Command::new(curl)
            .args([
                "--silent",
                "--insecure",
                "--noproxy",
                "*",
                "--max-time",
                "5",
            ])
            .args(["--connect-to", &format!("{host}:{port}:127.0.0.1:{port}")])
            .args(["--write-out", "\n%{http_code}"])
            .arg(format!("https://{host}:{port}{path}")),
        Duration::from_secs(8),
    )?;
    let (body, status) = outcome.text.rsplit_once('\n').unwrap_or(("", ""));
    Ok((status.trim().parse().unwrap_or(0), body.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_port_somebody_else_has_is_not_offered_as_free() {
        let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let number = held.local_addr().unwrap().port();
        assert_eq!(port(number), Port::Taken);
        drop(held);
        // A program that another test starts in this moment holds a copy of the listener until it runs.
        let started = Instant::now();
        while port(number) != Port::Free && started.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(port(number), Port::Free);
    }

    #[test]
    fn a_command_ends_in_time_and_says_what_it_said() {
        let mut echo = Command::new("/bin/sh");
        echo.args(["-c", "echo out; echo err >&2; exit 3"]);
        let done = run(&mut echo, Duration::from_secs(5)).unwrap();
        assert!(!done.ok && done.text.contains("out") && done.text.contains("err"));
        let mut slow = Command::new("/bin/sleep");
        slow.arg("30");
        let started = Instant::now();
        assert!(!run(&mut slow, Duration::from_millis(100)).unwrap().ok);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn what_a_command_left_behind_does_not_hold_the_answer_up() {
        let shell = |text: &str| {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", text]);
            command
        };
        let started = Instant::now();
        // It ends well, and something it started keeps its output open.
        let done = run(&mut shell("echo said; sleep 30 &"), Duration::from_secs(20)).unwrap();
        assert!(done.ok && done.text.contains("said"));
        assert!(started.elapsed() < Duration::from_secs(5));
        // Its time is over: what it started goes with it.
        let mark = tempfile::NamedTempFile::new().unwrap();
        let path = mark.path().display();
        let done = run(
            &mut shell(&format!("(sleep 2; echo late > {path}) & sleep 30")),
            Duration::from_millis(200),
        )
        .unwrap();
        assert!(!done.ok && done.text.contains("took too long"));
        std::thread::sleep(Duration::from_millis(2500));
        assert_eq!(fs::read(mark.path()).unwrap(), b"");
        // One that says more than is kept is still heard to its end.
        let done = run(
            &mut shell("head -c 2000000 /dev/zero | tr '\\0' x; echo end >&2"),
            Duration::from_secs(20),
        )
        .unwrap();
        assert!(done.ok && done.text.len() < 2 * SAID + 10 && done.text.ends_with("end\n"));
    }
}
