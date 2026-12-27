//! What this service asks of the machine: the commands it runs and what listens on a port.
use std::{
    collections::HashSet,
    fs, io,
    io::Read,
    net::{Ipv4Addr, SocketAddrV4, TcpListener},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub struct Outcome {
    pub ok: bool,
    /// What the command said, for the operator. Bounded.
    pub text: String,
}

/// Runs a command to its end or for `limit`, whichever comes first.
pub fn run(command: &mut Command, limit: Duration) -> io::Result<Outcome> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // Read beside it, so that a command that says much does not wait for somebody to listen.
    let gather = |stream: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut text = Vec::new();
            if let Some(stream) = stream {
                let mut stream = stream.take(256 * 1024);
                let _ = stream.read_to_end(&mut text);
            }
            text
        })
    };
    let out = gather(child.stdout.take().map(|s| Box::new(s) as Box<_>));
    let err = gather(child.stderr.take().map(|s| Box::new(s) as Box<_>));
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if started.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut text = out.join().unwrap_or_default();
    text.extend(err.join().unwrap_or_default());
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
}
