mod connect;
mod engine;
mod input;
mod spool;
mod wire;
mod worker;

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::{env, fs::File, io, net::IpAddr, process::ExitCode};
use zeroize::Zeroizing;

const SECRET: u8 = 3;
const MAX_SECRET_BYTES: usize = 2048;

struct Secret {
    _username: Zeroizing<String>,
    _password: Zeroizing<String>,
    _domain: Zeroizing<String>,
}

impl std::fmt::Display for Secret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("[redacted]")
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, formatter)
    }
}

fn decode_secret_field(raw: &RawValue, min: usize, max: usize) -> Option<Zeroizing<String>> {
    // RawValue borrows the wire bytes. Decode into one zeroized allocation without serde's string scratch buffer.
    let mut chars = raw.get().strip_prefix('"')?.strip_suffix('"')?.chars();
    let mut value = Zeroizing::new(String::with_capacity(max));
    fn hex_unit(chars: &mut std::str::Chars<'_>) -> Option<u32> {
        (0..4).try_fold(0, |unit, _| Some((unit << 4) | chars.next()?.to_digit(16)?))
    }
    while let Some(mut ch) = chars.next() {
        if ch == '\\' {
            ch = match chars.next()? {
                escaped @ ('"' | '\\' | '/') => escaped,
                'u' => {
                    let mut unit = hex_unit(&mut chars)?;
                    if (0xd800..=0xdbff).contains(&unit) {
                        if chars.next()? != '\\' || chars.next()? != 'u' {
                            return None;
                        }
                        let low = hex_unit(&mut chars)?;
                        if !(0xdc00..=0xdfff).contains(&low) {
                            return None;
                        }
                        unit = 0x10000 + ((unit - 0xd800) << 10) + (low - 0xdc00);
                    }
                    char::from_u32(unit)?
                }
                // All other JSON escapes represent control characters.
                _ => return None,
            };
        }
        if ch.is_control() || value.len() + ch.len_utf8() > max {
            return None;
        }
        value.push(ch);
    }
    (value.len() >= min).then_some(value)
}

impl Secret {
    fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_SECRET_BYTES - 5 {
            return None;
        }
        let mut rest = std::str::from_utf8(bytes)
            .ok()?
            .trim_start_matches(json_whitespace);
        rest = rest.strip_prefix('{')?;
        let mut username = None;
        let mut password = None;
        let mut domain = None;
        for index in 0..3 {
            if index > 0 {
                rest = rest.trim_start_matches(json_whitespace).strip_prefix(',')?;
            }
            let key = take_raw(&mut rest)?;
            rest = rest.trim_start_matches(json_whitespace).strip_prefix(':')?;
            let field = take_raw(&mut rest)?;
            match decode_secret_field(key, 1, 8)?.as_str() {
                "username" if username.is_none() => {
                    username = Some(decode_secret_field(field, 1, 256)?)
                }
                "password" if password.is_none() => {
                    password = Some(decode_secret_field(field, 1, 512)?)
                }
                "domain" if domain.is_none() => domain = Some(decode_secret_field(field, 0, 255)?),
                _ => return None,
            }
        }
        if rest.trim_matches(json_whitespace) != "}" {
            return None;
        }
        Some(Self {
            _username: username?,
            _password: password?,
            _domain: domain?,
        })
    }
}

fn json_whitespace(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\r')
}

fn take_raw<'a>(rest: &mut &'a str) -> Option<&'a RawValue> {
    let input = rest.trim_start_matches(json_whitespace);
    if !input.starts_with('"') {
        return None;
    }
    // The borrowed raw value skips over escapes without building a decoded string.
    let mut stream = serde_json::Deserializer::from_str(input).into_iter::<&RawValue>();
    let value = stream.next()?.ok()?;
    *rest = &input[stream.byte_offset()..];
    Some(value)
}

#[allow(dead_code)] // Active is reserved for C39.
#[derive(Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum WorkerState {
    Idle,
    AuthRequired,
    Authenticating,
    Active,
    Disconnected,
}

#[allow(dead_code)] // Keep the shared vocabulary, including supervisor-only outcomes.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum ErrorCode {
    BadFrame,
    BadControl,
    NotImplemented,
    AddressRequired,
    ConnectFailed,
    ConnectTimeout,
    ProtocolRejected,
    CertificateMismatch,
    AuthFailed,
    AuthRequired,
    AccountRestricted,
    AccountLocked,
    AccountDisabled,
    PasswordExpired,
    SessionLimit,
    DisconnectedByServer,
    Cancelled,
    NotAuthenticating,
    NotReady,
    NotModified,
}

impl From<connect::Failure> for ErrorCode {
    fn from(failure: connect::Failure) -> Self {
        match failure {
            connect::Failure::AddressRequired => Self::AddressRequired,
            connect::Failure::ConnectFailed => Self::ConnectFailed,
            connect::Failure::ConnectTimeout => Self::ConnectTimeout,
            connect::Failure::ProtocolRejected => Self::ProtocolRejected,
            connect::Failure::CertificateMismatch => Self::CertificateMismatch,
        }
    }
}

// Some fields are only validated by deserialization until the RDP session reads them.
#[allow(dead_code)]
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Status {},
    Connect {
        host: String,
        port: u16,
        #[serde(rename = "certificateSha256")]
        certificate_sha256: String,
    },
    Disconnect {},
    ReleaseHeld {
        controller: Option<Controller>,
    },
    InputPointer {
        controller: Option<Controller>,
        desktop_size: Option<[u32; 2]>,
        action: PointerAction,
        x: u32,
        y: u32,
        #[serde(default)]
        button: Option<Button>,
        #[serde(default)]
        delta: Option<i32>,
    },
    InputKey {
        controller: Option<Controller>,
        action: KeyAction,
        key: String,
        modifiers: Vec<Modifier>,
    },
    InputText {
        controller: Option<Controller>,
        text: String,
    },
    SetController {
        owner: Owner,
        epoch: u64,
    },
    Resize {
        width: u32,
        height: u32,
    },
    Capture {
        format: CaptureFormat,
        revision: Option<u64>,
        since_revision: Option<u64>,
        #[serde(default)]
        damage_only: bool,
        /// Only this part of the desktop, in desktop pixels.
        #[serde(default)]
        region: Option<Region>,
        /// The picture is reduced so that its longest side is at most this many pixels (a preview).
        #[serde(default)]
        max_edge: Option<u16>,
        /// The picture is enlarged this many times, pixel for pixel (a closer look at a small region).
        #[serde(default)]
        zoom: Option<u8>,
    },
    /// Answers when the desktop has changed since a revision and has come to rest, or when the time given for either is over.
    /// Everything else goes on meanwhile.
    Settle {
        since_revision: Option<u64>,
        /// How long a first change is waited for.
        change_ms: u64,
        /// How long nothing may have changed for the desktop to be at rest.
        quiet_ms: u64,
        /// How long is waited altogether.
        max_ms: u64,
    },
}

/// The longest a settle may be asked to wait.
const MAX_SETTLE_MS: u64 = 10_000;

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Region {
    x: u16,
    y: u16,
    width: u16,
    height: u16,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Owner {
    Ai,
    Human,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Controller {
    owner: Owner,
    epoch: u64,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum PointerAction {
    Move,
    Wheel,
    Down,
    Up,
    Click,
    DoubleClick,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Button {
    Left,
    Right,
    Middle,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum KeyAction {
    Press,
    Down,
    Up,
}

// Declared in the order of their names so that a strictly ascending list is also sorted and unique.
#[derive(Deserialize, PartialEq, PartialOrd)]
enum Modifier {
    Alt,
    Control,
    Meta,
    Shift,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum CaptureFormat {
    /// The pixels as they are: evidence.
    Png,
    /// A picture to look at while working, as a JPEG or a PNG, whichever is smaller.
    Working,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Reply {
    Status {
        state: WorkerState,
    },
    Error {
        code: ErrorCode,
    },
    InputResult {
        code: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<&'static str>,
        /// How many characters of a text are on the desktop when the rest was not sent.
        #[serde(skip_serializing_if = "Option::is_none")]
        typed: Option<usize>,
    },
}

fn valid_host(host: &str) -> bool {
    host.len() <= 253
        && (host.parse::<IpAddr>().is_ok()
            || host.split('.').all(|label| {
                let label = label.as_bytes();
                (1..=63).contains(&label.len())
                    && label[0].is_ascii_alphanumeric()
                    && label[label.len() - 1].is_ascii_alphanumeric()
                    && label
                        .iter()
                        .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
            }))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Mirrors the Node wire codec: the worker must refuse what the supervisor would never send.
/// The most a region may be enlarged.
const MAX_ZOOM: u8 = 4;

fn valid_input(command: &Command) -> bool {
    match command {
        Command::ReleaseHeld { controller } => controller.is_some_and(|c| c.owner == Owner::Ai),
        Command::InputPointer {
            action,
            x,
            y,
            button,
            delta,
            ..
        } => {
            *x <= 8191
                && *y <= 8191
                && match action {
                    PointerAction::Move => button.is_none() && delta.is_none(),
                    PointerAction::Wheel => {
                        button.is_none()
                            && delta.is_some_and(|d| (-256..=255).contains(&d) && d != 0)
                    }
                    _ => button.is_some() && delta.is_none(),
                }
        }
        Command::InputKey { key, modifiers, .. } => {
            input::scancode(key).is_some() && modifiers.windows(2).all(|pair| pair[0] < pair[1])
        }
        Command::InputText { text, .. } => {
            let count = text.chars().count();
            (1..=512).contains(&count) && !text.chars().any(char::is_control)
        }
        Command::Resize { width, height } => {
            (640..=3840).contains(width) && width % 2 == 0 && (480..=2160).contains(height)
        }
        Command::Capture {
            revision,
            since_revision,
            damage_only,
            region,
            max_edge,
            zoom,
            ..
        } => {
            revision.is_none_or(|id| (1..=1 << 53).contains(&id))
                && since_revision.is_none_or(|id| id <= 1 << 53)
                && (revision.is_none() || since_revision.is_none())
                // A region is the crop; the damage is another crop, and a picture is made smaller or larger, not both.
                && (region.is_none() || !*damage_only)
                && region.is_none_or(|region| region.width > 0 && region.height > 0)
                && max_edge.is_none_or(|edge| (64..=3840).contains(&edge))
                && zoom.is_none_or(|times| (2..=MAX_ZOOM).contains(&times))
                && (max_edge.is_none() || zoom.is_none())
        }
        Command::Settle {
            since_revision,
            change_ms,
            quiet_ms,
            max_ms,
        } => {
            since_revision.is_none_or(|id| id <= 1 << 53)
                && change_ms <= max_ms
                && quiet_ms <= max_ms
                && *max_ms <= MAX_SETTLE_MS
        }
        _ => false,
    }
}

fn bound_worker(socket: &std::path::Path) -> io::Result<()> {
    let expected = socket
        .parent()
        .and_then(std::path::Path::file_name)
        .and_then(std::ffi::OsStr::to_str)
        .and_then(|name| name.strip_prefix("r-"))
        .and_then(|name| name.split('-').next())
        .and_then(|pid| pid.parse::<libc::pid_t>().ok())
        .filter(|pid| *pid > 0)
        .ok_or(io::ErrorKind::InvalidInput)?;
    // The directory carries the launcher's PID so reparenting before prctl fails closed too.
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::getppid() } != expected {
        return Err(io::ErrorKind::NotConnected.into());
    }
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    limit.rlim_max = limit.rlim_max.min(64);
    limit.rlim_cur = limit.rlim_cur.min(limit.rlim_max);
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// The hardened worker is non-dumpable. Measure its own descriptors without
// granting Core access to the descriptor table or any descriptor names.
fn capacity_sample() -> Option<[u8; 32]> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let fields: Vec<_> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    let number = |i: usize| fields.get(i)?.parse::<u64>().ok();
    let ticks = number(11)?.checked_add(number(12)?)?;
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let rss = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))?
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?
        .checked_mul(1024)?;
    let fds = std::fs::read_dir("/proc/self/fd")
        .ok()?
        .count()
        .checked_sub(1)? as u64;
    let bytes = engine::ACTIVE_BYTES.load(std::sync::atomic::Ordering::Relaxed);
    let mut sample = [0u8; 32];
    for (slot, n) in sample.chunks_exact_mut(8).zip([ticks, rss, fds, bytes]) {
        slot.copy_from_slice(&n.to_be_bytes());
    }
    Some(sample)
}

/// `--certificate ADDRESS PORT`: prints, as one line of JSON, the certificate the desktop there shows, for the administrator
/// who registers it. No session, no credential and no file is involved.
fn show_certificate(mut args: impl Iterator<Item = std::ffi::OsString>) -> io::Result<()> {
    let mut text = || args.next().and_then(|arg| arg.into_string().ok());
    let (address, port, rest) = (text(), text(), text());
    let (Some(address), Some(port), None) =
        (address, port.and_then(|p| p.parse::<u16>().ok()), rest)
    else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let step = std::time::Duration::from_secs(5);
    let answer = match runtime.block_on(connect::show_certificate(&address, port, step)) {
        Ok(shown) => serde_json::json!({"status": "OK", "sha256": shown.sha256,
            "subject": shown.subject, "not_after_ms": shown.not_after_ms}),
        Err(why) => serde_json::json!({"status": why.code()}),
    };
    println!("{answer}");
    Ok(())
}

fn run() -> io::Result<()> {
    let mut args = env::args_os().skip(1);
    let socket_path = args
        .next()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    if socket_path == "--certificate" {
        return show_certificate(args);
    }

    if args.next().is_some() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    bound_worker(std::path::Path::new(&socket_path))?;
    // The supervisor provisions this directory beside the private socket.
    let directory = std::path::Path::new(&socket_path)
        .parent()
        .ok_or(io::ErrorKind::InvalidInput)?
        .join("frames");

    // Hash the running executable inode even if its installation path was replaced.
    let mut executable = File::open("/proc/self/exe")?;
    let mut digest = Sha256::new();
    io::copy(&mut executable, &mut digest)?;
    drop(executable);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let root = directory
            .parent()
            .ok_or(io::ErrorKind::InvalidInput)?
            .to_owned();
        if root.join("measure").is_file() {
            tokio::spawn(async move {
                let tmp = root.join("traffic.tmp");
                loop {
                    let Some(sample) = capacity_sample() else {
                        break;
                    };
                    if std::fs::write(&tmp, sample)
                        .and_then(|_| std::fs::rename(&tmp, root.join("traffic.bytes")))
                        .is_err()
                    {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
            });
        }
        worker::serve(
            tokio::net::UnixStream::connect(socket_path).await?,
            format!("{:x}", digest.finalize()),
            engine::IronRdp,
            directory,
        )
        .await
    })
}

fn harden() -> io::Result<()> {
    // Both calls affect only this process. Fail closed before opening the control socket.
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0
        || unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn initialize_process() -> io::Result<()> {
    std::panic::set_hook(Box::new(|_| eprintln!("WORKER_PANIC")));
    harden()
}

fn main() -> ExitCode {
    if initialize_process().and_then(|()| run()).is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    pub(crate) const CONTROL: u8 = 1;
    // The blanket implementation is unambiguous only while the type has no formatter.
    macro_rules! assert_no_formatter {
        ($type:ty, $formatter:path) => {{
            trait Probe<T> {
                fn probe() {}
            }
            impl<T> Probe<()> for T {}
            impl<T: $formatter> Probe<u8> for T {}
            let _ = <$type as Probe<_>>::probe;
        }};
    }
    pub(crate) use assert_no_formatter;

    #[test]
    fn the_worker_has_no_logging_subscriber_and_aborts_on_release_panic() {
        let sources = [
            include_str!("main.rs")
                .split("#[cfg(test)]")
                .next()
                .unwrap(),
            include_str!("engine.rs")
                .split("#[cfg(test)]")
                .next()
                .unwrap(),
            include_str!("worker.rs")
                .split("#[cfg(test)]")
                .next()
                .unwrap(),
            include_str!("wire.rs")
                .split("#[cfg(test)]")
                .next()
                .unwrap(),
            include_str!("spool.rs")
                .split("#[cfg(test)]")
                .next()
                .unwrap(),
            include_str!("connect.rs")
                .split("#[cfg(test)]")
                .next()
                .unwrap(),
        ];
        let sink_names = [
            "tracing_subscriber",
            "set_global_default",
            "set_default(",
            "set_logger",
            "set_boxed_logger",
            "env_logger",
            "LogTracer",
        ];
        for source in sources {
            for sink in sink_names {
                assert!(!source.contains(sink));
            }
        }
        assert!(sources[0].contains("initialize_process().and_then(|()| run())"));
        assert!(include_str!("../Cargo.toml").contains("[profile.release]\npanic = \"abort\""));
    }

    #[test]
    #[ignore = "subprocess witness for startup hardening and the panic hook"]
    fn startup_probe() {
        initialize_process().unwrap();
        let mut limit = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 0);
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut limit) }, 0);
        assert_eq!((limit.rlim_cur, limit.rlim_max), (0, 0));
        println!("HARDENED");
        panic!("private-test-panic-marker");
    }

    #[test]
    fn startup_hardens_before_io_and_the_panic_hook_discards_the_payload() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "tests::startup_probe",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert!(!output.status.success());
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.lines().any(|line| line == "HARDENED"));
        assert!(!stdout.contains("private-test-panic-marker"));
        assert_eq!(output.stderr, b"WORKER_PANIC\n");
    }

    fn test_secret(username: &str, password: &str, domain: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "username": username, "password": password, "domain": domain,
        }))
        .unwrap()
    }

    #[test]
    fn secret_username_byte_bounds() {
        for (name, valid) in [
            ("".into(), false),
            ("x".into(), true),
            ("é".repeat(128), true),
            ("é".repeat(129), false),
        ] {
            assert_eq!(Secret::parse(&test_secret(&name, "p", "")).is_some(), valid);
        }
    }

    #[test]
    fn secret_password_byte_bounds() {
        for (password, valid) in [
            ("".into(), false),
            ("x".into(), true),
            ("é".repeat(256), true),
            ("é".repeat(257), false),
        ] {
            assert_eq!(
                Secret::parse(&test_secret("u", &password, "")).is_some(),
                valid
            );
        }
    }

    #[test]
    fn secret_domain_byte_bounds() {
        assert!(Secret::parse(&test_secret("u", "p", "")).is_some());
        assert!(Secret::parse(&test_secret("u", "p", &"x".repeat(255))).is_some());
        assert!(Secret::parse(&test_secret("u", "p", &"é".repeat(128))).is_none());
    }

    #[test]
    fn secret_total_frame_byte_bound() {
        let mut payload = test_secret("u", "p", "");
        payload.resize(MAX_SECRET_BYTES - 5, b' ');
        assert!(Secret::parse(&payload).is_some());
        payload.push(b' ');
        assert!(Secret::parse(&payload).is_none());
    }

    #[test]
    fn secret_rejects_every_control_character_in_every_field() {
        for ch in (0..=0x9f)
            .filter_map(char::from_u32)
            .filter(|ch| ch.is_control())
        {
            let value = ch.to_string();
            for payload in [
                test_secret(&value, "p", ""),
                test_secret("u", &value, ""),
                test_secret("u", "p", &value),
            ] {
                assert!(
                    Secret::parse(&payload).is_none(),
                    "accepted U+{:04X}",
                    u32::from(ch)
                );
            }
        }
    }

    #[test]
    fn secret_shape_escapes_and_redaction() {
        for malformed in [
            &br#"["u","p",""]"#[..],
            br#"{"username":"u","password":"p"}"#,
            br#"{"username":"u","password":"p","domain":"","extra":""}"#,
            br#"{"username":"u","username":"v","password":"p","domain":""}"#,
            br#"{"username":"u","password":1,"domain":""}"#,
            br#"{"username":"\ud800","password":"p","domain":""}"#,
            b"{\"username\":\"\xff\",\"password\":\"p\",\"domain\":\"\"}",
        ] {
            assert!(Secret::parse(malformed).is_none());
        }
        let secret =
            Secret::parse(br#"{"domain":"","password":"a\\\/\"","usernam\u0065":"\ud83d\ude00"}"#)
                .unwrap();
        assert_eq!(secret._username.as_str(), "😀");
        assert_eq!(secret._password.as_str(), "a\\/\"");
        assert_eq!(format!("{secret:?} {secret}"), "[redacted] [redacted]");
    }

    #[test]
    fn reply_vocabulary_matches_node() {
        use ErrorCode::*;
        use WorkerState::*;
        let vocabulary: serde_json::Value =
            serde_json::from_str(include_str!("../../rdp_reply_vocabulary.json")).unwrap();
        let states = [
            Idle,
            WorkerState::AuthRequired,
            Authenticating,
            Active,
            Disconnected,
        ];
        let errors = [
            BadFrame,
            BadControl,
            NotImplemented,
            AddressRequired,
            ConnectFailed,
            ConnectTimeout,
            ProtocolRejected,
            CertificateMismatch,
            AuthFailed,
            ErrorCode::AuthRequired,
            AccountRestricted,
            AccountLocked,
            AccountDisabled,
            PasswordExpired,
            SessionLimit,
            DisconnectedByServer,
            Cancelled,
            NotAuthenticating,
            NotReady,
            NotModified,
        ];
        assert_eq!(serde_json::to_value(states).unwrap(), vocabulary["states"]);
        assert_eq!(
            serde_json::to_value(errors).unwrap(),
            vocabulary["errorCodes"]
        );
    }

    #[test]
    fn secret_is_only_accepted_once_after_auth_required() {
        use crate::worker::tests::{Client, reply as receive, send};
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async { tokio::time::timeout(std::time::Duration::from_secs(3), async {
        for scenario in [
            "idle",
            "connect-failed",
            "disconnect",
            "malformed",
            "oversized",
            "second",
        ] {
            let (client, worker) = tokio::io::duplex(4096);
            let mut client = Client::new(client);
            let (reader, writer) = tokio::io::split(worker);
            let task = tokio::spawn(worker::serve_halves(reader, writer, "a".repeat(64),
                worker::tests::FakeEngine { verify_failure: scenario == "connect-failed", ..Default::default() }, client.worker_spool()));
            client.hello().await;
            if scenario != "idle" {
                let connect = serde_json::json!({"type": "connect", "host": "rdp.example.test",
                    "port": 3389, "certificateSha256": "a".repeat(64)});
                send(&mut client, CONTROL, &serde_json::to_vec(&connect).unwrap()).await;
                let reply = receive(&mut client).await;
                if scenario == "connect-failed" {
                    assert_eq!(reply["code"], "CONNECT_FAILED");
                } else {
                    assert_eq!(reply["state"], "auth_required");
                }
            }
            if scenario == "disconnect" {
                send(&mut client, CONTROL, br#"{"type":"disconnect"}"#).await;
                assert_eq!(receive(&mut client).await["state"], "disconnected");
            }
            let valid = test_secret("u", "p", "");
            if scenario == "second" {
                send(&mut client, SECRET, &valid).await;
                assert_eq!(receive(&mut client).await["state"], "authenticating");
                // A second secret is refused while authentication is in flight.
                send(&mut client, SECRET, &valid).await;
            } else {
                let payload = match scenario {
                    "malformed" => b"{}".to_vec(),
                    "oversized" => vec![b' '; MAX_SECRET_BYTES - 4],
                    _ => valid,
                };
                send(&mut client, SECRET, &payload).await;
            }
            assert_eq!(receive(&mut client).await["code"], "BAD_FRAME", "{scenario}");
            if scenario == "oversized" { client.fatal_secret().await; } else { client.end().await; }
            task.await.unwrap().unwrap();
        }
        }).await.unwrap() });
    }

    fn accepted(json: &str) -> bool {
        serde_json::from_str::<Command>(json).is_ok_and(|command| valid_input(&command))
    }

    #[test]
    fn pointer_matches_the_wire_codec() {
        assert!(accepted(
            r#"{"type":"input_pointer","action":"move","x":0,"y":8191}"#
        ));
        assert!(!accepted(
            r#"{"type":"input_pointer","action":"move","x":0,"y":8192}"#
        ));
        assert!(!accepted(
            r#"{"type":"input_pointer","action":"move","x":1,"y":1,"button":"left"}"#
        ));
        assert!(accepted(
            r#"{"type":"input_pointer","action":"click","x":1,"y":1,"button":"left"}"#
        ));
        assert!(!accepted(
            r#"{"type":"input_pointer","action":"click","x":1,"y":1}"#
        ));
        assert!(accepted(
            r#"{"type":"input_pointer","action":"wheel","x":1,"y":1,"delta":-256}"#
        ));
        assert!(!accepted(
            r#"{"type":"input_pointer","action":"wheel","x":1,"y":1,"delta":0}"#
        ));
        assert!(!accepted(
            r#"{"type":"input_pointer","action":"wheel","x":1,"y":1,"delta":256}"#
        ));
        assert!(!accepted(
            r#"{"type":"input_pointer","action":"drag","x":1,"y":1}"#
        ));
        assert!(!accepted(
            r#"{"type":"input_pointer","action":"move","x":-1,"y":1}"#
        ));
        assert!(
            serde_json::from_str::<Command>(
                r#"{"type":"input_pointer","action":"move","x":1,"y":1,"extra":1}"#
            )
            .is_err()
        );
    }

    /// The closed key vocabulary is the contract file every layer reads (Core, this worker, the Node module, the viewer).
    #[test]
    fn the_key_vocabulary_is_the_one_in_the_contract_file() {
        let contract: serde_json::Value = serde_json::from_str(include_str!(
            "../../../reach-core/contract/desktop_keys.json"
        ))
        .unwrap();
        let names = |field: &str| -> Vec<String> {
            contract[field]
                .as_array()
                .unwrap()
                .iter()
                .map(|name| name.as_str().unwrap().to_owned())
                .collect()
        };
        let key = |name: &str| {
            serde_json::json!({"type": "input_key", "action": "press", "key": name, "modifiers": []})
                .to_string()
        };
        let (allowed, refused) = (names("accepted"), names("refused"));
        assert!(allowed.len() > 60 && !refused.is_empty());
        for name in &allowed {
            assert!(accepted(&key(name)), "{name}");
        }
        for name in &refused {
            assert!(!accepted(&key(name)), "{name:?}");
        }
    }

    #[test]
    fn key_and_modifiers_match_the_wire_codec() {
        assert!(accepted(
            r#"{"type":"input_key","action":"press","key":"KeyQ","modifiers":["Alt","Shift"]}"#
        ));
        assert!(accepted(
            r#"{"type":"input_key","action":"down","key":"F12","modifiers":[]}"#
        ));
        assert!(!accepted(
            r#"{"type":"input_key","action":"down","key":"F13","modifiers":[]}"#
        ));
        assert!(!accepted(
            r#"{"type":"input_key","action":"down","key":"F01","modifiers":[]}"#
        ));
        assert!(!accepted(
            r#"{"type":"input_key","action":"down","key":"Keya","modifiers":[]}"#
        ));
        assert!(!accepted(
            r#"{"type":"input_key","action":"down","key":"Digit10","modifiers":[]}"#
        ));
        for key in ["Space", "Home", "End", "PageUp", "PageDown", "Insert"] {
            assert!(
                accepted(&format!(
                    r#"{{"type":"input_key","action":"down","key":"{key}","modifiers":[]}}"#
                )),
                "{key}"
            );
        }
        for key in [
            "CapsLock",
            "NumLock",
            "PrintScreen",
            "Numpad1",
            "space",
            "PageUP",
        ] {
            assert!(
                !accepted(&format!(
                    r#"{{"type":"input_key","action":"down","key":"{key}","modifiers":[]}}"#
                )),
                "{key}"
            );
        }
        assert!(!accepted(
            r#"{"type":"input_key","action":"press","key":"KeyQ","modifiers":["Shift","Alt"]}"#
        ));
        assert!(!accepted(
            r#"{"type":"input_key","action":"press","key":"KeyQ","modifiers":["Alt","Alt"]}"#
        ));
        assert!(!accepted(
            r#"{"type":"input_key","action":"press","key":"KeyQ","modifiers":["Super"]}"#
        ));
    }

    #[test]
    fn text_resize_and_capture_match_the_wire_codec() {
        assert!(accepted(r#"{"type":"input_text","text":"안녕 x"}"#));
        assert!(!accepted(r#"{"type":"input_text","text":""}"#));
        assert!(!accepted(r#"{"type":"input_text","text":"a\nb"}"#));
        assert!(accepted(&format!(
            r#"{{"type":"input_text","text":"{}"}}"#,
            "a".repeat(512)
        )));
        assert!(!accepted(&format!(
            r#"{{"type":"input_text","text":"{}"}}"#,
            "a".repeat(513)
        )));
        assert!(accepted(r#"{"type":"resize","width":640,"height":480}"#));
        assert!(!accepted(r#"{"type":"resize","width":641,"height":480}"#));
        assert!(!accepted(r#"{"type":"resize","width":640,"height":479}"#));
        assert!(!accepted(r#"{"type":"resize","width":3842,"height":480}"#));
        assert!(accepted(r#"{"type":"capture","format":"png"}"#));
        assert!(serde_json::from_str::<Command>(r#"{"type":"capture","format":"jpeg"}"#).is_err());
    }
}
