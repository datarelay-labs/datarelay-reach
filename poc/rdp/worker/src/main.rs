mod connect;

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::File,
    io::{self, Read, Write},
    net::IpAddr,
    os::unix::net::UnixStream,
    process::ExitCode,
};
use zeroize::Zeroizing;

const VERSION: u8 = 1;
const CONTROL: u8 = 1;
const MAX_CONTROL_BYTES: usize = 4096;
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

#[allow(dead_code)] // C39 will produce the remaining authentication outcomes.
#[derive(Serialize)]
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
    SessionLimit,
    DisconnectedByServer,
    Cancelled,
    NotAuthenticating,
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
    Shutdown {},
    InputPointer {
        action: PointerAction,
        x: u32,
        y: u32,
        #[serde(default)]
        button: Option<Button>,
        #[serde(default)]
        delta: Option<i32>,
    },
    InputKey {
        action: KeyAction,
        key: String,
        modifiers: Vec<Modifier>,
    },
    InputText {
        text: String,
    },
    Resize {
        width: u32,
        height: u32,
    },
    Capture {
        format: CaptureFormat,
    },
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
    Png,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Reply {
    Hello {
        version: u8,
        #[serde(rename = "buildSha256")]
        build_sha256: String,
    },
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
    },
}

fn write_reply(stream: &mut UnixStream, reply: Reply) -> io::Result<()> {
    let bytes = serde_json::to_vec(&reply)?;
    stream.write_all(&((bytes.len() + 1) as u32).to_be_bytes())?;
    stream.write_all(&[CONTROL])?;
    stream.write_all(&bytes)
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

fn valid_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    let letter = |prefix: &str, low: u8, high: u8| {
        key.strip_prefix(prefix)
            .is_some_and(|rest| rest.len() == 1 && (low..=high).contains(&rest.as_bytes()[0]))
    };
    let function = key
        .strip_prefix('F')
        .and_then(|rest| rest.parse::<u8>().ok())
        .is_some_and(|number| (1..=12).contains(&number) && !key[1..].starts_with('0') && bytes.len() <= 3);
    letter("Key", b'A', b'Z')
        || letter("Digit", b'0', b'9')
        || function
        || matches!(
            key,
            "Enter" | "Tab" | "Escape" | "Backspace" | "Delete" | "ArrowUp" | "ArrowDown" | "ArrowLeft" | "ArrowRight"
                | "AltLeft" | "AltRight" | "ControlLeft" | "ControlRight" | "MetaLeft" | "MetaRight" | "ShiftLeft" | "ShiftRight"
        )
}

/// Mirrors the Node wire codec: the worker must refuse what the supervisor would never send.
fn valid_input(command: &Command) -> bool {
    match command {
        Command::InputPointer { action, x, y, button, delta } => {
            *x <= 8191
                && *y <= 8191
                && match action {
                    PointerAction::Move => button.is_none() && delta.is_none(),
                    PointerAction::Wheel => {
                        button.is_none() && delta.is_some_and(|d| (-256..=255).contains(&d) && d != 0)
                    }
                    _ => button.is_some() && delta.is_none(),
                }
        }
        Command::InputKey { key, modifiers, .. } => {
            valid_key(key) && modifiers.windows(2).all(|pair| pair[0] < pair[1])
        }
        Command::InputText { text } => {
            let count = text.chars().count();
            (1..=512).contains(&count) && !text.chars().any(char::is_control)
        }
        Command::Resize { width, height } => {
            (640..=3840).contains(width) && width % 2 == 0 && (480..=2160).contains(height)
        }
        Command::Capture { .. } => true,
        _ => false,
    }
}

fn serve(
    mut stream: UnixStream,
    build_sha256: String,
    verify: impl Fn(&str, u16, &str) -> Result<(), connect::Failure>,
) -> io::Result<()> {
    write_reply(
        &mut stream,
        Reply::Hello {
            version: VERSION,
            build_sha256,
        },
    )?;
    let mut body = Zeroizing::new([0; MAX_CONTROL_BYTES]);
    let mut state = WorkerState::Idle;
    let mut secret_received = false;
    loop {
        let mut length = [0; 4];
        if stream.read(&mut length[..1])? == 0 {
            return Ok(());
        }
        stream.read_exact(&mut length[1..])?;
        let size = u32::from_be_bytes(length) as usize;
        let bad_frame = Reply::Error {
            code: ErrorCode::BadFrame,
        };
        if !(2..=1 + MAX_CONTROL_BYTES).contains(&size) {
            return write_reply(&mut stream, bad_frame);
        }
        let mut kind = [0];
        stream.read_exact(&mut kind)?;
        if kind[0] == SECRET {
            if state != WorkerState::AuthRequired || secret_received || size + 4 > MAX_SECRET_BYTES
            {
                return write_reply(&mut stream, bad_frame);
            }
            let mut payload = Zeroizing::new([0; MAX_SECRET_BYTES - 5]);
            let payload = &mut payload[..size - 1];
            if stream.read_exact(payload).is_err() {
                return write_reply(&mut stream, bad_frame);
            }
            let Some(secret) = Secret::parse(payload) else {
                return write_reply(&mut stream, bad_frame);
            };
            secret_received = true;
            state = WorkerState::Disconnected;
            write_reply(
                &mut stream,
                Reply::Status {
                    state: WorkerState::Authenticating,
                },
            )?;
            drop(secret);
            write_reply(
                &mut stream,
                Reply::Error {
                    code: ErrorCode::NotImplemented,
                },
            )?;
            continue;
        }
        if kind[0] != CONTROL {
            return write_reply(&mut stream, bad_frame);
        }
        let payload = &mut body[..size - 1];
        stream.read_exact(payload)?;
        let command = serde_json::from_slice(payload);
        let reply = match command {
            Ok(Command::Shutdown {}) => return Ok(()),
            Ok(Command::Status {}) => Reply::Status { state },
            // The endpoint and its pinned certificate are verified before anything secret exists; the session
            // then waits for a one-time secret on the private worker channel.
            Ok(Command::Connect {
                host,
                port,
                certificate_sha256,
            }) if valid_host(&host) && port != 0 && valid_digest(&certificate_sha256) => {
                match verify(&host, port, &certificate_sha256) {
                    Ok(()) => {
                        state = WorkerState::AuthRequired;
                        Reply::Status { state }
                    }
                    Err(failure) => {
                        state = WorkerState::Disconnected;
                        Reply::Error {
                            code: failure.into(),
                        }
                    }
                }
            }
            Ok(Command::Disconnect {}) => {
                state = WorkerState::Disconnected;
                Reply::Error {
                    code: ErrorCode::NotImplemented,
                }
            }
            // No RDP session exists yet, so valid input is refused before it can reach any target.
            Ok(
                command @ (Command::InputPointer { .. }
                | Command::InputKey { .. }
                | Command::InputText { .. }),
            ) if valid_input(&command) => Reply::InputResult {
                code: "REJECTED",
                reason: Some("NOT_READY"),
            },
            Ok(command @ (Command::Resize { .. } | Command::Capture { .. }))
                if valid_input(&command) =>
            {
                Reply::Error {
                    code: ErrorCode::NotImplemented,
                }
            }
            _ => {
                return write_reply(
                    &mut stream,
                    Reply::Error {
                        code: ErrorCode::BadControl,
                    },
                );
            }
        };
        write_reply(&mut stream, reply)?;
    }
}

fn run() -> io::Result<()> {
    let mut args = env::args_os().skip(1);
    let socket_path = args
        .next()
        .filter(|_| args.next().is_none())
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;

    // Hash the running executable inode even if its installation path was replaced.
    let mut executable = File::open("/proc/self/exe")?;
    let mut digest = Sha256::new();
    io::copy(&mut executable, &mut digest)?;
    serve(
        UnixStream::connect(socket_path)?,
        format!("{:x}", digest.finalize()),
        connect::verify_endpoint_blocking,
    )
}

fn main() -> ExitCode {
    if run().is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            SessionLimit,
            DisconnectedByServer,
            Cancelled,
            NotAuthenticating,
        ];
        assert_eq!(serde_json::to_value(states).unwrap(), vocabulary["states"]);
        assert_eq!(
            serde_json::to_value(errors).unwrap(),
            vocabulary["errorCodes"]
        );
    }

    #[test]
    fn secret_is_only_accepted_once_after_auth_required() {
        fn send(stream: &mut UnixStream, kind: u8, body: &[u8]) {
            let mut frame = ((body.len() + 1) as u32).to_be_bytes().to_vec();
            frame.push(kind);
            frame.extend_from_slice(body);
            stream.write_all(&frame).unwrap();
        }

        fn receive(stream: &mut UnixStream) -> serde_json::Value {
            let mut length = [0; 4];
            stream.read_exact(&mut length).unwrap();
            let mut frame = vec![0; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut frame).unwrap();
            assert_eq!(frame[0], CONTROL);
            serde_json::from_slice(&frame[1..]).unwrap()
        }

        for scenario in [
            "idle",
            "connect-failed",
            "disconnect",
            "malformed",
            "oversized",
            "second",
        ] {
            let (mut client, worker) = UnixStream::pair().unwrap();
            client
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            let thread = std::thread::spawn(move || {
                serve(worker, "a".repeat(64), |_, _, _| {
                    if scenario == "connect-failed" {
                        Err(connect::Failure::ConnectFailed)
                    } else {
                        Ok(())
                    }
                })
                .unwrap();
            });
            assert_eq!(receive(&mut client)["type"], "hello");
            if scenario != "idle" {
                let connect = serde_json::json!({"type": "connect", "host": "rdp.example.test",
                    "port": 3389, "certificateSha256": "a".repeat(64)});
                send(&mut client, CONTROL, &serde_json::to_vec(&connect).unwrap());
                let reply = receive(&mut client);
                if scenario == "connect-failed" {
                    assert_eq!(reply["code"], "CONNECT_FAILED");
                } else {
                    assert_eq!(reply["state"], "auth_required");
                }
            }
            if scenario == "disconnect" {
                send(&mut client, CONTROL, br#"{"type":"disconnect"}"#);
                assert_eq!(receive(&mut client)["code"], "NOT_IMPLEMENTED");
            }
            let valid = test_secret("u", "p", "");
            if scenario == "second" {
                send(&mut client, SECRET, &valid);
                assert_eq!(receive(&mut client)["state"], "authenticating");
                assert_eq!(receive(&mut client)["code"], "NOT_IMPLEMENTED");
                // A new connect on the same worker cannot replenish the one-use allowance.
                let connect = serde_json::json!({"type": "connect", "host": "rdp.example.test",
                    "port": 3389, "certificateSha256": "a".repeat(64)});
                send(&mut client, CONTROL, &serde_json::to_vec(&connect).unwrap());
                assert_eq!(receive(&mut client)["state"], "auth_required");
            }
            let payload = match scenario {
                "malformed" => b"{}".to_vec(),
                "oversized" => vec![b' '; MAX_SECRET_BYTES - 4],
                _ => valid,
            };
            send(&mut client, SECRET, &payload);
            assert_eq!(receive(&mut client)["code"], "BAD_FRAME", "{scenario}");
            let mut tail = [0];
            // Closing with an unread body can also produce a reset.
            match client.read(&mut tail) {
                Ok(0) => {}
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
                other => panic!("worker remained open: {other:?}"),
            }
            thread.join().unwrap();
        }
    }

    fn accepted(json: &str) -> bool {
        serde_json::from_str::<Command>(json).is_ok_and(|command| valid_input(&command))
    }

    #[test]
    fn pointer_matches_the_wire_codec() {
        assert!(accepted(r#"{"type":"input_pointer","action":"move","x":0,"y":8191}"#));
        assert!(!accepted(r#"{"type":"input_pointer","action":"move","x":0,"y":8192}"#));
        assert!(!accepted(r#"{"type":"input_pointer","action":"move","x":1,"y":1,"button":"left"}"#));
        assert!(accepted(r#"{"type":"input_pointer","action":"click","x":1,"y":1,"button":"left"}"#));
        assert!(!accepted(r#"{"type":"input_pointer","action":"click","x":1,"y":1}"#));
        assert!(accepted(r#"{"type":"input_pointer","action":"wheel","x":1,"y":1,"delta":-256}"#));
        assert!(!accepted(r#"{"type":"input_pointer","action":"wheel","x":1,"y":1,"delta":0}"#));
        assert!(!accepted(r#"{"type":"input_pointer","action":"wheel","x":1,"y":1,"delta":256}"#));
        assert!(!accepted(r#"{"type":"input_pointer","action":"drag","x":1,"y":1}"#));
        assert!(!accepted(r#"{"type":"input_pointer","action":"move","x":-1,"y":1}"#));
        assert!(serde_json::from_str::<Command>(r#"{"type":"input_pointer","action":"move","x":1,"y":1,"extra":1}"#).is_err());
    }

    #[test]
    fn key_and_modifiers_match_the_wire_codec() {
        assert!(accepted(r#"{"type":"input_key","action":"press","key":"KeyQ","modifiers":["Alt","Shift"]}"#));
        assert!(accepted(r#"{"type":"input_key","action":"down","key":"F12","modifiers":[]}"#));
        assert!(!accepted(r#"{"type":"input_key","action":"down","key":"F13","modifiers":[]}"#));
        assert!(!accepted(r#"{"type":"input_key","action":"down","key":"F01","modifiers":[]}"#));
        assert!(!accepted(r#"{"type":"input_key","action":"down","key":"Keya","modifiers":[]}"#));
        assert!(!accepted(r#"{"type":"input_key","action":"down","key":"Digit10","modifiers":[]}"#));
        assert!(!accepted(r#"{"type":"input_key","action":"down","key":"Space","modifiers":[]}"#));
        assert!(!accepted(r#"{"type":"input_key","action":"press","key":"KeyQ","modifiers":["Shift","Alt"]}"#));
        assert!(!accepted(r#"{"type":"input_key","action":"press","key":"KeyQ","modifiers":["Alt","Alt"]}"#));
        assert!(!accepted(r#"{"type":"input_key","action":"press","key":"KeyQ","modifiers":["Super"]}"#));
    }

    #[test]
    fn text_resize_and_capture_match_the_wire_codec() {
        assert!(accepted(r#"{"type":"input_text","text":"안녕 x"}"#));
        assert!(!accepted(r#"{"type":"input_text","text":""}"#));
        assert!(!accepted(r#"{"type":"input_text","text":"a\nb"}"#));
        assert!(accepted(&format!(r#"{{"type":"input_text","text":"{}"}}"#, "a".repeat(512))));
        assert!(!accepted(&format!(r#"{{"type":"input_text","text":"{}"}}"#, "a".repeat(513))));
        assert!(accepted(r#"{"type":"resize","width":640,"height":480}"#));
        assert!(!accepted(r#"{"type":"resize","width":641,"height":480}"#));
        assert!(!accepted(r#"{"type":"resize","width":640,"height":479}"#));
        assert!(!accepted(r#"{"type":"resize","width":3842,"height":480}"#));
        assert!(accepted(r#"{"type":"capture","format":"png"}"#));
        assert!(serde_json::from_str::<Command>(r#"{"type":"capture","format":"jpeg"}"#).is_err());
    }
}
