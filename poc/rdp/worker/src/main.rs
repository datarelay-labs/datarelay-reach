mod connect;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::File,
    io::{self, Read, Write},
    net::IpAddr,
    os::unix::net::UnixStream,
    process::ExitCode,
};

const VERSION: u8 = 1;
const CONTROL: u8 = 1;
const MAX_CONTROL_BYTES: usize = 4096;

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
        state: &'static str,
    },
    Error {
        code: &'static str,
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

fn serve(mut stream: UnixStream, build_sha256: String) -> io::Result<()> {
    write_reply(
        &mut stream,
        Reply::Hello {
            version: VERSION,
            build_sha256,
        },
    )?;
    let mut body = [0; MAX_CONTROL_BYTES];
    loop {
        let mut length = [0; 4];
        if stream.read(&mut length[..1])? == 0 {
            return Ok(());
        }
        stream.read_exact(&mut length[1..])?;
        let size = u32::from_be_bytes(length) as usize;
        let bad_frame = Reply::Error { code: "BAD_FRAME" };
        if !(2..=1 + MAX_CONTROL_BYTES).contains(&size) {
            return write_reply(&mut stream, bad_frame);
        }
        let mut kind = [0];
        stream.read_exact(&mut kind)?;
        if kind[0] != CONTROL {
            return write_reply(&mut stream, bad_frame);
        }
        let payload = &mut body[..size - 1];
        stream.read_exact(payload)?;
        let command = serde_json::from_slice(payload);
        let reply = match command {
            Ok(Command::Shutdown {}) => return Ok(()),
            Ok(Command::Status {}) => Reply::Status { state: "idle" },
            // The endpoint and its pinned certificate are verified before anything secret exists; the session
            // then waits for credentials, which no transport carries yet.
            Ok(Command::Connect {
                host,
                port,
                certificate_sha256,
            }) if valid_host(&host) && port != 0 && valid_digest(&certificate_sha256) => {
                match connect::verify_endpoint_blocking(&host, port, &certificate_sha256) {
                    Ok(()) => Reply::Status {
                        state: "auth_required",
                    },
                    Err(failure) => Reply::Error {
                        code: failure.code(),
                    },
                }
            }
            Ok(Command::Disconnect {}) => Reply::Error {
                code: "NOT_IMPLEMENTED",
            },
            // No RDP session exists yet, so valid input is refused before it can reach any target.
            Ok(
                command @ (Command::InputPointer { .. }
                | Command::InputKey { .. }
                | Command::InputText { .. }),
            ) if valid_input(&command) => Reply::InputResult {
                code: "REJECTED",
                reason: Some("NOT_READY"),
            },
            Ok(command @ (Command::Resize { .. } | Command::Capture { .. })) if valid_input(&command) => {
                Reply::Error {
                    code: "NOT_IMPLEMENTED",
                }
            }
            _ => {
                return write_reply(
                    &mut stream,
                    Reply::Error {
                        code: "BAD_CONTROL",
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
