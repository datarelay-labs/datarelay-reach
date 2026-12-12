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
            // A future transport must verify the endpoint and its pin before NLA.
            Ok(Command::Connect {
                host,
                port,
                certificate_sha256,
            }) if valid_host(&host) && port != 0 && valid_digest(&certificate_sha256) => {
                Reply::Error {
                    code: "NOT_IMPLEMENTED",
                }
            }
            Ok(Command::Disconnect {}) => Reply::Error {
                code: "NOT_IMPLEMENTED",
            },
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
