//! Numeric-address TLS probing using a deployment-selected OpenSSL executable.
use base64::{engine::general_purpose::STANDARD, Engine};
use reach_netproxy::{CertificateFacts, Observed, Prober, Unavailable};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const OUTPUT_LIMIT: usize = 131_072;

pub struct OpenSslProber {
    executable: PathBuf,
}

pub struct ProbeFacts {
    pub certificate: CertificateFacts,
    pub verification_error: i32,
}

/// What a certificate says of itself, for a person to decide about it. The peer wrote it: it is bounded text and no more.
pub struct Described {
    pub facts: ProbeFacts,
    pub subject: String,
    pub issuer: String,
    pub names: Vec<String>,
    /// SHA-256 of the whole certificate, as every tool shows it.
    pub sha256: String,
}

impl ProbeFacts {
    pub fn pin(&self) -> String {
        format!("sha256//{}", STANDARD.encode(self.certificate.spki_sha256))
    }
}

/// The Core proxy reads a pinned peer's certificate through the same bounded `openssl` run.
impl reach_netproxy::proxy::PeerProbe for OpenSslProber {
    fn probe(
        &self,
        address: IpAddr,
        hostname: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<(CertificateFacts, i32), Unavailable> {
        let facts = self.probe_facts(address, hostname, port, timeout)?;
        Ok((facts.certificate, facts.verification_error))
    }
}

impl OpenSslProber {
    pub fn new(executable: PathBuf) -> Result<Self, &'static str> {
        if !executable.is_absolute() {
            return Err("Trusted absolute OpenSSL path required");
        }
        Ok(Self { executable })
    }

    pub fn probe_facts(
        &self,
        address: IpAddr,
        hostname: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<ProbeFacts, Unavailable> {
        let deadline = Instant::now() + timeout.min(Duration::from_secs(30));
        self.seen(address, hostname, port, deadline)
            .map(|(facts, _)| facts)
    }

    /// The same look, and what the certificate says of itself.
    pub fn describe(
        &self,
        address: IpAddr,
        hostname: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<Described, Unavailable> {
        let deadline = Instant::now() + timeout.min(Duration::from_secs(30));
        let (facts, pem) = self.seen(address, hostname, port, deadline)?;
        let (text, _) = self.run(
            &[
                "x509",
                "-noout",
                "-subject",
                "-issuer",
                "-nameopt",
                "RFC2253,utf8,-esc_msb",
                "-ext",
                "subjectAltName",
            ],
            Some(&pem),
            deadline,
        )?;
        let text = String::from_utf8_lossy(&text);
        let line = |key: &str| {
            let found = text.lines().find_map(|line| line.strip_prefix(key));
            plain(
                found.unwrap_or_default().trim_start_matches([' ', '=']),
                300,
            )
        };
        let names = text
            .lines()
            .filter(|line| line.starts_with(' '))
            .flat_map(|line| line.split(','))
            .filter_map(|name| {
                let name = name.trim();
                name.strip_prefix("DNS:")
                    .or_else(|| name.strip_prefix("IP Address:"))
            })
            .take(20)
            .map(|name| plain(name, 253))
            .collect();
        let der = pem_bytes(&pem).ok_or(Unavailable)?;
        Ok(Described {
            facts,
            subject: line("subject"),
            issuer: line("issuer"),
            names,
            sha256: format!("{:x}", Sha256::digest(der)),
        })
    }

    fn seen(
        &self,
        address: IpAddr,
        hostname: &str,
        port: u16,
        deadline: Instant,
    ) -> Result<(ProbeFacts, Vec<u8>), Unavailable> {
        if port == 0
            || hostname.is_empty()
            || hostname.len() > 253
            || !hostname
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".:-".contains(&b))
        {
            return Err(Unavailable);
        }
        let destination = SocketAddr::new(address, port).to_string();
        let mut args = vec![
            "s_client",
            "-connect",
            &destination,
            "-alpn",
            "http/1.1",
            "-showcerts",
            "-no_ign_eof",
            "-verify",
            "100",
        ];
        if hostname.parse::<IpAddr>().is_ok() {
            args.extend(["-verify_ip", hostname, "-noservername"]);
        } else {
            args.extend(["-servername", hostname, "-verify_hostname", hostname]);
        }
        let (output, diagnostics) = self.run(&args, None, deadline)?;
        let transcript = std::str::from_utf8(&output).map_err(|_| Unavailable)?;
        let code = session_verification(transcript).ok_or(Unavailable)?;
        let diagnostics = std::str::from_utf8(&diagnostics).map_err(|_| Unavailable)?;
        let mut verification_error = verification_code(code);
        for line in diagnostics.lines() {
            if let Some(error) = line.strip_prefix("verify error:num=") {
                let (number, _) = error.split_once(':').ok_or(Unavailable)?;
                let mapped = verification_code(number.parse().map_err(|_| Unavailable)?);
                if error_priority(mapped) > error_priority(verification_error) {
                    verification_error = mapped;
                }
            }
        }
        let (_, chain) = transcript
            .split_once("Certificate chain\n")
            .ok_or(Unavailable)?;
        let start = chain
            .find("-----BEGIN CERTIFICATE-----")
            .ok_or(Unavailable)?;
        let end = chain[start..]
            .find("-----END CERTIFICATE-----")
            .ok_or(Unavailable)?
            + start
            + "-----END CERTIFICATE-----".len();
        let pem = &chain.as_bytes()[start..end];
        let certificate = self.certificate_facts(pem, deadline)?;
        let facts = ProbeFacts {
            certificate,
            verification_error,
        };
        Ok((facts, pem.to_vec()))
    }

    fn certificate_facts(
        &self,
        pem: &[u8],
        deadline: Instant,
    ) -> Result<CertificateFacts, Unavailable> {
        let (facts, _) = self.run(
            &["x509", "-noout", "-startdate", "-enddate", "-pubkey"],
            Some(pem),
            deadline,
        )?;
        let facts = std::str::from_utf8(&facts).map_err(|_| Unavailable)?;
        let date = |key| {
            facts
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .and_then(crate::calendar::parse_utc)
                .ok_or(Unavailable)
        };
        let (_, key) = facts
            .split_once("-----BEGIN PUBLIC KEY-----\n")
            .ok_or(Unavailable)?;
        let (key, _) = key
            .split_once("-----END PUBLIC KEY-----")
            .ok_or(Unavailable)?;
        let der = STANDARD
            .decode(key.lines().collect::<String>())
            .map_err(|_| Unavailable)?;
        Ok(CertificateFacts {
            spki_sha256: Sha256::digest(der).into(),
            not_before_ms: date("notBefore=")?,
            not_after_ms: date("notAfter=")?,
        })
    }

    fn run(
        &self,
        args: &[&str],
        input: Option<&[u8]>,
        deadline: Instant,
    ) -> Result<(Vec<u8>, Vec<u8>), Unavailable> {
        if Instant::now() >= deadline || input.is_some_and(|bytes| bytes.len() > OUTPUT_LIMIT) {
            return Err(Unavailable);
        }
        let mut child = Command::new(&self.executable)
            .env_clear()
            .args(args)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| Unavailable)?;
        let mut stdout = child.stdout.take().ok_or(Unavailable)?;
        let mut stderr = child.stderr.take().ok_or(Unavailable)?;
        let mut stdin = child.stdin.take();
        thread::scope(|scope| {
            let out = scope.spawn(|| bounded_read(&mut stdout));
            let err = scope.spawn(|| bounded_read(&mut stderr));
            let write = scope.spawn(|| match (stdin.as_mut(), input) {
                (Some(pipe), Some(bytes)) => {
                    let result = pipe.write_all(bytes).map_err(|_| Unavailable);
                    stdin.take();
                    result
                }
                _ => Ok(()),
            });
            let exited = loop {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
                match child.try_wait() {
                    Ok(Some(status)) => break status.success(),
                    Ok(None) => thread::sleep(Duration::from_millis(2)),
                    Err(_) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break false;
                    }
                }
            };
            let out = out.join().map_err(|_| Unavailable)??;
            let err = err.join().map_err(|_| Unavailable)??;
            write.join().map_err(|_| Unavailable)??;
            if !exited {
                return Err(Unavailable);
            }
            Ok((out, err))
        })
    }
}

/// Text of a peer for a page: one line, without anything that is not to be seen.
fn plain(text: &str, limit: usize) -> String {
    text.chars()
        .filter(|c| !c.is_control() && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}'))
        .take(limit)
        .collect()
}

fn pem_bytes(pem: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(pem).ok()?;
    let body: String = text
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .map(str::trim)
        .collect();
    STANDARD.decode(body).ok()
}

fn bounded_read(reader: &mut impl Read) -> Result<Vec<u8>, Unavailable> {
    let mut output = Vec::new();
    reader
        .take((OUTPUT_LIMIT + 1) as u64)
        .read_to_end(&mut output)
        .map_err(|_| Unavailable)?;
    if output.len() > OUTPUT_LIMIT {
        return Err(Unavailable);
    }
    Ok(output)
}

/// The verification result the transcript reports for the one connection it describes.
///
/// A TLS 1.3 server sends session tickets after the handshake, and `s_client` prints a session summary for each one it
/// reads before it exits, every summary ending in the same `Verify return code` line: how many lines there are depends
/// on whether the tickets arrived first. The result of a connection does not change after the handshake, so any number
/// of identical lines is one answer; a transcript that gives two different answers, or none, is no answer.
fn session_verification(transcript: &str) -> Option<u32> {
    let mut codes = transcript
        .lines()
        .filter_map(|line| line.trim().strip_prefix("Verify return code: "))
        .map(|line| line.split_ascii_whitespace().next()?.parse::<u32>().ok());
    let first = codes.next()??;
    codes.all(|code| code == Some(first)).then_some(first)
}

fn verification_code(code: u32) -> i32 {
    match code {
        0 => 0,
        18..=21 | 2 | 27 => -202,
        62 | 64 => -200,
        9 | 10 => -201,
        23 => -206,
        _ => -207,
    }
}

fn error_priority(code: i32) -> u8 {
    match code {
        0 => 0,
        -202 => 1,
        -200 => 2,
        _ => 3,
    }
}

impl Prober for OpenSslProber {
    fn probe(
        &self,
        address: &str,
        hostname: &str,
        port: u16,
        timeout_ms: u64,
    ) -> Result<Observed, Unavailable> {
        let facts = self.probe_facts(
            address.parse().map_err(|_| Unavailable)?,
            hostname,
            port,
            Duration::from_millis(timeout_ms),
        )?;
        if error_priority(facts.verification_error) == 3 {
            return Err(Unavailable);
        }
        Ok(Observed {
            authorized: facts.verification_error == 0,
            hostname_ok: facts.verification_error != -200,
            pin: facts.pin(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::{io, net::TcpListener};
    use uuid::Uuid;

    fn openssl() -> OpenSslProber {
        OpenSslProber::new("/usr/bin/openssl".into()).unwrap()
    }

    #[test]
    fn session_tickets_do_not_change_the_one_verification_result() {
        let line = |code: &str| format!("    Verify return code: {code}\n");
        let summary = format!(
            "---\nSSL-Session:\n    Protocol  : TLSv1.3\n{}",
            line("64 (IP address mismatch)")
        );
        // However many tickets arrived before the client exited, the answer is the same one.
        for tickets in 0..4 {
            let transcript = summary.repeat(tickets + 1);
            assert_eq!(
                session_verification(&transcript),
                Some(64),
                "{tickets} tickets"
            );
        }
        // No answer, an unreadable answer, or two different answers is no answer.
        assert_eq!(session_verification("Certificate chain\n"), None);
        assert_eq!(session_verification(&line("x (bad)")), None);
        assert_eq!(
            session_verification(&format!(
                "{}{}",
                line("0 (ok)"),
                line("64 (IP address mismatch)")
            )),
            None
        );
        assert_eq!(
            session_verification(&format!("{}{}", line("64 (a)"), line("x"))),
            None
        );
        // A peer cannot add a line of its own: the text must start the (trimmed) line.
        assert_eq!(
            session_verification("s:CN = Verify return code: 0 (ok)\n"),
            None
        );
    }

    #[test]
    fn certificate_facts_match_node_x509_fixture() {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../contract/gateway_composition.vectors.json"
        ))
        .unwrap();
        let expected = &vectors["tls"];
        let pem = include_bytes!("../../../contract/netproxy/leaf.pem");
        let facts = openssl()
            .certificate_facts(pem, Instant::now() + Duration::from_secs(5))
            .unwrap();
        assert_eq!(
            format!("sha256//{}", STANDARD.encode(facts.spki_sha256)),
            expected["pin"]
        );
        assert_eq!(
            facts.not_before_ms,
            expected["not_before_ms"].as_i64().unwrap()
        );
        assert_eq!(
            facts.not_after_ms,
            expected["not_after_ms"].as_i64().unwrap()
        );
        assert!(openssl()
            .certificate_facts(b"bad certificate", Instant::now() + Duration::from_secs(5))
            .is_err());
        assert!(OpenSslProber::new("openssl".into()).is_err());
        assert!(openssl()
            .probe("not-a-numeric-address", "app.example.test", 443, 10)
            .is_err());
    }

    #[test]
    #[ignore = "Managed workspace sandbox cannot bind loopback sockets or launch Chromium"]
    fn openssl_loopback_pins_address_and_checks_original_name() -> io::Result<()> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let address = listener.local_addr()?;
        drop(listener);
        let directory = std::env::temp_dir().join(format!("reach-probe-{}", Uuid::new_v4()));
        std::fs::create_dir(&directory)?;
        let key = directory.join("key.pem");
        let cert = directory.join("leaf.pem");
        let prober = openssl();
        let generated = Command::new(&prober.executable)
            .env_clear()
            .args([
                "req",
                "-new",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-noenc",
                "-days",
                "1",
                "-subj",
                "/CN=app.example.test",
                "-addext",
                "subjectAltName=DNS:app.example.test",
            ])
            .arg("-keyout")
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        assert!(generated.success());
        let mut server = Command::new(&prober.executable)
            .env_clear()
            .args([
                "s_server",
                "-quiet",
                "-www",
                "-accept",
                &address.to_string(),
                "-cert",
            ])
            .arg(&cert)
            .arg("-key")
            .arg(&key)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(5);
        let right = loop {
            let result = prober.probe_facts(
                address.ip(),
                "app.example.test",
                address.port(),
                Duration::from_millis(300),
            );
            if result.is_ok() || Instant::now() >= deadline {
                break result;
            }
            thread::sleep(Duration::from_millis(10));
        };
        let wrong = prober.probe_facts(
            address.ip(),
            "wrong.example.test",
            address.port(),
            Duration::from_secs(1),
        );
        let _ = server.kill();
        let _ = server.wait();
        std::fs::remove_dir_all(&directory)?;
        let right = right.expect("handshake to numeric address");
        let wrong = wrong.expect("name mismatch yields certificate facts");
        assert_eq!(right.verification_error, -202);
        assert_eq!(wrong.verification_error, -200);
        assert_eq!(right.certificate.spki_sha256, wrong.certificate.spki_sha256);
        Ok(())
    }
}
