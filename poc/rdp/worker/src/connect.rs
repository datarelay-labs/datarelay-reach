//! The part of `connect` that needs no credential: TCP, X.224 security negotiation and a TLS handshake whose
//! leaf certificate must match the pinned SHA-256. It stops before NLA, so nothing secret is ever involved here.

use ironrdp::core::{decode, encode_vec};
use ironrdp::pdu::nego::{ConnectionConfirm, ConnectionRequest, RequestFlags, SecurityProtocol};
use ironrdp::pdu::x224::X224;
use sha2::{Digest, Sha256};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use x509_cert::der::Encode;

/// Every network step of the pre-authentication phase shares this bound.
pub const STEP_TIMEOUT: Duration = Duration::from_secs(10);
/// A Connection Confirm is 19 bytes; anything far larger is not an RDP server.
const MAX_CONFIRM_BYTES: usize = 64;

/// Why the pre-authentication phase stopped, as one fixed wire code. No address, name or certificate is ever echoed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// The supervisor must resolve and validate the target and pass one IP address (no DNS here, so no rebinding).
    AddressRequired,
    ConnectFailed,
    ConnectTimeout,
    /// The server refused TLS-based security, answered a negotiation failure, or did not speak X.224.
    ProtocolRejected,
    /// The TLS handshake failed or the leaf certificate did not match the pin.
    CertificateMismatch,
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Constant-time comparison of two lowercase hex digests of equal length.
pub(crate) fn digest_equal(left: &str, right: &str) -> bool {
    left.len() == right.len()
        && left
            .bytes()
            .zip(right.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

/// Ask for TLS-based security only. Standard RDP security (no TLS) is never requested, so it cannot be negotiated.
pub fn connection_request() -> Vec<u8> {
    encode_vec(&X224(ConnectionRequest {
        nego_data: None,
        flags: RequestFlags::empty(),
        protocol: SecurityProtocol::SSL | SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX,
        correlation_info: None,
    }))
    .expect("a fixed connection request always encodes")
}

/// Accept only a confirm that selected a TLS-based protocol.
pub fn accept_confirm(bytes: &[u8]) -> Result<SecurityProtocol, Failure> {
    match decode::<X224<ConnectionConfirm>>(bytes) {
        Ok(X224(ConnectionConfirm::Response { protocol, .. }))
            if protocol.intersects(
                SecurityProtocol::SSL | SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX,
            ) =>
        {
            Ok(protocol)
        }
        _ => Err(Failure::ProtocolRejected),
    }
}

async fn read_confirm(stream: &mut TcpStream) -> Result<Vec<u8>, Failure> {
    let mut header = [0u8; 4];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|_| Failure::ProtocolRejected)?;
    // TPKT: version 3, reserved, big-endian total length including the header.
    let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if header[0] != 3 || !(11..=MAX_CONFIRM_BYTES).contains(&length) {
        return Err(Failure::ProtocolRejected);
    }
    let mut packet = header.to_vec();
    packet.resize(length, 0);
    stream
        .read_exact(&mut packet[4..])
        .await
        .map_err(|_| Failure::ProtocolRejected)?;
    Ok(packet)
}

/// Connect, negotiate and verify the pinned certificate. The TLS stream is dropped afterwards: with no credential
/// channel yet, the caller can only learn that the endpoint is the pinned one.
pub async fn verify_endpoint(
    host: &str,
    port: u16,
    certificate_sha256: &str,
) -> Result<(), Failure> {
    verify_endpoint_with_timeout(host, port, certificate_sha256, STEP_TIMEOUT).await
}

/// What an endpoint shows before anybody trusts it: the leaf certificate of the very handshake a sign-in begins with. It
/// is only looked at. Whether it is the right one is for the administrator who registers the desktop to say, and from then
/// on it is the pin.
pub struct Shown {
    pub sha256: String,
    pub subject: String,
    pub not_after_ms: u64,
}

pub async fn show_certificate(
    host: &str,
    port: u16,
    step_timeout: Duration,
) -> Result<Shown, Failure> {
    let (stream, address) = negotiated(host, port, step_timeout).await?;
    let name = address.to_string();
    // Every certificate is let through here, and nothing but the handshake is sent.
    let any: ironrdp_tls::CertificateValidationCallback =
        Arc::new(|_: &[u8], _: &str, _: &str| true);
    let handshake = ironrdp_tls::upgrade_with_certificate_validation_callback(stream, &name, any);
    let (_tls, certificate) = timeout(step_timeout, handshake)
        .await
        .map_err(|_| Failure::ConnectTimeout)?
        .map_err(|_| Failure::ProtocolRejected)?;
    let leaf = certificate
        .to_der()
        .map_err(|_| Failure::ProtocolRejected)?;
    let facts = certificate.tbs_certificate();
    Ok(Shown {
        sha256: sha256_hex(&leaf),
        subject: facts.subject().to_string(),
        not_after_ms: u64::try_from(facts.validity().not_after.to_unix_duration().as_millis())
            .unwrap_or_default(),
    })
}

impl Failure {
    pub fn code(self) -> &'static str {
        match self {
            Self::AddressRequired => "ADDRESS_REQUIRED",
            Self::ConnectFailed => "CONNECT_FAILED",
            Self::ConnectTimeout => "CONNECT_TIMEOUT",
            Self::ProtocolRejected => "PROTOCOL_REJECTED",
            Self::CertificateMismatch => "CERTIFICATE_MISMATCH",
        }
    }
}

async fn verify_endpoint_with_timeout(
    host: &str,
    port: u16,
    certificate_sha256: &str,
    step_timeout: Duration,
) -> Result<(), Failure> {
    let (stream, address) = negotiated(host, port, step_timeout).await?;
    pinned_tls(
        stream,
        &address.to_string(),
        certificate_sha256,
        step_timeout,
    )
    .await?;
    Ok(())
}

/// A connection on which the endpoint agreed to go on with TLS.
async fn negotiated(
    host: &str,
    port: u16,
    step_timeout: Duration,
) -> Result<(TcpStream, IpAddr), Failure> {
    let address: IpAddr = host.parse().map_err(|_| Failure::AddressRequired)?;
    let mut stream = match timeout(
        step_timeout,
        TcpStream::connect(SocketAddr::new(address, port)),
    )
    .await
    {
        Err(_) => return Err(Failure::ConnectTimeout),
        Ok(Err(_)) => return Err(Failure::ConnectFailed),
        Ok(Ok(stream)) => stream,
    };
    let negotiation = async {
        stream
            .write_all(&connection_request())
            .await
            .map_err(|_| Failure::ProtocolRejected)?;
        accept_confirm(&read_confirm(&mut stream).await?)
    };
    timeout(step_timeout, negotiation)
        .await
        .map_err(|_| Failure::ConnectTimeout)??;
    Ok((stream, address))
}

/// Lets the kernel notice an endpoint that is gone without a word (a cable, a host that lost power, a dropped NAT entry):
/// RDP itself says nothing on a still desktop, so its silence would otherwise look like an unchanged screen for good.
/// A failure to set an option costs only that notice.
pub(crate) fn notice_silence(stream: &TcpStream) {
    use std::os::fd::AsRawFd as _;
    let _ = stream.set_nodelay(true);
    for (level, name, value) in [
        (libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1),
        (libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 15),
        (libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 5),
        (libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 4),
        (libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, 30_000),
    ] {
        let value: libc::c_int = value;
        // SAFETY: the descriptor is open for as long as `stream` is borrowed, and the option is one `c_int`.
        unsafe {
            libc::setsockopt(
                stream.as_raw_fd(),
                level,
                name,
                std::ptr::from_ref(&value).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

pub(crate) async fn pinned_tls(
    stream: TcpStream,
    server_name: &str,
    certificate_sha256: &str,
    step_timeout: Duration,
) -> Result<(ironrdp_tls::TlsStream<TcpStream>, x509_cert::Certificate), Failure> {
    // Strict validation runs first. The callback is only reached when the platform trust store rejects the chain
    // (the usual self-signed RDP certificate) and accepts nothing but the pinned leaf. The pin is checked again
    // after the handshake, because a chain that the trust store accepts never reaches the callback.
    let pin = certificate_sha256.to_owned();
    // Only a certificate that was seen and is not the pinned one is a mismatch: a handshake that fails for any other
    // reason (no common TLS version, a reset) says nothing about who the endpoint is, and must not send the operator
    // looking for a changed certificate.
    let mismatched = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = mismatched.clone();
    let callback: ironrdp_tls::CertificateValidationCallback =
        Arc::new(move |leaf: &[u8], _: &str, _: &str| {
            let holds = digest_equal(&sha256_hex(leaf), &pin);
            if !holds {
                seen.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            holds
        });
    let handshake =
        ironrdp_tls::upgrade_with_certificate_validation_callback(stream, server_name, callback);
    let (tls, certificate) = match timeout(step_timeout, handshake).await {
        Err(_) => return Err(Failure::ConnectTimeout),
        Ok(Err(_)) if mismatched.load(std::sync::atomic::Ordering::Relaxed) => {
            return Err(Failure::CertificateMismatch);
        }
        Ok(Err(_)) => return Err(Failure::ProtocolRejected),
        Ok(Ok(result)) => result,
    };
    let leaf = certificate
        .to_der()
        .map_err(|_| Failure::CertificateMismatch)?;
    if !digest_equal(&sha256_hex(&leaf), certificate_sha256) {
        return Err(Failure::CertificateMismatch);
    }
    Ok((tls, certificate))
}

#[cfg(test)]
pub fn verify_endpoint_blocking(
    host: &str,
    port: u16,
    certificate_sha256: &str,
) -> Result<(), Failure> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|_| Failure::ConnectFailed)?;
    runtime.block_on(verify_endpoint(host, port, certificate_sha256))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf, process::Command};
    use tokio::net::TcpListener;
    use tokio_rustls::{
        TlsAcceptor,
        rustls::{
            ServerConfig,
            pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
        },
    };

    struct TestDirectory(PathBuf);

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn tls_fixture() -> (TlsAcceptor, String) {
        let directory = Command::new("mktemp")
            .args(["-d", "-t", "rdp-tls.XXXXXXXXXX"])
            .output()
            .expect("run mktemp");
        assert!(directory.status.success());
        let directory = TestDirectory(PathBuf::from(
            String::from_utf8(directory.stdout).unwrap().trim(),
        ));
        let generated = Command::new("openssl")
            .current_dir(&directory.0)
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=rdp-fixture",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-keyout",
                "key.pem",
                "-out",
                "cert.pem",
            ])
            .output()
            .expect("run openssl");
        assert!(
            generated.status.success(),
            "{}",
            String::from_utf8_lossy(&generated.stderr)
        );
        let leaf = CertificateDer::from_pem_file(directory.0.join("cert.pem")).unwrap();
        let key = PrivateKeyDer::from_pem_file(directory.0.join("key.pem")).unwrap();
        let pin = sha256_hex(leaf.as_ref());
        // The fixture server uses the provider the worker itself is built with (IronRDP's TLS feature selects `ring`),
        // which rustls marks deprecated only for its missing post-quantum key exchange.
        #[allow(deprecated)]
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![leaf], key)
            .unwrap();
        (TlsAcceptor::from(Arc::new(config)), pin)
    }

    fn test_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    async fn accept_request(listener: TcpListener) -> TcpStream {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = connection_request();
        let mut received = vec![0; request.len()];
        stream.read_exact(&mut received).await.unwrap();
        assert_eq!(received, request);
        stream
    }

    fn check_tls_pin(matches: bool) {
        test_runtime().block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let (acceptor, actual_pin) = tls_fixture();
            let server = tokio::spawn(async move {
                let mut stream = accept_request(listener).await;
                stream
                    .write_all(&confirm(SecurityProtocol::HYBRID))
                    .await
                    .unwrap();
                acceptor.accept(stream).await.is_ok()
            });
            let pin = if matches { actual_pin } else { "0".repeat(64) };
            let expected = if matches {
                Ok(())
            } else {
                Err(Failure::CertificateMismatch)
            };
            assert_eq!(verify_endpoint("127.0.0.1", port, &pin).await, expected);
            assert_eq!(
                timeout(STEP_TIMEOUT, server).await.unwrap().unwrap(),
                matches
            );
        });
    }

    #[test]
    fn tls_leaf_matching_the_pin_is_accepted() {
        check_tls_pin(true);
    }

    #[test]
    fn tls_leaf_mismatching_the_pin_is_rejected() {
        check_tls_pin(false);
    }

    #[test]
    fn the_certificate_of_a_desktop_nobody_trusts_yet_is_shown_and_is_the_pin_that_then_holds() {
        test_runtime().block_on(async {
            let (acceptor, pin) = tls_fixture();
            for _ in 0..2 {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let acceptor = acceptor.clone();
                let server = tokio::spawn(async move {
                    let mut stream = accept_request(listener).await;
                    stream
                        .write_all(&confirm(SecurityProtocol::HYBRID))
                        .await
                        .unwrap();
                    acceptor.accept(stream).await.is_ok()
                });
                let shown = show_certificate("127.0.0.1", port, STEP_TIMEOUT)
                    .await
                    .ok()
                    .unwrap();
                assert_eq!(shown.sha256, pin);
                assert_eq!(shown.subject, "CN=rdp-fixture");
                assert!(shown.not_after_ms > 1_700_000_000_000);
                assert!(timeout(STEP_TIMEOUT, server).await.unwrap().unwrap());
            }
            // What is no address, no listener or no RDP server says which of them it is.
            let refused = |host: &'static str, port| async move {
                show_certificate(host, port, STEP_TIMEOUT)
                    .await
                    .err()
                    .unwrap()
                    .code()
            };
            assert_eq!(refused("desk.lab", 1).await, "ADDRESS_REQUIRED");
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let mut stream = accept_request(listener).await;
                stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await
            });
            assert_eq!(refused("127.0.0.1", port).await, "PROTOCOL_REJECTED");
            timeout(STEP_TIMEOUT, server)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(refused("127.0.0.1", port).await, "CONNECT_FAILED");
        });
    }

    #[test]
    fn a_handshake_that_fails_before_a_certificate_is_no_certificate_mismatch() {
        test_runtime().block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let mut stream = accept_request(listener).await;
                stream
                    .write_all(&confirm(SecurityProtocol::HYBRID))
                    .await
                    .unwrap();
                // What a server that has no TLS to offer answers: a fatal handshake_failure alert.
                let _ = stream.read(&mut [0; 1024]).await;
                let _ = stream.write_all(&[0x15, 3, 3, 0, 2, 2, 40]).await;
            });
            assert_eq!(
                verify_endpoint("127.0.0.1", port, &"0".repeat(64)).await,
                Err(Failure::ProtocolRejected)
            );
            timeout(STEP_TIMEOUT, server).await.unwrap().unwrap();
        });
    }

    #[test]
    fn a_connection_is_watched_for_silence() {
        use std::os::fd::AsRawFd as _;
        test_runtime().block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stream = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            notice_silence(&stream);
            for (level, name, expected) in [
                (libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1),
                (libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, 30_000),
            ] {
                let mut value: libc::c_int = 0;
                let mut length = size_of::<libc::c_int>() as libc::socklen_t;
                // SAFETY: the descriptor is open and the buffer is one `c_int`.
                let got = unsafe {
                    libc::getsockopt(
                        stream.as_raw_fd(),
                        level,
                        name,
                        std::ptr::from_mut(&mut value).cast(),
                        &mut length,
                    )
                };
                assert_eq!((got, value), (0, expected));
            }
        });
    }

    #[test]
    fn standard_rdp_confirm_is_rejected_before_tls() {
        test_runtime().block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let mut stream = accept_request(listener).await;
                stream
                    .write_all(&confirm(SecurityProtocol::empty()))
                    .await
                    .unwrap();
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            });
            assert_eq!(
                verify_endpoint("127.0.0.1", port, &"0".repeat(64)).await,
                Err(Failure::ProtocolRejected)
            );
            timeout(STEP_TIMEOUT, server).await.unwrap().unwrap();
        });
    }

    #[test]
    fn silent_server_times_out_during_negotiation() {
        test_runtime().block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let mut stream = accept_request(listener).await;
                assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
            });
            assert_eq!(
                verify_endpoint_with_timeout(
                    "127.0.0.1",
                    port,
                    &"0".repeat(64),
                    Duration::from_millis(100)
                )
                .await,
                Err(Failure::ConnectTimeout)
            );
            timeout(STEP_TIMEOUT, server).await.unwrap().unwrap();
        });
    }

    #[test]
    fn the_request_asks_for_tls_based_security_only() {
        let request = connection_request();
        let decoded = decode::<X224<ConnectionRequest>>(&request).expect("decodes");
        assert_eq!(
            decoded.0.protocol,
            SecurityProtocol::SSL | SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX
        );
        assert!(
            decoded.0.nego_data.is_none(),
            "no cookie, so no user name leaves the worker"
        );
    }

    fn confirm(protocol: SecurityProtocol) -> Vec<u8> {
        encode_vec(&X224(ConnectionConfirm::Response {
            flags: ironrdp::pdu::nego::ResponseFlags::empty(),
            protocol,
        }))
        .unwrap()
    }

    #[test]
    fn a_confirm_must_select_tls() {
        assert_eq!(
            accept_confirm(&confirm(SecurityProtocol::HYBRID)),
            Ok(SecurityProtocol::HYBRID)
        );
        assert_eq!(
            accept_confirm(&confirm(SecurityProtocol::SSL)),
            Ok(SecurityProtocol::SSL)
        );
        // Standard RDP security (protocol 0) has no TLS and must be refused.
        assert_eq!(
            accept_confirm(&confirm(SecurityProtocol::empty())),
            Err(Failure::ProtocolRejected)
        );
        let failure = encode_vec(&X224(ConnectionConfirm::Failure {
            code: ironrdp::pdu::nego::FailureCode::HYBRID_REQUIRED_BY_SERVER,
        }))
        .unwrap();
        assert_eq!(accept_confirm(&failure), Err(Failure::ProtocolRejected));
        assert_eq!(
            accept_confirm(b"\x03\x00\x00\x0bgarbage"),
            Err(Failure::ProtocolRejected)
        );
    }

    #[test]
    fn digests_compare_exactly() {
        let a = "a".repeat(64);
        assert!(digest_equal(&a, &a));
        assert!(!digest_equal(&a, &"b".repeat(64)));
        assert!(!digest_equal(&a, &a[..63]));
    }

    #[test]
    fn a_name_is_refused_before_any_lookup() {
        assert_eq!(
            verify_endpoint_blocking("rdp.example.test", 3389, &"a".repeat(64)),
            Err(Failure::AddressRequired)
        );
    }

    #[test]
    fn a_closed_port_is_a_connect_failure() {
        // Bind and drop to get a local port that is very likely closed.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        assert_eq!(
            verify_endpoint_blocking("127.0.0.1", port, &"a".repeat(64)),
            Err(Failure::ConnectFailed)
        );
    }

    #[test]
    fn a_server_that_is_not_rdp_is_rejected_without_tls() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut socket, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 64];
            let _ = socket.read(&mut buffer);
            let _ = socket.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        });
        assert_eq!(
            verify_endpoint_blocking("127.0.0.1", port, &"a".repeat(64)),
            Err(Failure::ProtocolRejected)
        );
        server.join().unwrap();
    }
}
