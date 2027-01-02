//! Replays the CONNECT admissions frozen from the Node in-process proxy (public context) against the
//! Rust proxy, over real loopback sockets with the same scripted resolver and the same echo upstream.
//! `contract/gen_netproxy_proxy_vectors.mjs` produced the vectors; any difference is listed in
//! `KNOWN_DIVERGENCES` with its reason, and an entry that no longer differs fails the test.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use reach_netproxy::proxy::{Context, Destinations, PeerProbe, Proxy, ProxyConfig};
use reach_netproxy::{CertificateFacts, Unavailable};
use serde_json::Value;

/// (authority template, what Node answers, what Rust answers, why). Empty when the two agree everywhere.
const KNOWN_DIVERGENCES: &[(&str, &str, &str, &str)] = &[
    // A dotted name that is not four octets: Chromium reads it as an IPv4 literal ("1.2.3" is 1.2.0.3), so the
    // Rust proxy refuses it before asking for a decision. Node only refuses it if its resolver does. Stricter.
    (
        "1.2.3:{port}",
        "200",
        "403",
        "dotted-numeric name that is not an IP literal",
    ),
    // Non-ASCII hosts: both refuse (Chromium always sends the punycode form); only the status code differs.
    (
        "bücher.example:{port}",
        "400",
        "403",
        "non-ASCII host refused by both",
    ),
    // The upstream refuses the connection: Node drops the client without a status, Rust answers 502. Neither tunnels.
    (
        "ok.test:1",
        "none",
        "502",
        "upstream connection failure, Rust is more explicit",
    ),
];

/// A name beginning "denied" is refused; every other name is the loopback address.
struct Scripted;

impl Destinations for Scripted {
    fn public(&self, hostname: &str, _port: u16) -> Option<Vec<IpAddr>> {
        (!hostname.starts_with("denied")).then(|| vec!["127.0.0.1".parse().unwrap()])
    }

    fn site(&self, _hostname: &str) -> Option<IpAddr> {
        None
    }
}

struct NoPeer;

impl PeerProbe for NoPeer {
    fn probe(
        &self,
        _address: IpAddr,
        _hostname: &str,
        _port: u16,
        _timeout: Duration,
    ) -> Result<(CertificateFacts, i32), Unavailable> {
        Err(Unavailable)
    }
}

fn clock() -> i64 {
    1_000
}

fn echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut stream = stream;
                let mut buffer = [0u8; 1024];
                while let Ok(n) = stream.read(&mut buffer) {
                    if n == 0 || stream.write_all(&buffer[..n]).is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let value = chunk.iter().enumerate().fold(0u32, |acc, (i, byte)| {
            acc | u32::from(*byte) << (16 - 8 * i)
        });
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(value >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// What a client sees after `CONNECT authority`: the status code, `200` only when the tunnel also echoed.
fn outcome(proxy: &Proxy, authority: &str) -> String {
    let (user, password) = proxy.credentials();
    let mut stream = TcpStream::connect(proxy.address()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write!(
        stream,
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic {}\r\n\r\n",
        base64(format!("{user}:{password}").as_bytes())
    )
    .unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).unwrap_or(0) == 0 {
            break;
        }
        head.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&head);
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("none")
        .to_owned();
    if status != "200" {
        return status;
    }
    stream.write_all(b"ping").unwrap();
    let mut back = [0u8; 4];
    if stream.read_exact(&mut back).is_ok() && &back == b"ping" {
        "200".to_owned()
    } else {
        "200-no-echo".to_owned()
    }
}

#[test]
fn a_public_connect_is_admitted_like_the_node_proxy_admits_it() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../contract/netproxy-proxy.vectors.json");
    let vectors: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(vectors["context"], "public");
    let upstream = echo();
    let proxy = Proxy::open(ProxyConfig {
        context: Context::Public,
        destinations: Arc::new(Scripted),
        probe: Arc::new(NoPeer),
        diagnostics: None,
        now_ms: clock,
    })
    .unwrap();
    let mut differences: BTreeMap<String, (String, String)> = BTreeMap::new();
    let cases = vectors["cases"].as_array().unwrap();
    assert!(cases.len() >= 40, "the vector file is unexpectedly small");
    for case in cases {
        let template = case["authority"].as_str().unwrap();
        let node = case["status"].as_str().unwrap();
        let rust = outcome(&proxy, &template.replace("{port}", &upstream.to_string()));
        if rust != node {
            differences.insert(template.to_owned(), (node.to_owned(), rust));
        }
    }
    let expected: BTreeMap<String, (String, String)> = KNOWN_DIVERGENCES
        .iter()
        .map(|(authority, node, rust, _)| {
            (
                (*authority).to_owned(),
                ((*node).to_owned(), (*rust).to_owned()),
            )
        })
        .collect();
    assert_eq!(
        differences, expected,
        "authority → (Node answer, Rust answer) differs from the recorded divergences"
    );
}
