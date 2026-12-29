use super::*;
use crate::pin::encode_pin;
use std::sync::atomic::AtomicU32;

const SPKI: [u8; 32] = [7; 32];

struct Names {
    answers: HashMap<String, Vec<IpAddr>>,
    asked: Mutex<Vec<String>>,
}

impl Destinations for Names {
    fn public(&self, hostname: &str, port: u16) -> Option<Vec<IpAddr>> {
        self.asked
            .lock()
            .unwrap()
            .push(format!("{hostname}:{port}"));
        self.answers.get(hostname).cloned()
    }

    fn site(&self, hostname: &str) -> Option<IpAddr> {
        self.asked.lock().unwrap().push(format!("site:{hostname}"));
        self.answers
            .get(hostname)
            .and_then(|list| list.first().copied())
    }
}

struct Peer {
    spki: [u8; 32],
    error: i32,
    probes: AtomicU32,
}

impl PeerProbe for Peer {
    fn probe(
        &self,
        _address: IpAddr,
        _hostname: &str,
        _port: u16,
        _timeout: Duration,
    ) -> Result<(CertificateFacts, i32), Unavailable> {
        self.probes.fetch_add(1, Ordering::SeqCst);
        Ok((
            CertificateFacts {
                spki_sha256: self.spki,
                not_before_ms: 0,
                not_after_ms: i64::MAX / 4,
            },
            self.error,
        ))
    }
}

fn peer(spki: [u8; 32], error: i32) -> Arc<Peer> {
    Arc::new(Peer {
        spki,
        error,
        probes: AtomicU32::new(0),
    })
}

fn clock() -> i64 {
    1_000
}

/// An upstream that counts connections and echoes every byte.
struct Echo {
    port: u16,
    accepted: Arc<AtomicU32>,
}

fn echo() -> Echo {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicU32::new(0));
    let count = Arc::clone(&accepted);
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            count.fetch_add(1, Ordering::SeqCst);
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
    Echo { port, accepted }
}

fn names(entries: &[(&str, &str)]) -> Arc<Names> {
    Arc::new(Names {
        answers: entries
            .iter()
            .map(|(name, address)| ((*name).to_owned(), vec![address.parse().unwrap()]))
            .collect(),
        asked: Mutex::new(Vec::new()),
    })
}

fn public(destinations: Arc<Names>) -> Proxy {
    Proxy::open(ProxyConfig {
        context: Context::Public,
        destinations,
        probe: peer(SPKI, 0),
        diagnostics: None,
        now_ms: clock,
    })
    .unwrap()
}

fn site(port: u16, probe: Arc<Peer>, destinations: Arc<Names>) -> Proxy {
    Proxy::open(ProxyConfig {
        context: Context::Site {
            origin: format!("https://127.0.0.1:{port}"),
            pin: encode_pin(&SPKI),
            connect_address: None,
            native_certificate_exception: true,
        },
        destinations,
        probe,
        diagnostics: None,
        now_ms: clock,
    })
    .unwrap()
}

fn authorization(proxy: &Proxy) -> String {
    let (user, password) = proxy.credentials();
    format!("Basic {}", base64(format!("{user}:{password}").as_bytes()))
}

fn status_of(stream: &mut TcpStream) -> String {
    let mut buffer = Vec::new();
    let mut byte = [0u8; 1];
    while !buffer.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).unwrap_or(0) == 0 {
            break;
        }
        buffer.push(byte[0]);
    }
    String::from_utf8_lossy(&buffer)
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .nth(1)
        .unwrap_or("")
        .to_owned()
}

fn connect(proxy: &Proxy, authority: &str, auth: Option<&str>) -> (TcpStream, String) {
    let mut stream = TcpStream::connect(proxy.address()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let credentials = auth.map_or(String::new(), |value| {
        format!("Proxy-Authorization: {value}\r\n")
    });
    write!(
        stream,
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{credentials}\r\n"
    )
    .unwrap();
    let status = status_of(&mut stream);
    (stream, status)
}

fn echoed(stream: &mut TcpStream) -> bool {
    stream.write_all(b"ping").unwrap();
    let mut back = [0u8; 4];
    stream.read_exact(&mut back).is_ok() && &back == b"ping"
}

#[test]
fn a_public_authority_is_dialled_at_the_decided_address_and_relayed() {
    let upstream = echo();
    let destinations = names(&[("public.test", "127.0.0.1")]);
    let proxy = public(Arc::clone(&destinations));
    let auth = authorization(&proxy);
    let (mut stream, status) = connect(
        &proxy,
        &format!("public.test:{}", upstream.port),
        Some(&auth),
    );
    assert_eq!(status, "200");
    assert!(echoed(&mut stream));
    assert_eq!(upstream.accepted.load(Ordering::SeqCst), 1);
    assert_eq!(
        destinations.asked.lock().unwrap().as_slice(),
        [format!("public.test:{}", upstream.port)]
    );
}

#[test]
fn nothing_is_decided_or_dialled_without_the_proxy_credentials() {
    let upstream = echo();
    let destinations = names(&[("public.test", "127.0.0.1")]);
    let proxy = public(Arc::clone(&destinations));
    let authority = format!("public.test:{}", upstream.port);
    assert_eq!(connect(&proxy, &authority, None).1, "407");
    assert_eq!(
        connect(&proxy, &authority, Some("Basic aXNvYzp3cm9uZw==")).1,
        "407"
    );
    let (user, _) = proxy.credentials();
    let near = format!("Basic {}", base64(format!("{user}:x").as_bytes()));
    assert_eq!(connect(&proxy, &authority, Some(&near)).1, "407");
    assert!(destinations.asked.lock().unwrap().is_empty());
    assert_eq!(upstream.accepted.load(Ordering::SeqCst), 0);
}

#[test]
fn a_refused_destination_is_never_dialled_and_is_remembered_as_denied() {
    let upstream = echo();
    let proxy = public(names(&[]));
    let auth = authorization(&proxy);
    let (_, status) = connect(
        &proxy,
        &format!("denied.test:{}", upstream.port),
        Some(&auth),
    );
    assert_eq!(status, "403");
    assert_eq!(upstream.accepted.load(Ordering::SeqCst), 0);
    assert!(proxy.destination_denied("denied.test", upstream.port));
    assert!(!proxy.destination_denied("other.test", upstream.port));
}

#[test]
fn malformed_authorities_are_refused() {
    let proxy = public(names(&[("public.test", "127.0.0.1")]));
    let auth = authorization(&proxy);
    for authority in [
        "public.test",
        "public.test:0",
        "public.test:99999",
        "user@public.test:443",
        "public.test:443/path",
        "pub%lic.test:443",
        "-bad-.test:443",
        ":443",
    ] {
        assert_eq!(
            connect(&proxy, authority, Some(&auth)).1,
            "403",
            "{authority}"
        );
    }
}

#[test]
fn a_registered_site_is_tunnelled_only_after_its_pin_is_checked() {
    let upstream = echo();
    let probe = peer(SPKI, -202);
    let proxy = site(upstream.port, Arc::clone(&probe), names(&[]));
    let auth = authorization(&proxy);
    let authority = format!("127.0.0.1:{}", upstream.port);
    let (mut stream, status) = connect(&proxy, &authority, Some(&auth));
    assert_eq!(status, "200");
    assert!(echoed(&mut stream));
    // A second connection reuses the approval for the same address.
    let (_, again) = connect(&proxy, &authority, Some(&auth));
    assert_eq!(again, "200");
    assert_eq!(probe.probes.load(Ordering::SeqCst), 1);
}

#[test]
fn a_peer_with_another_key_never_reaches_the_tunnel() {
    let upstream = echo();
    let proxy = site(upstream.port, peer([9; 32], 0), names(&[]));
    let auth = authorization(&proxy);
    let (mut stream, status) =
        connect(&proxy, &format!("127.0.0.1:{}", upstream.port), Some(&auth));
    assert_eq!(status, "403");
    assert!(stream.write_all(b"ping").is_err() || stream.read(&mut [0u8; 4]).unwrap_or(0) == 0);
    // The probe is injected, so the only way the upstream could be reached is a tunnel.
    assert_eq!(upstream.accepted.load(Ordering::SeqCst), 0);
}

#[test]
fn a_registered_site_admits_only_its_port_and_443_in_canonical_form() {
    let upstream = echo();
    let proxy = site(
        upstream.port,
        peer(SPKI, 0),
        names(&[("cdn.test", "127.0.0.1")]),
    );
    let auth = authorization(&proxy);
    let other = if upstream.port == 8443 { 8444 } else { 8443 };
    assert_eq!(
        connect(&proxy, &format!("cdn.test:{other}"), Some(&auth)).1,
        "403"
    );
    assert_eq!(
        connect(&proxy, &format!("cdn.test.:{}", upstream.port), Some(&auth)).1,
        "403"
    );
    // A resource host of the page on the site's own port is decided in the site's form.
    let (mut stream, status) = connect(&proxy, &format!("cdn.test:{}", upstream.port), Some(&auth));
    assert_eq!(status, "200");
    assert!(echoed(&mut stream));
}

#[test]
fn a_full_authority_table_forgets_the_one_unused_longest_and_refuses_nobody() {
    let upstream = echo();
    let known: Vec<String> = (0..80).map(|index| format!("h{index}.test")).collect();
    let proxy = site(
        upstream.port,
        peer(SPKI, 0),
        Arc::new(Names {
            answers: known
                .iter()
                .map(|name| (name.clone(), vec!["127.0.0.1".parse().unwrap()]))
                .collect(),
            asked: Mutex::new(Vec::new()),
        }),
    );
    let auth = authorization(&proxy);
    let port = upstream.port;
    let ask = |name: &str| connect(&proxy, &format!("{name}:{port}"), Some(&auth)).1;
    for name in &known {
        assert_eq!(ask(name), "200", "{name}");
    }
    let table = || proxy.shared.entries.lock().unwrap();
    assert_eq!(table().len(), MAX_AUTHORITIES);
    assert!(!table().contains_key(&format!("h0.test:{port}")));
    assert!(table().contains_key(&format!("h79.test:{port}")));
    // The registered origin still holds its pin, and a forgotten host is simply asked for again.
    assert!(table()[&format!("127.0.0.1:{port}")].verifier.is_some());
    assert_eq!(ask("h0.test"), "200");
}

#[test]
fn an_authority_still_being_decided_is_never_forgotten() {
    let proxy = public(names(&[]));
    let first = admit(&proxy.shared, "first.test:443").unwrap();
    for index in 0..MAX_AUTHORITIES * 2 {
        admit(&proxy.shared, &format!("h{index}.test:443")).unwrap();
    }
    let table = || proxy.shared.entries.lock().unwrap();
    assert!(table().contains_key(&first.key));
    assert_eq!(table().len(), MAX_AUTHORITIES);
    drop(first);
    admit(&proxy.shared, "last.test:443").unwrap();
    assert!(!table().contains_key("first.test:443"));
}

#[test]
fn the_relay_silent_longest_gives_way_and_a_busy_one_does_not() {
    let upstream = echo();
    let proxy = public(names(&[("one.test", "127.0.0.1")]));
    let auth = authorization(&proxy);
    let target = format!("one.test:{}", upstream.port);
    let (mut silent, _) = connect(&proxy, &target, Some(&auth));
    let (mut busy, _) = connect(&proxy, &target, Some(&auth));
    assert!(echoed(&mut silent));
    thread::sleep(Duration::from_millis(300));
    assert!(echoed(&mut busy));
    assert!(!proxy.shared.make_room(Duration::from_secs(30)));
    assert!(proxy.shared.make_room(Duration::from_millis(200)));
    silent
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    assert_eq!(silent.read(&mut [0u8; 1]).unwrap(), 0);
    assert!(echoed(&mut busy));
}

#[test]
fn a_direction_that_ended_waits_for_the_other_only_while_it_moves() {
    let relay = Relay::new();
    let started = Instant::now();
    assert!(!relay.end_direction(Duration::from_millis(50)));
    assert!(started.elapsed() >= Duration::from_millis(50));

    let relay = Relay::new();
    let other = Arc::clone(&relay);
    let other = thread::spawn(move || {
        for _ in 0..6 {
            thread::sleep(Duration::from_millis(100));
            other.moved();
        }
        other.end_direction(Duration::from_millis(400))
    });
    // Longer than the limit in all, never silent for that long.
    assert!(relay.end_direction(Duration::from_millis(400)));
    assert!(other.join().unwrap());
}

/// What a public page's plain request gets back when the server answers `response`.
fn plain_answer(response: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut byte = [0u8; 1];
        while !request.ends_with(b"\r\n\r\n") && stream.read(&mut byte).unwrap() == 1 {
            request.push(byte[0]);
        }
        stream.write_all(response.as_bytes()).unwrap();
    });
    let proxy = public(names(&[("page.test", "127.0.0.1")]));
    let mut stream = TcpStream::connect(proxy.address()).unwrap();
    write!(
        stream,
        "GET http://page.test:{port}/ HTTP/1.1\r\nHost: page.test:{port}\r\nProxy-Authorization: {}\r\n\r\n",
        authorization(&proxy)
    )
    .unwrap();
    let mut answer = String::new();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.read_to_string(&mut answer).unwrap();
    server.join().unwrap();
    answer
}

#[test]
fn a_plain_answer_that_is_over_leaves_nothing_open() {
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = upstream.local_addr().unwrap().port();
    thread::spawn(move || {
        let (mut stream, _) = upstream.accept().unwrap();
        let mut head = [0u8; 4096];
        let _ = stream.read(&mut head).unwrap();
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
    });
    let proxy = public(names(&[("plain.test", "127.0.0.1")]));
    let mut stream = TcpStream::connect(proxy.address()).unwrap();
    write!(
        stream,
        "GET http://plain.test:{port}/ HTTP/1.1\r\nHost: plain.test\r\nProxy-Authorization: {}\r\n\r\n",
        authorization(&proxy)
    )
    .unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    assert!(answer.ends_with("ok"), "{answer}");
    let deadline = Instant::now() + Duration::from_secs(5);
    while proxy.live_sockets() > 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(proxy.live_sockets(), 0);
}

#[test]
fn a_chunked_answer_keeps_the_header_that_says_so() {
    let answer = plain_answer(concat!(
        "HTTP/1.1 200 OK\r\nConnection: transfer-encoding, x-own\r\nX-Own: 1\r\n",
        "Content-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    ));
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    assert_eq!(body, "5\r\nhello\r\n0\r\n\r\n");
    let lines: Vec<&str> = head.split("\r\n").collect();
    assert_eq!(
        lines,
        [
            "HTTP/1.1 200 OK",
            "transfer-encoding: chunked",
            "Connection: close"
        ]
    );
}

#[test]
fn a_page_cannot_claim_a_refusal_behind_an_interim_answer() {
    let answer = plain_answer(concat!(
        "HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n",
        "HTTP/1.1 403 Forbidden\r\nX-Isoc-Destination-Denied: 1\r\nContent-Length: 2\r\n\r\nno"
    ));
    assert_eq!(
        answer,
        "HTTP/1.1 403 Forbidden\r\ncontent-length: 2\r\nConnection: close\r\n\r\nno"
    );
}

#[test]
fn closing_wakes_the_accept_thread_at_once() {
    let proxy = public(names(&[]));
    let started = Instant::now();
    proxy.close();
    assert!(started.elapsed() < Duration::from_millis(900));
    assert!(TcpStream::connect(proxy.address()).is_err());
}

#[test]
fn the_socket_cap_is_enforced_and_close_tears_everything_down() {
    let proxy = public(names(&[]));
    let mut idle = Vec::new();
    for _ in 0..MAX_SOCKETS {
        idle.push(TcpStream::connect(proxy.address()).unwrap());
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while proxy.live_sockets() < MAX_SOCKETS && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(proxy.live_sockets(), MAX_SOCKETS);
    let mut over = TcpStream::connect(proxy.address()).unwrap();
    over.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    // Closed at once, not left waiting for a request header (a timeout is the failure).
    let closed = match over.read(&mut [0u8; 1]) {
        Ok(0) => true,
        Ok(_) => false,
        Err(error) => !matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ),
    };
    assert!(closed, "the 257th is closed unserved");
    assert!(proxy.close_confirmed(Duration::from_secs(5)));
    assert_eq!(proxy.live_sockets(), 0);
    assert!(proxy.close_confirmed(Duration::ZERO));
    for stream in &mut idle {
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        assert_eq!(
            stream.read(&mut [0u8; 1]).unwrap_or(0),
            0,
            "an idle socket is closed"
        );
    }
}

#[test]
fn closure_is_not_confirmed_while_a_handler_is_still_running() {
    // A tracked handler which has not yet returned must not count as drained,
    // even though admission and its sockets were already closed.
    let proxy = public(names(&[]));
    let stream = TcpStream::connect(proxy.address()).unwrap();
    let held = Tracked::new(&proxy.shared, &stream, None).unwrap();
    assert!(!proxy.close_confirmed(Duration::from_millis(10)));
    assert!(proxy.live_sockets() > 0);
    drop(held);
    assert!(proxy.close_confirmed(Duration::from_secs(2)));
    assert_eq!(proxy.live_sockets(), 0);
}

#[test]
fn a_plain_http_request_of_a_public_page_is_relayed_without_hop_headers() {
    check_relay("/a?b=1");
}

#[test]
fn escaped_path_and_query_reach_the_server_unchanged() {
    check_relay("/a%20b/%E2%82%AC?q=x%26y%23z");
}

fn check_relay(target: &str) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(String::new()));
    let seen_by_server = Arc::clone(&seen);
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buffer = vec![0u8; 4096];
        let n = stream.read(&mut buffer).unwrap();
        *seen_by_server.lock().unwrap() = String::from_utf8_lossy(&buffer[..n]).into_owned();
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nX-Isoc-Destination-Denied: 1\r\nContent-Length: 2\r\n\r\nok",
            )
            .unwrap();
    });
    let proxy = public(names(&[("page.test", "127.0.0.1")]));
    let auth = authorization(&proxy);
    let mut stream = TcpStream::connect(proxy.address()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        stream,
        "GET http://page.test:{port}{target} HTTP/1.1\r\nHost: page.test:{port}\r\nProxy-Authorization: {auth}\r\nProxy-Connection: keep-alive\r\nAccept: text/html\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
    assert!(response.ends_with("ok"));
    assert!(!response
        .to_ascii_lowercase()
        .contains("x-isoc-destination-denied"));
    let request = seen.lock().unwrap().clone();
    assert!(
        request.starts_with(&format!("GET {target} HTTP/1.1\r\n")),
        "{request}"
    );
    assert!(request.contains(&format!("Host: page.test:{port}")));
    assert!(!request.to_ascii_lowercase().contains("proxy-"));
    assert!(request.contains("accept: text/html"));
}

#[test]
fn a_registered_site_does_not_relay_plain_http() {
    let proxy = site(8443, peer(SPKI, 0), names(&[]));
    let auth = authorization(&proxy);
    let mut stream = TcpStream::connect(proxy.address()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        stream,
        "GET http://127.0.0.1:8443/ HTTP/1.1\r\nHost: 127.0.0.1\r\nProxy-Authorization: {auth}\r\n\r\n"
    )
    .unwrap();
    assert_eq!(status_of(&mut stream), "403");
}

/// The worker's own question to the proxy ("was this authority just refused?"), sent over loopback with the
/// proxy credentials. Returns the status and the answer header.
fn denied_query(proxy: &Proxy, authority: &str, auth: Option<&str>) -> (String, Option<String>) {
    let mut stream = TcpStream::connect(proxy.address()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let credentials = auth.map_or(String::new(), |value| {
        format!("Proxy-Authorization: {value}\r\n")
    });
    write!(
        stream,
        "GET /isoc/denied/{authority} HTTP/1.1\r\nHost: proxy\r\n{credentials}\r\n"
    )
    .unwrap();
    let mut text = String::new();
    let _ = stream.read_to_string(&mut text);
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("")
        .to_owned();
    let answer = text.lines().find_map(|line| {
        line.to_ascii_lowercase()
            .strip_prefix("x-isoc-denied:")
            .map(|value| value.trim().to_owned())
    });
    (status, answer)
}

#[test]
fn the_worker_can_ask_the_proxy_whether_an_authority_was_just_refused() {
    let upstream = echo();
    let proxy = public(names(&[("fine.test", "127.0.0.1")]));
    let auth = authorization(&proxy);
    let denied = format!("denied.test:{}", upstream.port);
    let (_, status) = connect(&proxy, &denied, Some(&auth));
    assert_eq!(status, "403");
    assert_eq!(
        denied_query(&proxy, &denied, Some(&auth)),
        ("200".to_owned(), Some("1".to_owned()))
    );
    // Trailing dot and bracketed forms are the same authority as the browser's.
    assert_eq!(
        denied_query(
            &proxy,
            &format!("denied.test.:{}", upstream.port),
            Some(&auth)
        )
        .1,
        Some("1".to_owned())
    );
    assert_eq!(
        denied_query(
            &proxy,
            &format!("other.test:{}", upstream.port),
            Some(&auth)
        )
        .1,
        Some("0".to_owned())
    );
    // Malformed questions are "not denied", never an error that could look like a verdict.
    for question in [
        "nothing",
        "denied.test:0",
        "denied.test:99999",
        ":80",
        "a%20b:80",
    ] {
        assert_eq!(
            denied_query(&proxy, question, Some(&auth)).1,
            Some("0".to_owned()),
            "{question}"
        );
    }
}

#[test]
fn the_denial_question_needs_the_proxy_credentials_and_is_not_a_relay() {
    let upstream = echo();
    let proxy = public(names(&[]));
    let auth = authorization(&proxy);
    let denied = format!("denied.test:{}", upstream.port);
    let _ = connect(&proxy, &denied, Some(&auth));
    let (status, answer) = denied_query(&proxy, &denied, None);
    assert_eq!(status, "407");
    assert_eq!(answer, None, "an unauthenticated caller learns nothing");
    let (status, answer) = denied_query(&proxy, &denied, Some("Basic wrong"));
    assert_eq!(status, "407");
    assert_eq!(answer, None);
}

#[test]
fn a_registered_site_proxy_answers_the_denial_question_too() {
    let upstream = echo();
    let proxy = site(upstream.port, peer(SPKI, 0), names(&[]));
    let auth = authorization(&proxy);
    assert_eq!(
        denied_query(&proxy, "elsewhere.test:443", Some(&auth)).1,
        Some("0".to_owned())
    );
}

#[test]
fn every_connection_the_proxy_accepts_is_counted() {
    let upstream = echo();
    let proxy = public(names(&[("fine.test", "127.0.0.1")]));
    assert_eq!(proxy.accepted_connections(), 0);
    let auth = authorization(&proxy);
    let (_, status) = connect(&proxy, &format!("fine.test:{}", upstream.port), Some(&auth));
    assert_eq!(status, "200");
    let (_, refused) = connect(&proxy, "fine.test:1", None);
    assert_eq!(refused, "407");
    assert_eq!(proxy.accepted_connections(), 2);
}

/// Two applications of one member's browser context lie at two addresses, and one of them is not allowed any more.
#[test]
fn a_change_ends_the_connections_to_what_is_not_allowed_any_more_and_no_other() {
    struct Some(Mutex<Vec<IpAddr>>);
    impl Destinations for Some {
        fn public(&self, hostname: &str, _port: u16) -> Option<Vec<IpAddr>> {
            // It decided a moment ago: what is allowed now is asked about the connection itself.
            Option::Some(vec![hostname.parse().unwrap()])
        }
        fn site(&self, hostname: &str) -> Option<IpAddr> {
            hostname.parse().ok()
        }
        fn holds(&self, address: IpAddr, public: bool) -> bool {
            assert!(public);
            self.0.lock().unwrap().contains(&address)
        }
    }
    let serve = |address: &str| {
        let listener = TcpListener::bind((address, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicU32::new(0));
        let count = accepted.clone();
        thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                count.fetch_add(1, Ordering::SeqCst);
                thread::spawn(move || {
                    let mut buffer = [0u8; 4];
                    while stream.read_exact(&mut buffer).is_ok() {
                        let _ = stream.write_all(&buffer);
                    }
                });
            }
        });
        (format!("{address}:{port}"), accepted)
    };
    let ((stays, _), (goes, accepted)) = (serve("127.0.0.1"), serve("127.0.0.2"));
    let allowed = |list: &[&str]| list.iter().map(|a| a.parse().unwrap()).collect::<Vec<_>>();
    let destinations = Arc::new(Some(Mutex::new(allowed(&["127.0.0.1", "127.0.0.2"]))));
    let proxy = Proxy::open(ProxyConfig {
        context: Context::Public,
        destinations: destinations.clone(),
        probe: peer(SPKI, 0),
        diagnostics: None,
        now_ms: clock,
    })
    .unwrap();
    let auth = authorization(&proxy);
    let (mut one, _) = connect(&proxy, &stays, Option::Some(&auth));
    let (mut two, _) = connect(&proxy, &goes, Option::Some(&auth));
    assert!(echoed(&mut one) && echoed(&mut two));
    assert_eq!(proxy.end_out_of_reach(), 0, "nothing changed");
    *destinations.0.lock().unwrap() = allowed(&["127.0.0.1"]);
    assert_eq!(proxy.end_out_of_reach(), 1);
    assert_eq!(two.read(&mut [0u8; 4]).unwrap_or(0), 0);
    assert!(echoed(&mut one), "the other one goes on");
    let (_, status) = connect(&proxy, &goes, Option::Some(&auth));
    assert_ne!(status, "200");
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "it is not dialled either"
    );
}
