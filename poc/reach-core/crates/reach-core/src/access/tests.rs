use super::*;
use crate::{
    config::Config,
    tests::central::{assembled, config, roster},
    Application,
};
use reach_gateway::member::{
    accounts::{Change, Draft, Grade},
    console::portal::NetworkChange,
};
use reach_netproxy::{
    proxy::{Context, Destinations, Proxy, ProxyConfig},
    Unavailable,
};
use std::{
    collections::HashMap,
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Child, Command, Stdio},
};

/// A policy as a file would give it, for tests of what follows such a file.
impl Access {
    pub(crate) fn of_test(root: &Path, file: PolicyConfig) -> Self {
        let store = StateStore::open(root.join("access-state")).unwrap();
        started(store, file).unwrap()
    }

    /// Takes one certificate away without asking who made the change.
    pub(crate) fn withdraw_in_test(&self, address: &str) {
        made(self, AccessChange::Withdraw(address.into())).unwrap();
    }
}

struct Names(HashMap<&'static str, Vec<&'static str>>);
impl Resolver for Names {
    fn resolve(&self, host: &str) -> Result<Vec<String>, Unavailable> {
        let found = self.0.get(host).ok_or(Unavailable)?;
        Ok(found.iter().map(|address| (*address).into()).collect())
    }
}

fn file(networks: &[&str], names: Option<&[&str]>, pins: &[(&str, &str)]) -> PolicyConfig {
    let texts = |list: &[&str]| list.iter().map(|text| (*text).to_owned()).collect();
    PolicyConfig {
        allow_cidrs: texts(networks),
        allow_hosts: names.map(texts),
        approved_pins: pins
            .iter()
            .map(|(address, pin)| ((*address).into(), (*pin).into()))
            .collect(),
        generic_targets: vec![],
        timeout_ms: 5000,
    }
}

fn started(store: StateStore, file: PolicyConfig) -> io::Result<Access> {
    let names = Names(HashMap::from([
        ("inside.lab", vec!["10.0.0.5"]),
        ("both.lab", vec!["10.0.0.5", "192.168.7.7"]),
        ("public.example", vec!["93.184.216.34"]),
    ]));
    let own = OfConfiguration {
        policy: file.clone(),
        stated: false,
    };
    let prober = Arc::new(OpenSslProber::new("/usr/bin/openssl".into()).unwrap());
    Access::open(store, Arc::new(names), prober, own, file)
}

fn state(root: &Path) -> StateStore {
    StateStore::open(root.join("state")).unwrap()
}

fn pin(byte: u8) -> String {
    reach_netproxy::pin::encode_pin(&[byte; 32])
}

fn made(access: &Access, change: AccessChange) -> Result<String, AccessRefusal> {
    access
        .write("boss", 1, &Settled::As(change), &[], None)
        .map(|(what, _)| what)
}

fn network(text: &str) -> AccessChange {
    AccessChange::Network(NetworkChange::Add(text.into()))
}

fn lists(access: &Access) -> Lists {
    access.standing().unwrap().0.lists
}

#[test]
fn what_is_typed_is_a_network_or_a_name_and_never_this_server() {
    let root = tempfile::tempdir().unwrap();
    let access = started(state(root.path()), file(&[], None, &[])).unwrap();
    let never = AccessRefusal::Network(NetworkRefusal::Never);
    for typed in [
        "127.0.0.1",
        "::1",
        "169.254.169.254",
        "100.100.100.200",
        "126.0.0.0/7",
        "0.0.0.0/1",
        "::/8",
    ] {
        assert_eq!(made(&access, network(typed)), Err(never.clone()), "{typed}");
    }
    assert_eq!(
        made(&access, network("10.1.0.0/16")).unwrap(),
        "10.1.0.0/16"
    );
    assert_eq!(
        made(&access, network("10.1.0.0/16")),
        Err(AccessRefusal::Network(NetworkRefusal::Taken))
    );
    for typed in ["", "*", "*.com", "a b", "a..b", "10.0.0.0/8", "http://"] {
        let name = AccessChange::AddName(typed.into());
        assert_eq!(made(&access, name), Err(AccessRefusal::NameText), "{typed}");
    }
    for (typed, meant) in [
        ("https://App.example.com:8443/login", "app.example.com"),
        ("*.Example.com.", "*.example.com"),
        ("10.1.2.3", "10.1.2.3"),
    ] {
        let name = AccessChange::AddName(typed.into());
        assert_eq!(made(&access, name).unwrap(), meant);
    }
    let policy = access.policy().now().policy.clone();
    assert!(policy.host_allowed("x.example.com") && !policy.host_allowed("example.com"));
    assert!(policy.reaches("10.1.2.3", false) && !policy.reaches("10.2.0.1", false));
    // However much is allowed, the open web reaches nothing private.
    assert!(!policy.reaches("10.1.2.3", true));
}

#[test]
fn every_address_of_a_name_has_to_be_allowed() {
    let root = tempfile::tempdir().unwrap();
    let access = started(state(root.path()), file(&["10.0.0.0/8"], None, &[])).unwrap();
    assert_eq!(access.outside("https://inside.lab"), None);
    let second = AccessRefusal::NetworkOutside(vec!["192.168.7.7".into()]);
    assert_eq!(access.outside("https://both.lab"), Some(second));
    made(&access, network("192.168.7.7")).unwrap();
    assert_eq!(access.outside("https://both.lab"), None);
    made(&access, AccessChange::AddName("inside.lab".into())).unwrap();
    assert_eq!(
        access.outside("https://both.lab"),
        Some(AccessRefusal::NameOutside("both.lab".into()))
    );
    made(&access, AccessChange::EveryName).unwrap();
    assert_eq!(
        access.outside("https://gone.lab"),
        Some(AccessRefusal::Unresolved)
    );
}

#[test]
fn what_an_administrator_chose_outlives_a_restart_and_the_file_is_followed_in_what_it_changes() {
    let root = tempfile::tempdir().unwrap();
    let (first, second) = (pin(1), pin(2));
    let written = file(&["10.0.0.0/8"], Some(&["*.lab"]), &[("a.lab:443", &first)]);
    let access = started(state(root.path()), written.clone()).unwrap();
    // Until somebody changes something the file alone holds, and nothing is written.
    assert_eq!(access.standing().unwrap().1, None);
    made(&access, network("192.168.7.0/24")).unwrap();
    let gone = AccessChange::Network(NetworkChange::Remove("10.0.0.0/8".into()));
    made(&access, gone).unwrap();
    made(&access, AccessChange::AddName("crm.example".into())).unwrap();
    made(&access, AccessChange::Withdraw("a.lab:443".into())).unwrap();
    let chosen = lists(&access);
    let generation = access.policy().now().generation;
    drop(access);

    let access = started(state(root.path()), written.clone()).unwrap();
    assert_eq!(
        lists(&access),
        chosen,
        "the file does not bring anything back"
    );
    assert_eq!(access.policy().now().generation, generation);
    // The file says something new. That is taken over, and nothing else.
    let other = file(
        &["10.0.0.0/8", "172.16.0.0/12"],
        Some(&["*.lab", "*.other"]),
        &[("a.lab:443", &first), ("b.lab:443", &second)],
    );
    let read = access.read_file(Some(other.clone())).unwrap();
    assert_eq!(lists(&access), chosen, "reading changes nothing");
    access.adopt(read).unwrap();
    let now = lists(&access);
    assert_eq!(now.networks, ["192.168.7.0/24", "172.16.0.0/12"]);
    assert_eq!(now.names.unwrap(), ["*.lab", "crm.example", "*.other"]);
    assert_eq!(now.pins, BTreeMap::from([("b.lab:443".into(), second)]));
    assert!(access.policy().now().generation > generation);
    // What it does not say any more goes, and what an administrator added stays.
    let read = access.read_file(Some(written)).unwrap();
    access.adopt(read).unwrap();
    let now = lists(&access);
    assert_eq!(now.networks, ["192.168.7.0/24"]);
    assert!(now.pins.is_empty());
    // A file that is wrong changes nothing.
    let wrong = file(&["10.0.0.0/8"], Some(&["no name"]), &[]);
    assert!(access.read_file(Some(wrong)).is_err());
    assert_eq!(lists(&access).networks, ["192.168.7.0/24"]);
}

#[test]
fn a_state_that_cannot_be_read_changes_nothing_and_stops_a_start() {
    let root = tempfile::tempdir().unwrap();
    let store = state(root.path());
    let written = file(&["10.0.0.0/8"], None, &[]);
    let access = started(store.clone(), written.clone()).unwrap();
    made(&access, network("192.168.7.0/24")).unwrap();
    let before = access.policy().now().generation;
    let mut txn = store.begin().unwrap();
    let kept = txn.get(NAMESPACE, KEY).unwrap().unwrap().to_vec();
    txn.put(NAMESPACE, KEY, b"{\"allowed\":1}".to_vec())
        .unwrap();
    txn.commit().unwrap();
    assert!(access.unreadable());
    assert_eq!(
        made(&access, network("172.16.0.0/12")),
        Err(AccessRefusal::Unavailable)
    );
    assert!(access.read_file(Some(written.clone())).is_err());
    assert_eq!(access.policy().now().generation, before);
    assert!(access.policy().now().policy.reaches("192.168.7.1", false));
    assert!(
        started(store.clone(), written).is_err(),
        "not the file instead"
    );
    let mut txn = store.begin().unwrap();
    txn.put(NAMESPACE, KEY, kept).unwrap();
    txn.commit().unwrap();
    assert!(!access.unreadable());
    made(&access, network("172.16.0.0/12")).unwrap();
}

#[test]
fn two_administrators_lose_nothing_and_the_later_one_is_told() {
    let root = tempfile::tempdir().unwrap();
    let access = started(state(root.path()), file(&["10.0.0.0/8"], None, &[])).unwrap();
    let remove = Settled::As(AccessChange::Network(NetworkChange::Remove(
        "10.0.0.0/8".into(),
    )));
    let nothing = Lost {
        applications: vec![],
        people: 0,
    };
    let seen = review(&lists(&access), &nothing, &[]);
    made(&access, network("192.168.7.0/24")).unwrap();
    let late = access.write("second", 1, &remove, &[], Some((&seen, &[])));
    assert!(matches!(late, Err(AccessRefusal::Changed)));
    assert_eq!(lists(&access).networks, ["10.0.0.0/8", "192.168.7.0/24"]);
    let seen = review(&lists(&access), &nothing, &[]);
    // Looked at again it is done, unless a browser was opened on it meanwhile.
    let opened = ["ann:work:site".to_owned()];
    let other = access.write("second", 1, &remove, &[], Some((&seen, &opened)));
    assert!(matches!(other, Err(AccessRefusal::Changed)));
    assert!(access
        .write("second", 1, &remove, &[], Some((&seen, &[])))
        .is_ok());
    assert_eq!(lists(&access).networks, ["192.168.7.0/24"]);
}

#[test]
fn a_restored_state_brings_back_nothing_that_was_taken_away() {
    let root = tempfile::tempdir().unwrap();
    let store = state(root.path());
    let (first, second) = (pin(1), pin(2));
    let written = file(&["10.0.0.0/8"], Some(&["*.lab"]), &[("a.lab:443", &first)]);
    let access = started(store.clone(), written.clone()).unwrap();
    made(&access, network("192.168.7.0/24")).unwrap();
    let read = store.begin_read().unwrap();
    let before = read.get(NAMESPACE, KEY).unwrap().unwrap().to_vec();
    drop(read);
    let gone = AccessChange::Network(NetworkChange::Remove("10.0.0.0/8".into()));
    made(&access, gone).unwrap();
    made(&access, network("172.16.0.0/12")).unwrap();
    made(&access, AccessChange::RemoveName("*.lab".into())).unwrap();
    made(&access, AccessChange::AddName("app.lab".into())).unwrap();
    let renewed = Settled::Approved {
        address: "a.lab:443".into(),
        pin: second,
    };
    access.write("boss", 1, &renewed, &[], None).unwrap();
    let last = access.policy().now().generation;

    let other = StateStore::open(root.path().join("other")).unwrap();
    let mut restored = other.begin().unwrap();
    restored.put(NAMESPACE, KEY, before).unwrap();
    carry(&store.begin_read().unwrap(), &mut restored, &written).unwrap();
    let kept = Kept::read(&restored).unwrap().unwrap();
    assert_eq!(kept.allowed.networks, ["192.168.7.0/24"]);
    assert_eq!(kept.allowed.names.unwrap(), ["app.lab"]);
    assert!(
        kept.allowed.pins.is_empty(),
        "the old key does not come back"
    );
    assert!(kept.generation > last);
}

/// A server on this machine with a certificate it made itself.
struct Server {
    child: Child,
    port: u16,
}

impl Server {
    fn start(root: &Path, name: &str, port: Option<u16>) -> Self {
        let port = port.unwrap_or_else(|| {
            let free = TcpListener::bind("127.0.0.1:0").unwrap();
            free.local_addr().unwrap().port()
        });
        let (key, cert) = (
            root.join(format!("{name}.key")),
            root.join(format!("{name}.pem")),
        );
        let run = |args: &[&str]| {
            let mut command = Command::new("/usr/bin/openssl");
            command
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            command
        };
        let subject = format!("/CN={name}");
        let made = run(&[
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
            &subject,
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .status()
        .unwrap();
        assert!(made.success());
        let child = run(&["s_server", "-quiet", "-www", "-accept"])
            .arg(format!("127.0.0.1:{port}"))
            .arg("-cert")
            .arg(&cert)
            .arg("-key")
            .arg(&key)
            .spawn()
            .unwrap();
        for _ in 0..200 {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Self { child, port }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// One request to the pages of Reach, as one of the people.
struct Pages {
    app: axum::Router,
    cookies: HashMap<&'static str, String>,
}

impl Pages {
    async fn of(application: &Application) -> Self {
        let auth = &application.auth;
        auth.operate_account(&Change::CreateTeam("lab".into()), None)
            .unwrap();
        let mut pages = Self {
            app: application.router.clone(),
            cookies: HashMap::new(),
        };
        for (id, grade) in [
            ("boss", Grade::ServerAdmin),
            ("lead", Grade::TeamAdmin),
            ("uma", Grade::Member),
        ] {
            let draft = Draft {
                id: id.into(),
                team: Some("lab".into()),
                grade,
                disabled: false,
                engines_off: vec![],
                desktops: None,
            };
            auth.operate_account(&Change::Create(draft), Some("given-by-somebody"))
                .unwrap();
            let given = format!("member={id}&password=given-by-somebody");
            let (_, cookie, _) = pages.send("POST", "/session", "", given).await;
            pages.cookies.insert(id, cookie);
            let own = "current=given-by-somebody&new=only-they-know-it&again=only-they-know-it";
            let cookie = pages.cookies[id].clone();
            pages.send("POST", "/password", &cookie, own.into()).await;
        }
        pages
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        cookie: &str,
        body: String,
    ) -> (u16, String, String) {
        use tower::ServiceExt;
        let kind = if body.starts_with('{') {
            "application/json"
        } else {
            "application/x-www-form-urlencoded"
        };
        let request = axum::http::Request::builder()
            .method(method)
            .uri(format!("/native-login/member{path}"))
            .header("host", "127.0.0.1:4000")
            .header("origin", "https://reach.example")
            .header("content-type", kind)
            .header("cookie", cookie)
            .body(axum::body::Body::from(body))
            .unwrap();
        let (parts, body) = self
            .app
            .clone()
            .oneshot(request)
            .await
            .unwrap()
            .into_parts();
        let text = axum::body::to_bytes(body, 1 << 20).await.unwrap();
        let cookie = parts.headers.get("set-cookie").map_or("", |value| {
            value.to_str().unwrap().split(';').next().unwrap()
        });
        (
            parts.status.as_u16(),
            cookie.to_owned(),
            String::from_utf8(text.to_vec()).unwrap(),
        )
    }

    async fn ask(&self, who: &str, path: &str, body: Value) -> (u16, Value) {
        let (method, text) = if body.is_null() {
            ("GET", String::new())
        } else {
            ("POST", body.to_string())
        };
        let path = format!("/api/{path}");
        let (status, _, text) = self.send(method, &path, &self.cookies[who], text).await;
        (status, serde_json::from_str(&text).unwrap_or_default())
    }
}

/// Opens a connection through a proxy, as a browser of the application would. `None` when the proxy refuses it.
fn tunnel(proxy: &Proxy, port: u16) -> Option<TcpStream> {
    use base64::Engine;
    let (user, password) = proxy.credentials();
    let credentials =
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
    let mut stream = TcpStream::connect(proxy.address()).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        stream,
        "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Authorization: Basic {credentials}\r\n\r\n"
    )
    .unwrap();
    let mut head = [0; 12];
    stream.read_exact(&mut head).ok()?;
    head.ends_with(b"200").then_some(stream)
}

fn over(stream: &mut TcpStream) -> bool {
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).is_ok()
}

/// The way of a DP with a certificate of its own, from the refusal to a connection, with the same running server: its name
/// is allowed, its certificate looked at and approved, it is registered, and all of it is taken away again.
#[tokio::test(flavor = "multi_thread")]
async fn a_private_application_is_allowed_and_taken_away_without_a_restart() {
    let root = tempfile::tempdir().unwrap();
    let mut said = roster(&[("rick", "a")], None);
    said["dp"] =
        json!({"allowCidrs": ["127.0.0.0/8"], "allowHosts": ["*.example"], "approvedPins": {}});
    drop(config(root.path(), &said, false));
    let path = root.path().join("core.json");
    let mut core: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    core["openssl"] = json!("/usr/bin/openssl");
    fs::write(&path, core.to_string()).unwrap();
    let application = assembled(Config::load(&path).unwrap()).unwrap();
    let workers = application.workers.clone();
    let pages = Pages::of(&application).await;
    let server = Server::start(root.path(), "dp-one", None);
    let port = server.port;
    let origin = format!("https://127.0.0.1:{port}");
    let key = format!("127.0.0.1:{port}");
    let area = |action: &str| format!("application-access/{action}");

    // Only a Platform Administrator sees and changes it. Others are told whom to ask, and nothing of the server.
    for who in ["lead", "uma"] {
        assert_eq!(
            pages.ask(who, "application-access", json!(null)).await.0,
            403
        );
        for (action, body) in [
            ("add-network", json!({"value": "10.0.0.0/8"})),
            ("look", json!({"address": origin})),
            ("preview-every-name", json!({})),
        ] {
            assert_eq!(
                pages.ask(who, &area(action), body).await.0,
                403,
                "{who} {action}"
            );
        }
    }
    let add =
        |address: &str| json!({"kind": "dp", "address": address, "account": "ann", "name": ""});
    let (status, told) = pages.ask("uma", "applications/add", add(&origin)).await;
    assert_eq!((status, &told["error"]), (409, &json!("REFUSED")), "{told}");
    assert!(told["message"]
        .as_str()
        .unwrap()
        .contains("Ask a Platform Administrator"));
    assert_eq!(told.get("hint"), None);

    // The name is in the way first.
    let (_, told) = pages.ask("boss", "applications/add", add(&origin)).await;
    assert_eq!(told["error"], "NAME_OUTSIDE", "{told}");
    assert_eq!(told["hint"], "127.0.0.1");
    let name = json!({"value": "127.0.0.1"});
    let (_, impact) = pages
        .ask("boss", &area("preview-add-name"), name.clone())
        .await;
    assert_eq!(impact["applications"], json!([]), "{impact}");
    let (_, told) = pages.ask("boss", &area("add-name"), name).await;
    assert_eq!(told["error"], "STALE", "not without having seen it: {told}");
    let agreed = json!({"value": "127.0.0.1", "review": impact["review"]});
    let (status, told) = pages.ask("boss", &area("add-name"), agreed).await;
    assert_eq!(status, 200, "{told}");

    // Then the certificate, which the server made itself.
    let (_, told) = pages.ask("boss", "applications/add", add(&origin)).await;
    assert_eq!(told["error"], "CERTIFICATE_OUTSIDE", "{told}");
    let look = json!({"address": origin});
    let (_, shown) = pages.ask("boss", &area("look"), look.clone()).await;
    assert_eq!(
        (&shown["address"], &shown["subject"], &shown["issuer"]),
        (&json!(key), &json!("CN=dp-one"), &json!("CN=dp-one")),
        "{shown}"
    );
    assert_eq!(
        (
            &shown["trusted"],
            &shown["namesIt"],
            &shown["approved"],
            &shown["names"]
        ),
        (
            &json!(false),
            &json!(true),
            &json!(null),
            &json!(["127.0.0.1"])
        )
    );
    let approve = |shown: &Value| json!({"address": origin, "certificate": shown["certificate"]});
    let other = json!({"address": origin, "certificate": "0".repeat(64)});
    let (_, told) = pages.ask("boss", &area("preview-approve"), other).await;
    assert_eq!(told["error"], "STALE", "{told}");
    let yes = async |shown: &Value| {
        let mut body = approve(shown);
        let (_, impact) = pages
            .ask("boss", &area("preview-approve"), body.clone())
            .await;
        body["review"] = impact["review"].clone();
        pages.ask("boss", &area("approve"), body).await
    };
    let (status, told) = yes(&shown).await;
    assert_eq!((status, &told["value"]), (200, &json!(key)), "{told}");
    let (status, told) = pages.ask("boss", "applications/add", add(&origin)).await;
    assert_eq!(status, 200, "{told}");
    let (_, seen) = pages.ask("boss", "application-access", json!(null)).await;
    assert_eq!(
        seen["certificates"][0]["applications"],
        json!([key]),
        "{seen}"
    );
    assert_eq!(seen["networks"][0]["applications"], json!([key]));

    // A connection as its browser would have it, and one of a second application that has nothing to do with it.
    let policy = workers.access().policy();
    let site = |port: u16| {
        let registry = workers.registered().0.clone();
        let destinations: Arc<dyn Destinations> = workers.destinations();
        async move {
            let origin = format!("https://127.0.0.1:{port}");
            let target = registry.check(Kind::Dp, origin).await?;
            Ok::<_, Refusal>((
                Proxy::open(ProxyConfig {
                    context: Context::Site {
                        origin: target.origin.clone(),
                        pin: target.pin.clone(),
                        connect_address: target.connect_address.parse().ok(),
                        native_certificate_exception: true,
                    },
                    destinations,
                    probe: Arc::new(OpenSslProber::new("/usr/bin/openssl".into()).unwrap()),
                    diagnostics: None,
                    now_ms: || crate::now() as i64,
                })
                .unwrap(),
                target,
            ))
        }
    };
    let (proxy, target) = site(port).await.unwrap();
    let mut open = tunnel(&proxy, port).expect("connected");
    let holds = |target: &reach_netproxy::Target| {
        policy
            .now()
            .policy
            .upholds(reach_netproxy::Mode::Dp, target)
    };
    assert_eq!(holds(&target), Ok(()));

    // The server gets a new key. It is refused until that one is approved.
    drop(server);
    let _server = Server::start(root.path(), "dp-two", Some(port));
    let test = json!({"id": told["id"]});
    let (_, told) = pages.ask("boss", "applications/test", test.clone()).await;
    assert_eq!(told["error"], "CERTIFICATE_OUTSIDE", "{told}");
    let (_, shown) = pages.ask("boss", &area("look"), look).await;
    assert_eq!(shown["approved"], false, "{shown}");
    assert_eq!(yes(&shown).await.0, 200);
    assert_eq!(holds(&target), Err(reach_netproxy::Lost::Certificate));
    assert_eq!(
        pages.ask("boss", "applications/test", test.clone()).await.0,
        200
    );

    // The network is taken away: it says what for, the connection ends, and nobody opens it any more.
    let (proxy_two, target) = site(port).await.unwrap();
    drop(proxy);
    assert!(over(&mut open));
    let mut open = tunnel(&proxy_two, port).expect("connected");
    let gone = json!({"value": "127.0.0.0/8"});
    let (_, impact) = pages
        .ask("boss", &area("preview-remove-network"), gone)
        .await;
    assert_eq!(
        (&impact["applications"], &impact["people"]),
        (&json!([key]), &json!(1)),
        "{impact}"
    );
    let agreed = json!({"value": "127.0.0.0/8", "review": impact["review"]});
    let (status, told) = pages.ask("boss", &area("remove-network"), agreed).await;
    assert_eq!(status, 200, "{told}");
    assert_eq!(holds(&target), Err(reach_netproxy::Lost::Network));
    assert_eq!(proxy_two.end_out_of_reach(), 1);
    assert!(over(&mut open));
    assert!(
        tunnel(&proxy_two, port).is_none(),
        "not by an old answer either"
    );
    let (_, told) = pages.ask("boss", "applications/test", test).await;
    assert_eq!(told["error"], "NETWORK_OUTSIDE", "{told}");
    assert_eq!(told["hint"], "127.0.0.1");
    let (_, seen) = pages.ask("boss", "application-access", json!(null)).await;
    assert_eq!(seen["outside"], json!([key]), "{seen}");
    // From the portal this server itself is never allowed, whatever the file said before.
    let (_, told) = pages
        .ask("boss", &area("add-network"), json!({"value": "127.0.0.1"}))
        .await;
    assert_eq!(told["error"], "INVALID", "{told}");

    let (_, book) = pages.ask("boss", "audit", json!(null)).await;
    let book = book.to_string();
    for told in [
        "application_name_added",
        "application_certificate_approved",
        "application_network_removed",
        "cannot be opened now",
    ] {
        assert!(book.contains(told), "{told} {book}");
    }
}
