use axum::{
    body::{to_bytes, Body},
    http::{HeaderMap, Method, Request},
    Router,
};
use futures_util::future::BoxFuture;
use reach_gateway::{
    client_metadata::{
        parse_id, Fetch, FetchFailed, FetchRequest, FetchResponse, MetadataResolver,
    },
    confirmation::{Decision, Impact, Scope, Store},
    member::{
        console::{Console, SiteActivation, Workspace, PREFIX},
        hash_invitation, Config, MemberAuth, MemberRecord,
    },
    oauth::{
        Approval, CallbackPolicy, ClientMetadata, Discovery, Enrollment, EnrollmentConfig,
        EnrollmentRuntime, GrantEnd, StoredGrant,
    },
    sites::{Destination, Registry},
};
use reach_netproxy::{DpPolicy, Observed, PolicyConfig, Prober, Resolver, Unavailable};
use serde_json::{json, Value};
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

const ORIGIN: &str = "https://gateway.example.test";
const CALLBACK: &str = "https://client.example.test/callback";
const TARGET: &str = "https://app.example.test";
const PIN: &str = "sha256//AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const MARKER: &str = "synthetic-credential-marker";
static MEMBER_CLOCK: AtomicU64 = AtomicU64::new(1000);
static CONSENT_CLOCK: AtomicU64 = AtomicU64::new(1000);
static METADATA_CLOCK: AtomicU64 = AtomicU64::new(0);
static CONFIRMATION_CLOCK: AtomicU64 = AtomicU64::new(1000);

fn fixture() -> Value {
    serde_json::from_str(include_str!(
        "../../../contract/gateway_browser.vectors.json"
    ))
    .unwrap()
}

struct TestWorkspace(std::sync::atomic::AtomicBool);
impl Workspace for TestWorkspace {
    fn revoke<'a>(&'a self, _: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async { true })
    }
    fn activate<'a>(&'a self, member: &'a str, _: &'a str) -> BoxFuture<'a, SiteActivation> {
        Box::pin(async move {
            assert_eq!(member, "alice");
            if self.0.swap(true, Ordering::Relaxed) {
                SiteActivation::Login(format!(
                    "{ORIGIN}/native-login/site-add?request=11111111-2222-3333-4444-555555555555"
                ))
            } else {
                SiteActivation::ConnectViaAssistant
            }
        })
    }
    fn close_site<'a>(&'a self, _: &'a str, _: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async { true })
    }
}

struct Answers(Vec<String>);
impl Resolver for Answers {
    fn resolve(&self, _: &str) -> Result<Vec<String>, Unavailable> {
        Ok(self.0.clone())
    }
}

struct Probe;
impl Prober for Probe {
    fn probe(
        &self,
        address: &str,
        hostname: &str,
        port: u16,
        _: u64,
    ) -> Result<Observed, Unavailable> {
        assert_eq!(
            (address, hostname, port),
            ("104.18.1.1", "app.example.test", 443)
        );
        Ok(Observed {
            authorized: true,
            hostname_ok: true,
            pin: PIN.into(),
        })
    }
}

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("reach-gateway-browser-{}", Uuid::new_v4()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn record(id: &str, code: &str) -> MemberRecord {
    MemberRecord {
        id: id.into(),
        code_hash: hash_invitation(code).unwrap(),
    }
}

fn invitation(member: &str) -> String {
    member.repeat(10)
}

fn console(clock: fn() -> u64, idle_ms: u64) -> Console {
    let mut config = Config::new(ORIGIN.into());
    config.clock = clock;
    config.idle_ms = idle_ms;
    config.max_failures = 2;
    config.lockout_ms = 1000;
    let auth = MemberAuth::new(
        config,
        &[
            record("alice", &invitation("alice")),
            record("bobby", &invitation("bobby")),
        ],
    )
    .unwrap();
    Console::new(
        auth,
        Arc::new(TestWorkspace(Default::default())),
        60_000,
        2,
        2,
    )
    .unwrap()
}

struct Exchange {
    status: u16,
    headers: HeaderMap,
    body: String,
}
impl Exchange {
    fn cookie(&self, key: &str) -> String {
        self.headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find(|value| value.starts_with(key))
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .into()
    }

    fn token(&self, prefix: &str) -> String {
        self.body.split_once(prefix).unwrap().1[..43].into()
    }

    fn compare(&self, key: &str, expected: &Value) {
        assert_eq!(self.status, expected["status"], "{key}");
        let mut body = self.body.clone();
        let mut cookies = Vec::new();
        for cookie in self.headers.get_all("set-cookie") {
            assert!(cookie.is_sensitive(), "{key}");
            let cookie = cookie.to_str().unwrap();
            let (name, rest) = cookie.split_once('=').unwrap();
            let (value, attributes) = rest.split_once(';').unwrap();
            let value = if value.len() == 43 { "<opaque>" } else { value };
            cookies.push(format!("{name}={value};{attributes}"));
        }
        // Node appends the same renewal each time it rechecks session ownership.
        cookies.dedup();
        let mut expected_cookies = expected["cookies"].as_array().unwrap().clone();
        expected_cookies.dedup();
        assert_eq!(json!(cookies), json!(expected_cookies), "{key}");
        // The Core says itself what a person can do about a connection that is not made, and leads one who is signed in
        // straight on. The Node reference had one line of text for all of it. The status and every other header stay.
        let refused = expected["body"] == "Connection approval unavailable.";
        let own_words = refused || key == "sign_in_required";
        for (header, value) in expected["headers"].as_object().unwrap() {
            if refused && header == "content-type" {
                assert_eq!(self.headers[header], "text/html; charset=utf-8", "{key}");
                continue;
            }
            // The Core's pages have a look of their own, from its own style sheet and icon.
            let given = self.headers.get(header).and_then(|v| v.to_str().ok());
            assert_eq!(
                given.map(|given| given.replace("; style-src 'self'; img-src 'self'", "")),
                value
                    .as_str()
                    .map(|value| value.replace("; img-src 'self'", "")),
                "{key} {header}"
            );
        }
        for prefix in ["?resume=", "name=\"request\" value=\""] {
            if let Some((_, suffix)) = body.split_once(prefix) {
                if let Some(token) = suffix.get(..43) {
                    body = body.replace(&format!("{prefix}{token}"), &format!("{prefix}<opaque>"));
                }
            }
        }
        let site_prefix = "name=\"site_id\" value=\"";
        if let Some((_, suffix)) = body.split_once(site_prefix) {
            let id = suffix[..36].to_owned();
            body = body.replace(
                &format!("{site_prefix}{id}"),
                &format!("{site_prefix}<site>"),
            );
            body = body.replace(&format!("id=\"site-{id}\""), "id=\"site-<site>\"");
        }
        assert!(
            !body.contains(MARKER)
                && !body.contains(PIN)
                && !body.contains(&invitation("alice"))
                && !body.contains(&invitation("bobby")),
            "{key}"
        );
        if own_words {
            let said = if refused {
                "Start connecting again from your AI client."
            } else {
                "<a href=\"/native-login/member/?resume=<opaque>\">the Reach sign-in page</a>"
            };
            assert!(body.contains(said), "{key}: {body}");
            return;
        }
        let node = expected["body"].as_str().unwrap();
        if node.starts_with("<!doctype") {
            // What a page asks for and where it sends it is the contract. How it is worded and laid out is the Core's own.
            assert_eq!(asked(&body), asked(node), "{key}: {body}");
            return;
        }
        assert_eq!(body, node, "{key}");
    }
}

/// What a page would send, and where: its forms with their fields, their buttons and the values they carry.
fn asked(page: &str) -> Vec<String> {
    let attribute = |tag: &str, name: &str| {
        tag.split_once(&format!(" {name}=\""))
            .and_then(|(_, rest)| rest.split_once('"'))
            .map(|(value, _)| format!("{name}={value}"))
    };
    page.split('<')
        .filter(|tag| {
            ["form ", "input ", "button ", "select "]
                .iter()
                .any(|kind| tag.starts_with(kind))
        })
        .map(|tag| {
            let tag = tag.split('>').next().unwrap();
            let mut out = vec![tag.split(' ').next().unwrap().to_owned()];
            out.extend(
                ["method", "action", "type", "name", "value"]
                    .iter()
                    .filter_map(|name| attribute(tag, name)),
            );
            out.join(" ")
        })
        .collect()
}

async fn call(
    app: &Router,
    path: &str,
    cookie: &str,
    form: Option<&[(&str, &str)]>,
    origin: &str,
) -> Exchange {
    let mut request = Request::builder()
        .uri(path)
        .header("cookie", cookie)
        .header("authorization", format!("Bearer {MARKER}"));
    let body = if let Some(form) = form {
        request = request
            .method(Method::POST)
            .header("origin", origin)
            .header("content-type", "application/x-www-form-urlencoded");
        Body::from(
            url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(form)
                .finish(),
        )
    } else {
        Body::empty()
    };
    let reply = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let (parts, body) = reply.into_parts();
    let body = String::from_utf8(to_bytes(body, 128 * 1024).await.unwrap().to_vec()).unwrap();
    Exchange {
        status: parts.status.as_u16(),
        headers: parts.headers,
        body,
    }
}

async fn member(app: &Router, id: &str, code: &str, origin: &str) -> Exchange {
    call(
        app,
        &format!("{PREFIX}/session"),
        "",
        Some(&[("member", id), ("code", code)]),
        origin,
    )
    .await
}

async fn get(app: &Router, path: &str, cookie: &str) -> Exchange {
    call(app, path, cookie, None, ORIGIN).await
}

#[tokio::test]
async fn node_member_channel_and_site_exchanges() {
    let temp = Temp::new();
    let witness = fixture();
    for use_registry in [false, true] {
        MEMBER_CLOCK.store(1000, Ordering::Relaxed);
        let policy = Arc::new(
            DpPolicy::new(&PolicyConfig {
                timeout_ms: 100,
                ..Default::default()
            })
            .unwrap(),
        );
        let resolver = Arc::new(Answers(vec!["104.18.1.1".into()]));
        let console = console(|| MEMBER_CLOCK.load(Ordering::Relaxed), 30_000);
        let registry = use_registry.then(|| {
            Registry::new(
                reach_state::StateStore::open(temp.0.join("store")).unwrap(),
                policy.clone(),
                resolver.clone(),
                Arc::new(Probe),
            )
        });
        let console = match &registry {
            Some(registry) => console.with_sites(registry.clone()),
            None => console.with_target(Destination::new(policy, resolver, Arc::new(Probe)), true),
        };
        let vectors = &witness[if use_registry { "sites" } else { "member" }];
        let app = console.router();
        let home = format!("{PREFIX}/");
        let pending = format!("{PREFIX}/pending");
        let target = format!("{PREFIX}/target");
        let sites = format!("{PREFIX}/sites");
        let batch = format!("{PREFIX}/batch");
        let logout = format!("{PREFIX}/logout");
        macro_rules! compare {
            ($key:literal, $call:expr) => {{
                let reply = $call.await;
                reply.compare($key, &vectors[$key]);
                reply
            }};
        }
        compare!("anonymous", get(&app, &home, ""));
        compare!("anonymous_pending", get(&app, &pending, ""));
        compare!(
            "cross_origin",
            member(&app, "alice", &invitation("alice"), CALLBACK)
        );
        compare!(
            "wrong_1",
            member(&app, "alice", &invitation("bobby"), ORIGIN)
        );
        compare!(
            "wrong_2",
            member(&app, "alice", &invitation("bobby"), ORIGIN)
        );
        compare!(
            "locked",
            member(&app, "alice", &invitation("alice"), ORIGIN)
        );
        let bob = compare!(
            "bobby_login",
            member(&app, "bobby", &invitation("bobby"), ORIGIN)
        )
        .cookie("__Host-isoc_member=");
        MEMBER_CLOCK.fetch_add(1001, Ordering::Relaxed);
        let alice = compare!(
            "alice_login",
            member(&app, "alice", &invitation("alice"), ORIGIN)
        )
        .cookie("__Host-isoc_member=");
        for path in [&target, &sites, &batch] {
            let reply = call(&app, path, "", Some(&[("genericOrigin", MARKER)]), ORIGIN).await;
            assert_eq!(
                reply.status,
                if !use_registry && path != &target {
                    404
                } else {
                    401
                }
            );
            assert!(!reply.body.contains(MARKER));
        }
        let refused = call(
            &app,
            &target,
            &alice,
            Some(&[("genericOrigin", "https://169.254.169.254")]),
            ORIGIN,
        )
        .await;
        assert_eq!(refused.status, 400);
        assert!(!refused.body.contains("169.254"));
        compare!(
            "save",
            call(
                &app,
                &target,
                &alice,
                Some(&[("genericOrigin", TARGET)]),
                ORIGIN
            )
        );
        compare!("home", get(&app, &home, &alice));
        if let Some(registry) = registry {
            let id = registry.list("alice").unwrap()[0].site_id.to_string();
            let removal = [("action", "remove"), ("site_id", id.as_str())];
            compare!(
                "foreign_site",
                call(&app, &sites, &bob, Some(&removal), ORIGIN)
            );
            let login = [("action", "login"), ("site_id", id.as_str())];
            compare!(
                "without_workspace",
                call(&app, &sites, &alice, Some(&login), ORIGIN)
            );
            compare!(
                "site_login",
                call(&app, &sites, &alice, Some(&login), ORIGIN)
            );
            compare!(
                "site_close",
                call(
                    &app,
                    &sites,
                    &alice,
                    Some(&[("action", "close"), ("site_id", &id)]),
                    ORIGIN
                )
            );
            compare!(
                "rename",
                call(
                    &app,
                    &sites,
                    &alice,
                    Some(&[
                        ("action", "update"),
                        ("site_id", &id),
                        ("alias", "<Private>"),
                        ("origin", TARGET)
                    ]),
                    ORIGIN
                )
            );
            compare!("sites", get(&app, &home, &alice));
            assert!(!get(&app, &home, &bob).await.body.contains("Private"));
            assert_eq!(
                call(&app, &sites, &alice, Some(&removal), CALLBACK)
                    .await
                    .status,
                403
            );
            compare!("remove", call(&app, &sites, &alice, Some(&removal), ORIGIN));
            compare!("empty_sites", get(&app, &home, &alice));
            assert_eq!(
                call(
                    &app,
                    &batch,
                    &alice,
                    Some(&[("origins", TARGET), ("dp", "")]),
                    CALLBACK
                )
                .await
                .status,
                403
            );
            compare!(
                "batch",
                call(
                    &app,
                    &batch,
                    &alice,
                    Some(&[("origins", TARGET), ("dp", "")]),
                    ORIGIN
                )
            );
            assert!(registry.list("bobby").unwrap().is_empty());
        }
        let cancellation = CancellationToken::new();
        assert!(console.publish_login(
            "alice",
            &format!("{ORIGIN}/native-login/alice-request/"),
            cancellation.clone()
        ));
        assert!(console.publish_login(
            "bobby",
            &format!("{ORIGIN}/native-login/bobby-request/"),
            cancellation
        ));
        compare!("alice_pending", get(&app, &pending, &alice));
        compare!("bobby_pending", get(&app, &pending, &bob));
        compare!(
            "poll_script",
            get(&app, &format!("{PREFIX}/pending.js"), "")
        );
        console
            .reload(&[
                record("alice", &"rotated".repeat(8)),
                record("bobby", &invitation("bobby")),
            ])
            .await
            .unwrap();
        assert!(console.login_link("alice").is_none());
        compare!("rotated_pending", get(&app, &pending, &alice));
        assert_eq!(
            call(&app, &logout, &bob, Some(&[]), CALLBACK).await.status,
            403
        );
        compare!("logout", call(&app, &logout, &bob, Some(&[]), ORIGIN));
        compare!("logged_out_pending", get(&app, &pending, &bob));
    }
}

#[derive(Default)]
struct Native {
    calls: Mutex<Vec<String>>,
}
impl EnrollmentRuntime for Native {
    fn approve<'a>(&'a self, request: Approval<'a>) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            self.calls.lock().unwrap().push(request.client.into());
            request.cancellation.cancelled().await;
            false
        })
    }
    fn validate<'a>(&'a self, _: &'a StoredGrant, _: CancellationToken) -> BoxFuture<'a, bool> {
        Box::pin(async { false })
    }
    fn abandon(&self, _: Uuid) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
    fn revoked<'a>(&'a self, _: &'a StoredGrant, _: GrantEnd) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
    fn client_metadata<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Option<ClientMetadata>> {
        Box::pin(async { None })
    }
    fn persistence_extra(&self, _: Uuid) -> Option<String> {
        None
    }
    fn persist_grant(&self, _: Uuid) -> bool {
        false
    }
}

#[tokio::test]
async fn node_consent_exchanges_bind_resume_member_and_native_approval() {
    let vectors = fixture()["consent"].clone();
    let clock = || CONSENT_CLOCK.load(Ordering::Relaxed);
    let console = console(clock, 86_400_000);
    let resource = format!("{ORIGIN}/mcp");
    let mut config = EnrollmentConfig::new(
        Discovery::new(&resource, false).unwrap(),
        CallbackPolicy::new(&[CALLBACK.into()]).unwrap(),
    );
    config.clock = clock;
    let native = Arc::new(Native::default());
    let enrollment = Enrollment::new(config, native.clone(), None)
        .unwrap()
        .with_browser_consent(console.clone())
        .unwrap();
    let app = console.router().merge(enrollment.router());
    let alice = member(&app, "alice", &invitation("alice"), ORIGIN)
        .await
        .cookie("__Host-isoc_member=");
    let bob = member(&app, "bobby", &invitation("bobby"), ORIGIN)
        .await
        .cookie("__Host-isoc_member=");
    let register = Request::builder()
        .method("POST")
        .uri("/register")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"redirect_uris":[CALLBACK],"token_endpoint_auth_method":"none"}).to_string(),
        ))
        .unwrap();
    let reply = app.clone().oneshot(register).await.unwrap();
    assert_eq!(reply.status(), 201);
    let registered: Value =
        serde_json::from_slice(&to_bytes(reply.into_body(), 8192).await.unwrap()).unwrap();
    let client = registered["client_id"].as_str().unwrap();
    let query = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("client_id", client),
            ("redirect_uri", CALLBACK),
            ("response_type", "code"),
            ("code_challenge", &"k".repeat(43)),
            ("code_challenge_method", "S256"),
            ("resource", &resource),
            ("state", "state-fixture"),
        ])
        .finish();
    let path = format!("/authorize?{query}");
    macro_rules! compare {
        ($key:literal, $call:expr) => {{
            let reply = $call.await;
            reply.compare($key, &vectors[$key]);
            reply
        }};
    }
    let anonymous = compare!("sign_in_required", get(&app, &path, ""));
    let resume = format!("/authorize?resume={}", anonymous.token("?resume="));
    let browser = format!("{alice}; {}", anonymous.cookie("__Host-isoc_oauth_return="));
    compare!("wrong_browser", get(&app, &resume, &alice));
    let token =
        compare!("resumed", get(&app, &resume, &browser)).token("name=\"request\" value=\"");
    compare!("resume_replay", get(&app, &resume, &browser));
    compare!(
        "cross_origin",
        submit(&app, &alice, &token, "approve", CALLBACK)
    );
    compare!(
        "wrong_member",
        submit(&app, &bob, &token, "approve", ORIGIN)
    );
    compare!(
        "nonce_replay",
        submit(&app, &alice, &token, "approve", ORIGIN)
    );
    let token = compare!("page", get(&app, &path, &alice)).token("name=\"request\" value=\"");
    compare!("deny", submit(&app, &alice, &token, "deny", ORIGIN));
    assert!(native.calls.lock().unwrap().is_empty());
    let token = get(&app, &path, &alice)
        .await
        .token("name=\"request\" value=\"");
    CONSENT_CLOCK.fetch_add(120_000, Ordering::Relaxed);
    compare!("expired", submit(&app, &alice, &token, "approve", ORIGIN));
    let token = get(&app, &path, &alice)
        .await
        .token("name=\"request\" value=\"");
    let flight = compare!("approve", submit(&app, &alice, &token, "approve", ORIGIN))
        .cookie("__Host-isoc_oauth_return=");
    compare!(
        "foreign_flight",
        get(&app, "/authorize?continue=1", &format!("{bob}; {flight}"))
    );
    compare!(
        "await_login",
        get(&app, "/authorize?continue=1", &format!("{alice}; {flight}"))
    );
    tokio::time::timeout(Duration::from_secs(1), async {
        while native.calls.lock().unwrap().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(native.calls.lock().unwrap().as_slice(), &[client]);

    // The page that waits for the person asks every second. That is no new request to connect, and what somebody who is
    // not signed in asks for does not use up what a member may.
    let waiting = format!("{alice}; {flight}");
    for _ in 0..200 {
        let reply = get(&app, "/authorize?continue=1", &waiting).await;
        assert_eq!(reply.status, 200);
    }
    // A second tab has its own continuation. It cannot cancel the first approval.
    let token = get(&app, &path, &waiting)
        .await
        .token("name=\"request\" value=\"");
    let second = submit(&app, &waiting, &token, "approve", ORIGIN).await;
    let next = second.headers["location"].to_str().unwrap();
    assert_ne!(next, "/authorize?continue=1");
    assert_eq!(get(&app, next, &waiting).await.status, 200);
    assert_eq!(
        get(&app, "/authorize?continue=1", &waiting).await.status,
        200
    );
    let mut strangers = 0;
    while get(&app, &path, "").await.status != 429 {
        strangers += 1;
        assert!(strangers <= 100);
    }
    let reply = get(&app, &path, "").await;
    assert!(reply.headers.contains_key("retry-after"));
    assert!(reply.body.contains("Too many requests to connect"));
    for person in [&alice, &bob] {
        assert_eq!(get(&app, &path, person).await.status, 200);
    }
}

async fn submit(app: &Router, cookie: &str, token: &str, decision: &str, origin: &str) -> Exchange {
    call(
        app,
        "/authorize",
        cookie,
        Some(&[("request", token), ("decision", decision)]),
        origin,
    )
    .await
}

#[test]
fn node_confirmation_vectors() {
    let witness = fixture()["confirmation"].clone();
    let store = Store::new(|| CONFIRMATION_CLOCK.load(Ordering::Relaxed), 1000, 1).unwrap();
    let text = |key: &str| witness["target"][key].as_str().unwrap().to_owned();
    let scope = Scope {
        connection_id: text("connection_id"),
        account_id: text("account_id"),
        dp_id: text("dp_id"),
        operation_id: text("operation_id"),
        build_sha256: text("build_sha256"),
        impact: Impact::Reset,
    };
    let foreign = Scope {
        connection_id: "bobby".into(),
        ..scope.clone()
    };
    let params = &witness["target"]["parameters"];
    let same = json!({"a":1.0, "b":2});
    let confirmation = store.request(&scope, params).unwrap();
    let mut view = serde_json::to_value(&confirmation).unwrap();
    view.as_object_mut().unwrap().remove("confirmation_id");
    assert_eq!(view, witness["view"]);
    let key = confirmation.confirmation_id;
    let mut outcomes = vec![
        store.consume(key, &scope, params),
        store.decide_from_trusted_ui(key, &foreign, params, Decision::Approve),
        store.decide_from_trusted_ui(key, &scope, &same, Decision::Approve),
        store.consume(key, &foreign, params),
        store.consume(key, &scope, &same),
        store.consume(key, &scope, &same),
    ];
    let expired = store.request(&scope, params).unwrap();
    CONFIRMATION_CLOCK.fetch_add(1000, Ordering::Relaxed);
    outcomes.push(store.decide_from_trusted_ui(
        expired.confirmation_id,
        &scope,
        params,
        Decision::Approve,
    ));
    let canceled = store.request(&scope, params).unwrap();
    store.cancel_connection(&scope.connection_id);
    outcomes.push(store.consume(canceled.confirmation_id, &scope, params));
    assert_eq!(json!(outcomes), witness["outcomes"]);
}

struct FakeFetch {
    response: FetchResponse,
    dialed: Arc<Mutex<Vec<String>>>,
}
impl Fetch for FakeFetch {
    fn fetch(&self, request: FetchRequest) -> BoxFuture<'_, Result<FetchResponse, FetchFailed>> {
        Box::pin(async move {
            assert_eq!(request.url().host_str(), Some("client.example.test"));
            assert_eq!(request.url().path(), "/oauth/client.json");
            self.dialed
                .lock()
                .unwrap()
                .push(request.address().to_string());
            if request.address().to_string() == "104.18.1.99" {
                return Err(FetchFailed);
            }
            Ok(FetchResponse {
                status: self.response.status,
                headers: self.response.headers.clone(),
                body: self.response.body.clone(),
            })
        })
    }
}

#[tokio::test]
async fn node_metadata_vectors_and_netproxy_refusals() {
    let witness = fixture()["metadata"].clone();
    let id = witness["id"].as_str().unwrap();
    for row in witness["ids"].as_array().unwrap() {
        assert_eq!(parse_id(row[0].as_str().unwrap()).is_some(), row[1]);
    }
    let mut cases = witness["cases"].as_array().unwrap().clone();
    for ip in [
        "100.100.100.200",
        "fd00:ec2::254",
        "64:ff9b:1::1",
        "::127.0.0.1",
    ] {
        cases.push(json!({"name":"netproxy or transition refusal", "answers":[ip], "accepted":false, "dialed":[]}));
    }
    cases.push(json!({"name":"unreachable first address", "answers":["104.18.1.99","104.18.1.1"], "accepted":true, "dialed":["104.18.1.99","104.18.1.1"]}));
    for case in cases {
        METADATA_CLOCK.store(0, Ordering::Relaxed);
        let mut headers = HeaderMap::new();
        headers.insert("content-type", "application/json".parse().unwrap());
        if let Some(overrides) = case["headers"].as_object() {
            for (key, value) in overrides {
                headers.insert(
                    key.parse::<axum::http::HeaderName>().unwrap(),
                    value.as_str().unwrap().parse().unwrap(),
                );
            }
        }
        let mut document = witness["doc"].clone();
        if let Some(overrides) = case["document"].as_object() {
            document.as_object_mut().unwrap().extend(overrides.clone());
        }
        let body = case["size"].as_u64().map_or_else(
            || serde_json::to_vec(&document).unwrap(),
            |size| vec![b' '; size as usize],
        );
        let status = case["status"].as_u64().unwrap_or(200) as u16;
        let dialed = Arc::new(Mutex::new(Vec::new()));
        let fetch = FakeFetch {
            response: FetchResponse {
                status,
                headers,
                body,
            },
            dialed: dialed.clone(),
        };
        let answers = case["answers"].as_array().map_or_else(
            || vec!["104.18.1.1".into()],
            |values| {
                values
                    .iter()
                    .map(|value| value.as_str().unwrap().to_owned())
                    .collect()
            },
        );
        let resolver = MetadataResolver::new(
            CallbackPolicy::new(&[CALLBACK.into()]).unwrap(),
            Arc::new(Answers(answers)),
            Arc::new(fetch),
            Duration::from_secs(1),
            || METADATA_CLOCK.load(Ordering::Relaxed),
        )
        .unwrap();
        let result = resolver.resolve(id).await;
        assert_eq!(result.is_some(), case["accepted"], "{}", case["name"]);
        if let Some(client) = result {
            assert_eq!(client.redirect_uris, [CALLBACK]);
        }
        METADATA_CLOCK.store(
            case["advance"].as_u64().unwrap_or(10_000),
            Ordering::Relaxed,
        );
        let _ = resolver.resolve(id).await;
        assert_eq!(
            json!(*dialed.lock().unwrap()),
            case["dialed"],
            "{}",
            case["name"]
        );
    }
}

#[tokio::test]
#[ignore = "Managed workspace sandbox cannot bind loopback sockets or launch Chromium"]
async fn member_console_loopback() {
    let console = console(|| 1000, 30_000);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server =
        tokio::spawn(async move { axum::serve(listener, console.router()).await.unwrap() });
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let form = format!("member=alice&code={}", invitation("alice"));
    stream.write_all(format!(
        "POST {PREFIX}/session HTTP/1.1\r\nHost: {address}\r\nOrigin: {ORIGIN}\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{form}",
        form.len()
    ).as_bytes()).await.unwrap();
    let mut response = String::new();
    tokio::time::timeout(
        Duration::from_secs(10),
        stream.read_to_string(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(response.starts_with("HTTP/1.1 303"));
    assert!(response.contains("; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=30"));
    assert!(!response.contains(&invitation("alice")));
    server.abort();
}

#[tokio::test]
#[ignore = "Managed workspace sandbox cannot bind loopback sockets or launch Chromium"]
async fn member_console_chromium_pending_isolation() {
    let console = console(|| 1000, 30_000);
    let app = console.router();
    let alice = member(&app, "alice", &invitation("alice"), ORIGIN)
        .await
        .cookie("__Host-isoc_member=");
    let bob = member(&app, "bobby", &invitation("bobby"), ORIGIN)
        .await
        .cookie("__Host-isoc_member=");
    let cancel = CancellationToken::new();
    assert!(console.publish_login(
        "alice",
        &format!("{ORIGIN}/native-login/alice/"),
        cancel.clone()
    ));
    assert!(console.publish_login(
        "bobby",
        &format!("{ORIGIN}/native-login/bobby/"),
        cancel.clone()
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/console_chromium.mjs");
    let child = tokio::task::spawn_blocking(move || {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let mut child = Command::new("node")
            .arg(fixture)
            .arg(format!("http://{address}"))
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let result = writeln!(child.stdin.take().unwrap(), "{}", json!([alice, bob]));
        assert!(result.is_ok());
        child.wait().unwrap()
    });
    assert!(child.await.unwrap().success());
    server.abort();
}

#[tokio::test]
async fn site_validation_cannot_commit_after_roster_rotation() {
    let temp = Temp::new();
    let console = console(|| 1000, 30_000);
    let policy = DpPolicy::new(&PolicyConfig {
        timeout_ms: 100,
        ..Default::default()
    })
    .unwrap();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    struct BlockingProbe {
        started: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
    }
    impl Prober for BlockingProbe {
        fn probe(
            &self,
            address: &str,
            hostname: &str,
            port: u16,
            timeout: u64,
        ) -> Result<Observed, Unavailable> {
            self.started
                .lock()
                .unwrap()
                .take()
                .unwrap()
                .send(())
                .map_err(|_| Unavailable)?;
            self.release
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(2))
                .map_err(|_| Unavailable)?;
            Probe.probe(address, hostname, port, timeout)
        }
    }
    let registry = Registry::new(
        reach_state::StateStore::open(temp.0.join("store")).unwrap(),
        Arc::new(policy),
        Arc::new(Answers(vec!["104.18.1.1".into()])),
        Arc::new(BlockingProbe {
            started: Mutex::new(Some(started_tx)),
            release: Mutex::new(release_rx),
        }),
    );
    let console = console.with_sites(registry.clone());
    let app = console.router();
    let alice = member(&app, "alice", &invitation("alice"), ORIGIN)
        .await
        .cookie("__Host-isoc_member=");
    let adding = tokio::spawn(async move {
        call(
            &app,
            &format!("{PREFIX}/batch"),
            &alice,
            Some(&[("origins", TARGET)]),
            ORIGIN,
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(2), started_rx)
        .await
        .unwrap()
        .unwrap();
    console
        .reload(&[
            record("alice", &"rotated".repeat(8)),
            record("bobby", &invitation("bobby")),
        ])
        .await
        .unwrap();
    release_tx.send(()).unwrap();
    let reply = adding.await.unwrap();
    assert_eq!(reply.status, 400);
    assert!(reply.body.contains("AUTH_REQUIRED"));
    assert!(!reply.body.contains(PIN));
    assert!(registry.list("alice").unwrap().is_empty());
}

#[tokio::test]
async fn metadata_deadline_drops_a_shared_stalled_fetch() {
    use std::sync::atomic::AtomicUsize;
    struct Stalled(AtomicUsize);
    impl Fetch for Stalled {
        fn fetch(&self, _: FetchRequest) -> BoxFuture<'_, Result<FetchResponse, FetchFailed>> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Box::pin(std::future::pending())
        }
    }
    let fetch = Arc::new(Stalled(AtomicUsize::new(0)));
    let resolver = MetadataResolver::new(
        CallbackPolicy::new(&[CALLBACK.into()]).unwrap(),
        Arc::new(Answers(vec!["104.18.1.1".into()])),
        fetch.clone(),
        Duration::from_millis(100),
        || 0,
    )
    .unwrap();
    let id = "https://client.example.test/oauth/client.json";
    let (first, second) = tokio::join!(resolver.resolve(id), resolver.resolve(id));
    assert!(first.is_none() && second.is_none());
    assert_eq!(fetch.0.load(Ordering::Relaxed), 1);
    assert_eq!(resolver.cache_size(), 0);
    assert!(resolver.resolve(id).await.is_none());
    assert_eq!(fetch.0.load(Ordering::Relaxed), 2);
}
