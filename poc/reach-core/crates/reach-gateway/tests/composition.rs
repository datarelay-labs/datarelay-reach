use axum::{
    body::{to_bytes, Body},
    http::{HeaderMap, Method, Request},
    Router,
};
use futures_util::future::BoxFuture;
use reach_gateway::{
    desktop_login::{self as desktop, Backend, Credentials, DesktopLogin, Issue, Outcome},
    desktop_viewer::{
        self as view, Backend as ViewBackend, Controller as ViewController, DesktopViewer,
        Frame as ViewFrame,
    },
    member::{hash_invitation, Config, MemberAuth, MemberRecord, SignIn},
    owner::{self, OwnerChannel},
    site_ticket::{self as ticket, Begun, Failure, Open, SiteTickets, Ticket},
    sites::{Registry, Site},
    viewer::{AuthorizeOwner, DriverCall, Frame, LeaseOptions, Viewer, ViewerDriver, ViewerStream},
    workspace::{self, Bookkeeping, MemoryBinding, SavedKey},
};
use reach_netproxy::{DpPolicy, Observed, PolicyConfig, Prober, Resolver, Unavailable};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    Arc, Mutex,
};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

const ORIGIN: &str = "https://gateway.example.test";
const ID: &str = "11111111-2222-3333-4444-555555555555";
const REQUEST: &str = "22222222-3333-4444-5555-666666666666";
const SITE: &str = "https://app.example.test";
const PIN: &str = "sha256//BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
const PASSWORD: &str = "synthetic-remote-password";

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../contract/gateway_composition.vectors.json"
    ))
    .unwrap()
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

struct Exchange {
    code: u16,
    headers: HeaderMap,
    text: String,
}

impl Exchange {
    fn cookie(&self) -> &str {
        self.headers["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
    }

    fn compare(&self, row: &Value) {
        assert_eq!(self.code, row["status"].as_u64().unwrap() as u16);
        for (key, value) in row["headers"].as_object().unwrap() {
            // The Core's pages have a look of their own, from its own style sheet and icon.
            let plain = |value: &str| {
                value
                    .replace("; style-src 'self'; img-src 'self'", "")
                    .replace("; img-src 'self'", "")
            };
            assert_eq!(
                plain(self.headers[key].to_str().unwrap()),
                plain(value.as_str().unwrap()),
                "{key}"
            );
        }
        let body = row["body"].as_str().unwrap();
        if body.starts_with("<!doctype") {
            // What a page asks for and where it sends it is the contract. How it is worded and laid out is the Core's own.
            assert_eq!(asked(&self.text), asked(body), "{}", self.text);
            // The owner's page belongs to the deployment without a portal, which has no style sheet to serve.
            assert!(
                self.text.contains("DataRelay Reach logo") || body.contains("Reach owner</title>")
            );
        } else {
            assert_eq!(self.text, body);
        }
        assert_eq!(
            self.headers.get_all("set-cookie").iter().count(),
            row["cookies"].as_array().unwrap().len()
        );
    }
}

async fn call(
    router: &Router,
    path: &str,
    cookie: Option<&str>,
    body: Option<&str>,
    headers: &[(&str, &str)],
) -> Exchange {
    let mut request = Request::builder().uri(path);
    if let Some(cookie) = cookie {
        request = request.header("cookie", cookie);
    }
    if body.is_some() {
        request = request.method(Method::POST);
        if !headers.iter().any(|(name, _)| *name == "origin") {
            request = request.header("origin", ORIGIN);
        }
        if !headers.iter().any(|(name, _)| *name == "content-type") {
            request = request.header("content-type", "application/x-www-form-urlencoded");
        }
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = request
        .body(Body::from(body.unwrap_or("").to_owned()))
        .unwrap();
    let response = router.clone().oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    let text = String::from_utf8(to_bytes(body, 1 << 20).await.unwrap().to_vec()).unwrap();
    Exchange {
        code: parts.status.as_u16(),
        headers: parts.headers,
        text,
    }
}

fn owner_channel(now: Arc<AtomicU64>) -> OwnerChannel {
    let mut config = owner::Config::new(
        ORIGIN.into(),
        "synthetic-owner-secret".repeat(2),
        owner::Target {
            origin: SITE.into(),
            pin: PIN.into(),
            account: "account".into(),
            capture_surfaces: vec![],
        },
        60_000,
        60_000,
    );
    config.max_failures = 2;
    config.lockout_ms = 1000;
    config.console_ttl_ms = 5000;
    OwnerChannel::with_clock(config, move || now.load(Ordering::Relaxed)).unwrap()
}

#[tokio::test]
async fn owner_node_exchanges() {
    let now = Arc::new(AtomicU64::new(1000));
    let owner = owner_channel(now.clone());
    let viewer = Viewer::for_owner_channel(owner.clone(), None, None).unwrap();
    let app = Router::new().nest("/native-login", viewer.router());
    let fixture = vectors();
    let row = &fixture["owner"];
    let path = "/native-login/owner/";
    let session = format!("{path}session");
    let good = format!("secret={}", "synthetic-owner-secret".repeat(2));
    assert!(owner.admit().is_none());
    call(&app, path, None, None, &[])
        .await
        .compare(&row["anonymous"]);
    call(
        &app,
        &session,
        None,
        Some(&good),
        &[("origin", "https://other.example.test")],
    )
    .await
    .compare(&row["cross_origin"]);
    for name in ["failure_one", "failure_two", "locked"] {
        call(
            &app,
            &session,
            None,
            Some(if name == "locked" {
                &good
            } else {
                "secret=wrong"
            }),
            &[],
        )
        .await
        .compare(&row[name]);
    }
    now.store(2001, Ordering::Relaxed);
    call(&app, &session, None, Some(&format!("{good}&extra=1")), &[])
        .await
        .compare(&row["parser_failure"]);
    let mut signed_in = call(&app, &session, None, Some(&good), &[]).await;
    let cookie = signed_in.cookie().to_owned();
    let token = cookie.split_once('=').unwrap().1;
    assert_eq!(token.len(), 43);
    assert!(signed_in.headers["set-cookie"].is_sensitive());
    let normalized = signed_in.headers["set-cookie"]
        .to_str()
        .unwrap()
        .replace(token, "<opaque>");
    assert_eq!(normalized, row["signed_in"]["cookies"][0].as_str().unwrap());
    signed_in
        .headers
        .insert("set-cookie", normalized.parse().unwrap());
    signed_in.compare(&row["signed_in"]);
    assert!(owner.admit().is_some());
    let cancel = CancellationToken::new();
    let url = format!("{ORIGIN}/native-login/{ID}/");
    assert!(!owner.publish_login("foreign", &url, cancel.clone()));
    assert!(!owner.publish_login("owner", &format!("{url}?hidden=1"), cancel.clone()));
    assert!(owner.publish_login("owner", &url, cancel.clone()));
    let forged = format!("__Host-isoc_owner={}", "A".repeat(43));
    call(&app, path, Some(&forged), None, &[])
        .await
        .compare(&row["foreign_console"]);
    call(&app, path, Some(&cookie), None, &[])
        .await
        .compare(&row["pending"]);
    cancel.cancel();
    call(&app, path, Some(&cookie), None, &[])
        .await
        .compare(&row["cancelled"]);
    call(&app, &format!("{path}logout"), Some(&cookie), Some(""), &[])
        .await
        .compare(&row["logout"]);
    call(&app, path, Some(&cookie), None, &[])
        .await
        .compare(&row["logged_out"]);
    owner.close();
    call(&app, path, None, None, &[])
        .await
        .compare(&row["closed"]);
}

struct Driver(watch::Sender<bool>);
impl ViewerDriver for Driver {
    fn lifetime(&self) -> watch::Receiver<bool> {
        self.0.subscribe()
    }
    fn load_issue(&self) -> Value {
        json!("retry:3")
    }
    fn call(&self, call: DriverCall) -> BoxFuture<'_, Value> {
        Box::pin(async move {
            match call {
                DriverCall::Readiness => json!(false),
                DriverCall::Input(_, _) => json!({"status":422}),
                DriverCall::End => {
                    self.0.send_replace(false);
                    json!(true)
                }
                _ => json!(null),
            }
        })
    }
    fn open_stream(&self) -> BoxFuture<'_, Result<ViewerStream, u16>> {
        Box::pin(async { Err(404) })
    }
    fn stop_stream<'a>(&'a self, _: &'a watch::Receiver<Option<Frame>>) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
    fn wrote<'a>(&'a self, _: &'a watch::Receiver<Option<Frame>>, _: u32) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}

#[tokio::test]
async fn viewer_node_http_status_and_owner_session() {
    let owner = owner_channel(Arc::new(AtomicU64::new(1000)));
    let viewer = Viewer::for_owner_channel(owner.clone(), None, None).unwrap();
    let app = Router::new().nest("/native-login", viewer.router());
    let ok = call(
        &app,
        "/native-login/owner/session",
        None,
        Some(&format!("secret={}", "synthetic-owner-secret".repeat(2))),
        &[],
    )
    .await;
    let cookie = ok.cookie();
    let request = Request::builder()
        .header("cookie", cookie)
        .body(())
        .unwrap();
    assert_eq!(
        owner
            .authorize_owner(&request.into_parts().0)
            .await
            .as_deref(),
        Some("owner")
    );
    let driver = Arc::new(Driver(watch::channel(true).0));
    let lease = viewer
        .attach(
            LeaseOptions {
                owner: "owner".into(),
                secondary: false,
                generic: false,
                site_origin: None,
            },
            driver.clone(),
        )
        .unwrap();
    let foreign = viewer
        .attach(
            LeaseOptions {
                owner: "foreign".into(),
                secondary: false,
                generic: false,
                site_origin: None,
            },
            driver,
        )
        .unwrap();
    let path = format!("/native-login/{}", lease.id);
    let ready = format!("{path}/ready");
    let input = format!("{path}/input");
    let v = vectors();
    let row = &v["viewer"];
    call(&app, &ready, None, None, &[])
        .await
        .compare(&row["foreign"]);
    call(
        &app,
        &format!("/native-login/{}/ready", foreign.id),
        Some(cookie),
        None,
        &[],
    )
    .await
    .compare(&row["foreign"]);
    call(&app, &ready, Some(cookie), None, &[])
        .await
        .compare(&row["not_ready"]);
    call(
        &app,
        &ready,
        Some(cookie),
        None,
        &[("sec-fetch-site", "cross-site")],
    )
    .await
    .compare(&row["cross_site"]);
    call(
        &app,
        &input,
        Some(cookie),
        Some("{}"),
        &[("origin", "null"), ("content-type", "application/json")],
    )
    .await
    .compare(&row["missing_origin"]);
    call(
        &app,
        &input,
        Some(cookie),
        Some("false"),
        &[("content-type", "application/json")],
    )
    .await
    .compare(&row["invalid_body"]);
    call(
        &app,
        &input,
        Some(cookie),
        Some("{}"),
        &[("content-type", "application/json")],
    )
    .await
    .compare(&row["status_forwarded"]);
    owner.close();
    call(&app, &ready, Some(cookie), None, &[])
        .await
        .compare(&row["closed"]);
    viewer.close().await;
}

fn member_auth() -> MemberAuth {
    member_clock(|| 1000)
}
fn member_clock(clock: fn() -> u64) -> MemberAuth {
    let mut config = Config::new(ORIGIN.into());
    config.idle_ms = 60_000;
    config.clock = clock;
    MemberAuth::new(
        config,
        &["alice", "bobby"].map(|id| MemberRecord {
            id: id.into(),
            code_hash: hash_invitation(&invitation(id)).unwrap(),
        }),
    )
    .unwrap()
}

fn invitation(member: &str) -> String {
    format!("{}{member}", "synthetic-member-invitation".repeat(2))
}

fn member_cookie(auth: &MemberAuth, member: &str) -> String {
    let mut headers = HeaderMap::new();
    headers.insert("origin", ORIGIN.parse().unwrap());
    let SignIn::Accepted(cookie) = auth.sign_in(&headers, member, &invitation(member)) else {
        panic!("fixture sign-in");
    };
    cookie
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

#[derive(Default)]
struct Desktop(AtomicUsize);
impl Backend for Desktop {
    fn begin<'a>(&'a self, _: &'a str, _: &'a desktop::Target) -> BoxFuture<'a, Outcome> {
        Box::pin(async { Outcome::new("AUTH_REQUIRED") })
    }
    fn check<'a>(&'a self, _: &'a str, _: &'a desktop::Target) -> BoxFuture<'a, Outcome> {
        Box::pin(async { Outcome::new("AUTH_REQUIRED") })
    }
    fn submit<'a>(
        &'a self,
        member: &'a str,
        _: &'a desktop::Target,
        credentials: Credentials,
    ) -> BoxFuture<'a, Outcome> {
        Box::pin(async move {
            assert_eq!(member, "alice");
            assert!(
                credentials.fields() == (b"human".as_slice(), PASSWORD.as_bytes(), b"".as_slice())
            );
            // A desktop takes a moment to answer, and people press the button again.
            tokio::time::sleep(std::time::Duration::from_millis(900)).await;
            self.0.fetch_add(1, Ordering::Relaxed);
            Outcome::new("ACTIVE")
        })
    }
    fn close_member<'a>(&'a self, _: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async { true })
    }
}

#[tokio::test]
async fn desktop_node_exchanges_and_one_use_console_bound_credentials() {
    let auth = member_auth();
    let alice = member_cookie(&auth, "alice");
    let other_alice = member_cookie(&auth, "alice");
    let bobby = member_cookie(&auth, "bobby");
    let backend = Arc::new(Desktop::default());
    let login = DesktopLogin::new(auth, backend.clone());
    let app = login.router();
    let Issue::Login { url, expires_in_s } = login
        .issue(
            "alice",
            desktop::Target {
                id: "office".into(),
                alias: "Office <desk>".into(),
                session: None,
                fingerprint_prefix: "0123456789ab".into(),
                authority: "place".into(),
            },
        )
        .await
    else {
        panic!("fixture issue");
    };
    // Issued login link waits 30 minutes; the opened one-use form keeps its own 10-minute TTL.
    assert_eq!(expires_in_s, 1800);
    let path = url.strip_prefix(ORIGIN).unwrap();
    let token = path.rsplit('/').next().unwrap();
    let fixture = vectors();
    let row = &fixture["desktop"];
    for (name, cookie, suffix) in [
        ("bounce", None, ""),
        ("sign_in_form", None, "?b=1"),
        ("foreign", Some(bobby.as_str()), ""),
    ] {
        let mut response = call(&app, &format!("{path}{suffix}"), cookie, None, &[]).await;
        response.text = response.text.replace(token, "<opaque>");
        response.compare(&row[name]);
    }
    let mut form = call(&app, path, Some(&alice), None, &[]).await;
    let csrf = form
        .text
        .split_once("name=\"csrf\" value=\"")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap()
        .to_owned();
    form.text = form
        .text
        .replace(token, "<opaque>")
        .replace(&csrf, "<opaque>");
    form.compare(&row["credentials"]);
    let body = format!("csrf={csrf}&username=human&password={PASSWORD}");
    let post = [("origin", "null"), ("sec-fetch-site", "same-origin")];
    call(&app, path, Some(&other_alice), Some(&body), &post)
        .await
        .compare(&row["foreign_console"]);
    call(
        &app,
        path,
        Some(&alice),
        Some(&format!("{body}&password=duplicate")),
        &post,
    )
    .await
    .compare(&row["bad_form"]);
    assert_eq!(backend.0.load(Ordering::Relaxed), 0);
    let (left, right) = tokio::join!(
        call(&app, path, Some(&alice), Some(&body), &post),
        call(&app, path, Some(&alice), Some(&body), &post)
    );
    // Sent twice, tried once, and answered twice: the browser shows the answer of the last request it made.
    assert_eq!((right.code, &right.text), (left.code, &left.text));
    left.compare(&row["submitted"]);
    // Another browser of the same person has no part in it.
    call(&app, path, Some(&other_alice), Some(&body), &post)
        .await
        .compare(&row["replayed"]);
    assert_eq!(backend.0.load(Ordering::Relaxed), 1);
}

/// A desktop whose answers are scripted, one per submission.
struct Scripted {
    answers: Mutex<Vec<Outcome>>,
    begun: AtomicUsize,
    checked: AtomicUsize,
}
impl Backend for Scripted {
    fn begin<'a>(&'a self, _: &'a str, _: &'a desktop::Target) -> BoxFuture<'a, Outcome> {
        self.begun.fetch_add(1, Ordering::Relaxed);
        Box::pin(async { Outcome::new("AUTH_REQUIRED") })
    }
    fn check<'a>(&'a self, _: &'a str, _: &'a desktop::Target) -> BoxFuture<'a, Outcome> {
        self.checked.fetch_add(1, Ordering::Relaxed);
        Box::pin(async { Outcome::new("AUTH_REQUIRED") })
    }
    fn submit<'a>(
        &'a self,
        _: &'a str,
        _: &'a desktop::Target,
        _: Credentials,
    ) -> BoxFuture<'a, Outcome> {
        Box::pin(async move { self.answers.lock().unwrap().remove(0) })
    }
    fn close_member<'a>(&'a self, _: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async { true })
    }
}

fn form_of(text: &str) -> (String, String) {
    let action = text
        .split_once("action=\"")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap()
        .to_owned();
    let csrf = text
        .split_once("name=\"csrf\" value=\"")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap()
        .to_owned();
    (action, csrf)
}

#[tokio::test]
async fn a_failed_sign_in_explains_itself_and_a_typo_gets_a_new_one_use_form_while_budget_remains()
{
    let budget = |left, shared| {
        Some(desktop::Budget {
            left,
            of: 2,
            window_s: 1800,
            shared,
        })
    };
    let backend = Arc::new(Scripted {
        answers: Mutex::new(vec![
            Outcome {
                status: "AUTH_FAILED",
                capacity: None,
                retry_in_s: None,
                budget: budget(1, false),
            },
            Outcome {
                status: "AUTH_FAILED",
                capacity: None,
                retry_in_s: Some(1740),
                budget: budget(0, true),
            },
        ]),
        begun: AtomicUsize::new(0),
        checked: AtomicUsize::new(0),
    });
    let auth = member_auth();
    let alice = member_cookie(&auth, "alice");
    let login = DesktopLogin::new(auth, backend.clone());
    let app = login.router();
    let Issue::Login { url, .. } = login
        .issue(
            "alice",
            desktop::Target {
                id: "office".into(),
                alias: "Office".into(),
                session: None,
                fingerprint_prefix: "0123456789ab".into(),
                authority: "place".into(),
            },
        )
        .await
    else {
        panic!("fixture issue");
    };
    let first_path = url.strip_prefix(ORIGIN).unwrap().to_owned();
    let (_, csrf) = form_of(&call(&app, &first_path, Some(&alice), None, &[]).await.text);
    let post = [("origin", "null"), ("sec-fetch-site", "same-origin")];
    let body = format!("csrf={csrf}&username=human&password={PASSWORD}");
    let failed = call(&app, &first_path, Some(&alice), Some(&body), &post).await;
    assert_eq!(failed.code, 200);
    for expected in [
        "<dt>Code</dt><dd>AUTH_FAILED</dd>",
        "1 of 2 failed attempts left in 30 minutes",
        "for this desktop's local account",
        "not the Windows lockout counter",
        "has been used",
        "<form",
    ] {
        assert!(
            failed.text.contains(expected),
            "{expected}: {}",
            failed.text
        );
    }
    // Nothing typed or secret is on the page.
    assert!(!failed.text.contains(PASSWORD) && !failed.text.contains("human"));
    // The first link is spent; the new form belongs to the same person and posts to a new one-use link.
    let (second_path, second_csrf) = form_of(&failed.text);
    assert_ne!(second_path, first_path);
    // Sent again or reloaded, the spent link tells the answer it got and tries nothing.
    for body in [Some(body.as_str()), None] {
        let again = call(
            &app,
            &first_path,
            Some(&alice),
            body,
            &post[..if body.is_some() { 2 } else { 0 }],
        )
        .await;
        assert_eq!(again.code, 200);
        assert!(again.text.contains("already sent"), "{}", again.text);
        assert_eq!(
            form_of(&again.text),
            (second_path.clone(), second_csrf.clone())
        );
    }
    assert_eq!(backend.begun.load(Ordering::Relaxed), 1);
    let first_body = body;
    let body = format!("csrf={second_csrf}&username=human&password={PASSWORD}");
    let spent = call(&app, &second_path, Some(&alice), Some(&body), &post).await;
    for expected in [
        "<dt>Code</dt><dd>AUTH_FAILED</dd>",
        "0 of 2 failed attempts left",
        "shared by every desktop that uses this domain account",
        "another attempt in about 29 minutes",
    ] {
        assert!(spent.text.contains(expected), "{expected}: {}", spent.text);
    }
    assert!(
        !spent.text.contains("<form"),
        "no form once the budget is spent"
    );
    // The next form took its place, so the first link has nothing more to say.
    assert_eq!(
        call(&app, &first_path, Some(&alice), Some(&first_body), &post)
            .await
            .code,
        400
    );
    // Neither the link nor the re-entry form holds a connection: the desktop is reached only when the person submits
    // (two submissions, two connections), and a form is given on a check that starts nothing (the link, its opening and
    // the re-entry).
    assert_eq!(backend.begun.load(Ordering::Relaxed), 2);
    assert_eq!(backend.checked.load(Ordering::Relaxed), 3);
}

/// A desktop that answers only when it is let go.
struct Held {
    go: tokio::sync::Semaphore,
    asked: tokio::sync::Semaphore,
    tried: AtomicUsize,
    settled: AtomicUsize,
}
impl Backend for Held {
    fn begin<'a>(&'a self, _: &'a str, _: &'a desktop::Target) -> BoxFuture<'a, Outcome> {
        Box::pin(async { Outcome::new("AUTH_REQUIRED") })
    }
    fn check<'a>(&'a self, _: &'a str, _: &'a desktop::Target) -> BoxFuture<'a, Outcome> {
        Box::pin(async { Outcome::new("AUTH_REQUIRED") })
    }
    fn submit<'a>(
        &'a self,
        _: &'a str,
        _: &'a desktop::Target,
        _: Credentials,
    ) -> BoxFuture<'a, Outcome> {
        Box::pin(async move {
            self.tried.fetch_add(1, Ordering::Relaxed);
            self.asked.add_permits(1);
            self.go.acquire().await.unwrap().forget();
            self.settled.fetch_add(1, Ordering::Relaxed);
            Outcome {
                status: "AUTH_FAILED",
                capacity: None,
                retry_in_s: None,
                budget: Some(desktop::Budget {
                    left: 1,
                    of: 2,
                    window_s: 1800,
                    shared: false,
                }),
            }
        })
    }
    fn close_member<'a>(&'a self, _: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async { true })
    }
}

/// A second click on "Sign in", or a reload while Windows is still answering, makes the browser drop its first request
/// and make another. The attempt must be seen through to its end, once, and the person must get its answer.
#[tokio::test]
async fn a_sign_in_the_browser_let_go_of_is_finished_and_its_answer_waits_for_the_person() {
    for reload in [false, true] {
        let backend = Arc::new(Held {
            go: tokio::sync::Semaphore::new(0),
            asked: tokio::sync::Semaphore::new(0),
            tried: AtomicUsize::new(0),
            settled: AtomicUsize::new(0),
        });
        let auth = member_auth();
        let alice = member_cookie(&auth, "alice");
        let login = DesktopLogin::new(auth, backend.clone());
        let app = login.router();
        let Issue::Login { url, .. } = login
            .issue(
                "alice",
                desktop::Target {
                    id: "office".into(),
                    alias: "Office".into(),
                    session: None,
                    fingerprint_prefix: "0123456789ab".into(),
                    authority: "place".into(),
                },
            )
            .await
        else {
            panic!("fixture issue");
        };
        let path = url.strip_prefix(ORIGIN).unwrap().to_owned();
        let (_, csrf) = form_of(&call(&app, &path, Some(&alice), None, &[]).await.text);
        let post = [("origin", "null"), ("sec-fetch-site", "same-origin")];
        let body = format!("csrf={csrf}&username=human&password={PASSWORD}");
        tokio::select! {
            _ = call(&app, &path, Some(&alice), Some(&body), &post) => panic!("answered while held"),
            asked = backend.asked.acquire() => asked.unwrap().forget(),
        }
        // The first request is gone. The attempt is not.
        let second = async {
            if reload {
                call(&app, &path, Some(&alice), None, &[]).await
            } else {
                call(&app, &path, Some(&alice), Some(&body), &post).await
            }
        };
        let (second, ()) = tokio::join!(second, async {
            tokio::task::yield_now().await;
            backend.go.add_permits(1);
        });
        assert_eq!(second.code, 200, "{}", second.text);
        assert!(
            second.text.contains("<dt>Code</dt><dd>AUTH_FAILED</dd>"),
            "{}",
            second.text
        );
        assert_ne!(form_of(&second.text).0, path);
        assert_eq!(backend.tried.load(Ordering::Relaxed), 1);
        assert_eq!(backend.settled.load(Ordering::Relaxed), 1);
    }
}

struct Net;
impl Resolver for Net {
    fn resolve(&self, _: &str) -> Result<Vec<String>, Unavailable> {
        Ok(vec!["104.18.1.1".into()])
    }
}
impl Prober for Net {
    fn probe(&self, _: &str, _: &str, _: u16, _: u64) -> Result<Observed, Unavailable> {
        Err(Unavailable)
    }
}
struct Sites(AtomicBool);
impl ticket::Workspace for Sites {
    fn activate<'a>(&'a self, _: &'a str, _: &'a Site, scope: Option<Uuid>) -> BoxFuture<'a, Open> {
        Box::pin(async move {
            if scope.is_some() {
                Open::Failed(Failure::NavigationTimeout)
            } else if self.0.load(Ordering::Relaxed) {
                Open::Viewer(ID.parse().unwrap())
            } else {
                Open::Ticket(REQUEST.parse().unwrap())
            }
        })
    }
    fn ticket(&self, member: &str, request: Uuid) -> Option<Ticket> {
        (member == "alice" && request.to_string() == REQUEST && !self.0.load(Ordering::Relaxed))
            .then(|| Ticket {
                site_id: ID.parse().unwrap(),
                origin: SITE.into(),
                lifetime: CancellationToken::new(),
            })
    }
    fn prepare<'a>(
        &'a self,
        _: &'a str,
        _: &'a Site,
        _: Uuid,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async { Ok(()) })
    }
    fn begin<'a>(
        &'a self,
        _: &'a str,
        _: &'a Site,
        _: Uuid,
        _: CancellationToken,
    ) -> BoxFuture<'a, Begun> {
        Box::pin(async {
            if self.0.swap(true, Ordering::Relaxed) {
                Begun::Consumed
            } else {
                Begun::Launch(ticket::Launch {
                    binding: Box::pin(async { Ok(true) }),
                    restoration: Box::pin(async {
                        Ok(ticket::Restoration::Viewer(ID.parse().unwrap()))
                    }),
                })
            }
        })
    }
}

struct Temp(std::path::PathBuf);
impl Temp {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("reach-composition-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn site_registry(temp: &Temp) -> Registry {
    let store = reach_state::StateStore::open(temp.0.join("state")).unwrap();
    let mut txn = store.begin().unwrap();
    let key = format!("{:x}.json", Sha256::digest(b"alice"));
    txn.put(
        "registered-sites",
        &key,
        serde_json::to_vec(&json!([{
            "site_id":ID,"alias":"Example <app>","origin":SITE,"kind":"generic",
            "created":"1970-01-01T00:00:01.000Z","updated":"1970-01-01T00:00:01.000Z"
        }]))
        .unwrap(),
    )
    .unwrap();
    txn.commit().unwrap();
    Registry::new(
        store,
        Arc::new(
            DpPolicy::new(&PolicyConfig {
                timeout_ms: 1000,
                ..Default::default()
            })
            .unwrap(),
        ),
        Arc::new(Net),
        Arc::new(Net),
    )
}

#[tokio::test]
async fn direct_site_node_exchanges_and_member_isolation() {
    let temp = Temp::new();
    let registry = site_registry(&temp);
    let auth = member_auth();
    let alice = member_cookie(&auth, "alice");
    let bobby = member_cookie(&auth, "bobby");
    let workspace = Arc::new(Sites(AtomicBool::new(false)));
    let app = SiteTickets::new(auth, registry, workspace.clone()).router();
    let fixture = vectors();
    let row = &fixture["site"];
    let path = ticket::PATH;
    let request = format!("{path}?request={REQUEST}");
    let site = format!("{path}?site_id={ID}");
    for (name, url, cookie) in [
        ("bounce", request.clone(), None),
        ("sign_in_form", format!("{request}&b=1"), None),
        ("foreign", request.clone(), Some(bobby.as_str())),
        ("foreign_site", site.clone(), Some(bobby.as_str())),
        (
            "transient",
            format!("{site}&workspace={REQUEST}"),
            Some(alice.as_str()),
        ),
        ("opened", site.clone(), Some(alice.as_str())),
        ("reused", site.clone(), Some(alice.as_str())),
        ("consumed", request.clone(), Some(alice.as_str())),
    ] {
        let result = call(&app, &url, cookie, None, &[]).await;
        result.compare(&row[name]);
        assert!(!result.text.contains(PIN));
    }
    assert!(workspace.0.load(Ordering::Relaxed));
    let post = format!("action=activate&site_id={ID}");
    let legacy = call(&app, path, Some(&alice), Some(&post), &[]).await;
    legacy.compare(&row["legacy_post"]);
    call(&app, path, Some(&alice), Some(&post), &[("origin", "null")])
        .await
        .compare(&row["cross_origin"]);
}

#[tokio::test]
async fn workspace_node_mapping_and_saved_record_serialization() {
    let v = vectors();
    for case in v["readiness"].as_array().unwrap() {
        let proof = &case[0];
        assert_eq!(
            workspace::native_readiness(
                proof["binding_invalid"] == true,
                proof["authenticated"].as_bool(),
                proof["current_user_read"] == true
            ),
            case[1].as_bool()
        );
    }
    for case in v["end"].as_array().unwrap() {
        assert_eq!(
            workspace::native_site_end_state(case[0].as_str().unwrap()),
            case[1].as_str().unwrap()
        );
    }
    let binding = MemoryBinding(reach_sync::Mutex::new(Some(true)));
    let cancel = CancellationToken::new();
    assert!(workspace::wait_ready(&binding, &cancel, 1000, 1)
        .await
        .unwrap());
    cancel.cancel();
    assert!(!workspace::wait_ready(&binding, &cancel, 1000, 1)
        .await
        .unwrap());
    let book = Bookkeeping::default();
    let key = SavedKey {
        member: "alice".into(),
        site_id: ID.into(),
    };
    let other = SavedKey {
        member: "bobby".into(),
        site_id: ID.into(),
    };
    book.park(key.clone(), SITE.into());
    book.park(other.clone(), SITE.into());
    assert!(book.is_parked(&key, SITE));
    assert!(!book.is_parked(&key, "https://different.example.test"));
    book.forget_member("alice");
    assert!(!book.is_parked(&key, SITE));
    assert!(book.is_parked(&other, SITE));
    let finished = AtomicBool::new(false);
    tokio::join!(
        book.with_saved_record(&key, || async {
            tokio::task::yield_now().await;
            finished.store(true, Ordering::Relaxed);
        }),
        book.with_saved_record(&key, || async {
            assert!(finished.load(Ordering::Relaxed));
        })
    );
    let temp = Temp::new();
    let store = reach_state::StateStore::open(temp.0.join("saved")).unwrap();
    book.with_saved_transaction(&key, store.clone(), |mut transaction| {
        transaction.put("saved", "fixture", b"synthetic record".to_vec())?;
        transaction.commit()
    })
    .await
    .unwrap();
    let record = book
        .with_saved_transaction(&key, store.clone(), |transaction| {
            transaction
                .get("saved", "fixture")
                .map(|record| record.map(<[u8]>::to_vec))
        })
        .await
        .unwrap();
    assert_eq!(record.as_deref(), Some(b"synthetic record".as_slice()));
    let manager = reach_lease::LeaseManager::new(store, 2, 1, None).unwrap();
    let session = manager.open_session("alice", "connection").unwrap();
    let lease = manager.acquire_site(&session, ID).unwrap();
    assert!(workspace::release_after_close(&manager, &lease, &binding)
        .await
        .unwrap());
    assert!(manager.snapshot().unwrap().leases().next().is_none());
    assert!(binding.0.lock().unwrap().is_none());
}

struct NoMcp;
impl reach_gateway::mcp::BindingRuntime for NoMcp {
    fn authorize<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Option<reach_gateway::mcp::Identity>> {
        Box::pin(async { None })
    }
    fn capabilities(
        &self,
        _: &reach_gateway::mcp::Identity,
    ) -> Option<reach_gateway::mcp::BindingCapabilities> {
        None
    }
    fn tool<'a>(
        &'a self,
        _: reach_gateway::mcp::ToolCall<'a>,
    ) -> BoxFuture<'a, reach_gateway::mcp::BindingReply> {
        panic!("fixture must never dispatch an MCP tool")
    }
}

fn gateway(temp: &Temp, listener: &str, viewer: Viewer) -> reach_gateway::GatewayConfig {
    let store = reach_state::StateStore::open(temp.0.join("gateway")).unwrap();
    let leases = reach_lease::LeaseManager::new(store, 4, 1, None).unwrap();
    let mcp = reach_gateway::mcp::Mcp::new(
        reach_gateway::mcp::Config {
            host: listener.into(),
            allowed_origins: vec![ORIGIN.into()],
            resource_metadata: None,
            request_timeout: std::time::Duration::from_secs(2),
            audit_capacity: 16,
        },
        Arc::new(leases),
        Arc::new(NoMcp),
    )
    .unwrap();
    reach_gateway::GatewayConfig {
        mcp,
        viewer,
        authorization: Router::new(),
    }
}

#[tokio::test]
async fn gateway_limits_null_origin_exception_to_desktop_post() {
    let temp = Temp::new();
    let auth = member_auth();
    let login = DesktopLogin::new(auth, Arc::new(Desktop::default()));
    let owner = owner_channel(Arc::new(AtomicU64::new(1000)));
    let viewer = Viewer::for_owner_channel(owner, None, None).unwrap();
    let listener = "127.0.0.1:1";
    let config = gateway(&temp, listener, viewer);
    let app = reach_gateway::Gateway::router_with_desktop(config, &login);
    let desktop = format!("{}/{}", desktop::PREFIX, "A".repeat(43));
    let headers = [
        ("host", listener),
        ("origin", "null"),
        ("sec-fetch-site", "same-origin"),
    ];
    let request = Some("synthetic-credential=secret");
    let reply = call(&app, &desktop, None, request, &headers).await;
    assert_eq!(reply.code, 400);
    assert!(!reply.text.contains("synthetic-credential"));
    for path in [
        format!("{desktop}?b=1"),
        "/mcp".into(),
        "/native-login/owner/session".into(),
    ] {
        assert_eq!(call(&app, &path, None, request, &headers).await.code, 403);
    }
    assert_eq!(
        call(
            &app,
            &desktop,
            None,
            request,
            &[
                ("host", "other.example.test"),
                ("origin", "null"),
                ("sec-fetch-site", "same-origin")
            ]
        )
        .await
        .code,
        403
    );
}

/// A desktop view that has no desktop: enough to see which routes the gateway serves and under which rules.
struct NoView;
impl ViewBackend for NoView {
    fn target(&self, _: &str, _: &str) -> Option<desktop::Target> {
        None
    }
    fn standing(&self, _: &str, _: &desktop::Target) -> view::Standing {
        view::Standing::Ended("closed")
    }
    fn take<'a>(
        &'a self,
        _: CancellationToken,
        _: &'a str,
        _: &'a desktop::Target,
    ) -> BoxFuture<'a, Result<ViewController, &'static str>> {
        Box::pin(async { Err("NOT_READY") })
    }
    fn give_back<'a>(
        &'a self,
        _: &'a str,
        _: &'a desktop::Target,
    ) -> BoxFuture<'a, Result<ViewController, &'static str>> {
        Box::pin(async { Err("NOT_READY") })
    }
    fn frame<'a>(
        &'a self,
        _: &'a str,
        _: &'a desktop::Target,
        _: Option<u64>,
        _: bool,
    ) -> BoxFuture<'a, ViewFrame> {
        Box::pin(async { ViewFrame::Failed("NOT_READY") })
    }
    fn input<'a>(
        &'a self,
        _: &'a str,
        _: &'a desktop::Target,
        _: u64,
        _: &'a Value,
    ) -> BoxFuture<'a, &'static str> {
        Box::pin(async { "NOT_READY" })
    }
}

/// A desktop whose control moves only when the test says so.
struct Slow {
    returning: tokio::sync::Semaphore,
    human: AtomicBool,
    gate: tokio::sync::Semaphore,
}

impl ViewBackend for Slow {
    fn target(&self, _: &str, id: &str) -> Option<desktop::Target> {
        (id == "d1").then(|| desktop::Target {
            id: "d1".into(),
            alias: "Lab".into(),
            session: None,
            fingerprint_prefix: "0123456789ab".into(),
            authority: "place".into(),
        })
    }
    fn standing(&self, _: &str, _: &desktop::Target) -> view::Standing {
        let human = self.human.load(Ordering::SeqCst);
        view::Standing::Live {
            controller: Some(view::Controller {
                owner: if human { "human" } else { "ai" },
                epoch: 1,
            }),
            working: false,
            idle_s: 3,
            keeps_s: 200,
        }
    }
    fn take<'a>(
        &'a self,
        withdraw: CancellationToken,
        _: &'a str,
        _: &'a desktop::Target,
    ) -> BoxFuture<'a, Result<view::Controller, &'static str>> {
        Box::pin(async move {
            tokio::select! {
                _=withdraw.cancelled()=>return Err("WITHDRAWN"),
                permit=self.gate.acquire()=>permit.unwrap().forget(),
            }
            self.human.store(true, Ordering::SeqCst);
            Ok(view::Controller {
                owner: "human",
                epoch: 1,
            })
        })
    }
    fn give_back<'a>(
        &'a self,
        _: &'a str,
        _: &'a desktop::Target,
    ) -> BoxFuture<'a, Result<view::Controller, &'static str>> {
        Box::pin(async {
            self.returning.acquire().await.unwrap().forget();
            self.human.store(false, Ordering::SeqCst);
            Ok(view::Controller {
                owner: "ai",
                epoch: 2,
            })
        })
    }
    fn frame<'a>(
        &'a self,
        _: &'a str,
        _: &'a desktop::Target,
        _: Option<u64>,
        _: bool,
    ) -> BoxFuture<'a, view::Frame> {
        // Unlike the 409 of a viewer that is over: whoever gets this has reached the desktop.
        Box::pin(async { view::Frame::NotModified })
    }
    fn input<'a>(
        &'a self,
        _: &'a str,
        _: &'a desktop::Target,
        _: u64,
        _: &'a Value,
    ) -> BoxFuture<'a, &'static str> {
        Box::pin(async { "NOT_READY" })
    }
}

#[tokio::test]
async fn a_delayed_hand_back_finishes_before_the_new_link_takes_control() {
    let auth = member_auth();
    let cookie = member_cookie(&auth, "alice");
    let slow = Arc::new(Slow {
        human: AtomicBool::new(false),
        gate: tokio::sync::Semaphore::new(2),
        returning: tokio::sync::Semaphore::new(0),
    });
    let page = DesktopViewer::new(auth, slow.clone());
    let target = desktop::Target {
        id: "d1".into(),
        alias: "Lab".into(),
        session: None,
        fingerprint_prefix: "0123456789ab".into(),
        authority: "place".into(),
    };
    let app = page.router();
    let url = page.issue("alice", target.clone()).await.unwrap().url;
    let path = url.strip_prefix(ORIGIN).unwrap();
    let opened = call(&app, path, Some(&cookie), None, &[]).await;
    let proof = &opened
        .text
        .split_once("viewer-proof\" content=\"")
        .unwrap()
        .1[..43];
    let back = format!("{path}/return");
    let headers = [("x-viewer-proof", proof)];
    let returning = call(&app, &back, Some(&cookie), Some("{}"), &headers);
    tokio::pin!(returning);
    assert!(futures_util::poll!(&mut returning).is_pending());
    assert!(!page.holds("alice", "d1"));
    let next = page.issue("alice", target);
    tokio::pin!(next);
    assert!(futures_util::poll!(&mut next).is_pending());
    slow.returning.add_permits(1);
    assert_eq!(returning.await.code, 200);
    next.await.unwrap();
    assert!(page.holds("alice", "d1") && slow.human.load(Ordering::SeqCst));
}

#[tokio::test]
async fn to_look_at_a_desktop_and_to_act_on_it_are_two_rights() {
    static NOW: AtomicU64 = AtomicU64::new(1000);
    let auth = member_clock(|| NOW.load(Ordering::Relaxed));
    let cookie = member_cookie(&auth, "alice");
    let slow = Arc::new(Slow {
        human: AtomicBool::new(false),
        gate: tokio::sync::Semaphore::new(8),
        returning: tokio::sync::Semaphore::new(8),
    });
    let page = DesktopViewer::new(auth.clone(), slow.clone());
    let app = page.router();
    let watched = |id: &'static str, cookie: Option<String>| {
        let app = app.clone();
        async move {
            call(
                &app,
                &format!("{}/watch/{id}", view::PREFIX),
                cookie.as_deref(),
                None,
                &[],
            )
            .await
        }
    };
    // Without a session there is only the way to one, and a desktop that is not the person's is nothing.
    assert!(watched("d1", None)
        .await
        .text
        .contains("Sign in to Reach first"));
    assert_eq!(watched("d2", Some(cookie.clone())).await.code, 400);
    let mut pages = Vec::new();
    for _ in 0..2 {
        let opened = watched("d1", Some(cookie.clone())).await;
        assert_eq!(opened.code, 303);
        let path = opened.headers["location"].to_str().unwrap().to_owned();
        let shown = call(&app, &path, Some(&cookie), None, &[]).await;
        assert!(
            shown.text.contains("data-kind=\"desktop\"")
                && shown.text.contains("data-name=\"Lab\"")
        );
        let proof = shown
            .text
            .split_once("viewer-proof\" content=\"")
            .unwrap()
            .1[..43]
            .to_owned();
        pages.push((path, proof));
    }
    let request = |attempt: &'static str,
                   withdraw: bool,
                   at: usize,
                   action: &'static str,
                   body: Option<&'static str>| {
        let ((path, proof), app, cookie) = (pages[at].clone(), app.clone(), cookie.clone());
        async move {
            let mut headers = vec![
                ("x-viewer-proof", proof.as_str()),
                ("x-viewer-attempt", attempt),
                ("x-reach-page", "00000000-0000-4000-8000-000000000004"),
                ("content-type", "application/json"),
            ];
            if withdraw {
                headers.push(("x-viewer-withdraw", "1"));
            }
            let answer = call(
                &app,
                &format!("{path}/{action}"),
                Some(&cookie),
                body,
                &headers,
            )
            .await;
            let value: Value = serde_json::from_str(&answer.text).unwrap_or_default();
            (
                answer.code,
                value,
                answer.headers.contains_key("set-cookie"),
            )
        }
    };
    let first = "00000000-0000-4000-8000-000000000001";
    let next = "00000000-0000-4000-8000-000000000002";
    let ask = |at, action, body| request(next, false, at, action, body);
    let key_body =
        r#"{"epoch":1,"input":{"type":"input_key","action":"press","key":"KeyA","modifiers":[]}}"#;
    let press = Some(key_body);
    let (code, told, renewed) = ask(0, "state", None).await;
    assert_eq!(
        (code, &told["control"], &told["mine"], renewed),
        (200, &json!("ai"), &json!(false), false)
    );
    // Neither input nor a hand-back is a watcher's, and the desktop is not asked.
    assert_eq!(ask(0, "input", press).await.1["status"], "NOT_CONTROLLER");
    assert_eq!(
        ask(0, "return", Some("{}")).await.1["status"],
        "NOT_CONTROLLER"
    );
    assert!(!page.holds("alice", "d1"));
    let blocked = slow.gate.acquire_many(8).await.unwrap();
    let pending = request(first, false, 0, "take", Some("{}"));
    tokio::pin!(pending);
    assert!(futures_util::poll!(&mut pending).is_pending());
    let reserved = page.holds("alice", "d1");
    let (taken, left) = tokio::join!(pending, request(first, true, 0, "leave", Some("{}")));
    assert_eq!(taken.0, 409);
    assert_eq!(left.1["control"], "ai");
    assert!(!slow.human.load(Ordering::SeqCst));
    drop(blocked);
    let early = "00000000-0000-4000-8000-000000000003";
    request(early, true, 0, "leave", Some("{}")).await;
    let late = request(early, false, 0, "take", Some("{}")).await.0;
    // Control is one viewer's; the other sees that it is the person's and may not act.
    assert_eq!(ask(0, "take", Some("{}")).await.0, 200);
    assert!(page.holds("alice", "d1"));
    assert_eq!(ask(0, "state", None).await.1["mine"], true);
    assert_eq!(ask(1, "state", None).await.1["mine"], false);
    assert_eq!(ask(0, "input", press).await.1["status"], "NOT_READY");
    assert_eq!(ask(1, "input", press).await.1["status"], "NOT_CONTROLLER");
    let (send, recv) = tokio::sync::oneshot::channel::<String>();
    let body = Body::from_stream(futures_util::stream::once(async {
        recv.await.map_err(std::io::Error::other)
    }));
    let delayed = app.clone().oneshot(
        Request::post(format!("{}/input", pages[0].0))
            .header("cookie", &cookie)
            .header("x-viewer-proof", &pages[0].1)
            .header("origin", ORIGIN)
            .header("content-type", "application/json")
            .body(body)
            .unwrap(),
    );
    tokio::pin!(delayed);
    assert!(futures_util::poll!(&mut delayed).is_pending());
    let gate = slow
        .gate
        .acquire_many(slow.gate.available_permits() as u32)
        .await
        .unwrap();
    let competing = ask(1, "take", Some("{}"));
    tokio::pin!(competing);
    assert!(futures_util::poll!(&mut competing).is_pending());
    tokio::task::yield_now().await;
    let back = ask(0, "return", Some("{}"));
    let leave = ask(0, "leave", Some("{}"));
    tokio::pin!(back, leave);
    let (taken, back, leave, ()) = tokio::join!(biased; competing,back,leave,async {drop(gate)});
    assert_eq!(taken.0, 200);
    let refused_renewal = ask(0, "input", press).await.2;
    assert_eq!(
        (
            reserved,
            late,
            &back.1["status"],
            &leave.1["status"],
            refused_renewal
        ),
        (
            true,
            409,
            &json!("NOT_CONTROLLER"),
            &json!("NOT_CONTROLLER"),
            false
        )
    );
    send.send(key_body.into()).unwrap();
    let answer = to_bytes(delayed.await.unwrap().into_body(), 1024)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&answer).unwrap()["status"],
        "NOT_CONTROLLER"
    );
    assert_eq!(ask(0, "input", press).await.1["status"], "NOT_CONTROLLER");
    // It is returned where it is held, and that viewer goes on watching.
    assert_eq!(ask(1, "return", Some("{}")).await.1["status"], "OK");
    assert!(!slow.human.load(Ordering::SeqCst) && !page.holds("alice", "d1"));
    assert_eq!(ask(1, "state", None).await.1["control"], "ai");
    // Whoever leaves with control keeps it, and finds it again where they come back.
    assert_eq!(ask(0, "take", Some("{}")).await.0, 200);
    assert_eq!(ask(0, "leave", Some("{}")).await.0, 200);
    assert_eq!(ask(0, "state", None).await.1["mine"], false);
    assert!(page.holds("alice", "d1") && slow.human.load(Ordering::SeqCst));
    let (path, _) = &pages[1];
    let shown = call(&app, path, Some(&cookie), None, &[]).await;
    pages[1].1 = shown
        .text
        .split_once("viewer-proof\" content=\"")
        .unwrap()
        .1[..43]
        .to_owned();
    let (path, proof) = pages[1].clone();
    let state = call(
        &app,
        &format!("{path}/state"),
        Some(&cookie),
        None,
        &[
            ("x-viewer-proof", &proof),
            ("content-type", "application/json"),
        ],
    )
    .await;
    assert_eq!(
        serde_json::from_str::<Value>(&state.text).unwrap()["mine"],
        true
    );
    // A desktop that is over says so to the page that shows it, and takes nothing more.
    assert_eq!(
        call(
            &app,
            &format!("{path}/return"),
            Some(&cookie),
            Some("{}"),
            &[("x-viewer-proof", &proof)]
        )
        .await
        .code,
        200
    );
    NOW.store(40_000, Ordering::Relaxed);
    assert_eq!(ask_watch(&app, &path, &cookie, &proof, "state").await, 200);
    assert_eq!(ask_watch(&app, &path, &cookie, &proof, "frame").await, 204);
    assert_eq!(watched("d1", Some(cookie.clone())).await.code, 303);
    page.clear("alice", Some("d1"));
    let state = call(
        &app,
        &format!("{path}/state"),
        Some(&cookie),
        None,
        &[
            ("x-viewer-proof", &proof),
            ("content-type", "application/json"),
        ],
    )
    .await;
    assert_eq!(
        serde_json::from_str::<Value>(&state.text).unwrap()["ended"],
        "closed"
    );
    assert_eq!(
        call(
            &app,
            &format!("{path}/take"),
            Some(&cookie),
            Some("{}"),
            &[
                ("x-viewer-proof", &proof),
                ("content-type", "application/json")
            ]
        )
        .await
        .code,
        400
    );
    assert!(!page.holds("alice", "d1"));
    assert_eq!(ask_watch(&app, &path, &cookie, &proof, "frame").await, 409);
    let invalid_path = format!("{}/{}", view::PREFIX, "x".repeat(43));
    let refused = call(&app, &invalid_path, Some(&cookie), None, &[]).await;
    assert_eq!(refused.code, 400);
    assert!(!refused.headers.contains_key("set-cookie"));
    NOW.store(61_001, Ordering::Relaxed);
    let mut headers = HeaderMap::new();
    headers.insert("cookie", cookie.parse().unwrap());
    assert!(auth.identify(&headers).is_none());
    assert_eq!(ask_watch(&app, &path, &cookie, &proof, "state").await, 400);
}
async fn ask_watch(app: &axum::Router, path: &str, cookie: &str, proof: &str, action: &str) -> u16 {
    call(
        app,
        &format!("{path}/{action}"),
        Some(cookie),
        None,
        &[("x-viewer-proof", proof)],
    )
    .await
    .code
}

#[tokio::test]
async fn a_desktop_view_ends_with_its_own_link_and_not_with_an_older_one() {
    let auth = member_auth();
    let _cookie = member_cookie(&auth, "alice");
    let slow = Arc::new(Slow {
        returning: tokio::sync::Semaphore::new(1),
        human: AtomicBool::new(false),
        gate: tokio::sync::Semaphore::new(0),
    });
    let page = DesktopViewer::new(auth, slow.clone());
    let target = || desktop::Target {
        id: "d1".into(),
        alias: "Lab".into(),
        session: None,
        fingerprint_prefix: "0123456789ab".into(),
        authority: "place".into(),
    };
    let asked = |page: &DesktopViewer| {
        let page = page.clone();
        tokio::spawn(async move { page.issue("alice", target()).await.map(|link| link.url) })
    };
    // Two links are asked for at once: the one that is there last is the one that holds, and it is there.
    let (one, two) = (asked(&page), asked(&page));
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    slow.gate.add_permits(2);
    assert!(one.await.unwrap().is_ok() && two.await.unwrap().is_ok());
    assert!(page.holds("alice", "d1"));
    // The desktop is closed while a link is made: the link is not handed out, and nobody is left with control.
    let late = asked(&page);
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    page.clear("alice", Some("d1"));
    slow.gate.add_permits(1);
    assert_eq!(late.await.unwrap().err(), Some("CANCELLED"));
    assert!(!page.holds("alice", "d1") && !slow.human.load(Ordering::SeqCst));
}

#[tokio::test]
async fn gateway_serves_the_desktop_view_for_the_trusted_host_only_and_never_under_the_null_origin_exception(
) {
    let temp = Temp::new();
    let auth = member_auth();
    let login = DesktopLogin::new(auth.clone(), Arc::new(Desktop::default()));
    let page = DesktopViewer::new(auth, Arc::new(NoView));
    let listener = "127.0.0.1:1";
    let config = || {
        let owner = owner_channel(Arc::new(AtomicU64::new(1000)));
        gateway(
            &temp,
            listener,
            Viewer::for_owner_channel(owner, None, None).unwrap(),
        )
    };
    let app = reach_gateway::Gateway::router_with_desktop_view(config(), &login, Some(&page));
    let path = format!("{}/{}", view::PREFIX, "A".repeat(43));
    let host = [("host", listener)];
    // A link nobody holds, without a session, only leads to the sign-in.
    let bounce = call(&app, &path, None, None, &host).await;
    assert_eq!(bounce.code, 200);
    assert!(bounce.text.contains("Opening the desktop"));
    assert!(bounce.text.contains(desktop::VIEWPORT));
    assert!(!bounce.text.contains("viewer-proof"));
    // The page script is plain, typed, and the same for everyone.
    let script = call(&app, &format!("{}/app.js", view::PREFIX), None, None, &host).await;
    assert_eq!(script.code, 200);
    assert!(script.headers["content-type"]
        .to_str()
        .unwrap()
        .starts_with("text/javascript"));
    assert_eq!(script.headers["x-content-type-options"], "nosniff");
    // Another host gets nothing, and the null-origin exception of the Native Login form does not reach the view.
    assert_eq!(
        call(&app, &path, None, None, &[("host", "other.example.test")])
            .await
            .code,
        403
    );
    let null = [
        ("host", listener),
        ("origin", "null"),
        ("sec-fetch-site", "same-origin"),
        ("content-type", "application/json"),
    ];
    for action in ["input", "return"] {
        let reply = call(&app, &format!("{path}/{action}"), None, Some("{}"), &null).await;
        assert_eq!(reply.code, 403, "{action}");
    }
    // Without a view the gateway has no such routes.
    let without = reach_gateway::Gateway::router_with_desktop(config(), &login);
    assert_eq!(call(&without, &path, None, None, &host).await.code, 404);
}

#[tokio::test]
#[ignore = "Managed workspace sandbox cannot bind loopback sockets or launch Chromium"]
async fn gateway_chromium_owner_and_desktop_isolation() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    let temp = Temp::new();
    let auth = member_auth();
    let alice = member_cookie(&auth, "alice");
    let bobby = member_cookie(&auth, "bobby");
    let backend = Arc::new(Desktop::default());
    let desktop = DesktopLogin::new(auth.clone(), backend.clone());
    let Issue::Login { url, .. } = desktop
        .issue(
            "alice",
            desktop::Target {
                id: "office".into(),
                alias: "Office <desk>".into(),
                session: None,
                fingerprint_prefix: "0123456789ab".into(),
                authority: "place".into(),
            },
        )
        .await
    else {
        panic!("fixture issue");
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let owner = owner_channel(Arc::new(AtomicU64::new(1000)));
    let viewer = Viewer::for_owner_channel(owner.clone(), None, None).unwrap();
    let mut config = gateway(&temp, &address, viewer);
    config.authorization = SiteTickets::new(
        auth,
        site_registry(&temp),
        Arc::new(Sites(AtomicBool::new(false))),
    )
    .router();
    let app = reach_gateway::Gateway::router_with_desktop(config, &desktop);
    let good = format!("secret={}", "synthetic-owner-secret".repeat(2));
    let signed = call(
        &app,
        "/native-login/owner/session",
        None,
        Some(&good),
        &[("host", &address)],
    )
    .await;
    assert!(owner.publish_login(
        "owner",
        &format!("{ORIGIN}/native-login/{ID}/"),
        CancellationToken::new()
    ));
    let cookies = json!([signed.cookie(), alice, bobby]);
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let path = url.strip_prefix(ORIGIN).unwrap().to_owned();
    let fixture =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/composition_chromium.mjs");
    let passed = tokio::task::spawn_blocking(move || {
        let mut child = Command::new("node")
            .arg(fixture)
            .arg(format!("http://{address}"))
            .arg(path)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{cookies}").unwrap();
        child.wait().unwrap().success()
    })
    .await
    .unwrap();
    server.abort();
    assert!(passed);
    assert_eq!(backend.0.load(Ordering::Relaxed), 1);
}

struct PendingRestoration {
    waiting: Arc<tokio::sync::Notify>,
    cancel: Mutex<Option<CancellationToken>>,
}

impl ticket::Workspace for PendingRestoration {
    fn activate<'a>(&'a self, _: &'a str, _: &'a Site, _: Option<Uuid>) -> BoxFuture<'a, Open> {
        Box::pin(async { Open::Ticket(REQUEST.parse().unwrap()) })
    }

    fn ticket(&self, member: &str, request: Uuid) -> Option<Ticket> {
        (member == "alice" && request.to_string() == REQUEST).then(|| Ticket {
            site_id: ID.parse().unwrap(),
            origin: SITE.into(),
            lifetime: CancellationToken::new(),
        })
    }

    fn prepare<'a>(
        &'a self,
        _: &'a str,
        _: &'a Site,
        _: Uuid,
    ) -> BoxFuture<'a, Result<(), Failure>> {
        Box::pin(async { Ok(()) })
    }

    fn begin<'a>(
        &'a self,
        _: &'a str,
        _: &'a Site,
        _: Uuid,
        cancel: CancellationToken,
    ) -> BoxFuture<'a, Begun> {
        let waiting = self.waiting.clone();
        *self.cancel.lock().unwrap() = Some(cancel);
        Box::pin(async move {
            Begun::Launch(ticket::Launch {
                binding: Box::pin(async { Ok(true) }),
                restoration: Box::pin(async move {
                    waiting.notify_one();
                    std::future::pending().await
                }),
            })
        })
    }
}

#[tokio::test]
async fn site_logout_during_restoration_cancels_the_binding() {
    let temp = Temp::new();
    let auth = member_auth();
    let cookie = member_cookie(&auth, "alice");
    let workspace = Arc::new(PendingRestoration {
        waiting: Arc::default(),
        cancel: Mutex::new(None),
    });
    let app = SiteTickets::new(auth.clone(), site_registry(&temp), workspace.clone()).router();
    let url = format!("{}?request={REQUEST}", ticket::PATH);
    let open = call(&app, &url, Some(&cookie), None, &[]);
    let logout = async {
        workspace.waiting.notified().await;
        let mut headers = HeaderMap::new();
        headers.insert("origin", ORIGIN.parse().unwrap());
        headers.insert("cookie", cookie.parse().unwrap());
        assert_eq!(
            auth.logout_everywhere(&headers).unwrap().as_deref(),
            Some("alice")
        );
    };
    let (response, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        tokio::join!(open, logout)
    })
    .await
    .unwrap();
    assert_eq!(response.code, 401);
    assert!(!response.headers.contains_key("location"));
    assert!(workspace
        .cancel
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .is_cancelled());
}

#[tokio::test]
async fn kept_control_ends_with_its_session_and_with_the_viewer() {
    let auth = member_auth();
    let cookie = member_cookie(&auth, "alice");
    let slow = Arc::new(Slow {
        human: AtomicBool::new(false),
        gate: tokio::sync::Semaphore::new(2),
        returning: tokio::sync::Semaphore::new(2),
    });
    let page = DesktopViewer::new(auth, slow.clone());
    let app = page.router();
    for shutdown in [false, true] {
        let mut target = slow.target("alice", "d1").unwrap();
        let id = uuid::Uuid::new_v4();
        target.session = Some(id);
        let url = page.issue("alice", target.clone()).await.unwrap().url;
        let path = url.strip_prefix(ORIGIN).unwrap();
        let opened = call(&app, path, Some(&cookie), None, &[]).await;
        let proof = &opened
            .text
            .split_once("viewer-proof\" content=\"")
            .unwrap()
            .1[..43];
        let left = call(
            &app,
            &format!("{path}/leave"),
            Some(&cookie),
            Some("{}"),
            &[("x-viewer-proof", proof)],
        )
        .await;
        assert_eq!(left.code, 200);
        page.reclaim("alice", &target).await;
        assert!(slow.human.load(Ordering::SeqCst));
        if shutdown {
            page.close()
        } else {
            page.retirement()(id)
        }
        page.reclaim("alice", &target).await;
        assert!(!slow.human.load(Ordering::SeqCst));
    }
}
