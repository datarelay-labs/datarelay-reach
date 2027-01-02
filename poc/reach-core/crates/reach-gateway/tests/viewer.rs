use axum::{
    body::{to_bytes, Body},
    http::{request::Parts, Request},
};
use futures_util::future::BoxFuture;
use reach_gateway::viewer::{
    AuthorizeOwner, DriverCall, Facts, Holder, LeaseOptions, LiveSource, Of, OpenView, Shown,
    Viewer, ViewerDriver, ViewerStream, WorkGuide,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;
use tower::ServiceExt;

struct Owner;
impl AuthorizeOwner for Owner {
    fn authorize_owner<'a>(&'a self, request: &'a Parts) -> BoxFuture<'a, Option<String>> {
        Box::pin(async {
            Some(
                request
                    .headers
                    .get("x-fixture-owner")?
                    .to_str()
                    .ok()?
                    .to_owned(),
            )
        })
    }
}

struct Fake {
    live: watch::Sender<bool>,
    fixture: Mutex<(bool, Value, bool)>,
    frames: watch::Sender<Option<Frame>>,
    dispatches: Mutex<u64>,
}
impl Default for Fake {
    fn default() -> Self {
        Self {
            live: watch::channel(true).0,
            fixture: Mutex::default(),
            frames: watch::channel(None).0,
            dispatches: Mutex::default(),
        }
    }
}
impl ViewerDriver for Fake {
    fn lifetime(&self) -> watch::Receiver<bool> {
        self.live.subscribe()
    }
    fn load_issue(&self) -> Value {
        self.fixture.lock().unwrap().1.clone()
    }
    fn call(&self, call: DriverCall) -> BoxFuture<'_, Value> {
        Box::pin(async move {
            *self.dispatches.lock().unwrap() += 1;
            match call {
                DriverCall::Readiness => json!(self.fixture.lock().unwrap().0),
                DriverCall::Tabs => Value::Null,
                DriverCall::Viewport(body) if body == json!({"width":640,"height":480}) => {
                    json!(204)
                }
                DriverCall::Paint(_) | DriverCall::Viewport(_) => json!(422),
                DriverCall::SwitchTab(_) | DriverCall::Cancel => json!(404),
                DriverCall::Input(body, _) if body == json!({"kind":"key","key":"Enter"}) => {
                    json!({"status":204})
                }
                DriverCall::Input(_, _) => json!({"status":422}),
                DriverCall::GiveBack if self.fixture.lock().unwrap().0 => {
                    self.live.send_replace(false);
                    json!(204)
                }
                DriverCall::GiveBack => json!(425),
                DriverCall::End => json!(self.live.send_replace(false)),
            }
        })
    }
    fn open_stream(&self) -> BoxFuture<'_, Result<ViewerStream, u16>> {
        Box::pin(async {
            *self.dispatches.lock().unwrap() += 1;
            if !self.fixture.lock().unwrap().2 {
                return Err(502);
            }
            let frames = self.frames.subscribe();
            self.frames.send_replace(Some(Frame {
                width: 640,
                height: 480,
                jpeg: Bytes::from_static(&[0xff, 0xd8, 0xff, 0xd9]),
            }));
            Ok(ViewerStream {
                metadata: json!({"streamId":"fixture-stream"}),
                offered: Arc::new(AtomicU64::new(1)),
                frames,
            })
        })
    }
    fn stop_stream<'a>(
        &'a self,
        _: &'a watch::Receiver<Option<reach_gateway::viewer::Frame>>,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }

    fn wrote<'a>(
        &'a self,
        _: &'a watch::Receiver<Option<reach_gateway::viewer::Frame>>,
        _: u32,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}

#[tokio::test]
async fn node_route_vectors() {
    let fake = Arc::new(Fake::default());
    let viewer = Viewer::new(
        "https://fixture.invalid".to_owned(),
        Arc::new(Owner),
        Some("/connection"),
        None,
    )
    .unwrap();
    let lease = viewer
        .attach(
            LeaseOptions {
                owner: "owner-a".to_owned(),
                generic: false,
                secondary: false,
                site_origin: None,
            },
            fake.clone(),
        )
        .unwrap();
    let app = axum::Router::new().nest("/native-login", viewer.router());
    let mut denied = Vec::new();
    for (id, owner) in [
        (lease.id, "owner-b"),
        (uuid::Uuid::nil(), "owner-a"),
        (lease.id, "owner-a"),
    ] {
        for action in ["", "favicon.svg"] {
            let request = Request::builder()
                .uri(format!("/native-login/{id}/{action}"))
                .header("x-fixture-owner", owner)
                .body(Body::empty())
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.headers()["cache-control"], "no-store");
            let admitted = id == lease.id && owner == "owner-a";
            assert_eq!(response.status(), if admitted { 200 } else { 404 });
            let content_type = response.headers()["content-type"].clone();
            let body = to_bytes(response.into_body(), 100_000).await.unwrap();
            if !admitted {
                if action.is_empty() {
                    let html = std::str::from_utf8(&body).unwrap();
                    assert!(html.contains("This sign-in link has expired or cannot be used"));
                    assert!(html.contains("DataRelay Reach address (fixture.invalid)"));
                    assert!(!html.contains("<script"));
                }
                denied.push(body);
            } else if !action.is_empty() {
                assert_eq!(content_type, "image/svg+xml; charset=utf-8");
                assert_eq!(
                    body.as_ref(),
                    include_bytes!("../../../portal-ui/assets/brand/reach-favicon.svg")
                );
            }
        }
    }
    assert_eq!(denied[..2], denied[2..]);
    let vectors: Vec<Value> =
        serde_json::from_str(include_str!("../../../contract/viewer_vectors.json")).unwrap();
    for (index, case) in vectors.into_iter().enumerate() {
        *fake.fixture.lock().unwrap() = (
            case["ready"].as_bool().unwrap(),
            case["issue"].clone(),
            case["firstFrame"] == true,
        );
        let id = if case["target"] == "unknown" {
            "00000000-0000-4000-8000-000000000000".to_owned()
        } else {
            lease.id.to_string()
        };
        let mut request = Request::builder()
            .method(case["method"].as_str().unwrap())
            .uri(format!(
                "/native-login/{id}{}",
                case["path"].as_str().unwrap()
            ));
        for (name, value) in case["headers"].as_object().unwrap() {
            request = request.header(name, value.as_str().unwrap());
        }
        let body = if case["body"]["repeat"].is_number() {
            json!({"fixture":"x".repeat(case["body"]["repeat"].as_u64().unwrap() as usize)})
                .to_string()
        } else {
            case["body"].as_str().unwrap_or_default().to_owned()
        };
        let original_dispatches = *fake.dispatches.lock().unwrap();
        let response = app
            .clone()
            .oneshot(request.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        assert_eq!(
            response.status().as_u16(),
            case["status"].as_u64().unwrap() as u16,
            "case {index}"
        );
        for name in [
            "cache-control",
            "referrer-policy",
            "x-content-type-options",
            "content-type",
            "content-length",
            "etag",
            "x-isoc-login-load",
            "x-isoc-login-retry",
            "location",
            "x-accel-buffering",
            "x-isoc-viewer-stream",
        ] {
            let expected = case["responseHeaders"][name]
                .as_str()
                .map(|s| s.replace("{id}", &id).replace("{stream}", "fixture-stream"));
            assert_eq!(
                response.headers().get(name).map(|v| v.to_str().unwrap()),
                expected.as_deref(),
                "case {index}: {name}"
            );
        }
        let policy = response
            .headers()
            .get("content-security-policy")
            .map(|value| value.to_str().unwrap().to_owned());
        let bytes = if case["firstFrame"] == true {
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                response.into_body().into_data_stream().next(),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        } else {
            to_bytes(response.into_body(), 100_000).await.unwrap()
        };
        // A page that brings its own style may use that one and no other; everything else is as the reference says.
        let own_style = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|page| page.split_once("<style>")?.1.split_once("</style>"))
            .map(|(style, _)| {
                use base64::Engine as _;
                let digest =
                    base64::engine::general_purpose::STANDARD.encode(Sha256::digest(style));
                format!("; img-src 'self'; style-src 'sha256-{digest}'")
            })
            .filter(|_| case["status"] == 404)
            .unwrap_or_default();
        assert_eq!(
            policy,
            case["responseHeaders"]["content-security-policy"]
                .as_str()
                .map(|expected| format!("{expected}{own_style}")),
            "case {index}: content-security-policy"
        );
        if let Some(expected) = case["bodySha256"].as_str() {
            assert_eq!(
                format!("{:x}", Sha256::digest(&bytes)),
                expected,
                "case {index}"
            );
        }
        assert!(!bytes
            .windows(b"synthetic-credential".len())
            .any(|slice| slice == b"synthetic-credential"));
        if case["headers"]["x-fixture-owner"] != "owner-a"
            || case["target"] == "unknown"
            || matches!(case["status"].as_u64(), Some(400 | 403))
        {
            assert_eq!(
                *fake.dispatches.lock().unwrap(),
                original_dispatches,
                "case {index} dispatched unadmitted input"
            );
        }
    }
    lease.revoke().await;
    let response = app
        .oneshot(
            Request::builder()
                .uri(format!("/native-login/{}/", lease.id))
                .header("x-fixture-owner", "owner-a")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 404);
}

use axum::body::Bytes;
use futures_util::StreamExt;
use reach_gateway::viewer::Frame;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

struct GatedOwner(AtomicBool);
impl AuthorizeOwner for GatedOwner {
    fn authorize_owner<'a>(&'a self, request: &'a Parts) -> BoxFuture<'a, Option<String>> {
        Box::pin(async {
            if self.0.load(Ordering::Relaxed) {
                Owner.authorize_owner(request).await
            } else {
                None
            }
        })
    }
}

struct StreamFake {
    live: watch::Sender<bool>,
    frames: watch::Sender<Option<Frame>>,
    writes: Mutex<Vec<u32>>,
    stopped: AtomicBool,
    sized: Mutex<Vec<Value>>,
}
impl ViewerDriver for StreamFake {
    fn lifetime(&self) -> watch::Receiver<bool> {
        self.live.subscribe()
    }
    fn load_issue(&self) -> Value {
        Value::Null
    }
    fn call(&self, call: DriverCall) -> BoxFuture<'_, Value> {
        Box::pin(async move {
            match call {
                DriverCall::Viewport(size) => {
                    self.sized.lock().unwrap().push(size);
                    json!(204)
                }
                DriverCall::Tabs => json!({"selected": null, "tabs": []}),
                DriverCall::End => json!(self.live.send_replace(false)),
                _ => panic!("whoever looks on sends nothing to the page"),
            }
        })
    }
    fn open_stream(&self) -> BoxFuture<'_, Result<ViewerStream, u16>> {
        Box::pin(async {
            Ok(ViewerStream {
                metadata: json!({"streamId":"fixture-stream","tabId":"fixture-tab","tabOrigin":"https://target.invalid"}),
                offered: Arc::new(AtomicU64::new(3)),
                frames: self.frames.subscribe(),
            })
        })
    }
    fn stop_stream<'a>(&'a self, _: &'a watch::Receiver<Option<Frame>>) -> BoxFuture<'a, ()> {
        Box::pin(async {
            self.stopped.store(true, Ordering::Relaxed);
        })
    }
    fn wrote<'a>(&'a self, _: &'a watch::Receiver<Option<Frame>>, count: u32) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.writes.lock().unwrap().push(count);
        })
    }
}

#[tokio::test(start_paused = true)]
async fn stream_backpressure_heartbeat_and_owner_recheck() {
    let owner = Arc::new(GatedOwner(AtomicBool::new(true)));
    let notes = Arc::new(Mutex::new(Vec::new()));
    let diagnostics = notes.clone();
    let viewer = Viewer::new(
        "https://fixture.invalid".to_owned(),
        owner.clone(),
        None,
        Some(Arc::new(move |reason, fields| {
            diagnostics.lock().unwrap().push((reason, fields.to_vec()))
        })),
    )
    .unwrap();
    let driver = Arc::new(StreamFake {
        live: watch::channel(true).0,
        frames: watch::channel(None).0,
        writes: Mutex::default(),
        stopped: AtomicBool::new(false),
        sized: Mutex::default(),
    });
    let lease = viewer
        .attach(
            LeaseOptions {
                owner: "owner-a".to_owned(),
                generic: false,
                secondary: false,
                site_origin: Some("https://fixture-site.invalid".to_owned()),
            },
            driver.clone(),
        )
        .unwrap();
    let response = viewer
        .router()
        .oneshot(
            Request::builder()
                .uri(format!("/{}/stream", lease.id))
                .header("x-fixture-owner", "owner-a")
                .header("sec-fetch-site", "same-origin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    for (key, value) in [
        ("content-type", "application/octet-stream"),
        ("x-accel-buffering", "no"),
        ("x-isoc-viewer-stream", "fixture-stream"),
        ("x-isoc-viewer-tab", "fixture-tab"),
        ("x-isoc-viewer-origin", "https://target.invalid"),
    ] {
        assert_eq!(response.headers()[key], value);
    }
    let mut body = response.into_body().into_data_stream();
    for index in 1..=3 {
        driver.frames.send_replace(Some(Frame {
            width: 640,
            height: 480,
            jpeg: Bytes::from(vec![0xff, 0xd8, index]),
        }));
    }
    assert_eq!(
        body.next().await.unwrap().unwrap().as_ref(),
        [0, 0, 0, 3, 0, 0, 0, 1, 2, 128, 1, 224, 255, 216, 3]
    );
    assert_eq!(
        body.next().await.unwrap().unwrap().as_ref(),
        [0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]
    );
    assert_eq!(*driver.writes.lock().unwrap(), [1, 1]);
    owner.0.store(false, Ordering::Relaxed);
    driver.frames.send_replace(Some(Frame {
        width: 1,
        height: 1,
        jpeg: Bytes::from_static(&[0xff, 0xd8]),
    }));
    assert!(body.next().await.unwrap().is_err());
    tokio::task::yield_now().await;
    assert!(driver.stopped.load(Ordering::Relaxed));
    assert_eq!(*driver.writes.lock().unwrap(), [1, 1]);
    let notes = notes.lock().unwrap();
    assert_eq!(
        notes.iter().map(|(reason, _)| *reason).collect::<Vec<_>>(),
        ["stream_started", "first_frame", "stream_closed"]
    );
}

/// Who works on what. `leaves`: the person signs out while it is looked up.
struct Names {
    owner: Arc<GatedOwner>,
    leaves: AtomicBool,
}
impl WorkGuide for Names {
    fn work(&self, member: &str, work: &str) -> Option<Shown> {
        assert_eq!((member, work), ("owner-a", "w"));
        Some(Shown {
            client: "Night shift".into(),
            work: "Case review".into(),
            key: "a1b2c3d4".into(),
        })
    }
    fn open<'a>(&'a self, member: &'a str) -> BoxFuture<'a, Vec<OpenView>> {
        Box::pin(async move {
            if self.leaves.load(Ordering::Relaxed) {
                self.owner.0.store(false, Ordering::Relaxed);
            }
            vec![OpenView {
                href: "/native-login/x/".into(),
                shown: self.work(member, "w").unwrap(),
                app: format!("of {member}"),
                app_key: "harbor".into(),
            }]
        })
    }
}

/// A session as the Core has it: who has control, and whether the person may look and act.
struct Session {
    facts: Mutex<Facts>,
    may_watch: AtomicBool,
    driver: Mutex<Option<Arc<StreamFake>>>,
    left: AtomicU64,
}
impl LiveSource for Session {
    fn watchable(&self) -> bool {
        self.may_watch.load(Ordering::Relaxed)
    }
    fn holdable(&self) -> bool {
        self.may_watch.load(Ordering::Relaxed)
    }
    fn facts(&self) -> Facts {
        *self.facts.lock().unwrap()
    }
    fn of(&self) -> Option<Of> {
        Some(Of {
            work: "w".into(),
            app: "harbor".into(),
            name: "Harbor".into(),
        })
    }
    fn saved(&self) -> Option<bool> {
        Some(true)
    }
    fn watch(&self) -> BoxFuture<'_, Option<Arc<dyn ViewerDriver>>> {
        Box::pin(async {
            let driver = stream_fake();
            *self.driver.lock().unwrap() = Some(driver.clone());
            Some(driver as Arc<dyn ViewerDriver>)
        })
    }
    fn take(&self) -> Result<(), &'static str> {
        if !self.watchable() {
            return Err("access");
        }
        self.facts.lock().unwrap().holder = Holder::Taking;
        Ok(())
    }
    fn withdraw(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {
            let mut facts = self.facts.lock().unwrap();
            if facts.holder == Holder::Taking {
                facts.holder = Holder::Ai;
            }
        })
    }
    fn left(&self) {
        self.left.fetch_add(1, Ordering::Relaxed);
    }
}

fn stream_fake() -> Arc<StreamFake> {
    Arc::new(StreamFake {
        live: watch::channel(true).0,
        frames: watch::channel(None).0,
        writes: Mutex::default(),
        stopped: AtomicBool::new(false),
        sized: Mutex::default(),
    })
}

#[tokio::test(start_paused = true)]
async fn one_viewer_watches_acts_and_watches_again_and_each_right_is_asked_for_on_the_server() {
    let owner = Arc::new(GatedOwner(AtomicBool::new(true)));
    let viewer = Viewer::new(
        "https://fixture.invalid".to_owned(),
        owner.clone(),
        None,
        None,
    )
    .unwrap();
    let session = Arc::new(Session {
        facts: Mutex::new(Facts {
            holder: Holder::Ai,
            working: true,
            idle_s: 0,
            keeps_s: None,
            refused: None,
        }),
        may_watch: AtomicBool::new(true),
        driver: Mutex::default(),
        left: AtomicU64::new(0),
    });
    let lease = viewer
        .attach_live(
            LeaseOptions {
                owner: "owner-a".to_owned(),
                generic: true,
                secondary: false,
                site_origin: None,
            },
            session.clone(),
        )
        .unwrap();
    let app = viewer.router();
    let attempt = std::cell::Cell::new(uuid::Uuid::new_v4());
    let ask = |method: &'static str,
               action: &'static str,
               page: Option<uuid::Uuid>,
               who: &'static str| {
        let (app, id) = (app.clone(), lease.id);
        let id_attempt = attempt.get();
        async move {
            let mut request = Request::builder()
                .method(method)
                .uri(format!("/{id}/{action}"))
                .header("x-fixture-owner", who)
                .header("origin", "https://fixture.invalid")
                .header("content-type", "application/json");
            if let Some(page) = page {
                request = request.header("x-reach-page", page.to_string());
            }
            if action == "take" || (action == "leave" && page.is_some()) {
                request = request.header("x-viewer-attempt", id_attempt.to_string());
                if action == "leave" {
                    request = request.header("x-viewer-withdraw", "1");
                }
            }
            app.oneshot(request.body(Body::from("{}")).unwrap())
                .await
                .unwrap()
        }
    };
    let state = |who: &'static str| {
        let answer = ask("GET", "state", None, who);
        async move {
            let answer = answer.await;
            let code = answer.status().as_u16();
            let body = to_bytes(answer.into_body(), 10_000).await.unwrap();
            (
                code,
                serde_json::from_slice::<Value>(&body).unwrap_or_default(),
            )
        }
    };
    // Nobody has said yet whose Work it is: the page names no one, and works.
    assert!(state("owner-a").await.1.get("client").is_none());
    let named = Arc::new(Names {
        owner: owner.clone(),
        leaves: AtomicBool::new(false),
    });
    let names: Arc<dyn WorkGuide> = named.clone();
    viewer.guide.set(&names);
    let (code, told) = state("owner-a").await;
    assert_eq!(
        (
            &told["client"],
            &told["work"],
            &told["work_key"],
            &told["app"]["key"]
        ),
        (
            &json!("Night shift"),
            &json!("Case review"),
            &json!("a1b2c3d4"),
            &json!("harbor")
        )
    );
    let views = ask("GET", "views", None, "owner-a").await;
    let views = to_bytes(views.into_body(), 1024).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&views).unwrap(),
        json!({"views":[{"href":"/native-login/x/","client":"Night shift","work":"Case review","key":"a1b2c3d4","app":"of owner-a","app_key":"harbor"}]})
    );
    // Who signs out while they are gathered is told nothing of them.
    named.leaves.store(true, Ordering::Relaxed);
    let late = ask("GET", "views", None, "owner-a").await;
    assert_eq!(late.status(), 404);
    owner.0.store(true, Ordering::Relaxed);
    assert_eq!(
        (code, &told["control"], &told["working"]),
        (200, &json!("ai"), &json!(true))
    );
    // Another person, whatever they ask for, is told that there is nothing.
    for (method, action) in [
        ("GET", ""),
        ("GET", "state"),
        ("GET", "stream"),
        ("POST", "take"),
        ("POST", "leave"),
    ] {
        assert_eq!(
            ask(method, action, None, "owner-b").await.status(),
            404,
            "{action}"
        );
    }
    // The AI has control: nothing the person sends has anywhere to go.
    for action in ["input", "viewport", "switch", "return", "cancel", "painted"] {
        assert_eq!(
            ask("POST", action, None, "owner-a").await.status(),
            409,
            "{action}"
        );
    }
    let (first, second) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    let one = ask("GET", "stream", Some(first), "owner-a").await;
    assert_eq!(
        (one.status().as_u16(), &one.headers()["x-reach-view"]),
        (200, &"watch".parse().unwrap())
    );
    let watched = session.driver.lock().unwrap().clone().unwrap();
    // The window that has the picture says how large it is, and that is all it can say. Another window, or another person, cannot.
    for (page, who, answer) in [
        (Some(first), "owner-a", 204),
        (Some(second), "owner-a", 409),
        (None, "owner-a", 409),
        (Some(first), "owner-b", 404),
    ] {
        let got = ask("POST", "viewport", page, who).await.status();
        assert_eq!(got, answer);
    }
    assert_eq!(*watched.sized.lock().unwrap(), [json!({})]);
    let mut one = one.into_body().into_data_stream();
    let frame = |driver: &StreamFake| {
        driver.frames.send_replace(Some(Frame {
            width: 640,
            height: 480,
            jpeg: Bytes::from_static(&[0xff, 0xd8, 1]),
        }))
    };
    frame(&watched);
    assert_eq!(&one.next().await.unwrap().unwrap()[4..8], [0, 0, 0, 1]);
    // A second window takes the picture over, once: the first is not let back in to take it again.
    let two = ask("GET", "stream", Some(second), "owner-a").await;
    assert_eq!(two.status(), 200);
    assert!(one.next().await.unwrap().is_err());
    assert!(
        !*watched.live.borrow(),
        "nothing is taken from the browser for the window that lost it"
    );
    let back = ask("GET", "stream", Some(first), "owner-a").await;
    assert_eq!(
        (back.status().as_u16(), &back.headers()["x-reach-view"]),
        (409, &"elsewhere".parse().unwrap())
    );
    // The right to look goes, and the picture with it, although it stands still.
    let mut two = two.into_body().into_data_stream();
    session.may_watch.store(false, Ordering::Relaxed);
    let before = tokio::time::Instant::now();
    assert!(two.next().await.unwrap().is_err());
    assert!(before.elapsed() <= std::time::Duration::from_secs(1));
    assert_eq!(state("owner-a").await.1["ended"], "returned");
    assert_eq!(
        ask("POST", "take", Some(second), "owner-a").await.status(),
        404
    );
    session.may_watch.store(true, Ordering::Relaxed);

    // Control moves in the same viewer, and what the person's driver answers is what is answered.
    assert_eq!(
        ask("POST", "take", Some(second), "owner-a").await.status(),
        202
    );
    assert_eq!(state("owner-a").await.1["control"], "taking");
    assert_eq!(
        ask("GET", "stream", Some(second), "owner-a").await.status(),
        409
    );
    let other = ask("POST", "leave", Some(first), "owner-a").await;
    assert_eq!(other.status(), 200);
    assert_eq!(session.facts().holder, Holder::Taking);
    let withdrawn = ask("POST", "leave", Some(second), "owner-a").await;
    assert_eq!(withdrawn.status(), 200);
    let body = to_bytes(withdrawn.into_body(), 1024).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["control"],
        "ai"
    );
    assert_eq!(session.facts().holder, Holder::Ai);
    attempt.set(uuid::Uuid::new_v4());
    assert_eq!(
        ask("POST", "leave", Some(second), "owner-a").await.status(),
        200
    );
    assert_eq!(
        ask("POST", "take", Some(second), "owner-a").await.status(),
        409
    );
    attempt.set(uuid::Uuid::new_v4());
    assert_eq!(
        ask("POST", "take", Some(second), "owner-a").await.status(),
        202
    );
    let person = Arc::new(Fake::default());
    *person.fixture.lock().unwrap() = (true, Value::Null, true);
    lease.hold(person.clone());
    session.facts.lock().unwrap().holder = Holder::Person;
    let (send, recv) = tokio::sync::oneshot::channel::<String>();
    let body = Body::from_stream(futures_util::stream::once(async {
        recv.await.map_err(std::io::Error::other)
    }));
    let delayed = app.clone().oneshot(
        Request::post(format!("/{}/return", lease.id))
            .header("x-fixture-owner", "owner-a")
            .header("origin", "https://fixture.invalid")
            .header("content-type", "application/json")
            .body(body)
            .unwrap(),
    );
    tokio::pin!(delayed);
    std::future::poll_fn(|cx| {
        assert!(std::future::Future::poll(delayed.as_mut(), cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    let replacement = Arc::new(Fake::default());
    *replacement.fixture.lock().unwrap() = (true, Value::Null, true);
    lease.hold(replacement);
    send.send("{}".into()).unwrap();
    assert_eq!(delayed.await.unwrap().status(), 409);
    let held = ask("GET", "stream", Some(second), "owner-a").await;
    assert_eq!(held.headers()["x-reach-view"], "control");
    assert_eq!(state("owner-a").await.1["mine"], true);
    assert_eq!(ask("POST", "input", None, "owner-a").await.status(), 422);
    // Also with control in the person's hand: the size comes from the window that shows the session, not from the one before it.
    // (422 is this driver's answer to a size it does not know: it was asked.)
    for (page, answer) in [(Some(first), 409), (None, 409), (Some(second), 422)] {
        let got = ask("POST", "viewport", page, "owner-a").await.status();
        assert_eq!(got, answer, "{page:?}");
    }
    // The browser sends an input whose answer was lost once more by itself. The driver is not asked again.
    let input = uuid::Uuid::new_v4().to_string();
    for answer in [422, 504] {
        let request = Request::post(format!("/{}/input", lease.id))
            .header("x-fixture-owner", "owner-a")
            .header("origin", "https://fixture.invalid")
            .header("content-type", "application/json")
            .header("x-reach-input", &input)
            .body(Body::from("{}"))
            .unwrap();
        assert_eq!(app.clone().oneshot(request).await.unwrap().status(), answer);
    }
    assert_eq!(ask("POST", "leave", None, "owner-a").await.status(), 204);
    assert_eq!(session.left.load(Ordering::Relaxed), 1);
    assert_eq!(ask("POST", "return", None, "owner-a").await.status(), 204);
    session.facts.lock().unwrap().holder = Holder::Ai;
    assert_eq!(ask("POST", "input", None, "owner-a").await.status(), 409);
    let again = ask("GET", "stream", Some(second), "owner-a").await;
    assert_eq!(again.headers()["x-reach-view"], "watch");

    // The session ends: its picture does, and the page can still ask why.
    lease.finish("work_ended").await;
    assert!(again
        .into_body()
        .into_data_stream()
        .next()
        .await
        .unwrap()
        .is_err());
    assert_eq!(
        state("owner-a").await.1,
        json!({"control":"none","ended":"work_ended","saved":true,"run":told["run"],"app":{"key":"harbor","name":"Harbor"},"client":"Night shift","work":"Case review","work_key":"a1b2c3d4"})
    );
    let other = ask("GET", "state", None, "owner-b").await;
    assert_eq!(other.status(), 404);
    assert_eq!(
        other.headers()["x-reach-run"],
        told["run"].as_str().unwrap()
    );
    assert_eq!(ask("GET", "views", None, "owner-b").await.status(), 404);
    assert_eq!(
        ask("GET", "stream", Some(second), "owner-a").await.status(),
        404
    );
    owner.0.store(false, Ordering::Relaxed);
    assert_eq!(state("owner-a").await.0, 404);
}

#[tokio::test]
async fn watching_a_browser_does_not_move_the_sign_in_clock() {
    use reach_gateway::member::{hash_invitation, Config, MemberAuth, MemberRecord, SignIn};
    static NOW: AtomicU64 = AtomicU64::new(1000);
    let origin = "https://fixture.invalid";
    let mut config = Config::new(origin.into());
    config.clock = || NOW.load(Ordering::Relaxed);
    config.idle_ms = 60_000;
    let code = "synthetic-member-invitation".repeat(2);
    let auth = MemberAuth::new(
        config,
        &[MemberRecord {
            id: "alice".into(),
            code_hash: hash_invitation(&code).unwrap(),
        }],
    )
    .unwrap();
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("origin", origin.parse().unwrap());
    let SignIn::Accepted(cookie) = auth.sign_in(&headers, "alice", &code) else {
        panic!()
    };
    headers.insert(
        "cookie",
        cookie
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .parse()
            .unwrap(),
    );
    let viewer = Viewer::new(origin.into(), Arc::new(auth.clone()), None, None).unwrap();
    let lease = viewer
        .attach_live(
            LeaseOptions {
                owner: "alice".into(),
                generic: true,
                secondary: false,
                site_origin: None,
            },
            Arc::new(Session {
                facts: Mutex::new(Facts {
                    holder: Holder::Ai,
                    working: false,
                    idle_s: 0,
                    keeps_s: None,
                    refused: None,
                }),
                may_watch: AtomicBool::new(true),
                driver: Mutex::default(),
                left: AtomicU64::new(0),
            }),
        )
        .unwrap();
    NOW.store(40_000, Ordering::Relaxed);
    for action in ["state", "tabs"] {
        let req = Request::get(format!("/{}/{action}", lease.id))
            .header("cookie", &headers["cookie"])
            .body(Body::empty())
            .unwrap();
        let response = viewer.router().oneshot(req).await.unwrap();
        assert_eq!(response.status(), 200);
        assert!(!response.headers().contains_key("set-cookie"));
    }
    let refused = Request::post(format!("/{}/return", lease.id))
        .header("cookie", &headers["cookie"])
        .header("origin", origin)
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let response = viewer.router().oneshot(refused).await.unwrap();
    assert_eq!(response.status(), 409);
    assert!(!response.headers().contains_key("set-cookie"));
    NOW.store(61_001, Ordering::Relaxed);
    assert!(auth.identify(&headers).is_none());
}
