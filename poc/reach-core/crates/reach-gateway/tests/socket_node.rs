use reach_gateway::viewer::SocketDriver;
use serde_json::json;
use std::{
    io::{BufRead, BufReader},
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

struct Fixture(Child);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
#[ignore = "Managed workspace sandbox cannot bind loopback sockets or launch Chromium"]
async fn node_viewer_driver_loopback() {
    let path = std::env::temp_dir().join(format!("reach-{}.sock", uuid::Uuid::new_v4()));
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contract/viewer_socket_fixture.mjs");
    let mut fixture = Fixture(
        Command::new("node")
            .arg(script)
            .arg(&path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut stdout = BufReader::new(fixture.0.stdout.take().unwrap());
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "ready");

    tokio::time::timeout(Duration::from_secs(5), async {
        let driver = SocketDriver::connect(&path).await.unwrap();
        assert!(!driver.readiness(json!({})).await);
        assert_eq!(driver.load_issue(), "retry:3");
        assert!(driver.tabs().await.is_null());
        assert_eq!(
            driver.viewport(json!({"width":640,"height":480})).await,
            204
        );
        let opened = driver.open_stream().await.unwrap();
        let mut frames = opened.frames;
        frames.changed().await.unwrap();
        let frame = frames.borrow_and_update().clone().unwrap();
        assert_eq!((frame.width, frame.height), (640, 480));
        assert_eq!(frame.jpeg.as_ref(), [0xff, 0xd8, 0xff, 0xd9]);
        driver.wrote(1).await;
        assert_eq!(
            driver
                .paint(json!({"stream":opened.metadata["streamId"],"sequence":1}))
                .await,
            204
        );
        assert_eq!(
            driver
                .input(json!({"kind":"key","key":"Enter"}), None)
                .await["status"],
            204
        );
        driver.stop_stream().await;
        assert!(frames.changed().await.is_err());
        assert_eq!(driver.give_back().await, 425);
        driver.disconnect();
        assert!(!driver.live());
    })
    .await
    .unwrap();

    let ended = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || {
            let mut line = String::new();
            stdout.read_line(&mut line).unwrap();
            line
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(ended.trim(), "ended");
    drop(fixture.0.stdin.take());
    assert!(fixture.0.wait().unwrap().success());
    assert!(!path.exists());
}

use axum::http::request::Parts;
use futures_util::future::BoxFuture;
use reach_gateway::viewer::{AuthorizeOwner, LeaseOptions, Viewer};
use std::{io::Write, sync::Arc};

struct FixtureCookie;
impl AuthorizeOwner for FixtureCookie {
    fn authorize_owner<'a>(&'a self, request: &'a Parts) -> BoxFuture<'a, Option<String>> {
        Box::pin(async {
            let cookie = request.headers.get("cookie")?.to_str().ok()?;
            cookie
                .split(';')
                .map(str::trim)
                .any(|part| part == "fixture_owner=viewer-owner")
                .then(|| "viewer-owner".to_owned())
        })
    }
}

#[tokio::test]
#[ignore = "Managed workspace sandbox cannot bind loopback sockets or launch Chromium"]
async fn chromium_viewer_e2e() {
    let path = std::env::temp_dir().join(format!("reach-{}.sock", uuid::Uuid::new_v4()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../contract/viewer_chromium_fixture.mjs");
    let mut fixture = Fixture(
        Command::new("node")
            .arg(script)
            .arg(listener.local_addr().unwrap().port().to_string())
            .arg(&path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = fixture.0.stdout.take().unwrap();
    let origin = tokio::time::timeout(
        Duration::from_secs(35),
        tokio::task::spawn_blocking(move || {
            let mut line = String::new();
            BufReader::new(stdout).read_line(&mut line).unwrap();
            line.trim().to_owned()
        }),
    )
    .await
    .unwrap()
    .unwrap();
    let viewer = Viewer::new(origin, Arc::new(FixtureCookie), None, None).unwrap();
    let lease = viewer
        .attach(
            LeaseOptions {
                owner: "viewer-owner".to_owned(),
                secondary: false,
                generic: false,
                site_origin: None,
            },
            Arc::new(SocketDriver::connect(&path).await.unwrap()),
        )
        .unwrap();
    let app = axum::Router::new().nest("/native-login", viewer.router());
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    writeln!(fixture.0.stdin.take().unwrap(), "{}", lease.id).unwrap();
    tokio::time::timeout(Duration::from_secs(65), async {
        loop {
            if let Some(status) = fixture.0.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    assert!(!*lease.lifetime().borrow());
    assert!(!path.exists());
    server.abort();
}
