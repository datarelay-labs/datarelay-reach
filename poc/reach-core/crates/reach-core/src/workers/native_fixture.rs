//! Real private Core -> Node Worker -> Chromium fixture. No public tool exposure.
use super::*;
use reach_gateway::{member::hash_invitation, sites::Kind};
use sha2::{Digest, Sha256};
use std::{
    io::{BufRead, BufReader, Write},
    os::unix::fs::{symlink, PermissionsExt},
    path::Path,
    process::{Child, Command, Stdio},
};

struct Fixture(Child);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn private_file(path: &Path, data: &[u8]) {
    fs::write(path, data).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

// A private copy of the reviewed runtime, with only the fixture's build
// digest substituted in its own catalog. Production config/catalog/code are
// never changed and the copied worker cannot route to an external fixture.
fn fixture_runtime(source: &Path, dest: &Path, build: &str) -> PathBuf {
    for dir in [
        "browser",
        "worker-host",
        "worker-protocol",
        "mcp",
        "native-api",
        "cert-verify",
    ] {
        let from = source.join(dir);
        let to = dest.join(dir);
        fs::create_dir_all(&to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let target = to.join(entry.file_name());
            if entry.file_name() == "node_modules" && path.is_dir() {
                symlink(path, target).unwrap();
            } else if path.is_file()
                && matches!(
                    path.extension().and_then(|e| e.to_str()),
                    Some("mjs" | "json" | "dat")
                )
                && !entry.file_name().to_string_lossy().ends_with(".test.mjs")
            {
                fs::copy(path, target).unwrap();
            }
        }
    }
    let catalog = dest.join("browser/operation_catalog.json");
    let mut value: Value = serde_json::from_slice(&fs::read(&catalog).unwrap()).unwrap();
    value["build_sha256"] = json!(format!("{:x}", Sha256::digest(build.as_bytes())));
    value["ui_build"] = json!(build);
    fs::write(catalog, serde_json::to_vec(&value).unwrap()).unwrap();
    dest.join("worker-host/worker_main.mjs")
}

#[tokio::test]
#[ignore = "needs Node, Playwright Chromium, OpenSSL, loopback and /dev/shm"]
async fn private_native_schedule_runs_through_real_worker_and_durable_ledger() {
    let project = Path::new(env!("CARGO_MANIFEST_DIR"));
    let poc = project.join("../../..").canonicalize().unwrap();
    let mut fixture = Fixture(
        Command::new("node")
            .arg(project.join("tests/support/native_dp.mjs"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut output = BufReader::new(fixture.0.stdout.take().unwrap());
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    let target: Value = serde_json::from_str(&line).expect("fixture did not start");
    let port = target["port"].as_u64().unwrap();
    let origin = format!("https://127.0.0.1:{port}");
    let root = tempfile::tempdir().unwrap();
    let worker = fixture_runtime(
        &poc,
        &root.path().join("runtime"),
        target["build"].as_str().unwrap(),
    );
    let key_file = root.path().join("key");
    let pin_file = root.path().join("pin");
    let roster = root.path().join("members");
    private_file(&key_file, &[42; 32]);
    private_file(&pin_file, target["pin"].as_str().unwrap().as_bytes());
    private_file(&roster, json!([{"id":"fixture-member","code_hash":hash_invitation("fixture-invitation-for-native-worker").unwrap()}]).to_string().as_bytes());
    let config = root.path().join("config.json");
    fs::write(&config, json!({
        "listen":"127.0.0.1:0","origin":"https://reach.example","state_dir":root.path().join("state"),
        "state_key_file":key_file,"members_file":roster,"node":"/usr/bin/node","openssl":"/usr/bin/openssl",
        "worker_script":worker,"native_reads":true,
        "network":{"allow_cidrs":["127.0.0.1/32"],"allow_hosts":["127.0.0.1"],"approved_pins":[{"address":format!("127.0.0.1:{port}"),"pin_file":pin_file}]}
    }).to_string()).unwrap();
    let app = crate::assemble(
        crate::Config::load(&config).unwrap(),
        "127.0.0.1:4000".parse().unwrap(),
    )
    .unwrap();
    let workers = &app.workers;
    let site = Site {
        site_id: Uuid::new_v4(),
        alias: "Synthetic DP".into(),
        origin,
        kind: Kind::Dp,
        account: Some("fixture".into()),
        created: "".into(),
        updated: "".into(),
    };
    let member = "fixture-member";
    let id = site.site_id.to_string();
    workers
        .settings
        .registry
        .add(member, vec![site.clone()])
        .unwrap();
    let key =
        reach_state::native_intent::NativeIntentKey::from_state_key(&workers.settings.state_key);
    key.provision_new(&workers.settings.store).unwrap();
    assert!(persist(&workers.settings.store,&workers.settings.state_key,member,&site,json!({
        "state":{"cookies":[{"name":"fixture_session","value":"valid","domain":"127.0.0.1","path":"/",
            "expires":-1,"httpOnly":true,"secure":true,"sameSite":"Strict"}],"origins":[]},"sessionExpiresAt":null
    })).unwrap());
    let result = async {
        assert!(
            workers
                .settings
                .registry
                .prepare(site.kind, site.origin.clone())
                .await
                .is_ok(),
            "fixture TLS target must validate"
        );
        match workers.open_for_connection(member, &id).await {
            SiteActivation::Ready => {}
            SiteActivation::Login(_) => panic!("fixture login was not restored"),
            SiteActivation::SiteUnavailable => panic!("fixture worker site unavailable"),
            SiteActivation::ViewerUnavailable => panic!("fixture worker viewer unavailable"),
            SiteActivation::OutcomeUnknown => panic!("fixture worker outcome unknown"),
            SiteActivation::LimitExceeded => panic!("fixture worker limit exceeded"),
            _ => panic!("fixture worker activation refused"),
        }
        let page = workers.pages(member, &id).await.unwrap().remove(0);
        let request = Uuid::new_v4();
        let params = json!({"id":"watcher-1","name":"Fixture ATH","query_id":"query-1","interval_minutes":8,"minimum_hits":2,"expected_minutes":5});
        let bounds = || crate::pages::Bounds {
            deadline: Instant::now() + Duration::from_secs(50),
            cancellation: tokio_util::sync::CancellationToken::new(),
        };
        let answer = workers
            .execute_native_schedule(member, &id, &page, request, params.clone(), bounds())
            .await;
        assert_eq!(answer["status"], "VERIFIED", "{answer}");
        // The original request no longer has a pending recovery plan.
        let (_, _, lease, _) = workers.native_route(member, &id).await.unwrap();
        assert!(workers
            .settings
            .leases
            .recover_native(&key, &lease, request)
            .unwrap()
            .is_none());
        // The same operation cannot change again; the upstream precondition
        // no longer holds. Test server counts all actual writes separately.
        let replay = workers
            .execute_native_schedule(member, &id, &page, request, params, bounds())
            .await;
        assert_eq!(replay["status"], "CONFLICT", "{replay}");
        fixture
            .0
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"count\n")
            .unwrap();
        line.clear();
        output.read_line(&mut line).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap(),
            json!({"writes":1,"validWrites":1,"minutes":8})
        );
        // A private authenticated readback proves the upstream value too.
        assert!(workers
            .settings
            .store
            .begin()
            .is_ok_and(|txn| key.verify(&txn).is_ok()));
    };
    // Always close the fixture-owned allocation, including assertion failure.
    use futures_util::FutureExt;
    let result = std::panic::AssertUnwindSafe(result).catch_unwind().await;
    assert!(workers.close_all().await);
    if let Err(error) = result {
        std::panic::resume_unwind(error);
    }
}
