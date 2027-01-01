use axum::{
    body::{to_bytes, Body},
    http::Request,
};
use reach_gateway::oauth::{verify_s256, CallbackPolicy, Discovery, GrantStore};
use reach_state::StateStore;
use serde_json::{json, Value};
use tower::ServiceExt;

#[tokio::test]
async fn node_discovery_and_policy_vectors() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../../contract/oauth_vectors.json")).unwrap();
    let configured = serde_json::from_value::<Vec<String>>(fixture["configured"].clone()).unwrap();
    let callback = CallbackPolicy::new(&configured).unwrap();
    for case in fixture["callbacks"].as_array().unwrap() {
        let requested = case["requested"].as_str().unwrap();
        let registered = case["registered"].as_str().unwrap().to_owned();
        assert_eq!(callback.allowed(requested), case["allowed"]);
        assert_eq!(callback.registered(&[registered], requested), case["bound"]);
    }
    for case in fixture["pkce"].as_array().unwrap() {
        assert_eq!(
            verify_s256(
                case["verifier"].as_str().unwrap(),
                case["challenge"].as_str().unwrap()
            ),
            case["valid"]
        );
    }
    for case in fixture["discovery"].as_array().unwrap() {
        let config = Discovery::new(
            fixture["resource"].as_str().unwrap(),
            case["cimd"].as_bool().unwrap(),
        )
        .unwrap();
        let app = config.router();
        for (path, key) in [
            ("/.well-known/oauth-protected-resource", "protectedResource"),
            (
                "/.well-known/oauth-protected-resource/mcp",
                "protectedResource",
            ),
            ("/.well-known/oauth-authorization-server", "authorization"),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .header("authorization", "Bearer synthetic-credential")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
            assert_eq!(response.headers()["cache-control"], "no-store");
            let bytes = to_bytes(response.into_body(), 8192).await.unwrap();
            let data: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(data, case[key]);
            assert!(!String::from_utf8_lossy(&bytes).contains("synthetic-credential"));
        }
    }
}

#[test]
fn migrated_node_grant_file_survives_transaction_and_rollback() {
    let directory = std::env::temp_dir().join(format!("reach-oauth-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&directory).unwrap();
    let result = std::panic::catch_unwind(|| {
        let state = StateStore::open(directory.join("store")).unwrap();
        let namespace = "oauth";
        let key = [42; 32];
        let original = include_bytes!("../../../contract/state/oauth/oauth-grants.enc");
        let mut txn = state.begin().unwrap();
        txn.put(namespace, "oauth-grants.key", key.to_vec())
            .unwrap();
        txn.put(namespace, "oauth-grants.enc", original.to_vec())
            .unwrap();
        txn.commit().unwrap();
        let backup = directory.join("backup");
        state.snapshot_backup(&backup).unwrap();
        let grants = GrantStore::new(state.clone(), namespace.to_owned());
        let initial = grants.load().unwrap().unwrap();
        assert!(!initial.grants.is_empty());
        let original_value = serde_json::to_value(&initial).unwrap();
        assert!(original_value.get("access_token").is_none());
        grants
            .change(|snapshot| {
                snapshot.grants.clear();
                snapshot.refresh.clear();
                snapshot.spent.clear();
                Ok(())
            })
            .unwrap();
        assert_eq!(json!(grants.load().unwrap().unwrap().grants), json!([]));
        state.restore_backup(&backup).unwrap();
        assert_eq!(
            serde_json::to_value(grants.load().unwrap().unwrap()).unwrap(),
            original_value
        );
        assert_eq!(
            state
                .begin()
                .unwrap()
                .get(namespace, "oauth-grants.enc")
                .unwrap()
                .unwrap(),
            original
        );
    });
    std::fs::remove_dir_all(directory).unwrap();
    if let Err(cause) = result {
        std::panic::resume_unwind(cause);
    }
}

use futures_util::future::BoxFuture;
use reach_gateway::oauth::{
    Approval, ClientMetadata, Enrollment, EnrollmentConfig, EnrollmentRuntime, GrantEnd,
    StoredGrant,
};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
};
use tokio_util::sync::CancellationToken;
use url::Url;
use uuid::Uuid;

static CLOCK: AtomicU64 = AtomicU64::new(1_700_000_000_000);

#[derive(Default)]
struct OAuthRuntime {
    display_fixture: bool,
    approve: AtomicBool,
    /// When set, the runtime no longer accepts any grant (its member left, or its invitation changed).
    reject: AtomicBool,
    revoked: Mutex<Vec<GrantEnd>>,
}

impl EnrollmentRuntime for OAuthRuntime {
    fn approve<'a>(&'a self, request: Approval<'a>) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            assert_eq!(request.resource, "https://fixture.invalid/mcp");
            assert_eq!(request.redirect, "https://client.invalid/callback");
            assert_eq!(request.scope, "mcp:tools");
            self.approve.load(Ordering::Relaxed)
        })
    }

    fn validate<'a>(
        &'a self,
        _grant: &'a StoredGrant,
        cancellation: CancellationToken,
    ) -> BoxFuture<'a, bool> {
        Box::pin(
            async move { !self.reject.load(Ordering::Relaxed) && !cancellation.is_cancelled() },
        )
    }

    fn abandon(&self, _connection: Uuid) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    fn revoked<'a>(&'a self, _grant: &'a StoredGrant, reason: GrantEnd) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.revoked.lock().unwrap().push(reason);
        })
    }

    fn client_metadata<'a>(&'a self, _client: &'a str) -> BoxFuture<'a, Option<ClientMetadata>> {
        Box::pin(async move {
            self.display_fixture.then(|| ClientMetadata {
                client_id: _client.into(),
                client_id_issued_at: None,
                redirect_uris: vec!["https://client.invalid/callback".into()],
            })
        })
    }

    fn persistence_extra(&self, _connection: Uuid) -> Option<String> {
        self.display_fixture.then(|| "owner".into())
    }

    fn persist_grant(&self, _connection: Uuid) -> bool {
        true
    }

    fn member_key(&self, extra: &str) -> Option<String> {
        Some(extra.to_owned())
    }
}

struct GrantTree(std::path::PathBuf);
impl Drop for GrantTree {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

#[tokio::test]
async fn replay_node_oauth_endpoints_and_inspect_grant_isolation() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../../contract/oauth_flow.json")).unwrap();
    let resource = fixture["resource"].as_str().unwrap();
    let callback = fixture["callback"].as_str().unwrap();
    let mut config = EnrollmentConfig::new(
        Discovery::new(resource, false).unwrap(),
        CallbackPolicy::new(&[callback.to_owned()]).unwrap(),
    );
    config.clock = || CLOCK.load(Ordering::Relaxed);
    let runtime = Arc::new(OAuthRuntime::default());
    let tree = GrantTree(std::env::temp_dir().join(format!("reach-enrollment-{}", Uuid::new_v4())));
    std::fs::create_dir(&tree.0).unwrap();
    let state = StateStore::open(tree.0.join("state")).unwrap();
    let mut txn = state.begin().unwrap();
    txn.put("oauth", "oauth-grants.key", vec![42; 32]).unwrap();
    txn.commit().unwrap();
    let store = GrantStore::new(state, "oauth".to_owned());
    let mut provider =
        Enrollment::new(config.clone(), runtime.clone(), Some(store.clone())).unwrap();
    let mut app = provider.router();
    let mut authorizer = provider.grant_authorizer();
    let mut bindings: HashMap<String, String> = ["callback", "resource", "verifier", "challenge"]
        .into_iter()
        .map(|label| {
            (
                label.to_owned(),
                fixture[label].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    for (step, case) in fixture["vectors"].as_array().unwrap().iter().enumerate() {
        let method = case["method"].as_str().unwrap();
        let path = case["path"].as_str().unwrap();
        if let Some(approved) = case["approval"].as_bool() {
            runtime.approve.store(approved, Ordering::Relaxed);
        }
        if let Some(advance) = case["advance"].as_u64() {
            CLOCK.fetch_add(advance, Ordering::Relaxed);
        }
        let mut fields = case["fields"].clone();
        if let Some(map) = fields.as_object_mut() {
            for value in map.values_mut() {
                if let Some(label) = value.as_str().and_then(|value| value.strip_prefix('$')) {
                    *value = json!(bindings[label]);
                }
            }
        }
        let mut builder = Request::builder().method(method);
        let payload = if case["json"] == true {
            builder = builder.uri(path).header("content-type", "application/json");
            fields.to_string()
        } else {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            for (key, value) in fields.as_object().unwrap() {
                serializer.append_pair(key, value.as_str().unwrap());
            }
            let serialized = serializer.finish();
            if method == "GET" {
                builder = builder.uri(format!("{path}?{serialized}"));
                String::new()
            } else {
                builder = builder
                    .uri(path)
                    .header("content-type", "application/x-www-form-urlencoded");
                serialized
            }
        };
        let response = app
            .clone()
            .oneshot(builder.body(Body::from(payload)).unwrap())
            .await
            .unwrap();
        let status = response.status().as_u16();
        let header = |name| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        };
        let location = header("location").map(|location| Url::parse(&location).unwrap());
        let target = location.as_ref().map(|url| {
            let query = url.query_pairs().into_owned().collect::<HashMap<_, _>>();
            json!({"origin":url.origin().ascii_serialization(),"path":url.path(),"iss":query.get("iss"),
                "state":query.get("state"),"code":query.contains_key("code")})
        });
        let cache = header("cache-control");
        let retry = header("retry-after");
        let limiter = (path == "/token")
            .then(|| header("ratelimit-limit"))
            .flatten();
        let bytes = to_bytes(response.into_body(), 16384).await.unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap_or_default();
        let error = value["error"].as_str().map(str::to_owned).or_else(|| {
            location
                .as_ref()?
                .query_pairs()
                .find(|(key, _)| key == "error")
                .map(|(_, value)| value.into_owned())
        });
        for (key, label) in case["save"].as_object().unwrap() {
            let token = value[key].as_str().map(str::to_owned).or_else(|| {
                location
                    .as_ref()?
                    .query_pairs()
                    .find(|(name, _)| name == key.as_str())
                    .map(|(_, value)| value.into_owned())
            });
            bindings.insert(
                label.as_str().unwrap().to_owned(),
                token.unwrap_or_else(|| panic!("missing fixture field at step {step}")),
            );
        }
        let actual = json!({"status": status,"error":error,"cacheControl":cache,"retryAfter":retry,
            "rateLimit":limiter,"location":target,"tokenScope":value["scope"],"grantTypes":value["grant_types"]});
        assert_eq!(
            actual, case["stable"],
            "OAuth flow step {step} {method} {path}"
        );
        if status >= 400 {
            for name in ["verifier", "code", "access", "refresh", "next", "latest"] {
                if let Some(secret) = bindings.get(name) {
                    assert!(!bytes
                        .windows(secret.len())
                        .any(|window| window == secret.as_bytes()));
                }
            }
        }
        if step == 9 {
            assert!(provider.authorize_token(&bindings["access"]).is_some());
            assert_eq!(
                authorizer.authorize_grant(&bindings["access"]),
                provider.authorize_grant(&bindings["access"])
            );
            assert!(authorizer.authorize_grant("invalid-token").is_none());
        }
        if step == 13 {
            assert_eq!(bindings["next"], bindings["retry"]);
        }
        if step == 14 {
            let snapshot = serde_json::to_string(&store.load().unwrap().unwrap()).unwrap();
            assert!(!snapshot.contains(&bindings["next"]));
            assert!(!snapshot.contains(&bindings["access"]));
            provider =
                Enrollment::new(config.clone(), runtime.clone(), Some(store.clone())).unwrap();
            app = provider.router();
            assert!(authorizer.authorize_grant(&bindings["access"]).is_none());
            authorizer = provider.grant_authorizer();
            assert!(provider.authorize_token(&bindings["access"]).is_none());
            assert!(authorizer.authorize_grant(&bindings["access"]).is_none());
            // A lost reply is recoverable across restart only as the same committed pair.
            // The next rotation and replay checks below still retire its predecessor.
            let mut payload = url::form_urlencoded::Serializer::new(String::new());
            payload
                .append_pair("grant_type", "refresh_token")
                .append_pair("client_id", &bindings["client"])
                .append_pair("refresh_token", &bindings["refresh"]);
            let payload = payload.finish();
            let retry = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/token")
                        .header("content-type", "application/x-www-form-urlencoded")
                        .body(Body::from(payload))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(retry.status(), 200);
            let recovered: Value =
                serde_json::from_slice(&to_bytes(retry.into_body(), 16384).await.unwrap()).unwrap();
            assert!(recovered["refresh_token"].as_str() == Some(bindings["next"].as_str()));
            assert!(provider
                .authorize_token(recovered["access_token"].as_str().unwrap())
                .is_some());
            assert!(runtime.revoked.lock().unwrap().is_empty());
        }
        if step == 16 {
            assert!(provider.authorize_token(&bindings["access"]).is_none());
            assert!(authorizer.authorize_grant(&bindings["access"]).is_none());
        }
        for token in bindings.values() {
            assert_eq!(
                authorizer.authorize_grant(token),
                provider.authorize_grant(token)
            );
        }
    }
    assert_eq!(
        *runtime.revoked.lock().unwrap(),
        [GrantEnd::Replay, GrantEnd::ClientRevoked]
    );
}

#[test]
fn the_grant_key_is_created_once_and_never_replaced_or_invented_for_existing_grants() {
    let directory = std::env::temp_dir().join(format!("reach-grant-key-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&directory).unwrap();
    let result = std::panic::catch_unwind(|| {
        let state = StateStore::open(directory.join("store")).unwrap();
        let grants = GrantStore::new(state.clone(), "oauth".to_owned());
        assert!(grants.load().unwrap().is_none());
        grants.ensure_key().unwrap();
        let key = state
            .begin()
            .unwrap()
            .get("oauth", "oauth-grants.key")
            .unwrap()
            .unwrap()
            .to_vec();
        assert_eq!(key.len(), 32);
        assert_ne!(key, vec![0u8; 32]);
        // A second start keeps the key, and the key seals what is saved.
        grants.ensure_key().unwrap();
        grants
            .change(|snapshot| {
                snapshot.saved_at = 1;
                Ok(())
            })
            .unwrap();
        let again = GrantStore::new(state.clone(), "oauth".to_owned());
        again.ensure_key().unwrap();
        assert_eq!(again.load().unwrap().unwrap().saved_at, 1);
        let kept = state
            .begin()
            .unwrap()
            .get("oauth", "oauth-grants.key")
            .unwrap()
            .unwrap()
            .to_vec();
        assert_eq!(kept, key);
        // Sealed grants whose key is gone are an error, not a reason to make a new key.
        let orphan = StateStore::open(directory.join("orphan")).unwrap();
        let mut txn = orphan.begin().unwrap();
        txn.put(
            "oauth",
            "oauth-grants.enc",
            include_bytes!("../../../contract/state/oauth/oauth-grants.enc").to_vec(),
        )
        .unwrap();
        txn.commit().unwrap();
        let lost = GrantStore::new(orphan.clone(), "oauth".to_owned());
        // The refusal is the store's own judgement of the grants, not a side effect of failing to write a key.
        let refusal = lost.ensure_key().unwrap_err();
        assert_eq!(refusal.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(refusal.to_string(), "Invalid OAuth grant state");
        assert!(orphan
            .begin()
            .unwrap()
            .get("oauth", "oauth-grants.key")
            .unwrap()
            .is_none());
    });
    std::fs::remove_dir_all(&directory).unwrap();
    result.unwrap();
}

#[tokio::test]
async fn stale_grants_are_ended_in_the_sealed_file_and_valid_ones_stay() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../../contract/oauth_flow.json")).unwrap();
    let mut config = EnrollmentConfig::new(
        Discovery::new(fixture["resource"].as_str().unwrap(), false).unwrap(),
        CallbackPolicy::new(&["https://synthetic.invalid/callback".to_owned()]).unwrap(),
    );
    // The saved grants were made at another time: the clock is set to just before the earliest of their ends, so
    // they are restored as live grants.
    static SWEEP_CLOCK: AtomicU64 = AtomicU64::new(0);
    config.clock = || SWEEP_CLOCK.load(Ordering::Relaxed);
    let tree = GrantTree(std::env::temp_dir().join(format!("reach-sweep-{}", Uuid::new_v4())));
    std::fs::create_dir(&tree.0).unwrap();
    let state = StateStore::open(tree.0.join("state")).unwrap();
    let mut txn = state.begin().unwrap();
    txn.put("oauth", "oauth-grants.key", vec![42; 32]).unwrap();
    txn.put(
        "oauth",
        "oauth-grants.enc",
        include_bytes!("../../../contract/state/oauth/oauth-grants.enc").to_vec(),
    )
    .unwrap();
    txn.commit().unwrap();
    let store = GrantStore::new(state, "oauth".to_owned());
    let saved = store.load().unwrap().unwrap();
    let held = saved.grants.len();
    assert!(held > 0);
    let earliest = saved
        .grants
        .iter()
        .flat_map(|grant| [grant.expires, grant.hard])
        .chain(saved.refresh.iter().map(|token| token.expires))
        .min()
        .unwrap();
    SWEEP_CLOCK.store((earliest - 10) * 1000, Ordering::Relaxed);
    let runtime = Arc::new(OAuthRuntime::default());
    let provider = Enrollment::new(config, runtime.clone(), Some(store.clone())).unwrap();
    // Every grant is still accepted: nothing is ended and nothing is written.
    assert_eq!(provider.sweep_stale().await, 0);
    assert_eq!(store.load().unwrap().unwrap().grants.len(), held);
    assert!(runtime.revoked.lock().unwrap().is_empty());
    // The member left the roster: each grant is ended, reported once, and removed from the file.
    runtime.reject.store(true, Ordering::Relaxed);
    assert_eq!(provider.sweep_stale().await, held);
    assert_eq!(
        *runtime.revoked.lock().unwrap(),
        vec![GrantEnd::Terminal; held]
    );
    assert!(store.load().unwrap().unwrap().grants.is_empty());
    assert_eq!(provider.sweep_stale().await, 0);
}

#[tokio::test]
async fn full_grant_pool_refuses_without_eviction_and_reuses_a_revoked_slot() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../../contract/oauth_flow.json")).unwrap();
    let resource = fixture["resource"].as_str().unwrap();
    let callback = fixture["callback"].as_str().unwrap();
    for limit in [4, 20] {
        let mut config = EnrollmentConfig::new(
            Discovery::new(resource, false).unwrap(),
            CallbackPolicy::new(&[callback.to_owned()]).unwrap(),
        );
        if limit == 20 {
            config.max_grants = limit;
        }
        let runtime = Arc::new(OAuthRuntime::default());
        runtime.approve.store(true, Ordering::Relaxed);
        let provider = Enrollment::new(config, runtime, None).unwrap();
        let app = provider.router();
        let registration = Request::post("/register")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"redirect_uris":[callback],"token_endpoint_auth_method":"none"}).to_string(),
            ))
            .unwrap();
        let response = app.clone().oneshot(registration).await.unwrap();
        assert!(response.status().is_success());
        let client: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 16384).await.unwrap()).unwrap();
        let client_id = client["client_id"].as_str().unwrap();
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("client_id", client_id),
                ("redirect_uri", callback),
                ("response_type", "code"),
                ("code_challenge", fixture["challenge"].as_str().unwrap()),
                ("code_challenge_method", "S256"),
                ("resource", resource),
            ])
            .finish();
        let mut tokens = Vec::<String>::new();
        for attempt in 0..limit + 2 {
            let request = Request::get(format!("/authorize?{query}"))
                .body(Body::empty())
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), 302);
            let redirect = Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
            assert_eq!(redirect.as_str().split('?').next(), Some(callback));
            if attempt == limit {
                let error: HashMap<_, _> = redirect.query_pairs().collect();
                assert!(!error.contains_key("code"));
                assert_eq!(error["error"], "temporarily_unavailable");
                assert_eq!(error["error_description"], "Enrollment capacity reached");
                assert!(tokens
                    .iter()
                    .all(|token| provider.authorize_token(token).is_some()));
                let first = tokens.remove(0);
                let connection = provider.authorize_token(&first).unwrap();
                provider
                    .revoke_connection(&connection, GrantEnd::Terminal)
                    .await;
                assert!(provider.authorize_token(&first).is_none());
                continue;
            }
            assert!(!redirect.query_pairs().any(|(key, _)| key == "error"));
            let code = redirect
                .query_pairs()
                .find(|(key, _)| key == "code")
                .unwrap()
                .1;
            let form = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("grant_type", "authorization_code"),
                    ("client_id", client_id),
                    ("code", code.as_ref()),
                    ("code_verifier", fixture["verifier"].as_str().unwrap()),
                    ("redirect_uri", callback),
                    ("resource", resource),
                ])
                .finish();
            let exchange = Request::post("/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap();
            let reply = app.clone().oneshot(exchange).await.unwrap();
            assert_eq!(reply.status(), 200);
            let issued: Value =
                serde_json::from_slice(&to_bytes(reply.into_body(), 16384).await.unwrap()).unwrap();
            tokens.push(issued["access_token"].as_str().unwrap().to_owned());
        }
        assert_eq!(tokens.len(), limit);
        let connections: std::collections::HashSet<_> = tokens
            .iter()
            .map(|token| provider.authorize_token(token).unwrap())
            .collect();
        assert_eq!(connections.len(), limit);
    }
}

#[tokio::test]
async fn one_member_cannot_take_every_place_and_a_store_that_cannot_be_written_signs_nobody_out() {
    use std::os::unix::fs::PermissionsExt as _;
    let fixture: Value =
        serde_json::from_str(include_str!("../../../contract/oauth_flow.json")).unwrap();
    let resource = fixture["resource"].as_str().unwrap();
    let callback = fixture["callback"].as_str().unwrap();
    let mut config = EnrollmentConfig::new(
        Discovery::new(resource, false).unwrap(),
        CallbackPolicy::new(&[callback.to_owned()]).unwrap(),
    );
    config.max_grants = 20;
    config.max_grants_per_member = 2;
    let tree = GrantTree(std::env::temp_dir().join(format!("reach-grants-{}", Uuid::new_v4())));
    std::fs::create_dir(&tree.0).unwrap();
    let store = GrantStore::new(
        StateStore::open(tree.0.join("state")).unwrap(),
        "oauth".into(),
    );
    store.ensure_key().unwrap();
    // Every connection of this runtime is one member's.
    let runtime = Arc::new(OAuthRuntime {
        display_fixture: true,
        ..OAuthRuntime::default()
    });
    runtime.approve.store(true, Ordering::Relaxed);
    let provider = Enrollment::new(config, runtime, Some(store.clone())).unwrap();
    let shutdown = CancellationToken::new();
    let upkeep = tokio::spawn({
        let stop = shutdown.clone();
        let provider = provider.clone();
        async move { provider.run_expiry(stop).await }
    });
    let app = provider.router();
    let registration = Request::post("/register")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"redirect_uris":[callback],"token_endpoint_auth_method":"none"}).to_string(),
        ))
        .unwrap();
    let response = app.clone().oneshot(registration).await.unwrap();
    let client: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 16384).await.unwrap()).unwrap();
    let client_id = client["client_id"].as_str().unwrap();
    let connect = || async {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("client_id", client_id),
                ("redirect_uri", callback),
                ("response_type", "code"),
                ("code_challenge", fixture["challenge"].as_str().unwrap()),
                ("code_challenge_method", "S256"),
                ("resource", resource),
            ])
            .finish();
        let request = Request::get(format!("/authorize?{query}"))
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let redirect = Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
        let code = redirect
            .query_pairs()
            .find(|(key, _)| key == "code")
            .unwrap()
            .1
            .into_owned();
        let form = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("grant_type", "authorization_code"),
                ("client_id", client_id),
                ("code", code.as_str()),
                ("code_verifier", fixture["verifier"].as_str().unwrap()),
                ("redirect_uri", callback),
                ("resource", resource),
            ])
            .finish();
        let exchange = Request::post("/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(form))
            .unwrap();
        let reply = app.clone().oneshot(exchange).await.unwrap();
        let status = reply.status().as_u16();
        let body: Value =
            serde_json::from_slice(&to_bytes(reply.into_body(), 16384).await.unwrap()).unwrap();
        (status, body)
    };
    let mut refreshes = Vec::new();
    let mut tokens = Vec::new();
    for _ in 0..2 {
        let (status, issued) = connect().await;
        assert_eq!(status, 200);
        refreshes.push(issued["refresh_token"].as_str().unwrap().to_owned());
        tokens.push(issued["access_token"].as_str().unwrap().to_owned());
    }
    let (status, refused) = connect().await;
    assert_ne!(status, 200, "{refused}");
    assert!(refused.get("access_token").is_none());
    let held = || store.load().unwrap().unwrap().grants.len();
    assert_eq!(held(), 2);
    // The disk takes no more writes: what is there stays, and who is connected stays connected.
    let lock = |mode| {
        std::fs::set_permissions(&tree.0, std::fs::Permissions::from_mode(mode)).unwrap();
        std::fs::set_permissions(tree.0.join("state"), std::fs::Permissions::from_mode(mode))
            .unwrap();
    };
    let post = |path: &str, fields: Vec<(&str, &str)>| {
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", client_id)
            .extend_pairs(fields)
            .finish();
        app.clone().oneshot(
            Request::post(path)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap(),
        )
    };
    let rotate = || {
        post(
            "/token",
            vec![
                ("grant_type", "refresh_token"),
                ("refresh_token", &refreshes[1]),
                ("resource", resource),
            ],
        )
    };
    lock(0o500);
    let failed = rotate().await.unwrap();
    assert_eq!(failed.status(), 503);
    let body: Value =
        serde_json::from_slice(&to_bytes(failed.into_body(), 16384).await.unwrap()).unwrap();
    assert!(body.get("access_token").is_none() && body.get("refresh_token").is_none());
    let failed = post("/revoke", vec![("token", &tokens[0])]).await.unwrap();
    assert_eq!(failed.status(), 503);
    assert!(provider.authorize_token(&tokens[0]).is_none());
    assert!(provider.authorize_token(&tokens[1]).is_some());
    assert_eq!(held(), 2, "a failed write takes nothing away");
    lock(0o700);
    // The end that could not be written is written as soon as the disk takes it.
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while held() != 1 {
        assert!(std::time::Instant::now() < until, "never written");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(provider.authorize_token(&tokens[1]).is_some());
    assert_eq!(rotate().await.unwrap().status(), 200);
    shutdown.cancel();
    tokio::time::timeout(std::time::Duration::from_secs(2), upkeep)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn portal_revokes_only_the_selected_owned_grant() {
    let mut config = EnrollmentConfig::new(
        Discovery::new("https://fixture.invalid/mcp", false).unwrap(),
        CallbackPolicy::new(&["https://synthetic.invalid/callback".to_owned()]).unwrap(),
    );
    let tree = GrantTree(std::env::temp_dir().join(format!("reach-portal-{}", Uuid::new_v4())));
    std::fs::create_dir(&tree.0).unwrap();
    let state = StateStore::open(tree.0.join("state")).unwrap();
    let mut txn = state.begin().unwrap();
    txn.put("oauth", "oauth-grants.key", vec![42; 32]).unwrap();
    txn.put(
        "oauth",
        "oauth-grants.enc",
        include_bytes!("../../../contract/state/oauth/oauth-grants.enc").to_vec(),
    )
    .unwrap();
    txn.commit().unwrap();
    let store = GrantStore::new(state.clone(), "oauth".into());
    let mut fixture = store.load().unwrap().unwrap();
    let mut first = fixture.grants[0].clone();
    first.extra = Some("synthetic-owner".into());
    let mut second = first.clone();
    second.id = Uuid::new_v4().to_string();
    let mut refresh = fixture
        .refresh
        .iter()
        .find(|r| r.owner == first.id)
        .unwrap()
        .clone();
    let earliest = first.expires.min(first.hard).min(refresh.expires);
    static NOW: AtomicU64 = AtomicU64::new(0);
    NOW.store((earliest - 1) * 1000, Ordering::Relaxed);
    config.clock = || NOW.load(Ordering::Relaxed);
    refresh.owner = second.id.clone();
    refresh.digest = "a".repeat(64);
    fixture.refresh.push(refresh);
    fixture.grants = vec![first.clone(), second.clone()];
    store
        .change(|snapshot| {
            *snapshot = fixture;
            Ok(())
        })
        .unwrap();
    let runtime = Arc::new(OAuthRuntime::default());
    let rebuilt = config.clone();
    let provider = Enrollment::new(config, runtime.clone(), Some(store.clone())).unwrap();
    let mine = |v: &str| v == "synthetic-owner";
    // Registration alone is not proof of which redirect was used.
    assert!(provider
        .portal_grants(mine)
        .iter()
        .all(|g| g.host.is_empty() && g.created.is_none()));
    let mut txn = state.begin().unwrap();
    for grant in [&first, &second] {
        let bytes = reach_state::legacy::seal_envelope(
            &[42; 32],
            format!("reach-grant-display-v1\0{}", grant.id).as_bytes(),
            &json!({"host":"synthetic.invalid","created":1}),
        )
        .unwrap();
        txn.put("grant-display/oauth", &grant.id, bytes).unwrap();
    }
    txn.commit().unwrap();
    assert!(provider.portal_grants(|_| false).is_empty());
    assert_eq!(provider.portal_grants(mine).len(), 2);
    let backup = tree.0.join("before-naming");
    state.snapshot_backup(&backup).unwrap();
    // A name is the person's own, stands beside the grant, and changes nothing of it.
    let snapshot = store.load().unwrap().unwrap();
    assert!(provider.portal_name(&first.id, "Mine", |_| false).is_err());
    for refused in ["a\u{202e}b", "two\nlines", &"x".repeat(41)] {
        assert_eq!(
            provider.portal_name(&first.id, refused, mine),
            Err("INVALID")
        );
    }
    provider
        .portal_name(&first.id, "  Reports   desk ", mine)
        .unwrap();
    let rows = provider.portal_grants(mine);
    let names = reach_gateway::oauth::client_names(&rows);
    assert_eq!(names[&first.id], "Reports desk");
    assert!(names[&second.id].starts_with("Unrecognized client"));
    assert_eq!(
        serde_json::to_value(store.load().unwrap().unwrap().grants).unwrap(),
        serde_json::to_value(snapshot.grants).unwrap()
    );
    // Two that read alike are told apart, and an empty name gives the kind back.
    provider
        .portal_name(&second.id, "reports desk", mine)
        .unwrap();
    let names = reach_gateway::oauth::client_names(&provider.portal_grants(mine));
    assert_ne!(
        names[&first.id].to_lowercase(),
        names[&second.id].to_lowercase()
    );
    provider.portal_name(&second.id, "", mine).unwrap();
    // Going back to a backup that was taken before leaves it as it is, like the connection itself.
    state
        .restore_backup_carrying(
            &backup,
            |_| Ok(()),
            |now, txn| store.carry(now, txn).map(|_| ()),
        )
        .unwrap();
    let again = Enrollment::new(
        rebuilt,
        Arc::new(OAuthRuntime::default()),
        Some(store.clone()),
    )
    .unwrap();
    let names = reach_gateway::oauth::client_names(&again.portal_grants(mine));
    assert_eq!(names[&first.id], "Reports desk");
    assert!(names[&second.id].starts_with("Unrecognized client"));
    assert!(provider.portal_revoke(&first.id, |_| false).await.is_err());
    assert!(provider.portal_revoke(&first.id, mine).await.is_ok());
    assert!(provider.portal_revoke(&first.id, mine).await.is_err());
    let left = provider.portal_grants(mine);
    assert_eq!(
        state
            .begin_read()
            .unwrap()
            .keys("grant-display/oauth")
            .unwrap(),
        vec![second.id.clone()]
    );
    assert_eq!(left[0].host, "synthetic.invalid");
    assert_eq!(left[0].client.len(), 12);
    assert!(
        left.len() == 1 && left[0].id == second.id && left[0].expires > NOW.load(Ordering::Relaxed)
    );
    assert_eq!(store.load().unwrap().unwrap().grants.len(), 1);
    assert_eq!(
        *runtime.revoked.lock().unwrap(),
        vec![GrantEnd::ClientRevoked]
    );
}

#[tokio::test]
async fn portal_selected_callback() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../../contract/oauth_flow.json")).unwrap();
    let resource = fixture["resource"].as_str().unwrap();
    let callback = fixture["callback"].as_str().unwrap();

    static TIME: AtomicU64 = AtomicU64::new(0);
    for cimd in [false, true] {
        for mode in ["present", "absent", "corrupt", "expired"] {
            TIME.store(1_700_000_000_000, Ordering::Relaxed);
            let mut config = EnrollmentConfig::new(
                Discovery::new(resource, true).unwrap(),
                CallbackPolicy::new(&[callback.to_owned()]).unwrap(),
            );

            config.clock = || TIME.load(Ordering::Relaxed);
            let runtime = Arc::new(OAuthRuntime {
                display_fixture: true,
                ..Default::default()
            });
            runtime.approve.store(true, Ordering::Relaxed);
            let tree = GrantTree(std::env::temp_dir().join(Uuid::new_v4().to_string()));
            std::fs::create_dir(&tree.0).unwrap();
            let state = StateStore::open(tree.0.join("state")).unwrap();
            let store = GrantStore::new(state.clone(), "oauth".into());
            store.ensure_key().unwrap();
            let provider =
                Enrollment::new(config.clone(), runtime.clone(), Some(store.clone())).unwrap();
            let app = provider.router();
            let client_id = if cimd {
                "https://client.invalid/metadata".to_string()
            } else {
                let registration = Request::post("/register")
            .header("content-type", "application/json")
            .body(Body::from(
                json!({"redirect_uris":["https://claude.ai/api/mcp/auth_callback", callback],"client_name":"Claude","software_id":"ChatGPT","token_endpoint_auth_method":"none"}).to_string(),
            ))
            .unwrap();
                let response = app.clone().oneshot(registration).await.unwrap();
                assert!(response.status().is_success());
                let client: Value =
                    serde_json::from_slice(&to_bytes(response.into_body(), 16384).await.unwrap())
                        .unwrap();

                client["client_id"].as_str().unwrap().to_owned()
            };
            let client_id = client_id.as_str();
            let query = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("client_id", client_id),
                    ("redirect_uri", callback),
                    ("response_type", "code"),
                    ("code_challenge", fixture["challenge"].as_str().unwrap()),
                    ("code_challenge_method", "S256"),
                    ("resource", resource),
                ])
                .finish();
            let request = Request::get(format!("/authorize?{query}"))
                .body(Body::empty())
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), 302);
            let redirect = Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
            assert_eq!(redirect.as_str().split('?').next(), Some(callback));
            assert!(!redirect.query_pairs().any(|(key, _)| key == "error"));
            let code = redirect
                .query_pairs()
                .find(|(key, _)| key == "code")
                .unwrap()
                .1;
            let form = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("grant_type", "authorization_code"),
                    ("client_id", client_id),
                    ("code", code.as_ref()),
                    ("code_verifier", fixture["verifier"].as_str().unwrap()),
                    ("redirect_uri", callback),
                    ("resource", resource),
                ])
                .finish();
            let exchange = Request::post("/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap();
            let reply = app.clone().oneshot(exchange).await.unwrap();
            assert_eq!(reply.status(), 200);
            let issued: Value =
                serde_json::from_slice(&to_bytes(reply.into_body(), 16384).await.unwrap()).unwrap();

            assert!(issued["refresh_token"].is_string());

            let rows = provider.portal_grants(|_| true);
            let id = &rows[0].id;
            assert_eq!(rows[0].host, "client.invalid");
            assert_eq!(rows[0].created, Some(1_700_000_000));
            assert_eq!(rows[0].last_used, None);
            rollback::check(&store.load().unwrap().unwrap());
            let access = issued["access_token"].as_str().unwrap();
            let root = "grant-display/oauth";
            if mode == "absent" || mode == "corrupt" {
                let mut txn = state.begin().unwrap();
                if mode == "absent" {
                    txn.delete(root, id).unwrap();
                } else {
                    txn.put(root, id, b"broken".to_vec()).unwrap();
                }
                txn.commit().unwrap();
            }
            TIME.fetch_add(2000, Ordering::Relaxed);
            assert_eq!(
                provider
                    .grant_authorizer()
                    .authorize_grant(access)
                    .unwrap()
                    .0,
                *id
            );
            let visible = matches!(mode, "present" | "expired");
            let row = &provider.portal_grants(|_| true)[0];
            assert_eq!(row.last_used, visible.then_some(1_700_000_002));
            assert_eq!(row.host, if visible { "client.invalid" } else { "" });
            assert_eq!(row.created, visible.then_some(1_700_000_000));
            drop(app);
            drop(provider);
            drop(store);
            drop(state);
            let state = StateStore::open(tree.0.join("state")).unwrap();
            let store = GrantStore::new(state.clone(), "oauth".into());
            let restored = Enrollment::new(config, runtime, Some(store.clone())).unwrap();
            let rows = restored.portal_grants(|_| true);
            assert_eq!(rows[0].id, *id);
            assert_eq!(rows[0].host, row.host);
            assert_eq!(rows[0].created, row.created);
            assert_eq!(rows[0].last_used, None);
            TIME.fetch_add(3000, Ordering::Relaxed);
            let form = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("grant_type", "refresh_token"),
                    ("client_id", client_id),
                    ("resource", resource),
                    ("refresh_token", issued["refresh_token"].as_str().unwrap()),
                ])
                .finish();
            let request = Request::post("/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap();
            let reply = restored.router().oneshot(request).await.unwrap();
            assert_eq!(reply.status(), 200);
            let value: Value =
                serde_json::from_slice(&to_bytes(reply.into_body(), 16384).await.unwrap()).unwrap();
            let access = value["access_token"].as_str().unwrap();
            assert_eq!(
                restored.portal_grants(|_| true)[0].last_used,
                visible.then_some(1_700_000_005)
            );
            assert_eq!(restored.authorize_token(access).as_ref(), Some(id));
            if mode == "expired" {
                TIME.fetch_add(172_801_000, Ordering::Relaxed);
                restored.expire().await;
            } else {
                restored.portal_revoke(id, |_| true).await.unwrap();
            }
            assert!(restored.authorize_token(access).is_none());
            assert!(restored.portal_grants(|_| true).is_empty());
            assert!(store.load().unwrap().unwrap().grants.is_empty());
            assert!(state.begin_read().unwrap().keys(root).unwrap().is_empty());
        }
    }
}

// Verbatim strict grant shapes from 7eaa2d6 and 9c9a0d8.
mod rollback {
    use reach_gateway::oauth::{RefreshDigest, SpentDigest, StoredClient};
    use serde::{Deserialize, Serialize};
    #[derive(Clone, Default, Serialize, Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    pub struct GrantSnapshot {
        pub saved_at: u64,
        pub clients: Vec<StoredClient>,
        pub grants: Vec<StoredGrant>,
        pub refresh: Vec<RefreshDigest>,
        pub spent: Vec<SpentDigest>,
    }

    #[derive(Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct StoredGrant {
        pub id: String,
        pub client: String,
        pub expires: u64,
        pub hard: u64,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional_value"
        )]
        pub extra: Option<String>,
    }

    fn optional_value<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
        input: D,
    ) -> Result<Option<T>, D::Error> {
        T::deserialize(input).map(Some)
    }

    pub fn check(snapshot: &reach_gateway::oauth::GrantSnapshot) {
        let wire = serde_json::to_vec(snapshot).unwrap();
        let previous: GrantSnapshot = serde_json::from_slice(&wire).unwrap();
        assert!(!previous.grants.is_empty());
        assert!(serde_json::to_vec(&previous).unwrap() == wire);
    }
}
