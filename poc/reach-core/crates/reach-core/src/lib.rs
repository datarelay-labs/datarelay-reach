//! Single-process Reach Core assembly.
mod config;
mod workers;

use axum::{
    extract::Request,
    http::{request::Parts, HeaderMap, HeaderValue, Method},
    middleware::{self, Next},
    response::Response,
    routing::get,
    Json, Router,
};
pub use config::Config;
use config::{invalid, private_dir, secret_bytes, secret_text};
use futures_util::future::BoxFuture;
use reach_compose::CoreDecisions;
use reach_gateway::{
    desktop_login::{self, DesktopLogin},
    mcp::{self, BindingCapabilities, BindingReply, BindingRuntime, Identity, Mcp, ToolCall},
    member::{self, console::Console, MemberAuth},
    oauth::{CallbackPolicy, Discovery, Enrollment, EnrollmentConfig},
    owner::{self, OwnerChannel},
    site_ticket::SiteTickets,
    sites::{Registry, SystemResolver},
    tls_probe::OpenSslProber,
    viewer::{AuthorizeOwner, Viewer},
    Gateway, GatewayConfig,
};
use reach_lease::LeaseManager;
use reach_scheduler::{BackendConfig, Limits, LinuxUsageReader, Scheduler};
use reach_state::StateStore;
use reach_supervisor::{process_environment, Launch, Supervisor, SupervisorConfig};
use serde_json::json;
use std::{
    fs::{self, File},
    future::Future,
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use workers::{Directory, Settings, Workers, MEMBER_HEADERS};
use zeroize::Zeroizing;

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

struct MemberViewer(MemberAuth);

impl AuthorizeOwner for MemberViewer {
    fn authorize_owner<'a>(&'a self, request: &'a Parts) -> BoxFuture<'a, Option<String>> {
        Box::pin(async { self.0.identify(&request.headers) })
    }

    fn authorize_with_cookie<'a>(
        &'a self,
        request: &'a Parts,
    ) -> BoxFuture<'a, Option<(String, Option<HeaderValue>)>> {
        Box::pin(async {
            self.0
                .renew(&request.headers)
                .map(|(member, cookie)| (member, Some(cookie)))
        })
    }
}

// The binary has no native grant proof, desktop credential carrier or CIMD
// transport. These adapters keep their existing gateway entry points closed.
struct Unavailable;

impl BindingRuntime for Unavailable {
    fn authorize<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Option<Identity>> {
        Box::pin(async { None })
    }
    fn capabilities(&self, _: &Identity) -> Option<BindingCapabilities> {
        None
    }
    fn tool<'a>(&'a self, _: ToolCall<'a>) -> BoxFuture<'a, BindingReply> {
        Box::pin(async { BindingReply::Status(json!({"status":"AUTH_REQUIRED"})) })
    }
}

impl reach_gateway::oauth::EnrollmentRuntime for Unavailable {
    fn approve<'a>(&'a self, _: reach_gateway::oauth::Approval<'a>) -> BoxFuture<'a, bool> {
        Box::pin(async { false })
    }
    fn validate<'a>(
        &'a self,
        _: &'a reach_gateway::oauth::StoredGrant,
        _: CancellationToken,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async { false })
    }
    fn abandon(&self, _: uuid::Uuid) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
    fn revoked<'a>(
        &'a self,
        _: &'a reach_gateway::oauth::StoredGrant,
        _: reach_gateway::oauth::GrantEnd,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
    fn client_metadata<'a>(
        &'a self,
        _: &'a str,
    ) -> BoxFuture<'a, Option<reach_gateway::oauth::ClientMetadata>> {
        Box::pin(async { None })
    }
    fn persistence_extra(&self, _: uuid::Uuid) -> Option<String> {
        None
    }
    fn persist_grant(&self, _: uuid::Uuid) -> bool {
        false
    }
}

fn desktop_unavailable() -> desktop_login::Outcome {
    desktop_login::Outcome {
        status: "ROUTE_UNAVAILABLE",
        retry_in_s: None,
    }
}

impl desktop_login::Backend for Unavailable {
    fn begin<'a>(
        &'a self,
        _: &'a str,
        _: &'a desktop_login::Target,
    ) -> BoxFuture<'a, desktop_login::Outcome> {
        Box::pin(async { desktop_unavailable() })
    }
    fn awaiting_credentials(&self, _: &str, _: &desktop_login::Target) -> bool {
        false
    }
    fn submit<'a>(
        &'a self,
        _: &'a str,
        _: &'a desktop_login::Target,
        _: desktop_login::Credentials,
    ) -> BoxFuture<'a, desktop_login::Outcome> {
        Box::pin(async { desktop_unavailable() })
    }
    fn close_member<'a>(&'a self, _: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async { true })
    }
}

async fn capture_member_request(request: Request, next: Next) -> Response {
    // Scope the proof to the one HTTP action that can call GiveBack.
    let path = request.uri().path();
    if request.method() == Method::POST
        && (path.ends_with("/return") || path == "/native-login/member/sites")
        || matches!(path, "/native-login/site-add" | "/native-login/site-add/")
    {
        let mut headers = HeaderMap::new();
        for name in ["cookie", "origin"] {
            for value in request.headers().get_all(name) {
                headers.append(name, value.clone());
            }
        }
        return MEMBER_HEADERS.scope(headers, next.run(request)).await;
    }
    next.run(request).await
}

struct Application {
    router: Router,
    workers: Arc<Workers>,
    stopping: Arc<AtomicBool>,
    console: Console,
    owner: OwnerChannel,
    desktop: DesktopLogin,
    viewer: Viewer,
    leases: Arc<LeaseManager>,
    state_dir: std::path::PathBuf,
    _instance: File,
}

fn assemble(config: Config, addr: std::net::SocketAddr) -> io::Result<Application> {
    let auth = MemberAuth::new(
        member::Config::new(config.origin.clone()),
        &config.members()?,
    )
    .map_err(invalid)?;
    let owner = OwnerChannel::new(owner::Config::new(
        config.origin.clone(),
        secret_text(&config.owner.secret_file)?,
        owner::Target {
            origin: config.owner.target_origin.clone(),
            pin: secret_text(&config.owner.target_pin_file)?,
            account: config.owner.account.clone(),
            capture_surfaces: vec![],
        },
        300_000,
        86_400_000,
    ))
    .map_err(invalid)?;
    let policy = config.policy()?;
    let build_policy =
        || reach_netproxy::DpPolicy::new(&policy).map_err(|_| invalid("invalid network policy"));
    let prober = Arc::new(OpenSslProber::new(config.openssl).map_err(invalid)?);
    let key = secret_bytes(&config.state_key_file, 32)?;
    let mut state_key = Zeroizing::new([0; 32]);
    if key.len() != state_key.len() {
        return Err(invalid("state key must contain 32 bytes"));
    }
    state_key.copy_from_slice(&key);

    private_dir(&config.state_dir)?;
    let _instance = config::lock_state(&config.state_dir)?;
    let metadata_dir = config.state_dir.join("metadata");
    let artifact_root = config.state_dir.join("artifacts");
    private_dir(&metadata_dir)?;
    private_dir(&artifact_root)?;
    let store = StateStore::open(&metadata_dir)?;
    let leases = Arc::new(
        LeaseManager::new(store.clone(), 20, 4, None)
            .map_err(|_| invalid("lease state unavailable"))?,
    );
    end_leases(&leases)?;
    let registry = Registry::new(
        store.clone(),
        Arc::new(build_policy()?),
        Arc::new(resolver()),
        prober.clone(),
    );
    let viewer = Viewer::new(
        config.origin.clone(),
        Arc::new(MemberViewer(auth.clone())),
        None,
        None,
    )
    .map_err(invalid)?;
    let stopping = Arc::new(AtomicBool::new(false));
    let scheduler = Scheduler::new(scheduler_limits(config.max_workers)?, LinuxUsageReader)?;
    let supervisor = Supervisor::new(
        Arc::new(scheduler),
        SupervisorConfig {
            browser: Some(Launch {
                program: config.node,
                args: vec![config.worker_script.into_os_string()],
                env: process_environment(),
                cwd: None,
            }),
            policy: Some(Arc::new(CoreDecisions::new(
                build_policy()?,
                resolver(),
                Arc::new(Directory(registry.clone(), auth.clone())),
            ))),
            ..SupervisorConfig::default()
        },
    );
    let workers = Workers::new(
        Settings {
            // The proxy of every worker asks the same address policy a worker's parked decisions ask.
            destinations: Arc::new(CoreDecisions::new(
                build_policy()?,
                resolver(),
                Arc::new(Directory(registry.clone(), auth.clone())),
            )),
            probe: prober,
            supervisor: Arc::new(supervisor),
            leases: leases.clone(),
            registry: registry.clone(),
            auth: auth.clone(),
            viewer: viewer.clone(),
            store,
            state_key,
            artifact_root,
            idle: Duration::from_millis(config.idle_ms),
            headless: !config.headed,
        },
        stopping.clone(),
    );

    let unavailable = Arc::new(Unavailable);
    let mcp = Mcp::new(
        mcp::Config {
            host: addr.to_string(),
            allowed_origins: vec![config.origin.clone()],
            resource_metadata: Some(format!(
                "{}/.well-known/oauth-protected-resource/mcp",
                config.origin
            )),
            request_timeout: Duration::from_secs(60),
            audit_capacity: 256,
        },
        leases.clone(),
        unavailable.clone(),
    )
    .map_err(invalid)?;
    let enrollment = Enrollment::new(
        EnrollmentConfig::new(
            Discovery::new(&format!("{}/mcp", config.origin), false).map_err(invalid)?,
            CallbackPolicy::new(&[]).map_err(invalid)?,
        ),
        unavailable.clone(),
        None,
    )?;
    let desktop = DesktopLogin::new(auth.clone(), unavailable);
    let tickets = SiteTickets::new(auth.clone(), registry.clone(), workers.clone());
    let console = Console::new(auth, workers.clone(), 300_000, 4, 4)
        .map_err(invalid)?
        .with_sites(registry)
        .with_desktop_login(desktop.clone());
    let authorization = Router::new()
        .route("/health", get(|| async { Json(json!({"status":"ok"})) }))
        .nest("/native-login", owner.router())
        .merge(console.router())
        .merge(tickets.router())
        .merge(enrollment.router());
    let router = Gateway::router_with_desktop(
        GatewayConfig {
            mcp,
            viewer: viewer.clone(),
            authorization,
        },
        &desktop,
    )
    .layer(middleware::from_fn(capture_member_request));

    Ok(Application {
        router,
        workers,
        stopping,
        console,
        owner,
        desktop,
        viewer,
        leases,
        state_dir: config.state_dir,
        _instance,
    })
}

/// Binds the configured loopback listener and serves the assembled application
/// until the supplied shutdown future resolves.
pub async fn run(
    config: Config,
    shutdown: impl Future<Output = ()>,
    ready: impl FnOnce(std::net::SocketAddr),
) -> io::Result<()> {
    let listener = TcpListener::bind(config.listen).await?;
    let addr = listener.local_addr()?;
    let Application {
        router,
        workers,
        stopping,
        console,
        owner,
        desktop,
        viewer,
        leases,
        state_dir,
        _instance,
    } = assemble(config, addr)?;
    let server_stop = CancellationToken::new();
    let server_signal = server_stop.clone();
    let mut server = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(server_signal.cancelled_owned())
            .await
    });
    let maintenance = {
        let workers = workers.clone();
        let stop = server_stop.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(250));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    _ = tick.tick() => workers.tick().await,
                }
            }
        })
    };
    ready(addr);
    let server_result = tokio::select! {
        _ = shutdown => None,
        result = &mut server => Some(result),
    };
    let result = shutdown_in_order(
        || {
            stopping.store(true, Ordering::Release);
            server_stop.cancel();
            console.close();
            owner.close();
            desktop.close();
        },
        || async {
            let maintenance = maintenance.await;
            workers.drain_admission().await;
            end_leases(&leases)?;
            maintenance.map_err(|_| io::Error::other("worker maintenance stopped unexpectedly"))
        },
        || async {
            let clean = workers.close_all().await;
            viewer.close().await;
            clean
                .then_some(())
                .ok_or_else(|| io::Error::other("worker cleanup unconfirmed"))
        },
        || File::open(&state_dir)?.sync_all(),
    )
    .await;
    let result_server = match server_result {
        Some(result) => result,
        None => server.await,
    };
    result?;
    result_server.map_err(|_| io::Error::other("gateway stopped unexpectedly"))?
}

fn scheduler_limits(max_workers: Option<usize>) -> io::Result<Limits> {
    let total_memory = fs::read_to_string("/proc/meminfo")?
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|total| total.trim().strip_suffix("kB"))
        .and_then(|size| size.trim().parse::<u64>().ok())
        .and_then(|size| size.checked_mul(1024))
        .filter(|size| *size > 0)
        .ok_or_else(|| io::Error::other("memory capacity unavailable"))?;
    let cpus = std::thread::available_parallelism()?.get();
    let mut settings: std::collections::HashMap<_, _> = [
        "ISOC_BROWSER_WORKER_MAX",
        "ISOC_BROWSER_WORKER_MAX_FDS",
        "ISOC_BROWSER_WORKER_RETRY_AFTER_S",
    ]
    .into_iter()
    .filter_map(|key| std::env::var(key).ok().map(|value| (key.to_owned(), value)))
    .collect();
    // This field enables the shared scheduler configuration parser. Member
    // authorization comes only from the gateway's authenticated roster.
    settings.insert("ISOC_BROWSER_WORKER_MEMBERS".to_owned(), "core".to_owned());
    if let Some(limit) = max_workers {
        settings.insert("ISOC_BROWSER_WORKER_MAX".to_owned(), limit.to_string());
    }
    BackendConfig::from_environment(&settings, cpus, total_memory)?
        .map(|config| config.limits)
        .ok_or_else(|| invalid("worker capacity configuration unavailable"))
}

fn resolver() -> SystemResolver {
    SystemResolver::new(Duration::from_secs(5))
}

fn end_leases(manager: &LeaseManager) -> io::Result<()> {
    let snapshot = manager
        .snapshot()
        .map_err(|_| io::Error::other("lease state unavailable"))?;
    for session in snapshot.session_ids() {
        manager
            .close_session(session)
            .map_err(|_| io::Error::other("lease cleanup unconfirmed"))?;
    }
    Ok(())
}

async fn shutdown_in_order<
    L: Future<Output = io::Result<()>>,
    F: Future<Output = io::Result<()>>,
>(
    stop: impl FnOnce(),
    end_leases: impl FnOnce() -> L,
    close_workers: impl FnOnce() -> F,
    flush: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    stop();
    let leases = end_leases().await;
    let workers = close_workers().await;
    let state = flush();
    leases.and(workers).and(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[tokio::test]
    async fn private_router_wires_health_owner_and_member_routes() {
        use axum::{body::Body, http::StatusCode};
        use std::{fs, os::unix::fs::PermissionsExt};
        use tower::ServiceExt;

        let root = tempfile::tempdir().unwrap();
        let file = |name, bytes: &[u8]| {
            let path = root.path().join(name);
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            path
        };
        let secret = file("secret", b"fixture-owner-secret-1234567890123456");
        let pin = file(
            "pin",
            b"sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        );
        let key = file("key", &[0; 32]);
        let members = file("members", json!([{
            "id":"alice", "code_hash":member::hash_invitation("fixture-invitation-1234567890123456").unwrap()
        }]).to_string().as_bytes());
        let config = root.path().join("core.json");
        fs::write(&config, json!({
            "listen":"127.0.0.1:0","origin":"https://reach.example","state_dir":root.path().join("state"),
            "state_key_file":key,"members_file":members,"node":"/bin/sh","openssl":"/bin/sh",
            "worker_script":"/bin/sh",
            "owner":{"secret_file":secret,"target_origin":"https://site.example","target_pin_file":pin,"account":"owner"}
        }).to_string()).unwrap();
        let application = assemble(
            Config::load(&config).unwrap(),
            "127.0.0.1:4000".parse().unwrap(),
        )
        .unwrap();
        for (method, path, status) in [
            ("GET", "/health", StatusCode::OK),
            ("POST", "/native-login/owner/session", StatusCode::FORBIDDEN),
            ("GET", "/native-login/member/", StatusCode::OK),
            ("GET", "/native-login/site-add", StatusCode::NOT_FOUND),
        ] {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .header("host", "127.0.0.1:4000")
                .header("origin", "https://reach.example")
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                application
                    .router
                    .clone()
                    .oneshot(request)
                    .await
                    .unwrap()
                    .status(),
                status,
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn shutdown_closes_and_flushes_even_if_lease_cleanup_fails() {
        let events = RefCell::new(Vec::new());
        let result = shutdown_in_order(
            || events.borrow_mut().push("stop admissions"),
            || async {
                events.borrow_mut().push("end leases");
                Err(io::Error::other("fixture failure"))
            },
            || async {
                events.borrow_mut().push("close workers");
                Ok(())
            },
            || {
                events.borrow_mut().push("flush");
                Ok(())
            },
        )
        .await;
        assert!(result.is_err());
        assert_eq!(
            events.into_inner(),
            ["stop admissions", "end leases", "close workers", "flush"]
        );
    }
}
