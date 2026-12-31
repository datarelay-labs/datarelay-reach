//! Single-process Reach Core assembly.
mod access;
mod admission;
mod alerts;
mod artifacts;
mod capacity;
mod check;
mod config;
mod desktop;
mod evidence;
mod file_limits;
mod migrate;
mod native;
mod native_builds;
mod native_writes;
mod node;
mod observe;
mod operating;
mod owner_projection;
mod pages;
mod parcel;
mod platform;
mod publicweb;
mod restart;
mod runtime;
mod support;
#[cfg(test)]
mod team_tests;
mod tools;
mod work;
mod workers;

use axum::{
    extract::Request,
    http::{request::Parts, HeaderMap, HeaderValue, Method},
    middleware::{self, Next},
    response::Response,
    routing::get,
    Json, Router,
};
pub use check::{check_config, check_programs, CheckReport};
pub use config::Config;
use config::{invalid, private_dir, secret_bytes, secret_text};
use futures_util::future::BoxFuture;
pub use migrate::{backup_state, migrate_state, provision_native_history, recover, restore_state};

/// Offline compatibility check for the exact binary and existing native history.
/// Never provisions, rewrites or restores an intent namespace.
pub fn check_native_history(config: &Config) -> std::io::Result<()> {
    let metadata = config.state_dir.join("metadata");
    let store = reach_state::StateStore::open_existing(&metadata)?;
    let native = migrate::maintenance_key(config)?;
    let txn = store.begin_read()?;
    native.verify_state(&txn)?;
    native.verify(&txn)
}

/// Goes up by one with every release that closes a hole an earlier one had. Going back to a release with a lower number is
/// refused unless the operator says that it has to be.
pub const SECURITY_LEVEL: u32 = 1;

/// Whether this release may serve the state as it is: the key is the one of the state, and every restriction that was set in
/// it is one this release honours. A release that does not know the command does not honour any.
pub fn check_restrictions(config: &Config) -> std::io::Result<()> {
    let store = reach_state::StateStore::open_existing(config.state_dir.join("metadata"))?;
    let key = migrate::maintenance_key(config)?;
    let txn = store.begin_read()?;
    key.verify_state(&txn)
}
use reach_compose::CoreDecisions;
use reach_gateway::{
    client_metadata::{CurlFetch, Fetch, MetadataResolver},
    desktop_login::{self, DesktopLogin},
    mcp::{self, Mcp},
    member::{self, console::Console, MemberAuth},
    oauth::{CallbackPolicy, Discovery, Enrollment, EnrollmentConfig, GrantStore},
    owner::{self, OwnerChannel},
    site_ticket::SiteTickets,
    sites::{Registry, SystemResolver},
    tls_probe::OpenSslProber,
    viewer::{AuthorizeOwner, Viewer},
    Gateway, GatewayConfig,
};
use reach_lease::{work::WorkRegistry, LeaseManager};
use reach_scheduler::{BackendConfig, Limits, LinuxUsageReader, Scheduler, StressLimits};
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
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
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
        Box::pin(async {
            self.0
                .identify(&request.headers)
                .filter(|m| self.0.signs_in(m))
        })
    }

    fn authorize_with_cookie<'a>(
        &'a self,
        request: &'a Parts,
    ) -> BoxFuture<'a, Option<(String, Option<HeaderValue>)>> {
        Box::pin(async {
            self.0
                .renew(&request.headers)
                .filter(|(m, _)| self.0.signs_in(m))
                .map(|(member, cookie)| (member, Some(cookie)))
        })
    }
}

// The binary has no desktop credential carrier yet; this adapter keeps that gateway entry point closed.
struct Unavailable;

fn desktop_unavailable() -> desktop_login::Outcome {
    desktop_login::Outcome::new("ROUTE_UNAVAILABLE")
}

impl desktop_login::Backend for Unavailable {
    fn begin<'a>(
        &'a self,
        _: &'a str,
        _: &'a desktop_login::Target,
    ) -> BoxFuture<'a, desktop_login::Outcome> {
        Box::pin(async { desktop_unavailable() })
    }
    fn check<'a>(
        &'a self,
        _: &'a str,
        _: &'a desktop_login::Target,
    ) -> BoxFuture<'a, desktop_login::Outcome> {
        Box::pin(async { desktop_unavailable() })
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
    #[cfg(test)]
    runtime: Arc<runtime::CoreRuntime>,
    router: Router,
    workers: Arc<Workers>,
    stopping: Arc<AtomicBool>,
    console: Console,
    enrollment: Enrollment,
    owner: Option<OwnerChannel>,
    auth: MemberAuth,
    members_file: std::path::PathBuf,
    desktop_service: Option<desktop::Desktop>,
    desktop_manager: Option<Arc<desktop::Manager>>,
    desktop: DesktopLogin,
    viewer: Viewer,
    leases: Arc<LeaseManager>,
    state_dir: std::path::PathBuf,
    platform: Arc<platform::Server>,
    restart: CancellationToken,
    _instance: StateStore,
}

/// How the Core reaches a client's metadata document: the name lookup and the fetch. A deployment gets the system
/// resolver and its trusted `curl`; a test substitutes both.
type Outbound = (
    Arc<dyn reach_netproxy::Resolver + Send + Sync>,
    Arc<dyn Fetch>,
);

fn assemble(config: Config, addr: std::net::SocketAddr) -> io::Result<Application> {
    assemble_with(config, addr, None)
}

/// The client metadata resolver the configuration asks for; nothing when it asks for none.
fn client_metadata(
    config: &Config,
    outbound: Option<Outbound>,
) -> io::Result<Option<MetadataResolver>> {
    let Some(runtime) = &config.client_metadata else {
        return Ok(None);
    };
    let (dns, fetch) = match outbound {
        Some(outbound) => outbound,
        None => (
            Arc::new(resolver()) as Arc<dyn reach_netproxy::Resolver + Send + Sync>,
            Arc::new(CurlFetch::new(runtime.curl.clone()).map_err(invalid)?) as Arc<dyn Fetch>,
        ),
    };
    MetadataResolver::new(
        CallbackPolicy::new(&config.redirects).map_err(invalid)?,
        dns,
        fetch,
        Duration::from_millis(runtime.deadline_ms),
        now,
    )
    .map(Some)
    .map_err(invalid)
}

fn assemble_with(
    config: Config,
    addr: std::net::SocketAddr,
    outbound: Option<Outbound>,
) -> io::Result<Application> {
    let browser_cwd = config.bundle_root();
    let metadata = client_metadata(&config, outbound)?;
    let curl = config.client_metadata.as_ref().map(|m| m.curl.clone());
    let members_file = config.members_file.clone();
    let roster = config.roster()?;
    let auth = MemberAuth::new(
        member::Config {
            passwords: true,
            ..member::Config::new(config.origin.clone())
        },
        &roster.members,
    )
    .map_err(invalid)?;
    // Admission looks at what the workers hold and at whether the group is stalling, not at its clean file cache. The
    // browser workers and the desktop workers draw on this one budget.
    let scheduler = Arc::new(
        Scheduler::new(scheduler_limits(config.max_workers)?, LinuxUsageReader)?
            .with_identity({
                let auth = auth.clone();
                move |key| auth.credential_of(key).0
            })
            .with_memory_stress(StressLimits::default()),
    );
    let owner = config
        .owner
        .as_ref()
        .map(|settings| {
            OwnerChannel::new(owner::Config::new(
                config.origin.clone(),
                secret_text(&settings.secret_file)?,
                owner::Target {
                    origin: settings.target_origin.clone(),
                    pin: secret_text(&settings.target_pin_file)?,
                    account: settings.account.clone(),
                    capture_surfaces: vec![],
                },
                300_000,
                86_400_000,
            ))
            .map_err(invalid)
        })
        .transpose()?;
    let policy = config.policy(&roster)?;
    let own_policy = access::OfConfiguration {
        policy: config.network_policy()?,
        stated: config.network != config::Network::default(),
    };
    let native_writes = Arc::new(native_writes::NativeWrites::new(&config));
    let prober = Arc::new(OpenSslProber::new(config.openssl.clone()).map_err(invalid)?);
    let key = secret_bytes(&config.state_key_file, 32)?;
    let mut state_key = Zeroizing::new([0; 32]);
    if key.len() != state_key.len() {
        return Err(invalid("state key must contain 32 bytes"));
    }
    state_key.copy_from_slice(&key);

    let initialized = config.state_startup == config::StateStartup::ExistingNative;
    if initialized {
        config::require_private_dir(&config.state_dir)?;
    } else {
        private_dir(&config.state_dir)?;
    }
    let instance = config::lock_state(&config.state_dir)?;
    let metadata_dir = config.state_dir.join("metadata");
    let artifact_root = config.state_dir.join("artifacts");
    if initialized {
        config::require_private_dir(&metadata_dir)?;
    } else {
        private_dir(&metadata_dir)?;
    }
    let store = instance.open_metadata(!initialized)?;
    // A backup an administrator chose is put back before anything reads the state.
    let platform_key = Arc::new(reach_state::native_intent::NativeIntentKey::from_state_key(
        &state_key,
    ));
    platform::restore_if_asked(
        &store,
        &config.state_dir,
        |backup| {
            migrate::restore_into(
                &store,
                &config.state_startup,
                &platform_key,
                backup,
                migrate::Files {
                    config: &config,
                    desktop: roster.desktop.as_ref(),
                    access: &policy,
                },
            )
        },
        |txn| migrate::verify_startup_history(&config.state_startup, &platform_key, txn),
    );
    // Under another key nothing that was sealed opens, and a release that does not know a restriction would pass over it:
    // both are looked at before anything of the state is used, or taken for useless and removed.
    {
        let mut txn = store.begin()?;
        platform_key.verify_state(&txn)?;
        if !reach_state::native_intent::NativeIntentKey::state_is_bound(&txn)? {
            platform_key.verify_if_present(&txn)?;
            platform_key.bind_state(&mut txn)?;
            txn.commit()?;
        }
    }
    let native_builds = Arc::new(native_builds::NativeBuilds::load(
        config.native_builds_file.clone(),
        &config.worker_script,
    )?);
    auth.seal_factors_with(&state_key);
    let sign_ins = auth.attach(store.clone())?;
    admission::initialize(
        &store,
        &scheduler,
        config.member_workers.or(config.member_contexts),
        config.rdp.as_ref().map(|r| (r.capacity, r.member_capacity)),
    )?;
    observe::event(
        "portal_sign_ins_restored",
        &[
            ("kept", &sign_ins.kept),
            ("ended", &sign_ins.ended),
            ("unreadable", &sign_ins.unreadable),
        ],
    );
    // Initialized Native serving must authenticate existing history before
    // artifact sweeping, lease recovery, worker allocation or readiness.
    {
        let native = reach_state::native_intent::NativeIntentKey::from_state_key(&state_key);
        let txn = store.begin_read()?;
        migrate::verify_startup_history(&config.state_startup, &native, &txn)?;
    }
    // The state is whole and its history is the authentic one: what else lies there was replaced by it or never became it.
    platform::clear_leftovers(&store, &config.state_dir);
    let _instance = store.clone();
    // Retained member evidence is separate from the swept artifact spool.
    let evidence_root = config.state_dir.join("evidence");
    private_dir(&artifact_root)?;
    private_dir(&evidence_root)?;
    // The lock above says no other Core runs on this state, and this one has not opened a session: whatever is
    // left in the artifact root belongs to a Core that did not end cleanly, and nothing can read it any more.
    let leftovers = sweep_artifact_root(&artifact_root);
    if leftovers > 0 {
        observe::say(&json!({"event":"artifact_spool_swept","count":leftovers}).to_string());
    }
    // The desktop service keeps its failed-attempt record in the state store, so it is built once the store is open.
    let operating = operating::Live::open(&config, &store)?;
    let empty = config::DesktopRoster::default();
    let desktop_service = match (&roster.desktop, &config.rdp) {
        (raw, Some(runtime)) => {
            let raw = raw.as_ref().unwrap_or(&empty);
            let people = desktop_people(&roster.members, &auth);
            let targets = Arc::new(desktop::Targets::new(raw, &people)?);
            targets.attach(store.clone(), Arc::new(resolver()))?;
            targets.bind_people(auth.clone());
            desktop::Policies::from_config(runtime.auth_policy.as_ref(), Some(&targets.aliases()))?;
            let manager = desktop::Manager::configured(
                targets.clone(),
                Arc::new(
                    desktop::WorkerSpawner::new(runtime.clone())?.with_scheduler(scheduler.clone()),
                ),
                runtime.capacity,
                runtime.member_capacity,
                operating.get().policies().clone(),
                &state_key,
                Arc::new(desktop::StateLedger(store.clone())),
            );
            manager.bind_operating(operating.clone());
            Some(desktop::Desktop::new(auth.clone(), targets, manager))
        }
        (None, None) => None,
        _ => return Err(invalid("desktop targets and the rdp runtime go together")),
    };
    // The work session is the lease connection of its browsers: next to the twenty connections of connectors, the service
    // holds as many as its members may hold work sessions, and a connection (one work session) at most four leases:
    // three sites and a public context.
    let leases = Arc::new(
        LeaseManager::new(store.clone(), 512, 4, None)
            .map_err(|_| invalid("lease state unavailable"))?,
    );
    end_leases(&leases)?;
    let works = Arc::new(
        WorkRegistry::new(
            store.clone(),
            config.work_sessions.unwrap_or(12),
            Some(config.work_idle_ms),
        )
        .map_err(|_| invalid("work session state unavailable"))?
        .with_limits({
            let live = operating.clone();
            move || {
                let s = live.get();
                (
                    s.work("work_sessions") as usize,
                    Some(s.work("work_idle_ms")),
                )
            }
        }),
    );
    migrate::upgrade_works(&store)?;
    // Nothing a previous run's Core held (browsers, pages, references) exists any more: the work sessions keep their
    // identity and binding and move to a new generation.
    works
        .renew_all()
        .map_err(|_| invalid("work session state unavailable"))?;
    let access = Arc::new(access::Access::open(
        store.clone(),
        Arc::new(resolver()),
        prober.clone(),
        own_policy,
        policy,
    )?);
    let registry = Registry::new(
        store.clone(),
        access.policy(),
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
    let supervisor = Supervisor::new(
        scheduler,
        SupervisorConfig {
            browser: Some(Launch {
                cwd: browser_cwd,
                program: config.node,
                args: vec![config.worker_script.into_os_string()],
                env: process_environment(),
            }),
            policy: Some(Arc::new(CoreDecisions::new(
                access.policy(),
                resolver(),
                Arc::new(Directory(registry.clone(), auth.clone())),
            ))),
            ..SupervisorConfig::default()
        },
    );
    // Saved sign-ins of members who left and of sites that are gone can never be used again.
    let owners = auth.active_owners();
    migrate::retire_registrations(&store)?;
    let _ = workers::sweep_saved_sign_ins(&store, &registry, &owners);
    // The end of a membership and the end of its work sessions are written one after the other.
    if let Ok(count @ 1..) = works.close_unowned(&owners) {
        observe::event("unowned_work_sessions_closed", &[("count", &count)]);
    }
    if let Ok(percent @ 50..) = store
        .begin_read()
        .and_then(|txn| reach_state::native_intent::history_percent(&txn))
    {
        observe::event("native_history_filling", &[("percent", &percent)]);
    }
    let workers = Workers::new(
        Settings {
            policy: access.policy(),
            access: access.clone(),
            // The proxy of every worker asks the same address policy a worker's parked decisions ask.
            destinations: Arc::new(CoreDecisions::new(
                access.policy(),
                resolver(),
                Arc::new(Directory(registry.clone(), auth.clone())),
            )),
            probe: prober,
            supervisor: Arc::new(supervisor),
            leases: leases.clone(),
            works: works.clone(),
            registry: registry.clone(),
            auth: auth.clone(),
            viewer: viewer.clone(),
            store: store.clone(),
            state_key,
            artifact_root,
            evidence_root,
            operating: operating.clone(),
            headless: !config.headed,
            native_reads: config.native_reads,
            #[cfg(test)]
            native_dormant: config.native_dormant,
            native_builds: native_builds.clone(),
            native_writes,
            session_periodic_ms: config.session_state.periodic_ms,
        },
        stopping.clone(),
    );
    workers.evidence().limits.apply(operating.get().files());

    let mut core_runtime = runtime::CoreRuntime::new(auth.clone())
        .with_works(works.clone())
        .with_binding(config.work_binding)
        .with_audit(config.work_audit)
        .with_restart(workers.restart.clone())
        .with_plane(Arc::new(tools::CorePlane {
            registry: registry.clone(),
            workers: workers.clone(),
            work: String::new(),
        }))
        .with_native_reads(config.native_reads);
    if let Some(service) = &desktop_service {
        service
            .targets
            .works
            .set(works.clone())
            .map_err(|_| invalid("desktop registry already bound"))?;
        core_runtime = core_runtime.with_desktop(service.clone());
    }
    let runtime = Arc::new(core_runtime);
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
        runtime.clone(),
    )
    .map_err(invalid)?;
    runtime.bind_sessions(mcp.connection_revoker());
    let desktop = desktop_service.as_ref().map_or_else(
        || DesktopLogin::new(auth.clone(), Arc::new(Unavailable)),
        |service| service.login.clone(),
    );
    let desktop_handle = desktop_service.clone();
    let desktop_view = desktop_service.as_ref().map(|service| service.view.clone());
    let desktop_manager = desktop_service
        .as_ref()
        .map(|service| service.manager.clone());
    // One set of counters for every artifact store of the Core, so that a member's files count over browsers and
    // desktops together.
    let artifact_usage = workers.artifact_usage();
    if let Some(manager) = &desktop_manager {
        manager.share_usage(artifact_usage.clone());
        manager.share_evidence(workers.evidence());
    }
    let tickets = SiteTickets::new(auth.clone(), registry.clone(), workers.clone());
    let console = Console::new(auth.clone(), workers.clone(), 300_000, 4, 4)
        .map_err(invalid)?
        .with_sites(registry)
        .with_desktop_login(desktop.clone());
    // Grants are kept in the sealed file the Node gateway used (`oauth/oauth-grants.enc` with its key), so a restart or
    // a move between the gateways does not ask clients to authorize again. Every new authorization passes the trusted
    // consent page of the member's console first.
    let grants = GrantStore::new(store.clone(), "oauth".to_owned());
    grants.ensure_key()?;
    let mut enrollment_config = EnrollmentConfig::new(
        Discovery::new(&format!("{}/mcp", config.origin), metadata.is_some()).map_err(invalid)?,
        CallbackPolicy::new(&config.redirects).map_err(invalid)?,
    );
    enrollment_config.max_grants = reach_gateway::oauth::MAX_GRANTS;
    enrollment_config.member_limit = Some(Arc::new(move || {
        operating.get().work("max_grants_per_member") as usize
    }));
    let mut enrollment = Enrollment::new(enrollment_config, runtime.clone(), Some(grants))?
        .with_browser_consent(console.clone())
        .map_err(invalid)?;
    if let Some(resolver) = metadata {
        enrollment = enrollment.with_client_metadata(resolver);
    }
    runtime.serve(&enrollment);
    let _ = workers.grants.set(enrollment.grant_authorizer());
    let restart = CancellationToken::new();
    let platform = Arc::new(platform::Server {
        auth: auth.clone(),
        workers: workers.clone(),
        desktops: desktop_manager.clone(),
        store: store.clone(),
        edge: config.edge,
        curl: curl.clone(),
        state_dir: config.state_dir.clone(),
        key: platform_key,
        mode: config.state_startup,
        restart: restart.clone(),
        upload: Default::default(),
        started: Instant::now(),
        engines: vec![
            ("Browser", true),
            ("RDP", desktop_service.is_some()),
            ("Native API", config.native_reads),
        ],
    });
    let portal = Arc::new(runtime::portal::MemberPortal {
        runtime: runtime.clone(),
        workers: workers.clone(),
        enrollment: enrollment.clone(),
    });
    let guide: Arc<dyn reach_gateway::viewer::WorkGuide> = portal.clone();
    viewer.guide.set(&guide);
    if let Some(service) = &desktop_service {
        service.view.guide.set(&guide);
    }
    let console = console
        .with_mcp(mcp.clone())
        .with_platform(platform.clone())
        .with_portal(portal);
    let health_workers = workers.clone();
    let health_desktops = desktop_manager.clone();
    let mut authorization = Router::new().route(
        "/health",
        get(move || {
            let workers = health_workers.clone();
            let desktops = health_desktops.clone();
            async move {
                // Counts only: what a restart would lose, for an operator (the deploy asks before it restarts).
                // `desktops` are the desktop sessions open or opening: a Windows sign-in is never saved, so a restart
                // ends each of them.
                let mut sessions = json!(workers.session_counts().await);
                sessions["desktops"] =
                    json!(desktops.as_ref().map_or(0, |manager| manager.live_count()));
                // What the artifact stores hold now, by kind, and what was given back for room since the start.
                let capacity = if capacity::enabled() {
                    let mut capacity = workers.capacity_report().await;
                    capacity["rdp"] = json!(desktops
                        .as_ref()
                        .map(|m| m.capacity_samples())
                        .unwrap_or_default());
                    capacity
                } else {
                    serde_json::Value::Null
                };
                // How much the one lock of the state directory is used: every transaction of every member takes it.
                let lock = reach_state::lock_stats::snapshot();
                Json(
                    json!({"status":"ok","draining":workers.restart.draining(),"sessions":sessions,"capacity":capacity,
                    "artifacts":workers.artifact_report().await,
                    "state_lock":{"exclusive":lock.exclusive,"shared":lock.shared,
                        "wait_us":lock.wait_us,"wait_max_us":lock.wait_max_us,
                        "hold_us":lock.hold_us,"hold_max_us":lock.hold_max_us}}),
                )
            }
        }),
    );
    if let Some(owner) = &owner {
        authorization = authorization.nest("/native-login", owner.router());
    }
    let authorization = authorization
        .merge(owner_projection::router(
            auth.clone(),
            workers.clone(),
            works.clone(),
            desktop_service.clone(),
        ))
        .merge(console.router())
        .merge(tickets.router())
        .merge(enrollment.router());
    let router = Gateway::router_with_desktop_view(
        GatewayConfig {
            mcp,
            viewer: viewer.clone(),
            authorization,
        },
        &desktop,
        desktop_view.as_ref(),
    )
    .layer(middleware::from_fn(capture_member_request));

    Ok(Application {
        #[cfg(test)]
        runtime: runtime.clone(),
        router,
        workers,
        stopping,
        console,
        enrollment,
        owner,
        auth,
        members_file,
        desktop_service: desktop_handle,
        desktop_manager,
        desktop,
        viewer,
        leases,
        state_dir: config.state_dir,
        platform,
        restart,
        _instance,
    })
}

/// What a roster reload changed, for the operator's log.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Reloaded {
    pub members: usize,
    pub added: usize,
    pub removed: usize,
    pub rotated: usize,
    /// Desktops of the file that are other ones now, or not there any more. What is open on them ends.
    pub desktops: Vec<String>,
    /// Members that were removed or re-keyed. Their workers and saved sign-ins are revoked in the background.
    pub ended: Vec<String>,
}

/// Whom a desktop of the file may be given to: whoever the file lists and whoever has an account.
fn desktop_people(
    members: &[member::MemberRecord],
    auth: &MemberAuth,
) -> Vec<member::MemberRecord> {
    let mut people = members.to_vec();
    for account in auth.all_accounts() {
        if !people.iter().any(|record| record.id == account.id) {
            people.push(member::MemberRecord {
                id: account.id,
                code_hash: String::new(),
            });
        }
    }
    people
}

/// Re-reads the roster file and applies it without a restart (SIGHUP). A bad file is refused and the roster in
/// force stays. A removed or re-keyed member loses its console sessions at once; its OAuth grants stop working
/// because each use re-checks the member and invitation fingerprint.
pub(crate) fn reload_roster(
    path: &std::path::Path,
    auth: &MemberAuth,
    desktop: Option<&desktop::Desktop>,
    access: &access::Access,
) -> io::Result<Reloaded> {
    let roster = Config::read_roster(path)?;
    let policy = access.read_file(roster.policy)?;
    let empty = config::DesktopRoster::default();
    let file = match (&roster.desktop, desktop) {
        (raw, Some(service)) => {
            let raw = raw.as_ref().unwrap_or(&empty);
            let people = desktop_people(&roster.members, auth);
            let file = service.targets.read_file(raw, &people)?;
            if !service.manager.limits_fit(&file.aliases()) {
                return Err(invalid("rdp auth_policy names a desktop that is gone"));
            }
            Some((file, service))
        }
        (None, None) => None,
        _ => return Err(invalid("Desktop targets require an RDP worker runtime")),
    };
    // The state is written first: when that fails, nothing of the file is taken over.
    access.adopt(policy)?;
    let change = auth.reload(&roster.members).map_err(invalid)?;
    let desktops = file.map_or_else(Vec::new, |(file, service)| service.targets.adopt(file));
    Ok(Reloaded {
        members: roster.members.len(),
        added: change.added,
        removed: change.removed,
        rotated: change.rotated,
        desktops,
        ended: change.ended,
    })
}

/// Why the Core ended cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// It was told to.
    Stopped,
    /// An administrator asked for a restart. The service manager starts it again when it ends as if it had failed.
    Restart,
}

/// Binds the configured loopback listener and serves the assembled application
/// until the supplied shutdown future resolves.
pub async fn run(
    config: Config,
    shutdown: impl Future<Output = ()>,
    ready: impl FnOnce(std::net::SocketAddr),
) -> io::Result<Ended> {
    let listener = TcpListener::bind(config.listen).await?;
    let addr = listener.local_addr()?;
    let Application {
        #[cfg(test)]
            runtime: _,
        router,
        workers,
        stopping,
        console,
        enrollment,
        owner,
        auth,
        members_file,
        desktop_service,
        desktop_manager,
        desktop,
        viewer,
        leases,
        state_dir,
        platform,
        restart,
        _instance,
    } = assemble(config, addr)?;
    let server_stop = CancellationToken::new();
    let server_signal = server_stop.clone();
    let mut server = tokio::spawn(async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(server_signal.cancelled_owned())
            .await
    });
    let expiry = {
        let provider = enrollment.clone();
        let stop = server_stop.clone();
        tokio::spawn(async move { provider.run_expiry(stop).await })
    };
    let maintenance = {
        let workers = workers.clone();
        let desktops = desktop_manager.clone();
        let login_sweep = desktop.clone();
        let auth = auth.clone();
        let stop = server_stop.clone();
        tokio::spawn(async move {
            // The first round is at once: what a killed Core left is gone before it is in anybody's way. A worker of
            // that Core may only be ending itself, so it is looked for again.
            let mut orphans = tokio::time::interval(Duration::from_secs(60));
            orphans.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut sweeping: Option<tokio::task::JoinHandle<usize>> = None;
            let mut keeping: Option<tokio::task::JoinHandle<()>> = None;
            let mut report = restart::Report::from_environment();
            let mut reported: Option<(Instant, bool)> = None;
            let mut tick = tokio::time::interval(Duration::from_millis(250));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    _ = orphans.tick() => {
                        if sweeping.as_ref().is_none_or(|sweep| sweep.is_finished()) {
                            sweeping = Some(tokio::task::spawn_blocking(|| {
                                sweep_orphaned_browsers(std::path::Path::new("/dev/shm"))
                            }));
                        }
                    }
                    _ = tick.tick() => {
                        if auth.upkeep_due() && keeping.as_ref().is_none_or(|last| last.is_finished()) {
                            let auth = auth.clone();
                            keeping = Some(tokio::task::spawn_blocking(move || {
                                if auth.upkeep().is_err() {
                                    observe::event("portal_sign_ins_not_written", &[]);
                                }
                            }));
                        }
                        // This loop ends what nobody uses any more, for everybody. One round that goes wrong is not
                        // the last one.
                        let round = std::panic::AssertUnwindSafe(async {
                            workers.tick().await;
                            if let Some(desktops) = &desktops {
                                desktops.tick().await;
                                login_sweep.sweep();
                            }
                        });
                        if futures_util::FutureExt::catch_unwind(round).await.is_err() {
                            observe::event("maintenance_failed", &[]);
                        }
                        let draining = workers.restart.draining();
                        if draining || reported.is_none_or(|(at, was)| was || at.elapsed() > Duration::from_secs(5)) {
                            let (pending, mut losses) = workers.restart_losses().await;
                            for (member, name) in desktops.iter().flat_map(|manager| manager.live_targets()) {
                                losses.push(restart::Loss { member, what: "desktop", name });
                            }
                            report.write(&workers.restart, pending, losses);
                            reported = Some((Instant::now(), draining));
                        }
                    }
                }
            }
        })
    };
    // Grants of members who are no longer on the roster are removed from the sealed file now, not at their first use.
    let swept = enrollment.sweep_stale().await;
    if swept > 0 {
        observe::say(&json!({"event":"stale_grants_removed","count":swept}).to_string());
    }
    let reloads = {
        let enrollment = enrollment.clone();
        let workers = workers.clone();
        let logins = desktop.clone();
        let stop = server_stop.clone();
        use tokio::signal::unix::{signal, SignalKind};
        let mut hangup = signal(SignalKind::hangup())?;
        // A deploy asks for room before it restarts the Core, and gives it back when it does not restart it after all.
        let mut leave = signal(SignalKind::user_defined1())?;
        let mut stay = signal(SignalKind::user_defined2())?;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    _ = leave.recv() => { workers.restart.drain(true); continue; }
                    _ = stay.recv() => { workers.restart.drain(false); continue; }
                    _ = hangup.recv() => (),
                }
                match workers.reload_native_builds() {
                    Ok(builds) => observe::event("native_builds_reloaded", &[("count", &builds)]),
                    Err(_) => observe::event("native_builds_reload_failed", &[]),
                }
                match workers.reload_native_writes() {
                    Ok((tenants, changes)) => observe::event(
                        "native_writes_reloaded",
                        &[("tenants", &tenants), ("changes", &changes)],
                    ),
                    Err(_) => observe::event("native_writes_reload_failed", &[]),
                }
                match reload_roster(
                    &members_file,
                    &auth,
                    desktop_service.as_ref(),
                    workers.access(),
                ) {
                    Ok(done) => {
                        let reach = workers.clone();
                        tokio::spawn(async move { reach.end_out_of_policy().await });
                        if !done.ended.is_empty() {
                            let enrollment = enrollment.clone();
                            tokio::spawn(async move {
                                enrollment.sweep_stale().await;
                            });
                        }
                        for member in &done.ended {
                            let member = member.clone();
                            let workers = workers.clone();
                            let logins = logins.clone();
                            tokio::spawn(async move {
                                use reach_gateway::member::console::Workspace;
                                workers.revoke(&member).await;
                                logins.revoke_member(&member).await;
                            });
                        }
                        if let Some(service) = &desktop_service {
                            let (manager, others) =
                                (service.manager.clone(), done.desktops.clone());
                            tokio::spawn(async move {
                                let (ended, clean) = manager.end_what_changed(&others).await;
                                observe::event(
                                    "desktops_reloaded",
                                    &[
                                        ("changed", &others.len()),
                                        ("ended", &ended),
                                        ("clean", &clean),
                                    ],
                                );
                            });
                        }
                        let told = json!({"event":"roster_reloaded","members":done.members,"added":done.added,
                            "removed":done.removed,"rotated":done.rotated,"revoked":done.ended.len()});
                        observe::say(&told.to_string());
                    }
                    Err(_) => observe::say(&json!({"event":"roster_reload_failed"}).to_string()),
                }
            }
        })
    };
    let rounds = {
        let stop = server_stop.clone();
        tokio::spawn(async move {
            let every = |seconds| {
                let mut round = tokio::time::interval(Duration::from_secs(seconds));
                round.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                round
            };
            let (mut daily, mut often, mut minutes) = (every(86_400), every(600), every(60));
            let mut watch = alerts::Watch::default();
            loop {
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    _ = daily.tick() => platform.tidy().await,
                    _ = often.tick() => platform.catch_up().await,
                    _ = minutes.tick() => platform.watch(&mut watch).await,
                }
            }
        })
    };
    ready(addr);
    let server_result = tokio::select! {
        _ = shutdown => None,
        _ = restart.cancelled() => None,
        result = &mut server => Some(result),
    };
    let result = shutdown_in_order(
        || {
            stopping.store(true, Ordering::Release);
            server_stop.cancel();
            console.close();
            enrollment.close_browser_consent();
            if let Some(owner) = &owner {
                owner.close();
            }
            desktop.close();
        },
        || async {
            let maintenance = maintenance.await;
            expiry
                .await
                .map_err(|_| io::Error::other("OAuth upkeep stopped unexpectedly"))?;
            reloads.abort();
            rounds.abort();
            workers.drain_admission().await;
            end_leases(&leases)?;
            maintenance.map_err(|_| io::Error::other("worker maintenance stopped unexpectedly"))
        },
        || async {
            let clean = workers.close_all().await;
            let desktops_clean = match &desktop_manager {
                Some(manager) => manager.shutdown().await,
                None => true,
            };
            let clean = clean && desktops_clean;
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
    result_server.map_err(|_| io::Error::other("gateway stopped unexpectedly"))??;
    Ok(if restart.is_cancelled() {
        Ended::Restart
    } else {
        Ended::Stopped
    })
}

/// Removes the browsers and browser profiles of workers that are gone. A Core that was killed could not do it itself, and
/// what it left keeps memory and processors busy. A worker of another service on this machine is alive and is left alone.
fn sweep_orphaned_browsers(root: &std::path::Path) -> usize {
    let removed = reach_supervisor::sweep_worker_profiles(&reach_supervisor::Sweep {
        root,
        owner: None,
        uid: reach_supervisor::current_uid(),
        now: SystemTime::now(),
        reap: &reach_supervisor::system_reap,
        strict: false,
    })
    .map_or(0, |removed| removed.len());
    if removed > 0 {
        observe::event("orphaned_browsers_removed", &[("count", &removed)]);
    }
    removed
}

/// Removes what a Core that did not end cleanly left in the artifact root (a link is removed, never followed).
fn sweep_artifact_root(root: &std::path::Path) -> usize {
    let Ok(entries) = std::fs::read_dir(root) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let gone = if metadata.is_dir() {
            std::fs::remove_dir_all(&path).is_ok()
        } else {
            std::fs::remove_file(&path).is_ok()
        };
        if gone {
            removed += 1;
        }
    }
    removed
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

pub use native_builds::{command as native_builds_command, Request as NativeBuildsRequest};
pub use native_writes::{command as native_writes_command, Request as NativeWritesRequest};

/// Keeps what is typed at the terminal from being shown until it is dropped.
pub struct HiddenInput(libc::termios);
impl HiddenInput {
    pub fn start() -> io::Result<Self> {
        // SAFETY: standard input stays open for the life of the process, and `termios` is plain data the call fills.
        unsafe {
            let mut now: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut now) != 0 {
                return Err(io::Error::last_os_error());
            }
            let before = now;
            now.c_lflag &= !libc::ECHO;
            if libc::tcsetattr(0, libc::TCSAFLUSH, &now) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(before))
        }
    }
}
impl Drop for HiddenInput {
    fn drop(&mut self) {
        // SAFETY: as above; the value is what the terminal had before.
        unsafe {
            libc::tcsetattr(0, libc::TCSAFLUSH, &self.0);
        }
    }
}

/// What the operator asks of the accounts on the server itself, with the Core stopped.
pub enum AccountRequest<'a> {
    List,
    /// A new account, in a team that is made if it is not there.
    Create {
        id: &'a str,
        team: &'a str,
        admin: bool,
    },
    /// Makes an account a platform administrator.
    GrantAdmin {
        id: &'a str,
    },
    /// Gives an account a new initial password, and enables it.
    Reset {
        id: &'a str,
    },
    /// Takes the authenticator app away from an account whose person lost it.
    ResetMfa {
        id: &'a str,
    },
}

/// The way in that needs nobody signed in: the first administrator, and one who lost the password. `password` is asked for
/// only when the request needs one.
pub fn account_command(
    config: &Config,
    request: AccountRequest<'_>,
    password: impl FnOnce() -> io::Result<String>,
) -> io::Result<()> {
    use member::accounts::{password_problem, Change, Draft, Grade};
    // The first administrator of a new server is made before the Core ran once.
    let new = config.state_startup != config::StateStartup::ExistingNative;
    if new {
        private_dir(&config.state_dir)?;
    }
    let instance = config::lock_state(&config.state_dir)?;
    if new {
        private_dir(&config.state_dir.join("metadata"))?;
    }
    let store = instance.open_metadata(new)?;
    let roster = config.roster()?;
    let auth = MemberAuth::new(
        member::Config {
            passwords: true,
            ..member::Config::new(config.origin.clone())
        },
        &roster.members,
    )
    .map_err(invalid)?;
    auth.attach(store)?;
    let refused = |why: member::team::Refusal| io::Error::other(why.text());
    let find = |id: &str| {
        auth.all_accounts()
            .into_iter()
            .find(|view| view.id == id)
            .ok_or_else(|| invalid("no such account"))
    };
    let draft = |view: &member::accounts::View| Draft {
        id: view.id.clone(),
        team: view.teams.first().map(|(team, _)| team.clone()),
        grade: view.grade,
        disabled: view.disabled,
        engines_off: view.engines_off.clone(),
        desktops: view.desktops.clone(),
    };
    let done = match request {
        AccountRequest::List => {
            for view in auth.all_accounts() {
                let teams: Vec<_> = view.teams.iter().map(|(team, _)| team.as_str()).collect();
                println!(
                    "{}\t{}\t{}\t{}\t{:?}",
                    view.id,
                    if teams.is_empty() {
                        "-".to_owned()
                    } else {
                        teams.join(",")
                    },
                    view.grade.label(),
                    if view.disabled { "disabled" } else { "active" },
                    view.credential
                );
            }
            return Ok(());
        }
        AccountRequest::Create { id, team, admin } => {
            let password = password()?;
            if let Some(problem) = password_problem(id, &password) {
                return Err(invalid(problem));
            }
            match auth.operate_account(&Change::CreateTeam(team.to_owned()), None) {
                Ok(_) | Err(member::team::Refusal::Taken) => (),
                Err(why) => return Err(refused(why)),
            }
            let change = Change::Create(Draft {
                id: id.to_owned(),
                team: Some(team.to_owned()),
                grade: if admin {
                    Grade::ServerAdmin
                } else {
                    Grade::Member
                },
                disabled: false,
                engines_off: vec![],
                desktops: None,
            });
            auth.operate_account(&change, Some(&password))
        }
        AccountRequest::ResetMfa { id } => {
            auth.reset_factor(None, id).map_err(refused)?;
            println!(
                "{id} signs in with the password alone until an authenticator app is set up again"
            );
            return Ok(());
        }
        AccountRequest::GrantAdmin { id } => {
            let mut wanted = draft(&find(id)?);
            wanted.grade = Grade::ServerAdmin;
            auth.operate_account(&Change::Update(wanted), None)
        }
        AccountRequest::Reset { id } => {
            let mut wanted = draft(&find(id)?);
            wanted.disabled = false;
            let password = password()?;
            if let Some(problem) = password_problem(id, &password) {
                return Err(invalid(problem));
            }
            auth.operate_account(&Change::Update(wanted), Some(&password))
        }
    }
    .map_err(refused)?;
    println!("{}: {} ({})", done.account, done.summary, done.audit);
    Ok(())
}

pub fn team_command(config: &Config, bootstrap: Option<(&str, &str, bool)>) -> io::Result<()> {
    use member::team::Directory;
    let store = config::lock_state(&config.state_dir)?.open_metadata(false)?;
    let roster = config.roster()?;
    MemberAuth::new(member::Config::new(config.origin.clone()), &roster.members)
        .map_err(invalid)?;
    if let Some((team, id, add)) = bootstrap {
        Directory::bootstrap(&store, &roster.members, team, id, add)?
            .map_err(|e| io::Error::other(format!("bootstrap refused: {e:?}")))?;
    } else {
        for x in Directory::load(&store)?
            .memberships
            .into_iter()
            .filter(|x| x.removed.is_none())
        {
            println!("{} {} {:?}", x.team, x.member, x.role)
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn compatibility_check_authenticates_history_without_provisioning_or_rewriting() {
        use std::{fs, os::unix::fs::PermissionsExt};
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let metadata = state.join("metadata");
        fs::create_dir_all(&metadata).unwrap();
        fs::set_permissions(&metadata, fs::Permissions::from_mode(0o700)).unwrap();
        let key_path = root.path().join("key");
        fs::write(&key_path, [42u8; 32]).unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
        let config_path = root.path().join("core.json");
        fs::write(&config_path,serde_json::json!({
            "listen":"127.0.0.1:0","origin":"https://reach.example","state_dir":state,
            "state_key_file":key_path,"members_file":root.path().join("members"),"node":"/bin/sh",
            "openssl":"/bin/sh","worker_script":"/bin/sh"
        }).to_string()).unwrap();
        let config = super::Config::load(&config_path).unwrap();
        assert!(super::check_native_history(&config).is_err());
        assert!(!metadata.join("native-intents").exists());
        let store = reach_state::StateStore::open(&metadata).unwrap();
        let key = reach_state::native_intent::NativeIntentKey::from_state_key(&[42; 32]);
        key.provision_new(&store).unwrap();
        super::check_native_history(&config).unwrap();
        key.bind_workflow(
            &store,
            uuid::Uuid::new_v4(),
            ("fixture-member", "fixture-site"),
            &serde_json::json!({"name":"v9 compatibility"}),
            |_| Ok(()),
        )
        .unwrap();
        let before = fs::read(metadata.join("native-intents/ledger.json")).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&before).unwrap()["version"],
            9
        );
        super::check_native_history(&config).unwrap();
        assert_eq!(
            fs::read(metadata.join("native-intents/ledger.json")).unwrap(),
            before
        );
        fs::write(&key_path, [43u8; 32]).unwrap();
        assert!(super::check_native_history(&config).is_err());
        assert_eq!(
            fs::read(metadata.join("native-intents/ledger.json")).unwrap(),
            before
        );
    }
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

    /// A client named by an HTTPS address is accepted only when the configuration lets the Core fetch its document, and
    /// only for the callbacks the document names and the Core allows.
    #[tokio::test]
    async fn a_client_named_by_a_metadata_document_is_accepted_only_when_the_core_may_fetch_it() {
        use axum::{
            body::{to_bytes, Body},
            http::{HeaderMap, StatusCode},
        };
        use reach_gateway::client_metadata::{FetchFailed, FetchRequest, FetchResponse};
        use serde_json::Value;
        use std::{
            fs,
            os::unix::fs::PermissionsExt,
            sync::atomic::{AtomicUsize, Ordering},
        };
        use tower::ServiceExt;

        const ORIGIN: &str = "https://reach.example";
        const CALLBACK: &str = "https://claude.ai/api/mcp/auth_callback";
        const INVITATION: &str = "fixture-invitation-1234567890123456";
        const CLIENT: &str = "https://client.example/oauth/metadata.json";

        struct Public;
        impl reach_netproxy::Resolver for Public {
            fn resolve(&self, _: &str) -> Result<Vec<String>, reach_netproxy::policy::Unavailable> {
                Ok(vec!["104.18.1.1".into()])
            }
        }
        struct Document {
            body: Vec<u8>,
            asked: AtomicUsize,
        }
        impl Fetch for Document {
            fn fetch(&self, _: FetchRequest) -> BoxFuture<'_, Result<FetchResponse, FetchFailed>> {
                self.asked.fetch_add(1, Ordering::SeqCst);
                let mut headers = HeaderMap::new();
                headers.insert("content-type", "application/json".parse().unwrap());
                let body = self.body.clone();
                Box::pin(async move {
                    Ok(FetchResponse {
                        status: 200,
                        headers,
                        body,
                    })
                })
            }
        }
        let document = |callback: &str| {
            Arc::new(Document {
                body: json!({
                    "client_id": CLIENT, "redirect_uris": [callback],
                    "token_endpoint_auth_method": "none", "client_name": "Fixture"
                })
                .to_string()
                .into_bytes(),
                asked: AtomicUsize::new(0),
            })
        };
        // Answers: (the discovery says CIMD is supported, the authorization's status).
        let answers = |configured: bool, fetch: Arc<Document>| {
            let root = tempfile::tempdir().unwrap();
            let file = |name, bytes: &[u8]| {
                let path = root.path().join(name);
                fs::write(&path, bytes).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
                path
            };
            let key = file("key", &[0; 32]);
            let members = file(
                "members",
                json!([{"id":"alice","code_hash":member::hash_invitation(INVITATION).unwrap()}])
                    .to_string()
                    .as_bytes(),
            );
            let mut value = json!({
                "listen":"127.0.0.1:0","origin":ORIGIN,"state_dir":root.path().join("state"),
                "state_key_file":key,"members_file":members,"node":"/bin/sh","openssl":"/bin/sh",
                "worker_script":"/bin/sh"
            });
            if configured {
                value["client_metadata"] = json!({"curl": "/bin/sh"});
            }
            let config = root.path().join("core.json");
            fs::write(&config, value.to_string()).unwrap();
            let outbound: Outbound = (Arc::new(Public), fetch);
            let application = assemble_with(
                Config::load(&config).unwrap(),
                "127.0.0.1:4000".parse().unwrap(),
                Some(outbound),
            )
            .unwrap();
            async move {
                let _root = root;
                let send = |method: &'static str, uri: String, cookie: String, body: String| {
                    let app = application.router.clone();
                    async move {
                        let request = Request::builder()
                            .method(method)
                            .uri(uri)
                            .header("host", "127.0.0.1:4000")
                            .header("origin", ORIGIN)
                            .header("cookie", cookie)
                            .header("content-type", "application/x-www-form-urlencoded")
                            .body(Body::from(body))
                            .unwrap();
                        let reply = app.oneshot(request).await.unwrap();
                        let (parts, body) = reply.into_parts();
                        (
                            parts.status,
                            parts.headers,
                            String::from_utf8_lossy(&to_bytes(body, 1 << 20).await.unwrap())
                                .into_owned(),
                        )
                    }
                };
                let form = |pairs: &[(&str, &str)]| {
                    url::form_urlencoded::Serializer::new(String::new())
                        .extend_pairs(pairs)
                        .finish()
                };
                let (_, _, discovery) = send(
                    "GET",
                    "/.well-known/oauth-authorization-server".into(),
                    String::new(),
                    String::new(),
                )
                .await;
                let discovery: Value = serde_json::from_str(&discovery).unwrap();
                let (_, headers, _) = send(
                    "POST",
                    "/native-login/member/session".into(),
                    String::new(),
                    form(&[("member", "alice"), ("password", INVITATION)]),
                )
                .await;
                let cookie = headers
                    .get_all("set-cookie")
                    .iter()
                    .filter_map(|value| value.to_str().ok())
                    .find(|value| value.starts_with("__Host-isoc_member="))
                    .unwrap()
                    .split(';')
                    .next()
                    .unwrap()
                    .to_owned();
                const OWN: &str = "one that nobody else has";
                let (status, _, _) = send(
                    "POST",
                    "/native-login/member/password".into(),
                    cookie.clone(),
                    form(&[("current", INVITATION), ("new", OWN), ("again", OWN)]),
                )
                .await;
                assert_eq!(status, StatusCode::SEE_OTHER);
                // A link opened where nobody is signed in leads to the page everybody signs in at, and from there back.
                let link = "/native-login/site-add?request=00000000-0000-4000-8000-000000000000";
                let (_, _, page) =
                    send("GET", format!("{link}&b=1"), String::new(), String::new()).await;
                let to = format!("/native-login/member/?{}", form(&[("next", link)]));
                assert!(page.contains(&to), "{page}");
                let (_, _, page) = send("GET", to.clone(), String::new(), String::new()).await;
                assert!(
                    page.contains(r#"name="password""#)
                        && page.contains(&format!(r#"name="next" value="{link}""#)),
                    "{page}"
                );
                let (status, headers, _) = send("GET", to, cookie.clone(), String::new()).await;
                assert_eq!(status, StatusCode::SEE_OTHER);
                assert_eq!(headers["location"], link);
                for elsewhere in ["https://elsewhere.example/", "//elsewhere.example", "/mcp"] {
                    let to = format!("/native-login/member/?{}", form(&[("next", elsewhere)]));
                    let (_, _, page) = send("GET", to, String::new(), String::new()).await;
                    assert!(!page.contains(r#"name="next""#), "{page}");
                }
                let challenge = "A".repeat(43);
                let resource = format!("{ORIGIN}/mcp");
                let query = form(&[
                    ("client_id", CLIENT),
                    ("redirect_uri", CALLBACK),
                    ("response_type", "code"),
                    ("code_challenge", challenge.as_str()),
                    ("code_challenge_method", "S256"),
                    ("resource", resource.as_str()),
                    ("state", "s"),
                ]);
                let (status, _, page) =
                    send("GET", format!("/authorize?{query}"), cookie, String::new()).await;
                (
                    discovery["client_id_metadata_document_supported"] == true,
                    status,
                    page,
                )
            }
        };

        // Configured, and the document names the allowed callback: the member is shown the consent page.
        let fetch = document(CALLBACK);
        let (supported, status, page) = answers(true, fetch.clone()).await;
        assert!(
            supported,
            "the discovery announces client metadata documents"
        );
        assert_eq!(status, StatusCode::OK, "{page}");
        assert!(page.contains("name=\"request\""), "{page}");
        assert_eq!(fetch.asked.load(Ordering::SeqCst), 1);
        // Configured, but the document names a callback the Core does not allow.
        let fetch = document("https://elsewhere.example/callback");
        let (supported, status, page) = answers(true, fetch.clone()).await;
        assert!(supported);
        assert!(status.is_client_error(), "{status} {page}");
        assert_eq!(fetch.asked.load(Ordering::SeqCst), 1);
        // Not configured: the Core does not announce them, does not fetch anything and does not know the client.
        let fetch = document(CALLBACK);
        let (supported, status, page) = answers(false, fetch.clone()).await;
        assert!(!supported, "no announcement without a trusted curl");
        assert!(status.is_client_error(), "{status} {page}");
        assert_eq!(fetch.asked.load(Ordering::SeqCst), 0);
    }

    /// The whole chain of a connector: the member signs in, a client registers, the consent page puts the member's decision
    /// in front of the authorization, the Core binds the connection to that member, the token opens an MCP session and the
    /// member's tools are listed. Nothing else gets in: no token, a revoked grant or a removed member is refused.
    #[tokio::test]
    async fn a_connector_authorizes_through_the_member_and_lists_that_members_tools() {
        connector_flow(false).await;
    }
    #[tokio::test]
    async fn team_http_mcp_revocation_and_restart() {
        connector_flow(true).await
    }
    async fn connector_flow(team: bool) {
        use axum::{
            body::{to_bytes, Body},
            http::StatusCode,
        };
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        use serde_json::Value;
        use sha2::{Digest, Sha256};
        use std::{fs, os::unix::fs::PermissionsExt};
        use tower::ServiceExt;

        const ORIGIN: &str = "https://reach.example";
        const CALLBACK: &str = "https://claude.ai/api/mcp/auth_callback";
        const INVITATION: &str = "fixture-invitation-1234567890123456";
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
        let members = file(
            "members",
            if team {
                json!([
                    {"id":"admin","code_hash":member::hash_invitation(INVITATION).unwrap()},
                    {"id":"other","code_hash":member::hash_invitation(&"other".repeat(10)).unwrap()}
                ])
            } else {
                json!([{"id":"alice","code_hash":member::hash_invitation(INVITATION).unwrap()}])
            }
            .to_string()
            .as_bytes(),
        );
        let config = root.path().join("core.json");
        fs::write(&config, json!({
            "listen":"127.0.0.1:0","origin":ORIGIN,"state_dir":root.path().join("state"),
            "state_key_file":key,"members_file":members,"node":"/bin/sh","openssl":"/bin/sh",
            "worker_script":"/bin/sh",
            "rdp":{"worker":"/bin/sh","worker_sha256":"ab".repeat(32),"directory":root.path().join("rdp"),"capacity":4,"member_capacity":2},
            "owner":{"secret_file":secret,"target_origin":"https://site.example","target_pin_file":pin,"account":"owner"}
        }).to_string()).unwrap();
        let application = assemble(
            Config::load(&config).unwrap(),
            "127.0.0.1:4000".parse().unwrap(),
        )
        .unwrap();
        let application = if team {
            drop(application);
            let cfg = Config::load(&config).unwrap();
            team_command(&cfg, Some(("red", "admin", false))).unwrap();
            team_command(&cfg, Some(("blue", "other", false))).unwrap();
            assemble(cfg, "127.0.0.1:4000".parse().unwrap()).unwrap()
        } else {
            application
        };
        let app = application.router.clone();
        struct Reply {
            status: StatusCode,
            headers: axum::http::HeaderMap,
            body: Vec<u8>,
        }
        impl Reply {
            fn text(&self) -> String {
                String::from_utf8_lossy(&self.body).into_owned()
            }
            fn json(&self) -> Value {
                serde_json::from_slice(&self.body).unwrap_or(Value::Null)
            }
            fn cookie(&self, name: &str) -> String {
                self.headers
                    .get_all("set-cookie")
                    .iter()
                    .filter_map(|value| value.to_str().ok())
                    .find(|value| value.starts_with(name))
                    .unwrap_or_else(|| panic!("no {name} cookie"))
                    .split(';')
                    .next()
                    .unwrap()
                    .to_owned()
            }
        }
        let send = |method: &'static str,
                    uri: String,
                    headers: Vec<(&'static str, String)>,
                    body: String| {
            let app = app.clone();
            async move {
                let mut request = Request::builder().method(method).uri(uri);
                for (name, value) in headers {
                    request = request.header(name, value);
                }
                let reply = app
                    .oneshot(request.body(Body::from(body)).unwrap())
                    .await
                    .unwrap();
                let (parts, body) = reply.into_parts();
                Reply {
                    status: parts.status,
                    headers: parts.headers,
                    body: to_bytes(body, 1 << 20).await.unwrap().to_vec(),
                }
            }
        };
        let form = |pairs: &[(&str, &str)]| {
            url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(pairs)
                .finish()
        };
        let form_headers = |cookie: &str| {
            vec![
                ("host", "127.0.0.1:4000".to_owned()),
                ("origin", ORIGIN.to_owned()),
                ("cookie", cookie.to_owned()),
                (
                    "content-type",
                    "application/x-www-form-urlencoded".to_owned(),
                ),
            ]
        };
        let mcp = |token: Option<&str>, session: Option<&str>, body: Value| {
            let mut headers = vec![
                ("host", "127.0.0.1:4000".to_owned()),
                ("origin", ORIGIN.to_owned()),
                ("accept", "application/json, text/event-stream".to_owned()),
                ("content-type", "application/json".to_owned()),
            ];
            if let Some(token) = token {
                headers.push(("authorization", format!("Bearer {token}")));
            }
            if let Some(session) = session {
                headers.push(("mcp-session-id", session.to_owned()));
            }
            send("POST", "/mcp".into(), headers, body.to_string())
        };
        let initialize = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}});

        // Nobody without a token gets in.
        assert_eq!(
            mcp(None, None, initialize.clone()).await.status,
            StatusCode::UNAUTHORIZED
        );
        // The member signs in, chooses a password, and a client registers.
        const OWN: &str = "a-password-of-its-own";
        let login = |id: &str, given: &str| {
            let (send, form_headers, form) = (&send, &form_headers, &form);
            let (id, given) = (id.to_owned(), given.to_owned());
            async move {
                let signed = send(
                    "POST",
                    "/native-login/member/session".into(),
                    form_headers(""),
                    form(&[("member", &id), ("password", &given)]),
                )
                .await;
                assert_eq!(signed.status, StatusCode::SEE_OTHER, "{}", signed.text());
                assert_eq!(
                    signed.headers["location"],
                    "/native-login/member/portal/password"
                );
                let cookie = signed.cookie("__Host-isoc_member=");
                // Nothing else is open yet: every page leads to the one for a password.
                for page in [
                    "/native-login/member/",
                    "/native-login/member/portal/administration/groups",
                ] {
                    let shut =
                        send("GET", page.to_owned(), form_headers(&cookie), String::new()).await;
                    let to = shut.headers["location"].to_str().unwrap();
                    assert_eq!(
                        to.split('?').next().unwrap(),
                        "/native-login/member/portal/password"
                    );
                }
                let chosen = send(
                    "POST",
                    "/native-login/member/password".into(),
                    form_headers(&cookie),
                    form(&[("current", &given), ("new", OWN), ("again", OWN)]),
                )
                .await;
                assert_eq!(chosen.status, StatusCode::SEE_OTHER, "{}", chosen.text());
                cookie
            }
        };
        let api = |method: &'static str, cookie: &str, path: &str, body: Value| {
            let mut headers = form_headers(cookie);
            headers.pop();
            headers.push(("content-type", "application/json".to_owned()));
            let text = if method == "GET" {
                String::new()
            } else {
                body.to_string()
            };
            send(
                method,
                format!("/native-login/member/api/{path}"),
                headers,
                text,
            )
        };
        let account = |cookie: &str, draft: Value, password: Option<&str>| {
            let (api, cookie) = (&api, cookie.to_owned());
            let password = password.map(str::to_owned);
            async move {
                let looked = api("POST", &cookie, "users/preview", json!({"draft": draft})).await;
                if looked.status != StatusCode::OK || looked.json()["allowed"] != true {
                    return looked;
                }
                let mut body = json!({"draft": draft, "previewToken": looked.json()["token"]});
                if let Some(password) = password {
                    body["password"] = json!(password);
                }
                api("POST", &cookie, "users/apply", body).await
            }
        };
        let draft = |operation: &str, id: &str, role: &str, revision: &Value| {
            json!({"operation": operation, "accountId": if operation == "create" { Value::Null } else { json!(id) },
                "username": id, "roleRef": role, "status": "active", "expectedRevision": revision,
                "passwordChange": operation == "create", "teamRef": "red", "featureRefs": ["browser", "rdp", "api"]})
        };
        let group = |cookie: &str| api("GET", cookie, "groups?group=red", Value::Null);
        let shut_browser = |cookie: &str| {
            api(
                "POST",
                cookie,
                "groups/capability",
                json!({"group": "red", "capability": "browser", "on": false}),
            )
        };
        let mut admin = String::new();
        let code = if team {
            admin = login("admin", INVITATION).await;
            let other = login("other", &"other".repeat(10)).await;
            assert_eq!(group(&admin).await.status, StatusCode::OK);
            assert_eq!(group(&other).await.status, StatusCode::CONFLICT);
            // The address of before leads to the page that took its place.
            let before = send(
                "GET",
                "/native-login/member/portal/team?team=red".into(),
                form_headers(&admin),
                String::new(),
            )
            .await;
            assert_eq!(
                before.headers["location"].to_str().unwrap(),
                "/native-login/member/portal/administration/groups?group=red"
            );
            // The pages' models, for `npm run test:models` to hold against the schema the portal is built for.
            let kept = |name: &str, r: &Reply| {
                let text = r.text();
                let model = text
                    .split_once(r#"id="reach-model">"#)
                    .and_then(|(_, rest)| rest.split_once("</script>"))
                    .expect("a page of the portal")
                    .0;
                assert!(serde_json::from_str::<Value>(model).is_ok(), "{name}");
                if let Some(dir) = std::env::var_os("REACH_PORTAL_MODEL_DUMP") {
                    std::fs::create_dir_all(&dir).unwrap();
                    let file = std::path::Path::new(&dir).join(format!("{name}-team.json"));
                    std::fs::write(file, model).unwrap();
                }
            };
            let read = |cookie: &str| api("GET", cookie, "users", Value::Null);
            let seen = read(&admin).await.json();
            assert_eq!(seen["accounts"].as_array().unwrap().len(), 1, "{seen}");
            assert_eq!(seen["roles"].as_array().unwrap().len(), 2, "no server role");
            let revision = &seen["revision"];
            // Another team's admin cannot make somebody here, nor can anything be asked from another site.
            let there = read(&other).await.json();
            let refused = account(
                &other,
                draft("create", "alice", "member", &there["revision"]),
                Some("given-by-the-admin"),
            )
            .await;
            assert_eq!(refused.status, StatusCode::FORBIDDEN);
            for (header, value) in [
                ("origin", "https://elsewhere.example"),
                ("content-type", "text/plain"),
            ] {
                let mut headers = form_headers(&admin);
                headers.retain(|(name, _)| *name != header && *name != "content-type");
                headers.push((header, value.to_owned()));
                if header == "origin" {
                    headers.push(("content-type", "application/json".into()));
                }
                let reply = send(
                    "POST",
                    "/native-login/member/api/users/preview".into(),
                    headers,
                    json!({"draft": draft("create", "alice", "member", revision)}).to_string(),
                )
                .await;
                assert!(reply.status.is_client_error());
            }
            // What was not looked at first is not applied.
            let unseen = api(
                "POST",
                &admin,
                "users/apply",
                json!({"draft": draft("create", "alice", "member", revision), "previewToken": "99999999999999.00", "password": "given-by-the-admin"}),
            )
            .await;
            assert_eq!(unseen.status, StatusCode::CONFLICT);
            let made = account(
                &admin,
                draft("create", "alice", "member", revision),
                Some("given-by-the-admin"),
            )
            .await;
            assert_eq!(made.json()["applied"], true, "{}", made.text());
            let after = read(&admin).await.json();
            assert_eq!(after["revision"], made.json()["revision"]);
            for task in [
                "",
                "/users",
                "/groups",
                "/password",
                "/sessions",
                "/audit",
                "/timezone",
            ] {
                let page = send(
                    "GET",
                    format!("/native-login/member/portal/administration{task}"),
                    form_headers(&admin),
                    String::new(),
                )
                .await;
                assert_eq!(page.status, StatusCode::OK, "{task}");
                kept(&format!("admin{}", task.replace('/', "-")), &page);
            }
            for task in ["https", "network", "backup", "retention", "health"] {
                let page = send(
                    "GET",
                    format!("/native-login/member/portal/administration/{task}"),
                    form_headers(&admin),
                    String::new(),
                )
                .await;
                assert_eq!(page.status, StatusCode::FORBIDDEN, "{task}");
                assert_eq!(
                    api("GET", &admin, task, Value::Null).await.status,
                    StatusCode::FORBIDDEN
                );
            }
            let audit = api("GET", &admin, "audit?limit=50&offset=0", Value::Null).await;
            let audit = audit.text();
            assert!(audit.contains("account_created") && !audit.contains("given-by-the-admin"));
            let there = api("GET", &other, "audit?limit=50&offset=0", Value::Null).await;
            assert!(!there.text().contains("alice"), "{}", there.text());
            "given-by-the-admin".to_owned()
        } else {
            INVITATION.to_owned()
        };
        let alice = login("alice", &code).await;
        let scoped_alice = application
            .auth
            .identify(&{
                let mut h = HeaderMap::new();
                h.insert(axum::http::header::COOKIE, alice.parse().unwrap());
                h
            })
            .unwrap();
        if team {
            assert_eq!(group(&alice).await.status, StatusCode::FORBIDDEN);
            assert_eq!(shut_browser(&alice).await.status, StatusCode::FORBIDDEN);
            for path in [
                "users",
                "groups",
                "audit",
                "network",
                "sessions?subject=admin",
            ] {
                assert_eq!(
                    api("GET", &alice, path, Value::Null).await.status,
                    StatusCode::FORBIDDEN,
                    "{path}"
                );
            }
            let own = api("GET", &alice, "sessions", Value::Null).await.json();
            assert_eq!(own["sessions"].as_array().unwrap().len(), 1);
            for (cookie, visible) in [(&admin, true), (&alice, false)] {
                let menu = send(
                    "GET",
                    "/native-login/member/portal/overview".into(),
                    form_headers(cookie),
                    String::new(),
                )
                .await;
                assert_eq!(menu.status, StatusCode::OK);
                assert_eq!(menu.text().contains(">Groups</a>"), visible);
                assert!(menu.text().contains("Administration"));
            }
            for (role, status) in [
                ("team_admin", StatusCode::OK),
                ("member", StatusCode::FORBIDDEN),
            ] {
                let revision =
                    api("GET", &admin, "users", Value::Null).await.json()["revision"].clone();
                let done = account(&admin, draft("update", "alice", role, &revision), None).await;
                assert_eq!(done.json()["applied"], true, "{}", done.text());
                assert_eq!(group(&alice).await.status, status);
            }
        }
        let registered = send(
            "POST",
            "/register".into(),
            vec![
                ("host", "127.0.0.1:4000".to_owned()),
                ("content-type", "application/json".to_owned()),
            ],
            json!({"redirect_uris":[CALLBACK],"token_endpoint_auth_method":"none"}).to_string(),
        )
        .await;
        assert_eq!(registered.status, StatusCode::CREATED);
        let client = registered.json()["client_id"].as_str().unwrap().to_owned();
        let resource = format!("{ORIGIN}/mcp");
        let verifier = "v".repeat(64);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let query = form(&[
            ("client_id", client.as_str()),
            ("redirect_uri", CALLBACK),
            ("response_type", "code"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("resource", resource.as_str()),
            ("state", "s"),
        ]);
        // Without the member's cookie the authorization asks for the member first.
        let anonymous = send(
            "GET",
            format!("/authorize?{query}"),
            form_headers(""),
            String::new(),
        )
        .await;
        assert_ne!(anonymous.status, StatusCode::FOUND, "{}", anonymous.text());
        assert!(!anonymous.headers.contains_key("location") || !anonymous.text().contains("code="));
        // With it, the consent page shows the member the connection and waits for the decision.
        let page = send(
            "GET",
            format!("/authorize?{query}"),
            form_headers(&alice),
            String::new(),
        )
        .await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text());
        let text = page.text();
        let token = text
            .split_once("name=\"request\" value=\"")
            .expect("a consent form")
            .1[..43]
            .to_owned();
        let approved = send(
            "POST",
            "/authorize".into(),
            form_headers(&alice),
            form(&[("request", token.as_str()), ("decision", "approve")]),
        )
        .await;
        let flight = approved.cookie("__Host-isoc_oauth_return=");
        // The Core binds the connection to the member and the flight returns to the client with a code.
        let both = format!("{alice}; {flight}");
        let mut location = None;
        for _ in 0..100 {
            let next = send(
                "GET",
                "/authorize?continue=1".into(),
                form_headers(&both),
                String::new(),
            )
            .await;
            if next.status == StatusCode::FOUND {
                location = next
                    .headers
                    .get("location")
                    .map(|value| value.to_str().unwrap().to_owned());
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let location = url::Url::parse(&location.expect("the flight ends in a redirect")).unwrap();
        assert!(location.as_str().starts_with(CALLBACK));
        let code = location
            .query_pairs()
            .find(|(name, _)| name == "code")
            .expect("an authorization code")
            .1
            .into_owned();
        let tokens = send(
            "POST",
            "/token".into(),
            vec![
                ("host", "127.0.0.1:4000".to_owned()),
                (
                    "content-type",
                    "application/x-www-form-urlencoded".to_owned(),
                ),
            ],
            form(&[
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("code_verifier", verifier.as_str()),
                ("client_id", client.as_str()),
                ("redirect_uri", CALLBACK),
                ("resource", resource.as_str()),
            ]),
        )
        .await;
        assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.text());
        let access = tokens.json()["access_token"].as_str().unwrap().to_owned();
        // The token opens a session for the member, and that member's tools are listed.
        let opened = mcp(Some(&access), None, initialize.clone()).await;
        assert_eq!(opened.status, StatusCode::OK, "{}", opened.text());
        let session = opened.headers["mcp-session-id"]
            .to_str()
            .unwrap()
            .to_owned();
        let listed = mcp(
            Some(&access),
            Some(&session),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        )
        .await;
        assert_eq!(listed.status, StatusCode::OK, "{}", listed.text());
        let tools = listed.json();
        let names: Vec<&str> = tools["result"]["tools"]
            .as_array()
            .expect("a tool list")
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect();
        assert!(
            names.contains(&"site_list") && names.contains(&"browser_navigate"),
            "{names:?}"
        );
        // The member's own site tools are served by the Core; a member with no sites sees none.
        let mut call_id = 10;
        let mut bare = |name: &'static str, arguments: Value| {
            call_id += 1;
            let body = json!({"jsonrpc":"2.0","id":call_id,"method":"tools/call","params":{"name":name,"arguments":arguments}});
            (mcp(Some(&access), Some(&session), body), name)
        };
        let told = |reply: &Reply| -> Value {
            serde_json::from_str(
                reply.json()["result"]["content"][0]["text"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap()
        };
        // This deployment says nothing about work sessions, so a call that names none is refused before anything is
        // touched, and no shared work session is opened for it on the way.
        let refused = bare("site_list", json!({})).0.await;
        let refused = told(&refused);
        assert_eq!(refused["status"], "INVALID_INPUT", "{refused}");
        assert_eq!(
            refused["data"]["reason"], "work_session_required",
            "{refused}"
        );
        assert_eq!(refused["data"]["effect"], "none", "{refused}");
        let listed = told(&bare("work_list", json!({})).0.await);
        assert_eq!(listed["data"]["work_sessions"], json!([]), "{listed}");
        // The job opens its own work session and names it on every call that belongs to it.
        let opened = told(&bare("work_open", json!({"label":"connector"})).0.await);
        let job = opened["data"]["work_session"].as_str().unwrap().to_owned();
        let mut tool = |name: &'static str, mut arguments: Value| {
            if reach_gateway::catalog::work_scoped(name) {
                arguments["work_session"] = json!(job);
            }
            bare(name, arguments)
        };
        if !team {
            let actor = reach_gateway::member::console::api::Asker {
                id: "admin".into(),
                edge: None,
            };
            for enabled in [false, true] {
                let mut policy = operating::read(&application.platform)["policy"].clone();
                policy["desktop"]["enabled"] = json!(enabled);
                operating::change(
                    &application.platform,
                    &actor,
                    "save",
                    json!({"expected":policy["generation"],"policy":policy}),
                )
                .await
                .unwrap();
                assert_eq!(
                    application.desktop_manager.as_ref().unwrap().enabled(),
                    enabled
                );
                assert_eq!(told(&tool("site_list", json!({})).0.await)["status"], "OK");
            }
        }
        // What one ordinary tool call takes of the state directory's lock (read with `--nocapture`, alone).
        let lock_before = reach_state::lock_stats::snapshot();
        let (reply, _) = tool("site_list", json!({}));
        let reply = reply.await;
        let lock_after = reach_state::lock_stats::snapshot();
        eprintln!(
            "STATE_LOCK one site_list call: exclusive={} shared={} hold_us={} wait_us={}",
            lock_after.exclusive - lock_before.exclusive,
            lock_after.shared - lock_before.shared,
            lock_after.hold_us - lock_before.hold_us,
            lock_after.wait_us - lock_before.wait_us
        );
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
        let result = &reply.json()["result"];
        assert_eq!(result["isError"], false, "{result}");
        let payload: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(payload["status"], "OK");
        assert_eq!(payload["sites"], json!([]));
        for (name, arguments, expected) in [
            ("site_update", json!({"alias": "x"}), "INVALID_INPUT"),
            ("logout", json!({}), "SITE_REQUIRED"),
            (
                "site_request_control",
                json!({"site_id": "nowhere"}),
                "SITE_UNAVAILABLE",
            ),
            (
                "auth_status",
                json!({"site_id": "nowhere"}),
                "SITE_UNAVAILABLE",
            ),
            // An address that is not a public web address is refused before any browser is involved.
            (
                "browser_navigate",
                json!({"url": "ftp://example.org"}),
                "INVALID_INPUT",
            ),
            (
                "browser_observe",
                json!({"page_id": "p1"}),
                "ROUTE_UNAVAILABLE",
            ),
            ("file_put", json!({}), "SITE_REQUIRED"),
            (
                "artifact_fetch",
                json!({"id": "dddddddd-2222-4222-8222-000000000001"}),
                "ARTIFACT_UNAVAILABLE",
            ),
        ] {
            let reply = tool(name, arguments).0.await;
            assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
            let result = &reply.json()["result"];
            let payload: Value =
                serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
            assert_eq!(payload["status"], expected, "{name}: {payload}");
            assert_eq!(result["isError"], true, "{name}");
        }
        // A token that is not the one issued is refused.
        assert_eq!(
            mcp(Some(&"x".repeat(43)), None, initialize.clone())
                .await
                .status,
            StatusCode::UNAUTHORIZED
        );

        // The Core restarts on the same state: the client's refresh token still works and nobody is asked again.
        let refresh = tokens.json()["refresh_token"].as_str().unwrap().to_owned();
        if team {
            // A team role grants no administrative MCP authority. Exercise
            // both the member and promoted administrator on this live grant.
            for role in ["team_admin", "member"] {
                let revision =
                    api("GET", &admin, "users", Value::Null).await.json()["revision"].clone();
                let done = account(&admin, draft("update", "alice", role, &revision), None).await;
                assert_eq!(done.json()["applied"], true, "{}", done.text());
                for target in ["red", "blue"] {
                    let denied = tool("team_remove", json!({"team":target,"member":"other"}))
                        .0
                        .await;
                    assert_eq!(denied.json()["error"]["code"], -32602);
                }
            }
            let opened = tool("work_open", json!({"label":"session"})).0.await;
            assert_eq!(opened.json()["result"]["isError"], false);
            let shown = group(&admin).await.json();
            let person = shown["people"]
                .as_array()
                .unwrap()
                .iter()
                .find(|person| person["id"] == "alice")
                .expect("alice is of the group");
            let works = person["works"].as_array().unwrap();
            assert!(works.iter().any(|w| w["label"] == "session"), "{shown}");
            assert!(!person["clients"].as_array().unwrap().is_empty());
            assert!(!application
                .workers
                .settings
                .works
                .open_of(&scoped_alice)
                .unwrap()
                .is_empty());
            assert_eq!(shut_browser(&admin).await.status, StatusCode::OK);
            let shown = group(&admin).await.json();
            assert!(shown["people"].as_array().unwrap().iter().all(|person| {
                person["capabilities"].as_array().unwrap().iter().any(|c| {
                    c["ref"] == "browser"
                        && c["allowed"] == false
                        && c["why"] == "Off for the group"
                })
            }));
            let restricted = mcp(
                Some(&access),
                Some(&session),
                json!({"jsonrpc":"2.0","id":90,"method":"tools/list","params":{}}),
            )
            .await;
            assert!(restricted.json()["result"]["tools"]
                .as_array()
                .unwrap()
                .iter()
                .all(|v| v["name"] != "browser_navigate"));
            assert_eq!(
                tool("browser_navigate", json!({})).0.await.json()["error"]["code"],
                -32602
            );
            let revision =
                api("GET", &admin, "users", Value::Null).await.json()["revision"].clone();
            let done = account(&admin, draft("delete", "alice", "member", &revision), None).await;
            assert_eq!(done.json()["applied"], true, "{}", done.text());
            assert!(application
                .workers
                .settings
                .works
                .open_of(&scoped_alice)
                .unwrap()
                .is_empty());
            assert_eq!(group(&alice).await.status, StatusCode::UNAUTHORIZED);
            assert_eq!(
                mcp(Some(&access), None, initialize.clone()).await.status,
                StatusCode::UNAUTHORIZED
            );
        }
        drop(application);
        // A retained router can still serve the old runtime. It must keep
        // admission fenced even after the top-level Application is dropped.
        assert!(assemble(
            Config::load(&config).unwrap(),
            "127.0.0.1:4000".parse().unwrap()
        )
        .is_err());
        drop(app);
        let restarted = assemble(
            Config::load(&config).unwrap(),
            "127.0.0.1:4000".parse().unwrap(),
        )
        .unwrap();
        let again = |method: &'static str,
                     uri: &'static str,
                     headers: Vec<(&'static str, String)>,
                     body: String| {
            let app = restarted.router.clone();
            async move {
                let mut request = Request::builder().method(method).uri(uri);
                for (name, value) in headers {
                    request = request.header(name, value);
                }
                let reply = app
                    .oneshot(request.body(Body::from(body)).unwrap())
                    .await
                    .unwrap();
                let status = reply.status();
                let bytes = to_bytes(reply.into_body(), 1 << 20).await.unwrap();
                (status, String::from_utf8_lossy(&bytes).into_owned())
            }
        };
        let refreshed = again(
            "POST",
            "/token",
            vec![
                ("host", "127.0.0.1:4000".to_owned()),
                (
                    "content-type",
                    "application/x-www-form-urlencoded".to_owned(),
                ),
            ],
            form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh.as_str()),
                ("client_id", client.as_str()),
                ("resource", resource.as_str()),
            ]),
        )
        .await;
        if team {
            assert_eq!(refreshed.0, StatusCode::BAD_REQUEST);
            assert!(restarted.auth.scope_access(&scoped_alice).is_none());
            assert!(restarted
                .workers
                .settings
                .works
                .open_of(&scoped_alice)
                .unwrap()
                .is_empty());
            assert_eq!(
                again(
                    "POST",
                    "/mcp",
                    vec![
                        ("host", "127.0.0.1:4000".into()),
                        ("origin", ORIGIN.into()),
                        ("accept", "application/json, text/event-stream".into()),
                        ("content-type", "application/json".into()),
                        ("authorization", format!("Bearer {access}"))
                    ],
                    initialize.to_string()
                )
                .await
                .0,
                StatusCode::UNAUTHORIZED
            );
            return;
        }
        assert_eq!(refreshed.0, StatusCode::OK, "{}", refreshed.1);
        let renewed: Value = serde_json::from_str(&refreshed.1).unwrap();
        let access = renewed["access_token"].as_str().unwrap().to_owned();
        let reopened = again(
            "POST",
            "/mcp",
            vec![
                ("host", "127.0.0.1:4000".to_owned()),
                ("origin", ORIGIN.to_owned()),
                ("accept", "application/json, text/event-stream".to_owned()),
                ("content-type", "application/json".to_owned()),
                ("authorization", format!("Bearer {access}")),
            ],
            initialize.to_string(),
        )
        .await;
        assert_eq!(reopened.0, StatusCode::OK, "{}", reopened.1);
        // The sealed file and its key are where the Node gateway keeps them.
        assert!(fs::read(root.path().join("state/metadata/oauth/oauth-grants.enc")).is_ok());
        assert_eq!(
            fs::read(root.path().join("state/metadata/oauth/oauth-grants.key"))
                .unwrap()
                .len(),
            32
        );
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

    pub(crate) mod central {
        use super::*;
        use std::{fs, os::unix::fs::PermissionsExt, path::PathBuf};

        const PIN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

        fn hash(label: &str) -> String {
            member::hash_invitation(&format!("fixture-invitation-{label}-1234567890123456"))
                .unwrap()
        }

        fn private(path: &std::path::Path, bytes: &[u8]) -> PathBuf {
            fs::write(path, bytes).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
            path.to_owned()
        }

        fn desktop_block() -> serde_json::Value {
            json!({"allowCidrs": ["10.0.0.0/8"],
                   "targets": [{"alias": "Jump", "host": "10.0.0.5", "port": 3389,
                                "certificateSha256": PIN, "members": ["rick"]}]})
        }

        pub(crate) fn roster(
            members: &[(&str, &str)],
            desktop: Option<serde_json::Value>,
        ) -> serde_json::Value {
            let mut value = json!({
                "version": 1,
                "members": members.iter().map(|(id, label)| json!({"id": id, "codeHash": hash(label)})).collect::<Vec<_>>(),
                "dp": {"allowCidrs": [], "approvedPins": {}},
                "captureSurfaces": []
            });
            if let Some(desktop) = desktop {
                value["rdp"] = desktop;
            }
            value
        }

        /// A central deployment: no owner, the roster carries the policy, and the worker runtime is optional.
        pub(crate) fn config(
            root: &std::path::Path,
            roster: &serde_json::Value,
            runtime: bool,
        ) -> Config {
            let members = private(&root.join("members.json"), roster.to_string().as_bytes());
            let key = private(&root.join("key"), &[0; 32]);
            let mut value = json!({
                "listen":"127.0.0.1:0","origin":"https://reach.example","state_dir":root.join("state"),
                "state_key_file":key,"members_file":members,"node":"/bin/sh","openssl":"/bin/sh",
                "worker_script":"/bin/sh"
            });
            if runtime {
                value["rdp"] = json!({"worker":"/bin/sh","worker_sha256":PIN,
                                      "directory":root.join("rdp"),"capacity":4,"member_capacity":2});
            }
            let file = private(&root.join("core.json"), value.to_string().as_bytes());
            Config::load(&file).unwrap()
        }

        pub(crate) fn portal_fixture(root: &std::path::Path) -> Application {
            let mut desktop = desktop_block();
            desktop["targets"][0]["members"] = json!(["alice"]);
            build(config(
                root,
                &roster(&[("alice", "a"), ("bob", "b")], Some(desktop)),
                true,
            ))
            .unwrap()
        }
        pub(crate) use build as assembled;
        pub(crate) fn build(config: Config) -> io::Result<Application> {
            assemble(config, "127.0.0.1:4000".parse().unwrap())
        }

        #[tokio::test]
        async fn a_central_deployment_assembles_with_desktops_and_without_an_owner() {
            use axum::{body::Body, http::StatusCode};
            use tower::ServiceExt;
            let root = tempfile::tempdir().unwrap();
            let with = build(config(
                root.path(),
                &roster(&[("rick", "a")], Some(desktop_block())),
                true,
            ))
            .unwrap();
            assert!(with.owner.is_none());
            assert!(with.desktop_service.is_some() && with.desktop_manager.is_some());
            let request = Request::builder()
                .uri("/health")
                .header("host", "127.0.0.1:4000")
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                with.router.clone().oneshot(request).await.unwrap().status(),
                StatusCode::OK
            );
            // No owner channel means no owner endpoints.
            let request = Request::builder()
                .method("POST")
                .uri("/native-login/owner/session")
                .header("host", "127.0.0.1:4000")
                .header("origin", "https://reach.example")
                .body(Body::empty())
                .unwrap();
            assert_ne!(
                with.router.clone().oneshot(request).await.unwrap().status(),
                StatusCode::OK
            );
            drop(with);
            let other = tempfile::tempdir().unwrap();
            let without =
                build(config(other.path(), &roster(&[("rick", "a")], None), false)).unwrap();
            assert!(without.desktop_service.is_none() && without.desktop_manager.is_none());
        }

        /// UAT 2026-12-29: a desktop could only be written into a file on the server. An administrator registers one in the
        /// portal now; everybody else chooses among those they were given and can neither add nor see an address.
        #[tokio::test]
        async fn an_administrator_registers_a_desktop_and_others_only_choose_what_they_were_given()
        {
            use axum::{
                body::{to_bytes, Body},
                http::StatusCode,
            };
            use reach_gateway::member::accounts::{Change, Draft, Grade};
            use sha2::{Digest, Sha256};
            use std::{fs, os::unix::fs::PermissionsExt};
            use tower::ServiceExt;
            const PREFIX: &str = "/native-login/member";
            let root = tempfile::tempdir().unwrap();
            // Stands in for the worker, which reads the certificate of the address it is given.
            let shown = "cd".repeat(32);
            let worker = root.path().join("worker");
            let script = format!("#!/bin/sh\n[ \"$1 $2 $3\" = \"--certificate 10.9.9.9 3390\" ] && echo '{{\"status\":\"OK\",\"sha256\":\"{shown}\",\"subject\":\"CN=desk\",\"not_after_ms\":1800000000000}}' || echo '{{\"status\":\"CONNECT_FAILED\"}}'\n");
            fs::write(&worker, &script).unwrap();
            fs::set_permissions(&worker, fs::Permissions::from_mode(0o700)).unwrap();
            config(
                root.path(),
                &roster(&[("rick", "a")], Some(desktop_block())),
                true,
            );
            let file = root.path().join("core.json");
            let mut value: serde_json::Value =
                serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
            value["rdp"]["worker"] = json!(worker);
            value["rdp"]["worker_sha256"] = json!(format!("{:x}", Sha256::digest(&script)));
            fs::write(&file, value.to_string()).unwrap();
            let start = || build(Config::load(&file).unwrap()).unwrap();
            // Everything of the first server is let go of before the second one opens its state.
            let (cookies, id) = async {
            let application = start();
            let auth = application.auth.clone();
            auth.operate_account(&Change::CreateTeam("lab".into()), None)
                .unwrap();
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
            }
            let app = application.router.clone();
            let send = |method: &'static str, path: String, cookie: String, body: String| {
                let app = app.clone();
                async move {
                    let kind = if body.starts_with('{') {
                        "application/json"
                    } else {
                        "application/x-www-form-urlencoded"
                    };
                    let request = Request::builder()
                        .method(method)
                        .uri(format!("{PREFIX}{path}"))
                        .header("host", "127.0.0.1:4000")
                        .header("origin", "https://reach.example")
                        .header("content-type", kind)
                        .header("cookie", cookie)
                        .body(Body::from(body))
                        .unwrap();
                    let reply = app.oneshot(request).await.unwrap();
                    let (parts, body) = reply.into_parts();
                    let text = to_bytes(body, 1 << 20).await.unwrap();
                    (parts, String::from_utf8(text.to_vec()).unwrap())
                }
            };
            let mut cookies = std::collections::HashMap::new();
            for id in ["boss", "lead", "uma"] {
                let given = format!("member={id}&password=given-by-somebody");
                let (parts, _) = send("POST", "/session".into(), String::new(), given).await;
                let cookie = parts.headers["set-cookie"].to_str().unwrap();
                let cookie = cookie.split(';').next().unwrap().to_owned();
                let own = "current=given-by-somebody&new=only-they-know-it&again=only-they-know-it";
                let (parts, text) =
                    send("POST", "/password".into(), cookie.clone(), own.into()).await;
                assert_eq!(parts.status, StatusCode::SEE_OTHER, "{text}");
                cookies.insert(id, cookie);
            }
            let api = |method: &'static str, who: &str, path: &str, body: serde_json::Value| {
                let text = if method == "GET" {
                    String::new()
                } else {
                    body.to_string()
                };
                let call = send(method, format!("/api/{path}"), cookies[who].clone(), text);
                async move {
                    let (parts, text) = call.await;
                    let value: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
                    (parts.status, value)
                }
            };
            let desktops = |who: &'static str| {
                let call = api("GET", who, "desktops", json!(null));
                async move { call.await.1 }
            };
            let desk =
                json!({"name": "Lab desk", "host": "10.9.9.9", "port": 3390, "certificate": shown});

            // Nobody but a Platform Administrator may look at an address or register one, whatever the page showed.
            for who in ["lead", "uma"] {
                let seen = desktops(who).await;
                assert_eq!(
                    seen,
                    json!({"offered": true, "allowed": true, "mine": [], "mayRegister": false})
                );
                for (action, body) in [
                    ("check", json!({"host": "10.9.9.9", "port": 3390})),
                    ("add", desk.clone()),
                    ("delete", json!({"id": "x"})),
                ] {
                    let (status, said) =
                        api("POST", who, &format!("desktops/{action}"), body).await;
                    assert_eq!(status, StatusCode::FORBIDDEN, "{who} {action} {said}");
                }
            }
            let (status, said) = api(
                "POST",
                "boss",
                "desktops/check",
                json!({"host": "192.0.2.1", "port": 3389}),
            )
            .await;
            assert_eq!(status, StatusCode::CONFLICT);
            assert_eq!(
                (said["error"].as_str(), said["hint"].as_str()),
                (Some("OUTSIDE"), Some("192.0.2.1")),
                "{said}"
            );
            let (_, never) = api(
                "POST",
                "boss",
                "desktops/check",
                json!({"host": "127.0.0.1", "port": 3389}),
            )
            .await;
            assert_eq!((never["error"].as_str(), never.get("hint")), (Some("REFUSED"), None));

            // The networks are the Platform Administrator's, whoever asks and however.
            let one = |network: &str| json!({"network": network});
            for who in ["lead", "uma"] {
                assert_eq!(
                    api("GET", who, "desktop-networks", json!(null)).await.0,
                    StatusCode::FORBIDDEN
                );
                for action in ["add", "remove", "preview-remove"] {
                    let path = format!("desktop-networks/{action}");
                    let (status, _) = api("POST", who, &path, one("10.0.0.0/8")).await;
                    assert_eq!(status, StatusCode::FORBIDDEN, "{who} {action}");
                }
            }
            let networks = || async {
                let (_, seen) = api("GET", "boss", "desktop-networks", json!(null)).await;
                assert_eq!(seen["readable"], true);
                json!({"networks": seen["networks"], "outside": seen["outside"]})
            };
            let before = json!({"networks": [{"network": "10.0.0.0/8", "desktops": ["Jump"]}], "outside": []});
            assert_eq!(networks().await, before);
            for (network, code) in [
                ("desk.lab", "INVALID"),
                ("192.0.2.1/24", "INVALID"),
                ("0.0.0.0/0", "INVALID"),
                ("127.0.0.1", "INVALID"),
                ("10.0.0.0/8", "REFUSED"),
            ] {
                let (_, said) = api("POST", "boss", "desktop-networks/add", one(network)).await;
                assert_eq!(said["error"], code, "{network} {said}");
            }
            assert_eq!(networks().await, before);
            // Allowed, the same address is looked at: nothing answers there.
            let (status, said) =
                api("POST", "boss", "desktop-networks/add", one("192.0.2.1")).await;
            assert_eq!(status, StatusCode::OK, "{said}");
            assert_eq!(said["network"], "192.0.2.1/32");
            let (_, said) = api(
                "POST",
                "boss",
                "desktops/check",
                json!({"host": "192.0.2.1", "port": 3389}),
            )
            .await;
            assert!(said["message"].as_str().unwrap().contains("does not answer"), "{said}");
            // Taking away the one of the file says what goes with it, and is done only when it is asked for.
            let wide = one("10.0.0.0/8");
            let (_, impact) =
                api("POST", "boss", "desktop-networks/preview-remove", wide.clone()).await;
            assert_eq!((&impact["desktops"], &impact["sessions"]), (&json!(["Jump"]), &json!(0)));
            assert_eq!(networks().await["networks"].as_array().unwrap().len(), 2);
            // Without having seen what it takes away, or with something else than that, it is not done.
            let agreed = |review: serde_json::Value| json!({"network": "10.0.0.0/8", "review": review});
            for asked in [wide.clone(), agreed(json!("0"))] {
                let (_, said) = api("POST", "boss", "desktop-networks/remove", asked).await;
                assert_eq!(said["error"], "STALE", "{said}");
            }
            let asked = agreed(impact["review"].clone());
            let (status, _) = api("POST", "boss", "desktop-networks/remove", asked).await;
            assert_eq!(status, StatusCode::OK);
            let seen = networks().await;
            assert_eq!(seen["outside"], json!(["Jump"]), "{seen}");
            assert_eq!(desktops("boss").await["registered"][0]["outside"], true);
            let (status, _) = api("POST", "boss", "desktop-networks/remove", wide.clone()).await;
            assert_eq!(status, StatusCode::CONFLICT);
            let (status, _) = api("POST", "boss", "desktop-networks/add", wide).await;
            assert_eq!(status, StatusCode::OK);
            let (_, book) = api("GET", "boss", "audit", json!(null)).await;
            let book = book.to_string();
            for told in ["desktop_network_added", "desktop_network_removed", "out of reach now: Jump"] {
                assert!(book.contains(told), "{told} {book}");
            }
            let (_, found) = api(
                "POST",
                "boss",
                "desktops/check",
                json!({"host": "10.9.9.9", "port": 3390}),
            )
            .await;
            assert_eq!(
                (found["certificate"].as_str(), found["subject"].as_str()),
                (Some(shown.as_str()), Some("CN=desk"))
            );
            assert_eq!(
                desktops("boss").await["registered"]
                    .as_array()
                    .unwrap()
                    .len(),
                1
            );

            // Registered, it is the administrator's own at once and nobody else's.
            let (status, made) = api("POST", "boss", "desktops/add", desk.clone()).await;
            assert_eq!(status, StatusCode::OK, "{made}");
            assert!(made.get("warning").is_none(), "{made}");
            let id = made["id"].as_str().unwrap().to_owned();
            let mine = json!([{"id": id, "name": "Lab desk"}]);
            assert_eq!(desktops("boss").await["mine"], mine);
            assert_eq!(desktops("uma").await["mine"], json!([]));
            assert_eq!(
                api("POST", "boss", "desktops/add", desk).await.0,
                StatusCode::CONFLICT
            );
            let test = json!({"id": id});
            assert_eq!(
                api("POST", "uma", "desktops/test", test.clone()).await.0,
                StatusCode::CONFLICT
            );

            // It is given to somebody where every permission is given.
            let give = |features: serde_json::Value| {
                let (looked, api) = (api("GET", "boss", "users", json!(null)), &api);
                async move {
                    let (_, seen) = looked.await;
                    let draft = json!({"operation": "update", "accountId": "uma", "username": "uma", "roleRef": "member",
                        "status": "active", "expectedRevision": seen["revision"], "passwordChange": false, "teamRef": "lab",
                        "featureRefs": features});
                    let (_, looked) =
                        api("POST", "boss", "users/preview", json!({"draft": draft})).await;
                    assert_eq!(looked["allowed"], true, "{looked}");
                    let body = json!({"draft": draft, "previewToken": looked["token"]});
                    let (status, done) = api("POST", "boss", "users/apply", body).await;
                    assert_eq!(status, StatusCode::OK, "{done}");
                }
            };
            give(json!(["browser", "rdp", "api", format!("desktop:{id}")])).await;
            assert_eq!(desktops("uma").await["mine"], mine);
            let (status, said) = api("POST", "uma", "desktops/test", test.clone()).await;
            assert_eq!(status, StatusCode::OK, "{said}");
            assert!(said["message"]
                .as_str()
                .unwrap()
                .starts_with("Lab desk answers"));
            let page = |who: &str| send("GET", "/".into(), cookies[who].clone(), String::new());
            let (_, listed) = page("uma").await;
            assert!(listed.contains(&format!("desktop-{id}")) && listed.contains("Remote Desktop"));
            assert!(!listed.contains("10.9.9.9") && !said.to_string().contains("10.9.9.9"));
            assert!(!page("lead").await.1.contains(&id));

            (cookies.clone(), id)
            }
            .await;

            // A restart keeps the desktop and who has it. The one of the file is still changed in the file alone.
            let (mine, test) = (json!([{"id": id, "name": "Lab desk"}]), json!({"id": id}));
            let again = start();
            let ask = |method: &'static str, path: &str, body: serde_json::Value, who: &str| {
                let request = Request::builder()
                    .method(method)
                    .uri(format!("{PREFIX}/api/{path}"))
                    .header("host", "127.0.0.1:4000")
                    .header("origin", "https://reach.example")
                    .header("content-type", "application/json")
                    .header("cookie", cookies[who].clone())
                    .body(Body::from(body.to_string()))
                    .unwrap();
                let call = again.router.clone().oneshot(request);
                async move {
                    let (parts, body) = call.await.unwrap().into_parts();
                    let text = to_bytes(body, 1 << 20).await.unwrap();
                    let value: serde_json::Value = serde_json::from_slice(&text).unwrap();
                    (parts.status, value)
                }
            };
            let (_, seen) = ask("GET", "desktops", json!(null), "boss").await;
            let all = seen["registered"].as_array().unwrap();
            let shown = |d: &serde_json::Value| (d["name"].clone(), d["managed"].clone());
            assert_eq!(
                all.iter().map(shown).collect::<Vec<_>>(),
                [
                    (json!("Jump"), json!(false)),
                    (json!("Lab desk"), json!(true))
                ]
            );
            let of_file = json!({"id": all[0]["id"]});
            assert_eq!(seen["networks"], json!(["192.0.2.1/32", "10.0.0.0/8"]));
            let (_, seen) = ask("GET", "desktops", json!(null), "uma").await;
            assert_eq!(seen["mine"], mine);
            let (status, said) = ask("POST", "desktops/delete", of_file, "boss").await;
            assert_eq!(status, StatusCode::CONFLICT, "{said}");
            // Deleted, it is gone for everybody, and whoever had it can still be changed.
            let (status, said) = ask("POST", "desktops/delete", test.clone(), "boss").await;
            assert_eq!(status, StatusCode::OK, "{said}");
            let (status, _) = ask("POST", "desktops/test", test, "uma").await;
            assert_eq!(status, StatusCode::CONFLICT);
            let (_, seen) = ask("GET", "desktops", json!(null), "uma").await;
            assert_eq!(seen["mine"], json!([]));
            let (_, seen) = ask("GET", "users", json!(null), "boss").await;
            let uma = seen["accounts"].as_array().unwrap().iter();
            let uma = uma.into_iter().find(|a| a["id"] == "uma").unwrap();
            assert_eq!(uma["featureRefs"], json!(["browser", "rdp", "api"]));
        }

        #[test]
        fn targets_require_a_runtime_and_a_runtime_can_start_without_targets() {
            let root = tempfile::tempdir().unwrap();
            let targets_only = config(
                root.path(),
                &roster(&[("rick", "a")], Some(desktop_block())),
                false,
            );
            assert!(build(targets_only).is_err());
            let other = tempfile::tempdir().unwrap();
            let runtime_only = config(other.path(), &roster(&[("rick", "a")], None), true);
            let app = build(runtime_only).unwrap();
            assert!(app.desktop_service.unwrap().targets.all().is_empty());
        }

        #[test]
        fn a_desktop_that_names_an_unknown_member_stops_the_start() {
            let root = tempfile::tempdir().unwrap();
            let mut block = desktop_block();
            block["targets"][0]["members"] = json!(["ghost"]);
            assert!(build(config(
                root.path(),
                &roster(&[("rick", "a")], Some(block)),
                true
            ))
            .is_err());
        }

        fn auth_for(path: &std::path::Path) -> MemberAuth {
            let roster = Config::read_roster(path).unwrap();
            MemberAuth::new(
                member::Config::new("https://reach.example".to_owned()),
                &roster.members,
            )
            .unwrap()
        }

        #[test]
        fn a_reload_reports_added_removed_and_rekeyed_members() {
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("members.json");
            private(
                &path,
                roster(&[("rick", "a"), ("lee", "b")], None)
                    .to_string()
                    .as_bytes(),
            );
            let auth = auth_for(&path);
            let file = Config::read_roster(&path).unwrap().policy.unwrap();
            let access = access::Access::of_test(root.path(), file);
            // Unchanged.
            let same = reload_roster(&path, &auth, None, &access).unwrap();
            assert_eq!(
                same,
                Reloaded {
                    members: 2,
                    added: 0,
                    removed: 0,
                    rotated: 0,
                    desktops: vec![],
                    ended: vec![]
                }
            );
            // lee removed, rick re-keyed, kim added.
            private(
                &path,
                roster(&[("rick", "a2"), ("kim", "c")], None)
                    .to_string()
                    .as_bytes(),
            );
            let mut changed = reload_roster(&path, &auth, None, &access).unwrap();
            changed.ended.sort();
            assert_eq!(
                changed,
                Reloaded {
                    members: 2,
                    added: 1,
                    removed: 1,
                    rotated: 1,
                    desktops: vec![],
                    ended: vec!["lee".to_owned(), "rick".to_owned()]
                }
            );
        }

        #[tokio::test]
        async fn a_reload_takes_other_desktops_and_networks_and_a_bad_file_changes_nothing() {
            let root = tempfile::tempdir().unwrap();
            let first = roster(&[("rick", "a")], Some(desktop_block()));
            let application = build(config(root.path(), &first, true)).unwrap();
            let path = root.path().join("members.json");
            let (auth, service) = (&application.auth, application.desktop_service.as_ref());
            let targets = &service.unwrap().targets;
            let write = |value: &serde_json::Value| {
                private(&path, value.to_string().as_bytes());
            };
            let reload = || reload_roster(&path, auth, service, application.workers.access());
            // The same file changes nothing, and no desktop is another one for it.
            assert_eq!(reload().unwrap().desktops, Vec::<String>::new());
            // Another address, another network and another person hold at once.
            let mut moved = desktop_block();
            moved["allowCidrs"] = json!(["10.0.0.0/8", "192.0.2.0/24"]);
            moved["targets"][0]["host"] = json!("192.0.2.6");
            moved["targets"][0]["members"] = json!(["rick", "kim"]);
            let next = roster(&[("rick", "a"), ("kim", "c")], Some(moved.clone()));
            write(&next);
            let done = reload().unwrap();
            assert_eq!((done.added, done.desktops.len()), (1, 1));
            assert_eq!(targets.networks(), ["10.0.0.0/8", "192.0.2.0/24"]);
            assert_eq!(targets.settings()[0].host, "192.0.2.6");
            assert_eq!(targets.for_member("kim").len(), 1);
            // Whatever is wrong with a file, all of what is in force stays.
            let mut outside = moved.clone();
            outside["targets"][0]["host"] = json!("198.51.100.1");
            let mut stranger = moved.clone();
            stranger["targets"][0]["members"] = json!(["nobody"]);
            let mut unreadable = moved.clone();
            unreadable["allowCidrs"] = json!(["10.0.0.0/8", "nonsense"]);
            for desktop in [Some(outside), Some(stranger), Some(unreadable)] {
                write(&roster(&[("rick", "a")], desktop));
                assert!(reload().is_err());
            }
            write(&roster(&[], Some(moved)));
            assert!(reload().is_err());
            private(&path, b"not json");
            assert!(reload().is_err());
            assert_eq!(targets.networks(), ["10.0.0.0/8", "192.0.2.0/24"]);
            assert_eq!(targets.for_member("kim").len(), 1);
            write(&next);
            let again = reload().unwrap();
            assert_eq!((again.added, again.removed, again.members), (0, 0, 2));
            assert!(again.desktops.is_empty());
            write(&roster(&[("rick", "a"), ("kim", "c")], None));
            assert_eq!(reload().unwrap().desktops.len(), 1);
            assert!(targets.all().is_empty());
            write(&next);
            reload().unwrap();
            assert_eq!(targets.for_member("kim").len(), 1);
        }
    }
}

#[cfg(test)]
mod sweep_tests {
    #[test]
    fn what_a_core_that_did_not_end_cleanly_left_in_the_artifact_root_goes_with_the_evidence_files()
    {
        let root = tempfile::tempdir().unwrap();
        let session = root.path().join("lease-1").join("artifacts").join("id-1");
        let evidence = root.path().join("evidence").join("abcdef").join("id-2");
        for directory in [&session, &evidence] {
            std::fs::create_dir_all(directory).unwrap();
            std::fs::write(directory.join("frame.png"), vec![1u8; 4096]).unwrap();
        }
        assert_eq!(super::sweep_artifact_root(root.path()), 2);
        assert!(std::fs::read_dir(root.path()).unwrap().next().is_none());
        // A root that is not there is nothing to sweep.
        assert_eq!(super::sweep_artifact_root(&root.path().join("missing")), 0);
    }
}
