use reach_gateway::member::MemberRecord;
use reach_netproxy::PolicyConfig;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, HashMap},
    env,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read},
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(crate) const DEFAULT_GRANTS_PER_MEMBER: usize = 8;

/// How a call that names no work session is treated.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum WorkBinding {
    /// It belongs to the connection's default work session, which every such call of the connection shares. Only a
    /// deployment that names it (`"default"`) gets it: jobs that run beside each other can then change each other.
    Default,
    /// It is refused: every job names its work session. What a deployment gets when it says nothing.
    #[default]
    Required,
}

/// Whether the journal says, for every work-scoped call, which work session it was bound to.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(crate) enum WorkAudit {
    /// Once per connection and way (`work_binding`), which is what a normal deployment needs.
    #[default]
    Off,
    /// One `work_call` line per call: connection, work session and tool, each named by the start of its identifier or
    /// its name only. For a verification run, where a client's own record of each request is compared with the
    /// server's; it is not for everyday use, as it writes a line for every tool call.
    Calls,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The file it was read from, for what is read again while the Core runs.
    #[serde(skip)]
    pub(crate) source: Option<PathBuf>,
    pub(crate) listen: SocketAddr,
    pub(crate) origin: String,
    pub(crate) state_dir: PathBuf,
    /// Legacy is the compatibility/bootstrap path. Initialized Native
    /// state is existing-only and requires authenticated history.
    #[serde(default)]
    pub(crate) state_startup: StateStartup,
    pub(crate) state_key_file: PathBuf,
    pub(crate) native_uncertain_per_person: Option<usize>,
    pub(crate) members_file: PathBuf,
    pub(crate) node: PathBuf,
    pub(crate) worker_script: PathBuf,
    pub(crate) worker_manifest_sha256: Option<String>,
    /// Optional reviewed Native DP read plugin; Core-only is the default.
    #[serde(default)]
    pub(crate) native_reads: bool,
    /// The Native operations no tool offers yet (REACH's deferred configuration automation), for their fixtures only.
    #[cfg(test)]
    #[serde(default)]
    pub(crate) native_dormant: bool,
    /// Product builds this deployment adds to the ones the release approves, or withdraws. Changed with
    /// `reach-core native-builds`, taken at the start and with SIGHUP. An absent file adds none.
    pub(crate) native_builds_file: Option<PathBuf>,
    /// The tenants whose Cases and ATHs everybody who may sign in there may write to. Taken again with SIGHUP, as
    /// `native_change_actions` is. One write for one Work is opened with `reach-core native-writes` instead.
    #[serde(default)]
    pub(crate) native_write_tenants: Vec<String>,
    /// Object changes opened on those tenants, one exact `object.action` each. Closed by default: a tenant alone
    /// opens the inactive ATH creation and Case comments only.
    #[serde(default)]
    pub(crate) native_change_actions: Vec<String>,
    pub(crate) openssl: PathBuf,
    /// The single-owner channel. Central deployments, which serve members only, leave it out.
    #[serde(default)]
    pub(crate) owner: Option<Owner>,
    /// Extra OAuth callback URLs beyond the built-in clients (exact HTTPS or port-free loopback templates).
    #[serde(default)]
    pub(crate) redirects: Vec<String>,
    #[serde(default)]
    pub(crate) network: Network,
    #[serde(default = "idle_ms")]
    pub(crate) idle_ms: u64,
    pub(crate) max_workers: Option<usize>,
    /// How many browsers one member may hold at once, over all of their Works: a registered site each and the public context.
    /// It is the first content of the policy that Administration changes. Without it, a part of what the server has.
    pub(crate) member_workers: Option<usize>,
    /// How many registered sites one member may have open at once. 3 by default, the Node gateway's capacity; opening
    /// one more closes the least recently used with its sign-in saved.
    pub(crate) member_sites: Option<usize>,
    /// How many work sessions (independent AI jobs, each with browsers of its own) one member may hold open at once.
    /// 12 by default.
    pub(crate) work_sessions: Option<usize>,
    /// Legacy seed used only if member_workers is absent.
    pub(crate) member_contexts: Option<usize>,
    /// Connections per account. The service budget follows the live roster.
    pub(crate) max_grants_per_member: Option<usize>,
    /// What a browser, page, artifact or site call that names no work session gets. `required` (unset) refuses it with
    /// `work_session_required` (nothing done) so that independent jobs cannot end up sharing one by leaving it out;
    /// `default` serves it from the connection's own default work session, which every such call of the connection shares.
    #[serde(default)]
    pub(crate) work_binding: WorkBinding,
    /// `calls` writes one journal line for every work-scoped call (a verification run); `off` (unset) does not.
    #[serde(default)]
    pub(crate) work_audit: WorkAudit,
    /// How long a work session nobody uses stays open, in milliseconds. A day by default.
    #[serde(default = "work_idle_ms")]
    pub(crate) work_idle_ms: u64,
    #[serde(default)]
    pub(crate) headed: bool,
    /// The RDP worker runtime. Required when the roster defines desktop targets.
    #[serde(default)]
    pub(crate) rdp: Option<DesktopRuntime>,
    /// How long saved sign-ins stay usable and how often an open session is saved while it runs.
    #[serde(default)]
    pub(crate) session_state: SessionState,
    /// OAuth client ID metadata documents (CIMD): a client named by an HTTPS address is accepted when the Core can fetch
    /// its document. Without this block only registered clients are accepted.
    #[serde(default)]
    pub(crate) client_metadata: Option<ClientMetadataRuntime>,
    /// The service that manages the public address and its certificate. Without it the address is `origin`, and the
    /// portal does not offer to change it.
    #[serde(default)]
    pub(crate) edge: Option<EdgeLink>,
}

/// Where `reach-edge` is asked, and the file in which it states the address that is served now.
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct EdgeLink {
    pub socket: PathBuf,
    pub origin_file: PathBuf,
}

impl EdgeLink {
    /// The address an administrator chose. Before the first one there is no file, and `origin` counts.
    fn origin(&self) -> io::Result<Option<String>> {
        #[derive(Deserialize)]
        struct Stated {
            origin: String,
        }
        match fs::read(&self.origin_file) {
            Ok(bytes) => serde_json::from_slice::<Stated>(&bytes)
                .map(|stated| Some(stated.origin))
                .map_err(|_| invalid("the address reach-edge states cannot be read")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }
}

#[derive(Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum StateStartup {
    #[default]
    Legacy,
    ExistingNative,
}

/// The trusted `curl` that fetches a client's metadata document over one address-pinned HTTPS request, and the budget
/// for the whole lookup (the Node gateway's `clientMetadata.deadlineMs`).
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClientMetadataRuntime {
    pub curl: PathBuf,
    #[serde(default = "metadata_deadline_ms")]
    pub deadline_ms: u64,
}

fn metadata_deadline_ms() -> u64 {
    8_000
}

/// The Node gateway's `sessionState.maxAgeMs` / `periodicMs`.
#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SessionState {
    #[serde(default = "session_max_age_ms")]
    pub max_age_ms: u64,
    #[serde(default = "session_periodic_ms")]
    pub periodic_ms: u64,
}

impl Default for SessionState {
    fn default() -> Self {
        Self {
            max_age_ms: session_max_age_ms(),
            periodic_ms: session_periodic_ms(),
        }
    }
}

pub(crate) fn session_max_age_ms() -> u64 {
    86_400_000
}

fn session_periodic_ms() -> u64 {
    60_000
}

/// Where the pinned IronRDP worker lives and how many sessions it may serve (the Node `rdp` runtime block).
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesktopRuntime {
    pub worker: PathBuf,
    pub worker_sha256: String,
    /// Private runtime directory for per-worker sockets and frame spools.
    pub directory: PathBuf,
    pub capacity: usize,
    pub member_capacity: usize,
    /// How long a signed-in desktop may go unused, and how long it may last in all, before Reach ends it: 5 and 60 minutes
    /// when absent, 1 minute to 24 hours. Each end costs the person a Windows sign-in, so a deployment whose people work
    /// longer than that at a desktop says so here.
    #[serde(default)]
    pub idle_ms: Option<u64>,
    #[serde(default)]
    pub lifetime_ms: Option<u64>,
    /// How hard the desktop sign-in protects an account from failed attempts. Everything has a conservative default.
    #[serde(default)]
    pub auth_policy: Option<AuthPolicyConfig>,
}

/// The failed-attempt allowance of one account (`max_failures` in `window_s`) and how long a lockout the target
/// reported is honoured (`locked_hold_s`). What is left out is the default.
#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountPolicyConfig {
    pub max_failures: Option<u32>,
    pub window_s: Option<u64>,
    pub locked_hold_s: Option<u64>,
}

/// A member's own allowance of submissions, which guards against abuse and not against any one account's lockout.
#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct MemberPolicyConfig {
    pub max_submissions: Option<u32>,
    pub window_s: Option<u64>,
}

#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuthPolicyConfig {
    /// The default for every desktop.
    #[serde(default)]
    pub account: AccountPolicyConfig,
    #[serde(default)]
    pub member: MemberPolicyConfig,
    /// Overrides by desktop alias (any case).
    #[serde(default)]
    pub targets: BTreeMap<String, AccountPolicyConfig>,
}

/// The central roster's `rdp` block: the address allow-list and the targets with the members who may use them.
#[derive(Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesktopRoster {
    #[serde(rename = "allowCidrs")]
    pub allow_cidrs: Vec<String>,
    pub targets: Vec<DesktopTarget>,
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesktopTarget {
    pub alias: String,
    pub host: String,
    pub port: u16,
    #[serde(rename = "certificateSha256")]
    pub certificate_sha256: String,
    pub members: Vec<String>,
}

pub(crate) fn idle_ms() -> u64 {
    900_000
}

pub(crate) fn work_idle_ms() -> u64 {
    86_400_000
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Owner {
    pub secret_file: PathBuf,
    pub target_origin: String,
    pub target_pin_file: PathBuf,
    pub account: String,
}

#[derive(Default, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Network {
    allow_cidrs: Vec<String>,
    allow_hosts: Option<Vec<String>>,
    approved_pins: Vec<ApprovedPin>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ApprovedPin {
    address: String,
    pin_file: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Member {
    id: String,
    code_hash: String,
}

/// The roster file the Node gateway's `members.json` tooling maintains (version 1), or the plain member list.
#[derive(Deserialize)]
#[serde(untagged)]
enum RosterFile {
    Members(Vec<Member>),
    Central(Box<Central>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Central {
    version: u8,
    members: Vec<CentralMember>,
    dp: Dp,
    #[serde(rename = "captureSurfaces")]
    capture_surfaces: Vec<String>,
    /// A retired list that older rosters still carry. Accepted and ignored, as the Node gateway does.
    #[serde(default, rename = "reviewedBrowserReads")]
    _reviewed_browser_reads: Option<Vec<serde_json::Value>>,
    #[serde(default, rename = "genericTargets")]
    generic_targets: Vec<GenericTarget>,
    rdp: Option<DesktopRoster>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CentralMember {
    id: String,
    #[serde(rename = "codeHash")]
    code_hash: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Dp {
    #[serde(default, rename = "allowCidrs")]
    allow_cidrs: Vec<String>,
    #[serde(default, rename = "allowHosts")]
    allow_hosts: Option<Vec<String>>,
    #[serde(default, rename = "approvedPins")]
    approved_pins: HashMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GenericTarget {
    origin: String,
    #[serde(default)]
    pin: Option<String>,
}

/// What the roster file holds. The destination policy is the roster's own when it is the central form.
pub(crate) struct Roster {
    pub members: Vec<MemberRecord>,
    pub policy: Option<PolicyConfig>,
    /// The central roster's desktop targets.
    pub desktop: Option<DesktopRoster>,
}

pub(crate) fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

impl Config {
    pub fn load(path: &Path) -> io::Result<Self> {
        let text = fs::read_to_string(path).map_err(|_| invalid("cannot read configuration"))?;
        let mut config: Self = match path.extension().and_then(|ext| ext.to_str()) {
            Some("json") => {
                serde_json::from_str(&text).map_err(|_| invalid("invalid JSON configuration"))?
            }
            Some("toml") => {
                toml::from_str(&text).map_err(|_| invalid("invalid TOML configuration"))?
            }
            _ => return Err(invalid("configuration requires a .json or .toml extension")),
        };
        config.source = Some(path.to_owned());
        config.validate()
    }

    /// Environment mode uses the same schema, including validation of nested keys.
    pub fn from_environment() -> io::Result<Self> {
        let mut fields = serde_json::Map::new();
        for (key, value) in env::vars_os() {
            let Some(key) = key.to_str().and_then(|key| key.strip_prefix("REACH_CORE_")) else {
                continue;
            };
            let value = value
                .into_string()
                .map_err(|_| invalid("invalid environment configuration"))?;
            fields.insert(key.to_ascii_lowercase(), Self::from_variable(key, value)?);
        }
        let config: Self = serde_json::from_value(fields.into())
            .map_err(|_| invalid("invalid environment configuration"))?;
        config.validate()
    }

    /// The value of a variable as the file would state it. Paths, addresses and words are written as they are; everything else
    /// (numbers, switches, lists, blocks) as JSON.
    fn from_variable(key: &str, value: String) -> io::Result<serde_json::Value> {
        match key {
            "LISTEN"
            | "ORIGIN"
            | "STATE_DIR"
            | "STATE_STARTUP"
            | "STATE_KEY_FILE"
            | "MEMBERS_FILE"
            | "NODE"
            | "WORKER_SCRIPT"
            | "WORKER_MANIFEST_SHA256"
            | "NATIVE_BUILDS_FILE"
            | "OPENSSL"
            | "WORK_BINDING"
            | "WORK_AUDIT" => Ok(serde_json::Value::String(value)),
            _ => serde_json::from_str(&value)
                .map_err(|_| invalid(format!("REACH_CORE_{key} is not valid JSON"))),
        }
    }

    pub(crate) fn bundle_root(&self) -> Option<PathBuf> {
        self.worker_manifest_sha256.as_ref()?;
        Some(self.worker_script.parent()?.parent()?.to_owned())
    }

    fn verify_worker(&self, pin: &str) -> io::Result<()> {
        use sha2::{Digest, Sha256};
        #[derive(Deserialize)]
        struct Manifest {
            source_sha: String,
            files: BTreeMap<String, String>,
            lock_sha256: String,
            playwright: String,
            ajv: String,
        }
        let refused = || invalid("browser worker manifest verification failed");
        let root = self.bundle_root().ok_or_else(refused)?;
        let read = |name: &str| {
            let path = root.join(name);
            if path.canonicalize().map_err(|_| refused())? != path
                || !path.starts_with(&root)
                || !path.is_file()
            {
                return Err(refused());
            }
            fs::read(path).map_err(|_| refused())
        };
        let bytes = read("WORKER.json")?;
        if format!("{:x}", Sha256::digest(&bytes)) != pin {
            return Err(refused());
        }
        let manifest: Manifest = serde_json::from_slice(&bytes).map_err(|_| refused())?;
        let entry = "worker-host/worker_main.mjs";
        if self.worker_script != root.join(entry)
            || !manifest.files.contains_key(entry)
            || manifest.files.get("package-lock.json") != Some(&manifest.lock_sha256)
            || manifest.source_sha.len() != 40
            || !manifest.source_sha.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(refused());
        }
        for (name, hash) in manifest.files {
            if !Path::new(&name).is_relative()
                || format!("{:x}", Sha256::digest(read(&name)?)) != hash
            {
                return Err(refused());
            }
        }
        for (name, version) in [("playwright", manifest.playwright), ("ajv", manifest.ajv)] {
            let package: serde_json::Value =
                serde_json::from_slice(&read(&format!("node_modules/{name}/package.json"))?)
                    .map_err(|_| refused())?;
            if package["version"] != version {
                return Err(refused());
            }
        }
        Ok(())
    }

    /// Whether the packages and the browser of the worker are, byte for byte, those the release was built with. It reads several
    /// hundred megabytes, so it is asked before a start and not with every reading of the configuration.
    pub(crate) fn verify_installed(&self) -> io::Result<()> {
        #[derive(Deserialize)]
        struct Installed {
            modules_sha256: String,
            #[serde(default)]
            browsers: BTreeMap<String, String>,
        }
        let Some(root) = self.bundle_root() else {
            return Ok(());
        };
        let refused = |what: &str| {
            invalid(format!("the browser worker's {what} are not those of this release; deploy the release again"))
        };
        let installed: Installed = serde_json::from_slice(&fs::read(root.join("WORKER.json"))?)?;
        if tree_digest(&root.join("node_modules"))? != installed.modules_sha256 {
            return Err(refused("packages"));
        }
        if installed.browsers.is_empty() {
            return Err(refused("browser files"));
        }
        let browsers = env::var_os("PLAYWRIGHT_BROWSERS_PATH")
            .map(PathBuf::from)
            .ok_or_else(|| invalid("PLAYWRIGHT_BROWSERS_PATH does not say where the browser is"))?;
        for (name, expected) in installed.browsers {
            if name.contains('/') || tree_digest(&browsers.join(&name))? != expected {
                return Err(refused("browser files"));
            }
        }
        Ok(())
    }

    fn validate(mut self) -> io::Result<Self> {
        if self
            .native_uncertain_per_person
            .is_some_and(|n| !(1..=128).contains(&n))
        {
            return Err(invalid(
                "native_uncertain_per_person must be between 1 and 128",
            ));
        }
        if let Some(edge) = &self.edge {
            if !edge.socket.is_absolute() || !edge.origin_file.is_absolute() {
                return Err(invalid("invalid edge paths"));
            }
            if let Some(origin) = edge.origin()? {
                self.origin = origin;
            }
        }
        if self
            .native_write_tenants
            .iter()
            .any(|t| !crate::native::valid_selected_tenant(t))
        {
            return Err(invalid("native_write_tenants requires exact tenant IDs"));
        }
        if self
            .native_change_actions
            .iter()
            .any(|a| !crate::native::CHANGE_ACTIONS.contains(&a.as_str()))
        {
            return Err(invalid("native_change_actions names an unknown change"));
        }
        if !self.listen.ip().is_loopback()
            || !(1..=2_147_483_647).contains(&self.idle_ms)
            || self
                .max_workers
                .is_some_and(|limit| !(1..=64).contains(&limit))
            || self
                .member_workers
                .is_some_and(|limit| !(1..=64).contains(&limit))
            || self
                .member_sites
                .is_some_and(|limit| !(1..=4).contains(&limit))
            || self
                .work_sessions
                .is_some_and(|limit| !(1..=64).contains(&limit))
            || self
                .member_contexts
                .is_some_and(|limit| !(1..=64).contains(&limit))
            || self
                .max_grants_per_member
                .is_some_and(|n| !(1..=64).contains(&n))
            || !(60_000..=2_147_483_647).contains(&self.work_idle_ms)
            || ![
                &self.state_dir,
                &self.state_key_file,
                &self.members_file,
                &self.node,
                &self.worker_script,
                &self.openssl,
            ]
            .into_iter()
            .chain(
                self.owner
                    .iter()
                    .flat_map(|owner| [&owner.secret_file, &owner.target_pin_file]),
            )
            .chain(&self.native_builds_file)
            .all(|path| path.is_absolute())
        {
            return Err(invalid("invalid Core listener, limits or paths"));
        }
        if ![&self.node, &self.openssl, &self.worker_script]
            .into_iter()
            .all(|path| path.is_file())
        {
            return Err(invalid("Core executable or worker script unavailable"));
        }
        if let Some(pin) = &self.worker_manifest_sha256 {
            self.verify_worker(pin)?;
        }
        if !(1..=2_147_483_647).contains(&self.session_state.max_age_ms)
            || !(1..=2_147_483_647).contains(&self.session_state.periodic_ms)
        {
            return Err(invalid("invalid session state settings"));
        }
        if let Some(metadata) = &self.client_metadata {
            if !metadata.curl.is_absolute()
                || !metadata.curl.is_file()
                || !(1..=30_000).contains(&metadata.deadline_ms)
            {
                return Err(invalid("invalid client metadata settings"));
            }
        }
        if let Some(rdp) = &self.rdp {
            let limit = 1..=2_147_483_647;
            if !rdp.worker.is_absolute()
                || !rdp.directory.is_absolute()
                || !crate::desktop::is_sha256(&rdp.worker_sha256)
                || !limit.contains(&rdp.capacity)
                || !limit.contains(&rdp.member_capacity)
                || rdp.member_capacity > rdp.capacity
                || ![rdp.idle_ms, rdp.lifetime_ms]
                    .into_iter()
                    .flatten()
                    .all(|limit| (60_000..=86_400_000).contains(&limit))
                || rdp.idle_ms.unwrap_or(crate::desktop::IDLE)
                    > rdp.lifetime_ms.unwrap_or(crate::desktop::LIFETIME)
            {
                return Err(invalid("invalid RDP worker runtime"));
            }
        }
        Ok(self)
    }

    /// The destination policy: the central roster's `dp` and `genericTargets` when it has them, otherwise the
    /// configuration's own `network`. Stating both would leave two sources of truth, so it is refused.
    pub(crate) fn policy(&self, roster: &Roster) -> io::Result<PolicyConfig> {
        match &roster.policy {
            Some(policy) if self.network == Network::default() => Ok(policy.clone()),
            Some(_) => Err(invalid("network policy is defined by the central roster")),
            None => self.network_policy(),
        }
    }

    pub(crate) fn network_policy(&self) -> io::Result<PolicyConfig> {
        let approved_pins = self
            .network
            .approved_pins
            .iter()
            .map(|entry| Ok((entry.address.clone(), secret_text(&entry.pin_file)?)))
            .collect::<io::Result<_>>()?;
        Ok(PolicyConfig {
            allow_cidrs: self.network.allow_cidrs.clone(),
            allow_hosts: self.network.allow_hosts.clone(),
            approved_pins,
            timeout_ms: 5_000,
            ..PolicyConfig::default()
        })
    }

    pub(crate) fn roster(&self) -> io::Result<Roster> {
        Self::read_roster(&self.members_file)
    }

    pub(crate) fn read_roster(members_file: &Path) -> io::Result<Roster> {
        let bytes = secret_bytes(members_file, 1 << 20)?;
        let file: RosterFile =
            serde_json::from_slice(&bytes).map_err(|_| invalid("invalid member roster"))?;
        Ok(match file {
            RosterFile::Members(members) => Roster {
                members: members
                    .into_iter()
                    .map(|member| MemberRecord {
                        id: member.id,
                        code_hash: member.code_hash,
                    })
                    .collect(),
                policy: None,
                desktop: None,
            },
            RosterFile::Central(central) => {
                if central.version != 1
                    || central.capture_surfaces.len() > 16
                    || central.generic_targets.len() > 256
                {
                    return Err(invalid("invalid member roster"));
                }
                Roster {
                    members: central
                        .members
                        .into_iter()
                        .map(|member| MemberRecord {
                            id: member.id,
                            code_hash: member.code_hash,
                        })
                        .collect(),
                    policy: Some(PolicyConfig {
                        allow_cidrs: central.dp.allow_cidrs,
                        allow_hosts: central.dp.allow_hosts,
                        approved_pins: central.dp.approved_pins.into_iter().collect(),
                        generic_targets: central
                            .generic_targets
                            .into_iter()
                            .map(|target| (target.origin, target.pin))
                            .collect(),
                        timeout_ms: 5_000,
                    }),
                    desktop: central.rdp,
                }
            }
        })
    }
}

pub(crate) fn private_dir(path: &Path) -> io::Result<()> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error),
    }
    require_private_dir(path)
}

pub(crate) fn require_private_dir(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.uid() != reach_supervisor::current_uid()
        || metadata.mode() & 0o7777 != 0o700
    {
        return Err(invalid("state directory must be owner-only"));
    }
    Ok(())
}

pub(crate) fn lock_state(path: &Path) -> io::Result<reach_state::StateInstance> {
    reach_state::StateInstance::acquire(path)
}

pub(crate) fn secret_bytes(path: &Path, max: u64) -> io::Result<Zeroizing<Vec<u8>>> {
    fn read(path: &Path, max: u64) -> io::Result<Zeroizing<Vec<u8>>> {
        if !path.is_absolute() {
            return Err(invalid("secret requires an absolute path"));
        }
        let file: File = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != reach_supervisor::current_uid()
            || metadata.mode() & 0o7777 != 0o600
        {
            return Err(invalid("secret must be an owner-only file"));
        }
        let mut contents = Zeroizing::new(Vec::new());
        file.take(max + 1).read_to_end(&mut contents)?;
        if contents.len() as u64 > max {
            return Err(invalid("secret file too large"));
        }
        Ok(contents)
    }
    read(path, max).map_err(|_| invalid("cannot read owner-only secret file"))
}

pub(crate) fn secret_text(path: &Path) -> io::Result<String> {
    let bytes = secret_bytes(path, 4096)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid("invalid secret encoding"))?;
    Ok(text.strip_suffix('\n').unwrap_or(text).to_owned())
}

/// One name for everything in a directory: each file with its path, its bytes and whether it can be run, each link with where it
/// leads. `worker-bundle.mjs` makes the same one.
fn tree_digest(root: &Path) -> io::Result<String> {
    use sha2::{Digest, Sha256};
    let mut entries = BTreeMap::new();
    let mut directories = vec![PathBuf::new()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(root.join(&directory))? {
            let entry = entry?;
            let path = directory.join(entry.file_name());
            let metadata = entry.metadata()?;
            if metadata.is_dir() {
                directories.push(path);
                continue;
            }
            let name = path
                .to_str()
                .ok_or_else(|| io::Error::other("a file name is not text"))?
                .to_owned();
            // Written by the browser driver at its first start.
            if name == "DEPENDENCIES_VALIDATED" {
                continue;
            }
            let (kind, hash) = if metadata.file_type().is_symlink() {
                let target = fs::read_link(root.join(&path))?;
                ("l", Sha256::digest(target.as_os_str().as_encoded_bytes()))
            } else {
                let mut hash = Sha256::new();
                io::copy(&mut File::open(root.join(&path))?, &mut hash)?;
                let kind = if metadata.mode() & 0o111 == 0 {
                    "-"
                } else {
                    "x"
                };
                (kind, hash.finalize())
            };
            entries.insert(name, format!("{kind}{hash:x}"));
        }
    }
    let mut whole = Sha256::new();
    for (name, value) in entries {
        whole.update(format!("{name} {value}\n"));
    }
    Ok(format!("{:x}", whole.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn every_setting_has_the_same_value_from_a_variable_as_from_the_file() {
        let whole = json!({
            "listen":"127.0.0.1:0", "origin":"https://reach.example", "state_dir":"/state",
            "state_startup":"existing_native", "state_key_file":"/key", "native_uncertain_per_person":7,
            "members_file":"/members", "node":"/bin/sh", "worker_script":"/bin/sh",
            "worker_manifest_sha256":"a".repeat(64), "native_reads":true, "native_dormant":false,
            "native_builds_file":"/builds", "native_write_tenants":["0123456789abcdef0123456789abcdef"],
            "native_change_actions":["case.update"], "openssl":"/bin/sh",
            "owner":{"secret_file":"/secret","target_origin":"https://example.org","target_pin_file":"/pin","account":"owner"},
            "redirects":["https://client.example/callback"], "network":{}, "idle_ms":1000, "max_workers":4,
            "member_workers":2, "member_sites":3, "work_sessions":5, "member_contexts":6,
            "max_grants_per_member":9, "work_binding":"default", "work_audit":"calls", "work_idle_ms":2000,
            "headed":true, "rdp":{"worker":"/w","worker_sha256":"b","directory":"/d","capacity":2,"member_capacity":1},
            "session_state":{"max_age_ms":1,"periodic_ms":2}, "client_metadata":{"curl":"/usr/bin/curl"},
            "edge":{"socket":"/s","origin_file":"/o"}
        });
        assert!(serde_json::from_value::<Config>(whole.clone()).is_ok());
        // The settings there are, as the reader of the file names them itself: a new one has to be added above.
        let said = serde_json::from_value::<Config>(json!({"?":0}))
            .err()
            .unwrap()
            .to_string();
        let mut known: Vec<_> = said.split('`').skip(3).step_by(2).collect();
        known.sort_unstable();
        let whole = whole.as_object().unwrap();
        assert_eq!(known, whole.keys().map(String::as_str).collect::<Vec<_>>());
        for (key, value) in whole {
            let written = value.as_str().map_or(value.to_string(), str::to_owned);
            let read = Config::from_variable(&key.to_ascii_uppercase(), written).unwrap();
            assert_eq!(&read, value, "{key}");
        }
        assert!(Config::from_variable("MAX_WORKERS", "many".into()).is_err());
    }

    #[test]
    fn installed_packages_and_browser_need_digests() {
        let root = tempfile::tempdir().unwrap();
        let mut config: Config = serde_json::from_value(base()).unwrap();
        config.worker_manifest_sha256 = Some("pin".into());
        config.worker_script = root.path().join("worker-host/main.mjs");
        let modules = root.path().join("node_modules");
        fs::create_dir(&modules).unwrap();
        for manifest in [
            json!({}),
            json!({"modules_sha256":tree_digest(&modules).unwrap(),"browsers":{}}),
        ] {
            fs::write(root.path().join("WORKER.json"), manifest.to_string()).unwrap();
            assert!(config.verify_installed().is_err());
        }
    }

    #[test]
    fn a_tree_is_known_by_every_byte_name_link_and_right_to_run_in_it() {
        let root = tempfile::tempdir().unwrap();
        let at = |name: &str| root.path().join(name);
        fs::create_dir_all(at("a/b")).unwrap();
        fs::write(at("a/b/file.js"), "one").unwrap();
        fs::write(at("run"), "two").unwrap();
        fs::set_permissions(at("run"), fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("a/b/file.js", at("link")).unwrap();
        let good = tree_digest(root.path()).unwrap();
        // The same tree as the release tool names it.
        let tool = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/tree-digest.mjs");
        let named = std::process::Command::new("node")
            .arg(tool)
            .arg(root.path())
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&named.stdout).trim(), good);
        fs::write(at("DEPENDENCIES_VALIDATED"), "").unwrap();
        assert_eq!(tree_digest(root.path()).unwrap(), good);
        let changes: [&dyn Fn(); 4] = [
            &|| fs::write(at("a/b/file.js"), "On").unwrap(),
            &|| fs::set_permissions(at("run"), fs::Permissions::from_mode(0o644)).unwrap(),
            &|| fs::write(at("a/extra"), "").unwrap(),
            &|| {
                fs::remove_file(at("link")).unwrap();
                std::os::unix::fs::symlink("run", at("link")).unwrap();
            },
        ];
        let mut seen = vec![good];
        for change in changes {
            change();
            let now = tree_digest(root.path()).unwrap();
            assert!(!seen.contains(&now));
            seen.push(now);
        }
    }

    #[test]
    fn configuration_rejects_unknown_nested_and_top_level_keys_and_public_listener() {
        let mut value = json!({
            "listen":"127.0.0.1:0", "origin":"https://reach.example",
            "state_dir":"/state", "state_key_file":"/key", "members_file":"/members",
            "node":"/bin/sh", "openssl":"/bin/sh", "worker_script":"/bin/sh",
            "owner":{"secret_file":"/secret","target_origin":"https://example.org",
                     "target_pin_file":"/pin","account":"owner"}
        });
        assert!(serde_json::from_value::<Config>(value.clone())
            .unwrap()
            .validate()
            .is_ok());
        value["owner"]["secret"] = json!("inline");
        assert!(serde_json::from_value::<Config>(value.clone()).is_err());
        value["owner"].as_object_mut().unwrap().remove("secret");
        value["unknown"] = json!(true);
        assert!(serde_json::from_value::<Config>(value.clone()).is_err());
        value.as_object_mut().unwrap().remove("unknown");
        value["listen"] = json!("0.0.0.0:0");
        assert!(serde_json::from_value::<Config>(value)
            .unwrap()
            .validate()
            .is_err());
    }

    #[test]
    fn client_metadata_needs_an_absolute_existing_curl_and_a_bounded_deadline() {
        let load = |metadata: serde_json::Value| {
            let mut value = base();
            value["client_metadata"] = metadata;
            serde_json::from_value::<Config>(value).map(|config| config.validate())
        };
        let accepted = load(json!({"curl": "/bin/sh"})).unwrap().unwrap();
        assert_eq!(
            accepted.client_metadata.as_ref().map(|m| m.deadline_ms),
            Some(8_000),
            "the Node gateway's default budget"
        );
        assert!(load(json!({"curl": "/bin/sh", "deadline_ms": 30_000}))
            .unwrap()
            .is_ok());
        assert!(
            Path::new("Cargo.toml").is_file(),
            "tests run in the crate directory, so this relative path names a real file"
        );
        for refused in [
            json!({"curl": "Cargo.toml"}),
            json!({"curl": "sh"}),
            json!({"curl": "/nowhere/curl"}),
            json!({"curl": "/bin/sh", "deadline_ms": 0}),
            json!({"curl": "/bin/sh", "deadline_ms": 30_001}),
        ] {
            assert!(load(refused.clone()).unwrap().is_err(), "{refused}");
        }
        assert!(load(json!({"curl": "/bin/sh", "proxy": "x"})).is_err());
        assert!(serde_json::from_value::<Config>(base())
            .unwrap()
            .validate()
            .unwrap()
            .client_metadata
            .is_none());
    }

    #[test]
    fn native_change_actions_are_exact_and_default_closed() {
        assert!(serde_json::from_value::<Config>(base())
            .unwrap()
            .native_change_actions
            .is_empty());
        for (actions, valid) in [
            (json!([]), true),
            (json!(["ath.edit", "case.tags"]), true),
            (json!(["ath.*"]), false),
            (json!(["ath"]), false),
            (json!(["query.run"]), false),
            (json!("ath.edit"), false),
        ] {
            let mut v = base();
            v["native_change_actions"] = actions;
            assert_eq!(
                serde_json::from_value::<Config>(v).is_ok_and(|c| c.validate().is_ok()),
                valid
            );
        }
    }

    #[test]
    fn native_write_tenants_are_exact_and_default_closed() {
        assert!(serde_json::from_value::<Config>(base())
            .unwrap()
            .native_write_tenants
            .is_empty());
        for (tenants, valid) in [
            (json!([]), true),
            (json!(["tenant-a"]), true),
            (json!(["*"]), false),
            (json!(["all"]), false),
            (json!([" tenant-a"]), false),
            (json!("tenant-a"), false),
            (json!([null]), false),
        ] {
            let mut v = base();
            v["native_write_tenants"] = tenants;
            assert_eq!(
                serde_json::from_value::<Config>(v).is_ok_and(|c| c.validate().is_ok()),
                valid
            );
        }
    }

    #[test]
    fn native_read_plugin_is_opt_in_and_accepts_only_boolean() {
        assert!(
            !serde_json::from_value::<Config>(base())
                .unwrap()
                .native_reads
        );
        let mut config = base();
        config["native_reads"] = json!(true);
        assert!(
            serde_json::from_value::<Config>(config.clone())
                .unwrap()
                .native_reads
        );
        config["native_reads"] = json!("true");
        assert!(serde_json::from_value::<Config>(config).is_err());
    }

    #[test]
    fn a_member_may_hold_as_many_browsers_as_a_server() {
        let load = |workers: serde_json::Value| {
            let mut value = base();
            value["member_workers"] = workers;
            serde_json::from_value::<Config>(value).map(|config| config.validate())
        };
        for accepted in [1, 4, 5, 64] {
            assert!(load(json!(accepted)).unwrap().is_ok(), "{accepted}");
        }
        for refused in [0, 65] {
            assert!(load(json!(refused)).unwrap().is_err(), "{refused}");
        }
        assert!(load(json!(-1)).is_err());
        assert_eq!(
            serde_json::from_value::<Config>(base())
                .unwrap()
                .member_workers,
            None,
            "unset means a part of what the server has (`admission::initialize`)"
        );
    }

    #[test]
    fn a_member_may_hold_one_to_four_sites() {
        let load = |sites: serde_json::Value| {
            let mut value = base();
            value["member_sites"] = sites;
            serde_json::from_value::<Config>(value).map(|config| config.validate())
        };
        for accepted in [1, 3, 4] {
            assert!(load(json!(accepted)).unwrap().is_ok(), "{accepted}");
        }
        for refused in [0, 5, 64] {
            assert!(load(json!(refused)).unwrap().is_err(), "{refused}");
        }
        assert!(load(json!(-1)).is_err());
        assert_eq!(
            serde_json::from_value::<Config>(base())
                .unwrap()
                .member_sites,
            None,
            "unset means the default of three"
        );
    }

    #[test]
    fn a_call_without_a_work_session_is_served_unless_the_deployment_requires_one() {
        let load = |value: Option<serde_json::Value>| {
            let mut config = base();
            if let Some(value) = value {
                config["work_binding"] = value;
            }
            serde_json::from_value::<Config>(config).map(|config| config.work_binding)
        };
        // Saying nothing is the safe rule: independent jobs never share a work session by leaving the name out.
        assert_eq!(load(None).unwrap(), WorkBinding::Required);
        assert_eq!(load(Some(json!("default"))).unwrap(), WorkBinding::Default);
        assert_eq!(
            load(Some(json!("required"))).unwrap(),
            WorkBinding::Required
        );
        assert!(load(Some(json!("sometimes"))).is_err());
        assert!(load(Some(json!(true))).is_err());
    }

    #[test]
    fn work_audit_is_off_unless_it_says_calls() {
        let load = |value: Option<serde_json::Value>| {
            let mut config = base();
            if let Some(value) = value {
                config["work_audit"] = value;
            }
            serde_json::from_value::<Config>(config).map(|config| config.work_audit)
        };
        assert_eq!(load(None).unwrap(), WorkAudit::Off);
        assert_eq!(load(Some(json!("off"))).unwrap(), WorkAudit::Off);
        assert_eq!(load(Some(json!("calls"))).unwrap(), WorkAudit::Calls);
        assert!(load(Some(json!("all"))).is_err());
        assert!(load(Some(json!(true))).is_err());
    }

    #[test]
    fn work_session_limits_have_defaults_and_bounds() {
        let load = |key: &str, value: serde_json::Value| {
            let mut config = base();
            config[key] = value;
            serde_json::from_value::<Config>(config).map(|config| config.validate())
        };
        let unset = serde_json::from_value::<Config>(base()).unwrap();
        assert_eq!(
            (
                unset.work_sessions,
                unset.member_contexts,
                unset.work_idle_ms
            ),
            (None, None, 86_400_000),
            "unset means twelve work sessions, sixteen browsers and a day, set where they are used"
        );
        for key in ["work_sessions", "member_contexts"] {
            for accepted in [1, 12, 64] {
                assert!(
                    load(key, json!(accepted)).unwrap().is_ok(),
                    "{key} {accepted}"
                );
            }
            for refused in [0, 65] {
                assert!(
                    load(key, json!(refused)).unwrap().is_err(),
                    "{key} {refused}"
                );
            }
            assert!(load(key, json!(-1)).is_err());
        }
        assert!(load("work_idle_ms", json!(60_000)).unwrap().is_ok());
        assert!(load("work_idle_ms", json!(59_999)).unwrap().is_err());
    }

    #[test]
    fn the_oauth_grant_ceilings_are_bounded() {
        for n in [0, 1, 8, 64, 65] {
            let mut config = base();
            config["max_grants_per_member"] = json!(n);
            assert_eq!(
                serde_json::from_value::<Config>(config)
                    .unwrap()
                    .validate()
                    .is_ok(),
                (1..=64).contains(&n)
            );
        }
    }

    #[test]
    fn secret_reader_rejects_excess_permissions_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("secret");
        fs::write(&file, b"fixture").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(&**secret_bytes(&file, 16).unwrap(), b"fixture");
        let symlink = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &symlink).unwrap();
        assert!(secret_bytes(&symlink, 16).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(secret_bytes(&file, 16).is_err());
    }

    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const PIN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn base() -> serde_json::Value {
        json!({
            "listen":"127.0.0.1:0", "origin":"https://reach.example",
            "state_dir":"/state", "state_key_file":"/key", "members_file":"/members",
            "node":"/bin/sh", "openssl":"/bin/sh", "worker_script":"/bin/sh"
        })
    }

    #[test]
    fn worker_manifest_pin_enforces_files_and_allows_legacy() {
        use sha2::{Digest, Sha256};
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let entry = "worker-host/worker_main.mjs";
        let path = root.join(entry);
        fs::create_dir(path.parent().unwrap()).unwrap();
        fs::write(&path, "ok").unwrap();
        fs::write(root.join("package-lock.json"), "ok").unwrap();
        for name in ["ajv", "playwright"] {
            let d = root.join("node_modules").join(name);
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("package.json"), r#"{"version":"1"}"#).unwrap();
        }
        let hash = format!("{:x}", Sha256::digest(b"ok"));
        let bytes=json!({"source_sha":"a".repeat(40),"files":{(entry):hash,"package-lock.json":hash},"lock_sha256":hash,"ajv":"1","playwright":"1"}).to_string();
        let manifest = root.join("WORKER.json");
        let mut cfg = base();
        cfg["worker_script"] = json!(path);
        let valid = |v: &serde_json::Value| {
            serde_json::from_value::<Config>(v.clone())
                .unwrap()
                .validate()
                .is_ok()
        };
        assert!(valid(&cfg));
        cfg["worker_manifest_sha256"] = json!(format!("{:x}", Sha256::digest(&bytes)));
        assert!(!valid(&cfg));
        fs::write(&manifest, &bytes).unwrap();
        assert!(valid(&cfg));
        fs::write(&path, "changed").unwrap();
        assert!(!valid(&cfg));
        fs::write(&path, "ok").unwrap();
        fs::write(&manifest, format!("{bytes} ")).unwrap();
        assert!(!valid(&cfg));
        fs::write(&manifest, &bytes).unwrap();
        cfg["worker_manifest_sha256"] = json!(PIN);
        assert!(!valid(&cfg));
    }

    fn roster_file(dir: &Path, value: &serde_json::Value) -> PathBuf {
        let path = dir.join("members.json");
        fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    fn central() -> serde_json::Value {
        json!({
            "version": 1,
            "members": [{"id": "rick", "codeHash": HASH}],
            "dp": {"allowCidrs": ["10.0.0.0/8"], "allowHosts": ["docs.example"],
                   "approvedPins": {"docs.example": PIN}},
            "captureSurfaces": ["https://reach.example"],
            "reviewedBrowserReads": [{"anything": 1}],
            "genericTargets": [{"origin": "https://public.example", "pin": PIN}, {"origin": "https://plain.example"}],
            "rdp": {"allowCidrs": ["10.0.0.0/8"],
                    "targets": [{"alias": "Jump", "host": "10.0.0.5", "port": 3389,
                                 "certificateSha256": PIN, "members": ["rick"]}]}
        })
    }

    #[test]
    fn a_plain_member_list_is_a_roster_without_policy_or_desktops() {
        let dir = tempfile::tempdir().unwrap();
        let path = roster_file(dir.path(), &json!([{"id": "alice", "code_hash": HASH}]));
        let roster = Config::read_roster(&path).unwrap();
        assert_eq!(roster.members.len(), 1);
        assert_eq!(roster.members[0].id, "alice");
        assert_eq!(roster.members[0].code_hash, HASH);
        assert!(roster.policy.is_none() && roster.desktop.is_none());
    }

    #[test]
    fn the_central_roster_supplies_members_policy_and_desktops() {
        let dir = tempfile::tempdir().unwrap();
        let path = roster_file(dir.path(), &central());
        let roster = Config::read_roster(&path).unwrap();
        assert_eq!(roster.members[0].id, "rick");
        assert_eq!(roster.members[0].code_hash, HASH);
        let policy = roster.policy.as_ref().unwrap();
        assert_eq!(policy.allow_cidrs, ["10.0.0.0/8"]);
        assert_eq!(
            policy.allow_hosts.as_deref(),
            Some(&["docs.example".to_owned()][..])
        );
        assert_eq!(
            policy.approved_pins,
            [("docs.example".to_owned(), PIN.to_owned())]
        );
        assert_eq!(policy.generic_targets.len(), 2);
        assert!(policy
            .generic_targets
            .contains(&("https://public.example".to_owned(), Some(PIN.to_owned()))));
        assert!(policy
            .generic_targets
            .contains(&("https://plain.example".to_owned(), None)));
        let desktop = roster.desktop.as_ref().unwrap();
        assert_eq!(desktop.targets.len(), 1);
        assert_eq!(desktop.targets[0].alias, "Jump");
        assert_eq!(desktop.targets[0].port, 3389);
        assert_eq!(desktop.targets[0].certificate_sha256, PIN);
        // The configuration adopts the roster's policy, and refuses a second source of truth.
        let config: Config = serde_json::from_value(base()).unwrap();
        assert_eq!(config.policy(&roster).unwrap().allow_cidrs, ["10.0.0.0/8"]);
        let mut both = base();
        both["network"] = json!({"allow_cidrs": ["192.0.2.0/24"]});
        let both: Config = serde_json::from_value(both).unwrap();
        assert!(both.policy(&roster).is_err());
    }

    #[test]
    fn a_central_roster_that_is_unreadable_is_refused_whole() {
        let dir = tempfile::tempdir().unwrap();
        let mut cases = Vec::new();
        let mut wrong_version = central();
        wrong_version["version"] = json!(2);
        cases.push(wrong_version);
        let mut surfaces = central();
        surfaces["captureSurfaces"] = json!(vec!["https://a.example"; 17]);
        cases.push(surfaces);
        let mut targets = central();
        targets["genericTargets"] = json!(vec![json!({"origin": "https://a.example"}); 257]);
        cases.push(targets);
        let mut unknown = central();
        unknown["extra"] = json!(1);
        cases.push(unknown);
        let mut member = central();
        member["members"][0]["code_hash"] = json!(HASH);
        cases.push(member);
        let mut missing_dp = central();
        missing_dp.as_object_mut().unwrap().remove("dp");
        cases.push(missing_dp);
        let mut desktop_key = central();
        desktop_key["rdp"]["targets"][0]["password"] = json!("x");
        cases.push(desktop_key);
        for case in cases {
            let path = roster_file(dir.path(), &case);
            assert!(Config::read_roster(&path).is_err(), "{case}");
        }
        // A roster file that others can read is refused like every secret file.
        let path = roster_file(dir.path(), &central());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Config::read_roster(&path).is_err());
    }

    #[test]
    fn a_central_deployment_has_no_owner_and_may_list_redirects() {
        let mut value = base();
        value["redirects"] = json!(["https://claude.ai/api/mcp/auth_callback"]);
        let config: Config = serde_json::from_value(value).unwrap();
        assert!(config.owner.is_none());
        assert_eq!(
            config.redirects,
            ["https://claude.ai/api/mcp/auth_callback"]
        );
        assert!(config.validate().is_ok());
        assert!(serde_json::from_value::<Config>(base())
            .unwrap()
            .redirects
            .is_empty());
    }

    #[test]
    fn saved_sign_in_settings_default_to_the_node_values_and_are_bounded() {
        let config: Config = serde_json::from_value(base()).unwrap();
        assert_eq!(
            (
                config.session_state.max_age_ms,
                config.session_state.periodic_ms
            ),
            (86_400_000, 60_000)
        );
        let with = |state: serde_json::Value| {
            let mut value = base();
            value["session_state"] = state;
            serde_json::from_value::<Config>(value)
                .map_err(|_| invalid("unreadable"))?
                .validate()
        };
        let config = with(json!({"max_age_ms": 3_600_000})).unwrap();
        assert_eq!(config.session_state.periodic_ms, 60_000);
        assert!(with(json!({"max_age_ms": 1, "periodic_ms": 2_147_483_647u64})).is_ok());
        for bad in [
            json!({"max_age_ms": 0}),
            json!({"periodic_ms": 0}),
            json!({"max_age_ms": 2_147_483_648u64}),
            json!({"periodic_ms": 2_147_483_648u64}),
            json!({"max_age_ms": -1}),
            json!({"extra": 1}),
        ] {
            assert!(with(bad.clone()).is_err(), "{bad}");
        }
    }

    fn runtime(mutate: impl FnOnce(&mut serde_json::Value)) -> io::Result<Config> {
        let mut value = base();
        value["rdp"] = json!({"worker": "/bin/sh", "worker_sha256": PIN,
                              "directory": "/run/reach-rdp", "capacity": 4, "member_capacity": 2});
        mutate(&mut value["rdp"]);
        serde_json::from_value::<Config>(value)
            .map_err(|_| invalid("unreadable"))?
            .validate()
    }

    #[test]
    fn the_rdp_worker_runtime_is_validated() {
        let config = runtime(|_| ()).unwrap();
        let rdp = config.rdp.as_ref().unwrap();
        assert_eq!((rdp.capacity, rdp.member_capacity), (4, 2));
        assert_eq!((rdp.idle_ms, rdp.lifetime_ms), (None, None));
        assert_eq!(rdp.worker_sha256, PIN);
        assert!(serde_json::from_value::<Config>(base())
            .unwrap()
            .rdp
            .is_none());
        for (name, change) in [
            ("relative worker", json!({"worker": "worker"})),
            ("relative directory", json!({"directory": "run"})),
            ("short digest", json!({"worker_sha256": "abc"})),
            (
                "uppercase digest",
                json!({"worker_sha256": PIN.to_uppercase()}),
            ),
            ("zero capacity", json!({"capacity": 0})),
            ("zero member capacity", json!({"member_capacity": 0})),
            (
                "member over total",
                json!({"capacity": 2, "member_capacity": 3}),
            ),
            ("huge capacity", json!({"capacity": 2_147_483_648u64})),
            ("unknown key", json!({"extra": 1})),
            ("short idle", json!({"idle_ms": 59_999})),
            ("long life", json!({"lifetime_ms": 86_400_001})),
            ("idle beyond its life", json!({"idle_ms": 3_600_001})),
        ] {
            let result = runtime(|rdp| {
                for (key, value) in change.as_object().unwrap() {
                    rdp[key] = value.clone();
                }
            });
            assert!(result.is_err(), "{name}");
        }
        // Equal member and total capacity is allowed.
        assert!(runtime(|rdp| rdp["member_capacity"] = json!(4)).is_ok());
        assert!(runtime(|rdp| {
            rdp["idle_ms"] = json!(3_600_000);
            rdp["lifetime_ms"] = json!(28_800_000);
        })
        .is_ok());
    }
}
