mod browser;
use super::{
    verify_s256, CallbackPolicy, ClientMetadata, Discovery, GrantSnapshot, GrantStore,
    RefreshDigest, SpentDigest, StoredClient, StoredGrant, SCOPE,
};
use axum::{
    http::{header, request::Parts, HeaderMap, StatusCode},
    response::Response,
    routing::any,
    Router,
};
use reach_sync::Mutex;
mod routes;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use futures_util::future::BoxFuture;
use routes::{authorize, json_reply, redirect_reply, register, revoke, token};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Weak},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use url::Url;
use uuid::Uuid;

const TOKEN_WINDOW_MS: u64 = 900_000;
const MAX_SPENT: usize = 4096;
/// The most connections a service may be configured to hold.
pub const MAX_GRANTS: usize = crate::member::accounts::MAX_ACCOUNTS * 64;
const STORED_SPENT: usize = 64;
const CLIENT_IDLE: u64 = 3600;

type Fields = HashMap<String, String>;
type Hash = String;
type Reply = Result<Response, OAuthError>;

#[derive(Clone)]
pub struct EnrollmentConfig {
    pub discovery: Discovery,
    pub callbacks: CallbackPolicy,
    /// How many connections the service holds for all members together.
    pub max_grants: usize,
    /// How many of them one member may hold, so that nobody takes the others' places.
    pub max_grants_per_member: usize,
    pub member_limit: Option<Arc<dyn Fn() -> usize + Send + Sync>>,
    pub grant_idle: Duration,
    pub grant_lifetime: Duration,
    pub approval_timeout: Duration,
    pub validation_timeout: Duration,
    pub refresh_retry: Duration,
    pub access_grace: Duration,
    pub allow_replacement: bool,
    pub clock: fn() -> u64,
}

impl EnrollmentConfig {
    pub fn new(discovery: Discovery, callbacks: CallbackPolicy) -> Self {
        Self {
            discovery,
            callbacks,
            max_grants: 4,
            max_grants_per_member: usize::MAX,
            member_limit: None,
            grant_idle: Duration::from_secs(86_400),
            grant_lifetime: Duration::from_secs(172_800),
            approval_timeout: Duration::from_secs(60),
            validation_timeout: Duration::from_secs(15),
            refresh_retry: Duration::from_secs(60),
            access_grace: Duration::from_secs(30),
            allow_replacement: false,
            clock: now_ms,
        }
    }
}

pub struct Approval<'a> {
    pub request: &'a Parts,
    pub request_id: Uuid,
    pub connection: Uuid,
    pub client: &'a str,
    pub redirect: &'a str,
    pub resource: &'a str,
    pub scope: &'static str,
    pub cancellation: CancellationToken,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantEnd {
    Expired,
    ClientRevoked,
    Replay,
    RefreshFailed,
    Terminal,
}

pub trait EnrollmentRuntime: Send + Sync {
    fn account_count(&self) -> Option<usize> {
        None
    }
    fn account_key(&self, key: &str) -> String {
        key.to_owned()
    }
    // The integration supplies the unchanged native human-consent and member proof boundaries.
    fn approve<'a>(&'a self, request: Approval<'a>) -> BoxFuture<'a, bool>;
    fn validate<'a>(
        &'a self,
        grant: &'a StoredGrant,
        cancellation: CancellationToken,
    ) -> BoxFuture<'a, bool>;
    fn abandon(&self, connection: Uuid) -> BoxFuture<'_, ()>;
    fn revoked<'a>(&'a self, grant: &'a StoredGrant, reason: GrantEnd) -> BoxFuture<'a, ()>;
    /// Resolve CIMD using the existing trusted outbound policy with its DNS and destination checks.
    fn client_metadata<'a>(&'a self, client: &'a str) -> BoxFuture<'a, Option<ClientMetadata>>;
    fn persistence_extra(&self, connection: Uuid) -> Option<String>;
    fn persist_grant(&self, connection: Uuid) -> bool;
    /// Whose connection it is, from the runtime's own record of it.
    fn member_key(&self, _extra: &str) -> Option<String> {
        None
    }
}

#[derive(Clone)]
pub struct Enrollment {
    config: Arc<EnrollmentConfig>,
    runtime: Arc<dyn EnrollmentRuntime>,
    state: Arc<Mutex<ProviderState>>,
    store: Option<GrantStore>,
    /// Held while the connections are written, so that a later state is never overwritten by an earlier one. The state itself
    /// is not locked meanwhile: every call of every member asks it whose token it carries.
    saving: Arc<Mutex<()>>,
    browser: Option<browser::Browser>,
    metadata: Option<crate::client_metadata::MetadataResolver>,
}

/// Narrow non-owning view of the existing grant table. The runtime must
/// not own the Enrollment that already owns the runtime. Keeping only a
/// weak reference prevents a reference cycle pinning the state instance
/// and still uses exactly the provider's token/expiry checks.
pub struct GrantAuthorizer {
    store: Option<GrantStore>,
    state: Weak<Mutex<ProviderState>>,
    clock: fn() -> u64,
}

impl GrantAuthorizer {
    pub fn portal_grants(&self, owns: impl Fn(&str) -> bool) -> Vec<PortalGrant> {
        let Some(state) = self.state.upgrade() else {
            return Vec::new();
        };
        let state = state.lock().unwrap();
        let now = (self.clock)() / 1000;
        let mut rows: Vec<_> = state
            .grants
            .values()
            .filter_map(|g| {
                let r = &g.record;
                if r.expires <= now || !owns(r.extra.as_deref()?) {
                    return None;
                }
                let display = state.transient_display.get(&r.id);
                Some(PortalGrant {
                    id: r.id.clone(),
                    client: digest(&r.client)[..12].to_owned(),
                    expires: r.expires.saturating_mul(1000),
                    host: display.map(|d| d.0.clone()).unwrap_or_default(),
                    created: display.map(|d| d.1),
                    last_used: state.last_used.get(&r.id).copied(),
                    name: state
                        .transient_names
                        .get(&r.id)
                        .cloned()
                        .unwrap_or_default(),
                })
            })
            .collect();
        drop(state);
        if let Some(store) = &self.store {
            if !rows.is_empty() {
                let _ = store.displays(&mut rows);
            }
        }
        for row in &mut rows {
            if row.created.is_none() {
                row.last_used = None;
            }
        }
        rows
    }

    pub fn authorize_grant(&self, token: &str) -> Option<(String, Option<String>)> {
        let state = self.state.upgrade()?;
        authorize_grant(&state, self.clock, token)
    }
}

fn authorize_grant(
    state: &Mutex<ProviderState>,
    clock: fn() -> u64,
    token: &str,
) -> Option<(String, Option<String>)> {
    if !opaque(token) {
        return None;
    }
    let mut state = state.lock().unwrap();
    let access = state.access.get(&digest(token))?;
    let grant = state.grants.get(&access.owner)?;
    let now = clock() / 1000;
    if access.expires <= now || grant.record.expires <= now {
        return None;
    }
    let result = (access.owner.clone(), grant.record.extra.clone());
    state.last_used.insert(result.0.clone(), now);
    Some(result)
}

#[derive(Default)]
struct ProviderState {
    clients: HashMap<String, StoredClient>,
    codes: HashMap<Hash, Code>,
    approvals: HashMap<Uuid, Flight>,
    exchanges: HashMap<Uuid, Flight>,
    grants: HashMap<String, Grant>,
    last_used: HashMap<String, u64>,
    transient_display: HashMap<String, (String, u64)>,
    /// Names of connections that are not written to the store.
    transient_names: HashMap<String, String>,
    access: HashMap<Hash, RefreshDigest>,
    refresh: HashMap<Hash, RefreshDigest>,
    spent: HashMap<Hash, Spent>,
    rate: RateLimits,
    storage_failed: bool,
}

#[derive(Clone)]
struct Consent {
    owner: String,
    binding: (String, u64, u64, u64),
}

struct Code {
    consent: Option<Consent>,
    extra: Option<String>,
    client: String,
    owner: Uuid,
    redirect: String,
    challenge: String,
    expires: u64,
}

struct Flight {
    consent: Option<Consent>,
    client: String,
    cancellation: CancellationToken,
}

struct Grant {
    record: StoredGrant,
    persist: bool,
    spent: VecDeque<Hash>,
    refreshing: Option<CancellationToken>,
}

struct Spent {
    record: SpentDigest,
    restored: bool,
    result: watch::Sender<RefreshResult>,
}

#[derive(Clone)]
enum RefreshResult {
    Pending,
    Issued(Tokens),
    Unsaved(Tokens),
    Failed,
}

#[derive(Clone)]
struct Tokens {
    access: String,
    refresh: String,
    expires: u64,
}

impl Tokens {
    fn reply(&self, now: u64) -> Response {
        json_reply(
            StatusCode::OK,
            json!({
                "access_token": self.access, "token_type":"Bearer",
                "expires_in":self.expires.saturating_sub(now), "refresh_token":self.refresh, "scope":SCOPE,
            }),
        )
    }
}

#[derive(Clone, Copy)]
struct OAuthError {
    status: StatusCode,
    code: &'static str,
    description: &'static str,
}

impl OAuthError {
    const fn client(code: &'static str, description: &'static str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code,
            description,
        }
    }

    fn reply(self) -> Response {
        json_reply(
            self.status,
            json!({"error":self.code,"error_description":self.description}),
        )
    }
}

const REQUEST: OAuthError = OAuthError::client("invalid_request", "Invalid authorization request");
const UNKNOWN_CLIENT: OAuthError = OAuthError::client("invalid_client", "Invalid client_id");
const CODE: OAuthError = OAuthError::client("invalid_grant", "Invalid authorization code");
const REFRESH: OAuthError = OAuthError::client("invalid_grant", "Invalid refresh token");
const PROOF: OAuthError = OAuthError::client("invalid_grant", "Native authorization unavailable");
const CAPACITY: OAuthError =
    OAuthError::client("temporarily_unavailable", "Enrollment capacity reached");
const MEMBER_CAPACITY: OAuthError = OAuthError::client(
    "temporarily_unavailable",
    "This member has as many connections as one member may have. End one that is no longer used on the Connections page, then connect again",
);
/// The connections cannot be written right now. Nothing is wrong with the token, and the client keeps it.
const STORAGE: OAuthError = OAuthError {
    status: StatusCode::SERVICE_UNAVAILABLE,
    code: "temporarily_unavailable",
    description: "The service cannot save the connection right now. Try again shortly",
};
const SCOPE_ERROR: OAuthError = OAuthError::client("invalid_scope", "Unsupported scope");

impl Enrollment {
    pub fn new(
        config: EnrollmentConfig,
        runtime: Arc<dyn EnrollmentRuntime>,
        store: Option<GrantStore>,
    ) -> std::io::Result<Self> {
        if !(1..=MAX_GRANTS).contains(&config.max_grants)
            || config.max_grants_per_member == 0
            || !(60..=86_400).contains(&config.grant_idle.as_secs())
            || config.grant_idle > config.grant_lifetime
            || config.grant_lifetime.as_secs() > 172_800
            || !(1..=300_000).contains(&config.approval_timeout.as_millis())
            || !(1..=120_000).contains(&config.validation_timeout.as_millis())
            || config.refresh_retry.as_millis() > 300_000
            || config.access_grace.as_secs() > 120
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Invalid trusted enrollment configuration",
            ));
        }
        let mut state = ProviderState::default();
        if let Some(snapshot) = store.as_ref().map(GrantStore::load).transpose()?.flatten() {
            state.restore(&config, snapshot);
        }
        Ok(Self {
            config: Arc::new(config),
            runtime,
            state: Arc::new(Mutex::new(state)),
            store,
            saving: Arc::default(),
            browser: None,
            metadata: None,
        })
    }

    /// Enable the trusted browser consent gate in front of authorization.
    pub fn with_browser_consent(
        mut self,
        members: crate::member::console::Console,
    ) -> Result<Self, &'static str> {
        if members.auth().origin() != self.config.discovery.issuer {
            return Err("Invalid trusted consent configuration");
        }
        self.browser = Some(browser::Browser::new(members));
        Ok(self)
    }

    pub fn close_browser_consent(&self) {
        if let Some(browser) = &self.browser {
            browser.close();
        }
    }

    pub fn with_client_metadata(
        mut self,
        resolver: crate::client_metadata::MetadataResolver,
    ) -> Self {
        self.metadata = Some(resolver);
        self
    }

    pub fn router(&self) -> Router {
        self.config.discovery.router().merge(
            Router::new()
                .route("/authorize", any(authorize))
                .route("/register", any(register))
                .route("/token", any(token))
                .route("/revoke", any(revoke))
                .with_state(self.clone()),
        )
    }

    pub fn authorize_token(&self, token: &str) -> Option<String> {
        self.authorize_grant(token)
            .map(|(connection, _)| connection)
    }

    /// The connection a live access token belongs to, with the runtime's own record of it (`persistence_extra`, which
    /// survives a restart with the grant).
    pub fn authorize_grant(&self, token: &str) -> Option<(String, Option<String>)> {
        authorize_grant(&self.state, self.config.clock, token)
    }

    pub fn grant_authorizer(&self) -> GrantAuthorizer {
        GrantAuthorizer {
            state: Arc::downgrade(&self.state),
            store: self.store.clone(),
            clock: self.config.clock,
        }
    }

    /// Select by member and invitation before decorating the presentation.
    pub fn portal_grants(&self, owns: impl Fn(&str) -> bool) -> Vec<PortalGrant> {
        self.grant_authorizer().portal_grants(owns)
    }

    /// Gives a connection of this person another name, or takes the name away when `name` is empty. Its ID, rights, tokens and end
    /// stay what they are.
    pub fn portal_name(
        &self,
        id: &str,
        name: &str,
        owns: impl Fn(&str) -> bool,
    ) -> Result<(), &'static str> {
        let name = clean_name(name).ok_or("INVALID")?;
        let mut state = self.state.lock().unwrap();
        let grant = state.grants.get(id).ok_or("DENIED")?;
        if grant.record.expires <= self.now() || !grant.record.extra.as_deref().is_some_and(owns) {
            return Err("DENIED");
        }
        match self.store.as_ref().filter(|_| grant.persist) {
            Some(store) => store.name_display(id, &name).map_err(|_| "UNAVAILABLE"),
            None => {
                state.transient_names.insert(id.to_owned(), name);
                Ok(())
            }
        }
    }

    pub async fn portal_revoke(
        &self,
        id: &str,
        owns: impl Fn(&str) -> bool,
    ) -> Result<(), &'static str> {
        let (grant, saved) = {
            let mut state = self.state.lock().unwrap();
            let g = state.grants.get(id).ok_or("DENIED")?;
            if g.record.expires <= self.now() || !g.record.extra.as_deref().is_some_and(owns) {
                return Err("DENIED");
            }
            let grant = state.remove(id).ok_or("DENIED")?;
            drop(state);
            (grant, self.persist())
        };
        self.runtime.revoked(&grant, GrantEnd::ClientRevoked).await;
        if saved {
            Ok(())
        } else {
            Err("OUTCOME_UNKNOWN")
        }
    }

    pub async fn revoke_connection(&self, connection: &str, reason: GrantEnd) {
        let (grant, abandon) = {
            let mut state = self.state.lock().unwrap();
            let mut abandon = false;
            if let Ok(id) = Uuid::parse_str(connection) {
                if let Some(flight) = state
                    .approvals
                    .get(&id)
                    .or_else(|| state.exchanges.get(&id))
                {
                    flight.cancellation.cancel();
                }
                state.codes.retain(|_, code| {
                    if code.owner == id {
                        abandon = true;
                        false
                    } else {
                        true
                    }
                });
            }
            (state.remove(connection), abandon)
        };
        if grant.is_some() {
            self.persist();
        }
        if let Some(grant) = grant {
            self.runtime.revoked(&grant, reason).await;
        } else if abandon {
            if let Ok(id) = Uuid::parse_str(connection) {
                self.runtime.abandon(id).await;
            }
        }
    }

    /// Ends every grant the runtime no longer accepts (its member left the roster or its invitation changed). Such a
    /// grant is already unusable; this removes it from the sealed file instead of leaving it to the first use. Returns
    /// how many were ended.
    pub async fn sweep_stale(&self) -> usize {
        let records: Vec<StoredGrant> = {
            let state = self.state.lock().unwrap();
            state
                .grants
                .values()
                .map(|grant| grant.record.clone())
                .collect()
        };
        let mut ended = 0;
        for record in records {
            if !self.proof(&record, &CancellationToken::new()).await {
                self.revoke_connection(&record.id, GrantEnd::Terminal).await;
                ended += 1;
            }
        }
        ended
    }

    /// Run the same one-second idle sweep as the Node enrollment provider.
    pub async fn run_expiry(&self, shutdown: CancellationToken) {
        let interval = Duration::from_secs(1);
        let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => {
                    if let Some(browser) = &self.browser {
                        browser.close();
                    }
                    // What could not be written until now may include a connection that was ended. If it still cannot, no
                    // connection is kept rather than one that somebody ended.
                    if self.storage_failed() && !self.persist() {
                        if let Some(store) = &self.store {
                            let _ = store.clear();
                        }
                    }
                    break;
                },
                _ = ticks.tick() => self.expire().await,
            }
        }
    }

    pub async fn expire(&self) {
        if let Some(browser) = &self.browser {
            browser.sweep((self.config.clock)());
        }
        let now = self.now();
        let (codes, expired) = {
            let mut state = self.state.lock().unwrap();
            state.access.retain(|_, token| token.expires > now);
            let mut codes = Vec::new();
            state.codes.retain(|_, code| {
                if code.expires <= now || !self.current_consent(code) {
                    codes.push(code.owner);
                    false
                } else {
                    true
                }
            });
            for flight in state.approvals.values().chain(state.exchanges.values()) {
                if let Some(c) = &flight.consent {
                    if self
                        .browser
                        .as_ref()
                        .and_then(|b| b.console.auth().consent_binding(&c.owner))
                        .as_ref()
                        != Some(&c.binding)
                    {
                        flight.cancellation.cancel();
                    }
                }
            }
            let expired = state
                .grants
                .values()
                .filter(|grant| grant.record.expires <= now)
                .map(|grant| grant.record.id.clone())
                .collect::<Vec<_>>();
            let retry = self.config.refresh_retry.as_millis() as u64;
            let stamp = (self.config.clock)();
            for spent in state.spent.values_mut() {
                if stamp.saturating_sub(spent.record.at) > retry
                    && matches!(
                        *spent.result.borrow(),
                        RefreshResult::Issued(_) | RefreshResult::Unsaved(_)
                    )
                {
                    spent.record.receipt = None;
                    spent.result.send_replace(RefreshResult::Failed);
                }
            }
            state.reap_clients(now);
            (codes, expired)
        };
        if self.storage_failed() {
            self.persist();
        }
        for owner in codes {
            self.runtime.abandon(owner).await;
        }
        for id in expired {
            self.revoke_connection(&id, GrantEnd::Expired).await;
        }
    }

    fn now(&self) -> u64 {
        (self.config.clock)() / 1000
    }

    fn storage_failed(&self) -> bool {
        self.state.lock().unwrap().storage_failed
    }

    fn persist(&self) -> bool {
        self.persist_with_display(None)
    }

    /// Writes the connections as they are. When that fails they go on as they are in memory, and it is tried again every
    /// second (`expire`): a full disk for a moment must not sign everybody out. The caller holds no lock of the state.
    fn persist_with_display(&self, display: Option<(&str, &str, u64)>) -> bool {
        let Some(store) = &self.store else {
            return true;
        };
        let _in_order = self.saving.lock().unwrap();
        let snapshot = self.state.lock().unwrap().snapshot((self.config.clock)());
        let saved = store.save(snapshot, display).is_ok();
        self.state.lock().unwrap().storage_failed = !saved;
        saved
    }

    /// Whether the client has a connection, or a code it can still exchange for one.
    fn holds(&self, client: &str) -> bool {
        let now = self.now();
        let state = self.state.lock().unwrap();
        state
            .grants
            .values()
            .any(|grant| grant.record.client == client && grant.record.expires > now)
            || state
                .codes
                .values()
                .any(|code| code.client == client && code.expires > now)
    }

    async fn client(&self, id: &str) -> Option<ClientMetadata> {
        if self.config.discovery.cimd && id.starts_with("https://") {
            let candidate = match &self.metadata {
                Some(metadata) => metadata.resolve(id).await?,
                None => self.runtime.client_metadata(id).await?,
            };
            let valid = if self.metadata.is_some() {
                (1..=8).contains(&candidate.redirect_uris.len())
                    && candidate
                        .redirect_uris
                        .iter()
                        .all(|uri| self.config.callbacks.allowed(uri))
            } else {
                self.valid_callbacks(&candidate.redirect_uris)
            };
            return (candidate.client_id == id && valid).then_some(candidate);
        }
        let now = self.now();
        let mut state = self.state.lock().unwrap();
        state.reap_clients(now);
        let entry = state.clients.get_mut(id)?;
        entry.last_used = now;
        Some(entry.metadata.clone())
    }

    fn valid_callbacks(&self, redirects: &[String]) -> bool {
        (1..=4).contains(&redirects.len())
            && redirects
                .iter()
                .all(|uri| self.config.callbacks.allowed(uri))
    }

    fn resource_matches(&self, fields: &Fields) -> bool {
        fields.get("resource").is_none_or(|value| {
            Url::parse(value).is_ok_and(|url| url.as_str() == self.config.discovery.resource)
        })
    }

    async fn begin(&self, request: &Parts, fields: Fields) -> Reply {
        self.expire().await;
        let client_id = fields.get("client_id").ok_or(REQUEST)?;
        let client = self.client(client_id).await.ok_or(UNKNOWN_CLIENT)?;
        let redirect = match fields.get("redirect_uri") {
            Some(uri) if self.config.callbacks.registered(&client.redirect_uris, uri) => uri,
            None if client.redirect_uris.len() == 1 => &client.redirect_uris[0],
            _ => {
                return Err(OAuthError::client(
                    "invalid_request",
                    "Unregistered redirect_uri",
                ))
            }
        };
        let begin = self.approve(request, &fields, client_id, redirect).await;
        let mut url = Url::parse(redirect).map_err(|_| REQUEST)?;
        {
            let mut query = url.query_pairs_mut();
            match begin {
                Ok(code) => {
                    query.append_pair("code", &code);
                }
                Err(error) => {
                    query.append_pair("error", error.code);
                    query.append_pair("error_description", error.description);
                }
            }
            if let Some(state) = fields
                .get("state")
                .filter(|state| state.encode_utf16().count() <= 512)
            {
                query.append_pair("state", state);
            }
            query.append_pair("iss", &self.config.discovery.issuer);
        }
        redirect_reply(url.as_str())
    }

    async fn approve(
        &self,
        request: &Parts,
        fields: &Fields,
        client: &str,
        redirect: &str,
    ) -> Result<String, OAuthError> {
        let challenge = fields
            .get("code_challenge")
            .filter(|value| opaque(value))
            .ok_or(REQUEST)?;
        if fields
            .get("response_type")
            .is_none_or(|value| value != "code")
            || fields
                .get("code_challenge_method")
                .is_none_or(|value| value != "S256")
            || !self.resource_matches(fields)
            || fields
                .get("state")
                .is_some_and(|value| value.encode_utf16().count() > 512)
        {
            return Err(REQUEST);
        }
        scope(fields)?;
        let consent = request.extensions.get::<Consent>().cloned();
        if self.browser.is_some() && consent.is_none() {
            return Err(PROOF);
        }
        let owner = Uuid::new_v4();
        let cancellation = CancellationToken::new();
        {
            let mut state = self.state.lock().unwrap();
            if state.storage_failed
                || (!self.config.allow_replacement && state.grants.len() >= self.connection_limit())
                || state.codes.len() + state.exchanges.len() >= self.connection_limit()
            {
                return Err(CAPACITY);
            }
            // Consent still in progress never occupies an account's grant.
            let local = state
                .approvals
                .values()
                .filter(|f| match (&consent, &f.consent) {
                    (Some(a), Some(b)) => a.owner == b.owner,
                    _ => f.client == client,
                })
                .count();
            if local >= 8 || state.approvals.len() >= self.connection_limit().max(128) {
                return Err(CAPACITY);
            }
            state.approvals.insert(
                owner,
                Flight {
                    consent: consent.clone(),
                    client: client.to_owned(),
                    cancellation: cancellation.clone(),
                },
            );
        }
        // Drop rolls back even if an HTTP request vanishes while awaiting consent.
        let mut guard = FlightGuard {
            provider: self.clone(),
            owner,
            approval: true,
            armed: true,
            cancellation: cancellation.clone(),
        };
        let approval = self.runtime.approve(Approval {
            request,
            request_id: Uuid::new_v4(),
            connection: owner,
            client,
            redirect,
            resource: &self.config.discovery.resource,
            scope: SCOPE,
            cancellation: cancellation.clone(),
        });
        let allowed = tokio::select! {
            biased;
            _ = cancellation.cancelled() => false,
            allowed = tokio::time::timeout(self.config.approval_timeout, approval) => allowed.unwrap_or(false),
        };
        if !allowed {
            return Err(OAuthError::client(
                "access_denied",
                "Operator approval required",
            ));
        }
        let issued = secret()?;
        let mut state = self.state.lock().unwrap();
        if cancellation.is_cancelled() {
            return Err(OAuthError::client(
                "access_denied",
                "Operator approval required",
            ));
        }
        state.codes.insert(
            digest(&issued),
            Code {
                consent,
                extra: self.runtime.persistence_extra(owner),
                client: client.to_owned(),
                owner,
                redirect: redirect.to_owned(),
                challenge: challenge.clone(),
                expires: self.now() + 120,
            },
        );
        state.approvals.remove(&owner);
        guard.armed = false;
        Ok(issued)
    }

    fn current_consent(&self, code: &Code) -> bool {
        code.consent.as_ref().is_none_or(|consent| {
            self.browser
                .as_ref()
                .and_then(|b| b.console.auth().consent_binding(&consent.owner))
                .as_ref()
                == Some(&consent.binding)
        }) && self.runtime.persistence_extra(code.owner) == code.extra
    }

    async fn exchange(&self, client: &str, fields: &Fields) -> Reply {
        let code = fields
            .get("code")
            .filter(|value| opaque(value))
            .ok_or(CODE)?;
        let verifier = fields.get("code_verifier").ok_or(REQUEST)?;
        let hash = digest(code);
        let cancellation = CancellationToken::new();
        let code = {
            let mut state = self.state.lock().unwrap();
            let record = state
                .codes
                .get(&hash)
                .filter(|code| code.client == client && code.expires > self.now())
                .ok_or(CODE)?;
            if !verify_s256(verifier, &record.challenge) {
                return Err(OAuthError::client(
                    "invalid_grant",
                    "code_verifier does not match the challenge",
                ));
            }
            if fields.get("redirect_uri") != Some(&record.redirect)
                || !self.resource_matches(fields)
            {
                return Err(OAuthError::client(
                    "invalid_grant",
                    "Grant binding mismatch",
                ));
            }
            if state.storage_failed || state.grants.len() >= self.connection_limit() {
                return Err(CAPACITY);
            }
            let code = state.codes.remove(&hash).unwrap();
            state.exchanges.insert(
                code.owner,
                Flight {
                    consent: code.consent.clone(),
                    client: client.to_owned(),
                    cancellation: cancellation.clone(),
                },
            );
            code
        };
        let mut guard = FlightGuard {
            provider: self.clone(),
            owner: code.owner,
            approval: false,
            armed: true,
            cancellation: cancellation.clone(),
        };
        if !self.current_consent(&code) {
            return Err(PROOF);
        }
        let mut record = StoredGrant {
            id: code.owner.to_string(),
            client: client.to_owned(),
            expires: self.now() + self.config.grant_idle.as_secs(),
            hard: self.now() + self.config.grant_lifetime.as_secs(),
            extra: code.extra.clone(),
        };
        if !self.proof(&record, &cancellation).await || code.expires <= self.now() {
            return Err(PROOF);
        }
        let _authority = self
            .browser
            .as_ref()
            .map(|b| b.console.auth().authority_guard());
        let mut state = self.state.lock().unwrap();
        if cancellation.is_cancelled()
            || !self.current_consent(&code)
            || state.storage_failed
            || state.grants.len() >= self.connection_limit()
        {
            return Err(PROOF);
        }
        let owner_of = |extra: &Option<String>| {
            extra
                .as_deref()
                .and_then(|extra| self.runtime.member_key(extra))
        };
        if let Some(member) = owner_of(&record.extra) {
            let held = state
                .grants
                .values()
                .filter(|grant| owner_of(&grant.record.extra).as_ref() == Some(&member))
                .count();
            if held >= self.member_limit() {
                return Err(MEMBER_CAPACITY);
            }
        }
        let now = self.now();
        let tokens = state.issue(&mut record, now, self.config.grant_idle.as_secs())?;
        state.grants.insert(
            record.id.clone(),
            Grant {
                record,
                persist: self.runtime.persist_grant(code.owner),
                spent: VecDeque::new(),
                refreshing: None,
            },
        );
        let id = code.owner.to_string();
        let host = callback_host(&self.config.callbacks, &code.redirect);
        if self.store.is_none() || !state.grants[&id].persist {
            state
                .transient_display
                .insert(id.clone(), (host.clone(), now));
        }
        drop(state);
        let saved = self.persist_with_display(Some((&id, &host, now)));
        let mut state = self.state.lock().unwrap();
        if !saved {
            state.remove(&id);
            return Err(STORAGE);
        }
        state.exchanges.remove(&code.owner);
        guard.armed = false;
        Ok(tokens.reply(now))
    }

    async fn proof(&self, record: &StoredGrant, cancellation: &CancellationToken) -> bool {
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => false,
            valid = tokio::time::timeout(self.config.validation_timeout, self.runtime.validate(record, cancellation.clone())) => valid.unwrap_or(false),
        }
    }

    async fn refresh(&self, client: &str, fields: &Fields) -> Reply {
        let submitted = fields
            .get("refresh_token")
            .filter(|value| opaque(value))
            .ok_or(REFRESH)?;
        if !self.resource_matches(fields) {
            return Err(REFRESH);
        }
        scope(fields)?;
        let hash = digest(submitted);
        let retry = self.config.refresh_retry.as_millis() as u64;
        let stamp = (self.config.clock)();
        let now = stamp / 1000;
        let action = {
            let mut state = self.state.lock().unwrap();
            if state.storage_failed {
                return Err(STORAGE);
            }
            if let Some(spent) = state
                .spent
                .get(&hash)
                .filter(|spent| spent.record.client == client)
            {
                let result = spent.result.borrow().clone();
                let live = state
                    .grants
                    .get(&spent.record.owner)
                    .filter(|grant| grant.record.expires > now);
                match (live, result) {
                    (Some(_), RefreshResult::Pending) => Rotation::Join(spent.result.subscribe()),
                    (Some(_), RefreshResult::Issued(tokens) | RefreshResult::Unsaved(tokens))
                        if stamp.saturating_sub(spent.record.at) <= retry
                            && state.refresh.contains_key(&digest(&tokens.refresh)) =>
                    {
                        if spent.restored {
                            let hash = digest(&tokens.access);
                            let again = RefreshDigest {
                                digest: hash.clone(),
                                owner: spent.record.owner.clone(),
                                client: spent.record.client.clone(),
                                expires: tokens.expires,
                            };
                            state.access.insert(hash, again);
                        }
                        Rotation::Reply(tokens)
                    }
                    (Some(grant), _)
                        if spent.restored
                            && stamp.saturating_sub(spent.record.at) <= retry
                            && grant.spent.back() == Some(&hash) =>
                    {
                        return Err(REFRESH)
                    }
                    _ => {
                        let owner = spent.record.owner.clone();
                        Rotation::Revoke(state.remove(&owner))
                    }
                }
            } else {
                let record = state
                    .refresh
                    .get(&hash)
                    .filter(|record| record.client == client && record.expires > now)
                    .cloned()
                    .ok_or(REFRESH)?;
                let grant = state
                    .grants
                    .get_mut(&record.owner)
                    .filter(|grant| grant.record.expires > now)
                    .ok_or(REFRESH)?;
                let cancellation = CancellationToken::new();
                grant.refreshing = Some(cancellation.clone());
                grant.spent.push_back(hash.clone());
                let forgotten = if grant.spent.len() > MAX_SPENT {
                    grant.spent.pop_front()
                } else {
                    None
                };
                let current = grant.record.clone();
                if let Some(forgotten) = forgotten {
                    state.spent.remove(&forgotten);
                }
                state.refresh.remove(&hash);
                let result = watch::channel(RefreshResult::Pending).0;
                state.spent.insert(
                    hash.clone(),
                    Spent {
                        record: SpentDigest {
                            receipt: None,
                            digest: hash.clone(),
                            owner: record.owner.clone(),
                            client: client.to_owned(),
                            at: stamp,
                        },
                        restored: false,
                        result: result.clone(),
                    },
                );
                let grace = now + self.config.access_grace.as_secs();
                for token in state
                    .access
                    .values_mut()
                    .filter(|token| token.owner == record.owner)
                {
                    token.expires = token.expires.min(grace);
                }
                Rotation::Start(current, cancellation, result)
            }
        };
        match action {
            Rotation::Reply(tokens) => Ok(tokens.reply(now)),
            Rotation::Revoke(record) => {
                if let Some(record) = record {
                    self.persist();
                    self.runtime.revoked(&record, GrantEnd::Replay).await;
                }
                Err(REFRESH)
            }
            Rotation::Join(result) => self.await_refresh(result).await,
            Rotation::Start(record, cancellation, results) => {
                let receiver = results.subscribe();
                let provider = self.clone();
                tokio::spawn(async move {
                    provider.rotate(record, cancellation, results).await;
                });
                self.await_refresh(receiver).await
            }
        }
    }

    async fn rotate(
        &self,
        mut record: StoredGrant,
        cancellation: CancellationToken,
        result: watch::Sender<RefreshResult>,
    ) {
        if self.proof(&record, &cancellation).await {
            let issued = {
                let mut state = self.state.lock().unwrap();
                let current = !cancellation.is_cancelled()
                    && state
                        .grants
                        .get(&record.id)
                        .is_some_and(|g| g.record.expires > self.now());
                let tokens = if current {
                    state
                        .issue(&mut record, self.now(), self.config.grant_idle.as_secs())
                        .ok()
                } else {
                    None
                };
                if tokens.is_some() {
                    let now = self.now();
                    let grant = state.grants.get_mut(&record.id).unwrap();
                    grant.record = record.clone();
                    grant.refreshing = None;
                    let last = grant.spent.back().cloned();
                    if let (Some(hash), Some(pair)) = (last, tokens.as_ref()) {
                        state.spent.get_mut(&hash).unwrap().record.receipt =
                            Some((pair.access.clone(), pair.refresh.clone(), pair.expires));
                    }
                    state.last_used.insert(record.id.clone(), now);
                }
                tokens
            };
            if let Some(tokens) = issued {
                if self.persist() {
                    result.send_replace(RefreshResult::Issued(tokens));
                } else {
                    result.send_replace(RefreshResult::Unsaved(tokens));
                }
                return;
            }
        }
        self.revoke_connection(&record.id, GrantEnd::RefreshFailed)
            .await;
        result.send_replace(RefreshResult::Failed);
    }

    async fn await_refresh(&self, mut results: watch::Receiver<RefreshResult>) -> Reply {
        loop {
            let result = results.borrow_and_update().clone();
            match result {
                RefreshResult::Pending => results.changed().await.map_err(|_| PROOF)?,
                RefreshResult::Issued(tokens) => return Ok(tokens.reply(self.now())),
                RefreshResult::Failed => return Err(PROOF),
                RefreshResult::Unsaved(_) => return Err(STORAGE),
            }
        }
    }
}

enum Rotation {
    Start(StoredGrant, CancellationToken, watch::Sender<RefreshResult>),
    Join(watch::Receiver<RefreshResult>),
    Reply(Tokens),
    Revoke(Option<StoredGrant>),
}

struct FlightGuard {
    provider: Enrollment,
    owner: Uuid,
    approval: bool,
    armed: bool,
    cancellation: CancellationToken,
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.cancellation.cancel();
        let provider = self.provider.clone();
        let owner = self.owner;
        let approval = self.approval;
        tokio::spawn(async move {
            provider.runtime.abandon(owner).await;
            let mut state = provider.state.lock().unwrap();
            if approval {
                state.approvals.remove(&owner);
            } else {
                state.exchanges.remove(&owner);
            }
        });
    }
}

impl ProviderState {
    fn issue(
        &mut self,
        record: &mut StoredGrant,
        now: u64,
        idle: u64,
    ) -> Result<Tokens, OAuthError> {
        let access = secret()?;
        let refresh = secret()?;
        record.expires = record.hard.min(now + idle);
        let expires = record.expires.min(now + 600);
        let token = RefreshDigest {
            digest: digest(&access),
            owner: record.id.clone(),
            client: record.client.clone(),
            expires,
        };
        self.access.insert(token.digest.clone(), token);
        let token = RefreshDigest {
            digest: digest(&refresh),
            owner: record.id.clone(),
            client: record.client.clone(),
            expires: record.expires,
        };
        self.refresh.insert(token.digest.clone(), token);
        Ok(Tokens {
            access,
            refresh,
            expires,
        })
    }

    fn remove(&mut self, owner: &str) -> Option<StoredGrant> {
        let grant = self.grants.remove(owner)?;
        self.last_used.remove(owner);
        self.transient_display.remove(owner);
        self.transient_names.remove(owner);
        if let Some(token) = grant.refreshing {
            token.cancel();
        }
        self.access.retain(|_, token| token.owner != owner);
        self.refresh.retain(|_, token| token.owner != owner);
        self.spent.retain(|_, spent| spent.record.owner != owner);
        Some(grant.record)
    }

    // A dynamic registration without consent is disposable. Active clients
    // must remain resolvable for refresh and for the lifetime of a code.
    fn make_registration_room(&mut self, limit: usize) {
        let protected = self
            .codes
            .values()
            .map(|r| &r.client)
            .chain(
                self.approvals
                    .values()
                    .chain(self.exchanges.values())
                    .map(|r| &r.client),
            )
            .chain(self.grants.values().map(|r| &r.record.client))
            .collect::<std::collections::HashSet<_>>();
        let pending = self
            .clients
            .iter()
            .filter(|(id, _)| !protected.contains(id));
        if pending.clone().count() >= limit {
            if let Some(oldest) = pending
                .min_by_key(|(_, client)| client.last_used)
                .map(|(id, _)| id.clone())
            {
                self.clients.remove(&oldest);
            }
        }
    }

    fn reap_clients(&mut self, now: u64) {
        let active = self
            .codes
            .values()
            .map(|code| &code.client)
            .chain(
                self.approvals
                    .values()
                    .chain(self.exchanges.values())
                    .map(|flight| &flight.client),
            )
            .chain(self.grants.values().map(|grant| &grant.record.client))
            .collect::<std::collections::HashSet<_>>();
        self.clients.retain(|id, client| {
            if active.contains(id) {
                client.last_used = now;
            }
            client.last_used.saturating_add(CLIENT_IDLE) > now
        });
    }

    fn snapshot(&self, stamp: u64) -> GrantSnapshot {
        let now = stamp / 1000;
        let mut snapshot = GrantSnapshot {
            saved_at: stamp,
            ..GrantSnapshot::default()
        };
        for grant in self
            .grants
            .values()
            .filter(|grant| grant.record.expires > now && grant.persist)
        {
            let owner = &grant.record.id;
            snapshot.grants.push(grant.record.clone());
            if let Some(client) = self.clients.get(&grant.record.client) {
                if !snapshot
                    .clients
                    .iter()
                    .any(|entry| entry.metadata.client_id == client.metadata.client_id)
                {
                    snapshot.clients.push(client.clone());
                }
            }
            snapshot.refresh.extend(
                self.refresh
                    .values()
                    .filter(|token| &token.owner == owner)
                    .cloned(),
            );
            for digest in grant
                .spent
                .iter()
                .skip(grant.spent.len().saturating_sub(STORED_SPENT))
            {
                let Some(spent) = self.spent.get(digest) else {
                    continue;
                };
                if matches!(*spent.result.borrow(), RefreshResult::Pending)
                    && grant.refreshing.is_some()
                    && grant.spent.back() == Some(digest)
                {
                    snapshot.refresh.push(RefreshDigest {
                        digest: digest.clone(),
                        owner: owner.clone(),
                        client: spent.record.client.clone(),
                        expires: grant.record.expires,
                    });
                } else {
                    let mut row = spent.record.clone();
                    if grant.spent.back() != Some(digest) {
                        row.receipt = None;
                    }
                    snapshot.spent.push(row);
                }
            }
        }
        snapshot
    }

    fn restore(&mut self, config: &EnrollmentConfig, snapshot: GrantSnapshot) {
        let now = (config.clock)() / 1000;
        for mut client in snapshot.clients {
            if client
                .metadata
                .redirect_uris
                .iter()
                .all(|uri| config.callbacks.allowed(uri))
            {
                client.last_used = now;
                self.clients
                    .insert(client.metadata.client_id.clone(), client);
            }
        }
        for mut record in snapshot.grants {
            if record.expires <= now
                || record.hard <= now
                || !(self.clients.contains_key(&record.client)
                    || config.discovery.cimd && record.client.starts_with("https://"))
                || !snapshot.refresh.iter().any(|token| {
                    token.owner == record.id && token.client == record.client && token.expires > now
                })
            {
                continue;
            }
            record.hard = record.hard.min(now + config.grant_lifetime.as_secs());
            record.expires = record
                .expires
                .min(record.hard)
                .min(now + config.grant_idle.as_secs());
            self.grants.insert(
                record.id.clone(),
                Grant {
                    record,
                    persist: true,
                    spent: VecDeque::new(),
                    refreshing: None,
                },
            );
        }
        for token in snapshot.refresh {
            if token.expires > now
                && self
                    .grants
                    .get(&token.owner)
                    .is_some_and(|grant| grant.record.client == token.client)
            {
                self.refresh.insert(token.digest.clone(), token);
            }
        }
        for record in snapshot.spent {
            if let Some(grant) = self
                .grants
                .get_mut(&record.owner)
                .filter(|grant| grant.record.client == record.client)
            {
                grant.spent.push_back(record.digest.clone());
                if grant.spent.len() > STORED_SPENT {
                    if let Some(old) = grant.spent.pop_front() {
                        self.spent.remove(&old);
                    }
                }
                let receipt = record
                    .receipt
                    .as_ref()
                    .and_then(|(access, refresh, expires)| {
                        if (config.clock)().saturating_sub(record.at)
                            > config.refresh_retry.as_millis() as u64
                            || *expires <= now
                            || *expires > grant.record.expires
                            || !opaque(access)
                            || !opaque(refresh)
                            || !self.refresh.get(&digest(refresh)).is_some_and(|r| {
                                r.owner == record.owner && r.client == record.client
                            })
                        {
                            return None;
                        }
                        // The access token of before holds again only for the client that shows that it never got it.
                        Some(RefreshResult::Issued(Tokens {
                            access: access.clone(),
                            refresh: refresh.clone(),
                            expires: *expires,
                        }))
                    });
                self.spent.insert(
                    record.digest.clone(),
                    Spent {
                        record,
                        restored: true,
                        result: watch::channel(receipt.unwrap_or(RefreshResult::Failed)).0,
                    },
                );
            }
        }
    }
}

fn scope(fields: &Fields) -> Result<(), OAuthError> {
    if fields.get("scope").is_some_and(|value| value != SCOPE) {
        Err(SCOPE_ERROR)
    } else {
        Ok(())
    }
}

fn secret() -> Result<String, OAuthError> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| OAuthError {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        code: "server_error",
        description: "Internal Server Error",
    })?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn opaque(token: &str) -> bool {
    token.len() == 43
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}

fn digest(token: &str) -> String {
    format!("{:x}", Sha256::digest(token))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Default)]
struct RateLimits {
    service: HashMap<&'static str, Bucket>,
    clients: HashMap<String, Bucket>,
    connections: HashMap<String, Bucket>,
}

enum Full {
    Member(usize),
    Everybody,
}

#[derive(Default)]
struct Bucket {
    count: u64,
    reset: u64,
}

struct Rate {
    scope: &'static str,
    limit: u64,
    count: u64,
    seconds: u64,
    token: bool,
}

impl Rate {
    fn exceeded(&self) -> bool {
        self.count > self.limit
    }

    fn apply(&self, mut response: Response) -> Response {
        let headers: &mut HeaderMap = response.headers_mut();
        for (name, value) in [
            ("ratelimit-limit", self.limit),
            ("ratelimit-remaining", self.limit.saturating_sub(self.count)),
            ("ratelimit-reset", self.seconds),
        ] {
            headers.insert(name, value.to_string().parse().unwrap());
        }
        if !self.token {
            let window = if self.scope == "register" { 3600 } else { 900 };
            headers.insert(
                "ratelimit-policy",
                format!("{};w={window}", self.limit).parse().unwrap(),
            );
        }
        if self.exceeded() {
            headers.insert("retry-after", self.seconds.to_string().parse().unwrap());
        }
        response
    }

    fn refuse(&mut self) -> Response {
        let who = match self.scope {
            "connection" => "connection",
            "login" => "service (sign-in exchanges)",
            "client" => "client",
            _ => "service (requests without a valid refresh token)",
        };
        self.apply(json_reply(StatusCode::TOO_MANY_REQUESTS, json!({
            "error":"too_many_requests",
            "error_description": format!("Token request limit reached for this {who}. Retry after {} seconds.", self.seconds),
            "limit_scope":self.scope,"limit":self.limit,"window_seconds":900,"retry_after_seconds":self.seconds,
        })))
    }
}

impl Bucket {
    fn charge(
        &mut self,
        scope: &'static str,
        limit: u64,
        window: u64,
        now: u64,
        token: bool,
    ) -> Rate {
        if self.reset <= now {
            self.reset = now.saturating_add(window);
            self.count = 0;
        }
        self.count = self.count.saturating_add(1);
        Rate {
            scope,
            limit,
            count: self.count,
            seconds: self.reset.saturating_sub(now).div_ceil(1000).max(1),
            token,
        }
    }
}

impl Enrollment {
    fn charge(
        &self,
        scope: &'static str,
        connection: Option<String>,
        limit: u64,
        window: u64,
    ) -> Rate {
        let mut state = self.state.lock().unwrap();
        let now = (self.config.clock)();
        if let Some(connection) = connection {
            state
                .rate
                .connections
                .retain(|_, bucket| bucket.reset > now);
            return state
                .rate
                .connections
                .entry(connection)
                .or_default()
                .charge(scope, limit, window, now, true);
        }
        state
            .rate
            .service
            .entry(scope)
            .or_default()
            .charge(scope, limit, window, now, false)
    }

    /// Requests to connect are counted for the person who is signed in, and for everybody together only while nobody is:
    /// what strangers ask for does not use up what a member may ask for. The wait for a connection that is being made is
    /// no new request.
    fn authorize_rate(&self, member: Option<&str>) -> Rate {
        let person = member.map(|member| format!("authorize:{member}"));
        self.charge("authorize", person, 100, TOKEN_WINDOW_MS)
    }

    /// Why no further connection of this member would be made, if so. Asked before the person approves one.
    fn registration_limit(&self) -> usize {
        self.runtime
            .account_count()
            .map_or(20, |n| n.saturating_mul(3).clamp(20, MAX_GRANTS))
    }
    fn member_limit(&self) -> usize {
        self.config
            .member_limit
            .as_ref()
            .map_or(self.config.max_grants_per_member, |limit| limit())
    }
    fn connection_limit(&self) -> usize {
        self.runtime
            .account_count()
            .map_or(self.config.max_grants, |n| {
                n.saturating_mul(self.member_limit())
                    .min(self.config.max_grants)
            })
    }
    fn full(&self, member: &str) -> Option<Full> {
        let account = self.runtime.account_key(member);
        let member = account.as_str();
        let state = self.state.lock().unwrap();
        let held = state
            .grants
            .values()
            .filter(|grant| {
                let extra = grant.record.extra.as_deref();
                extra
                    .and_then(|extra| self.runtime.member_key(extra))
                    .as_deref()
                    == Some(member)
            })
            .count();
        // What the person can do something about comes first.
        if held >= self.member_limit() {
            return Some(Full::Member(held));
        }
        (!self.config.allow_replacement && state.grants.len() >= self.connection_limit())
            .then_some(Full::Everybody)
    }

    fn token_rate(&self, fields: Option<&Fields>) -> Rate {
        let now = (self.config.clock)();
        let kind = fields
            .and_then(|fields| fields.get("grant_type"))
            .map(String::as_str);
        let client = fields
            .and_then(|fields| fields.get("client_id"))
            .map(String::as_str)
            .filter(|client| client.len() <= 2048)
            .unwrap_or_default();
        let mut state = self.state.lock().unwrap();
        if kind == Some("authorization_code") {
            if let Some(owner) = fields
                .and_then(|f| f.get("code"))
                .filter(|value| opaque(value))
                .and_then(|value| state.codes.get(&digest(value)))
                .filter(|record| record.client == client && record.expires > now / 1000)
                .map(|r| r.owner)
            {
                drop(state);
                return self.charge("login", Some(format!("code:{owner}")), 120, TOKEN_WINDOW_MS);
            }
            let limits = &mut state.rate;
            return limits.service.entry("login").or_default().charge(
                "login",
                120,
                TOKEN_WINDOW_MS,
                now,
                true,
            );
        }
        if kind == Some("refresh_token") {
            if let Some(token) = fields
                .and_then(|fields| fields.get("refresh_token"))
                .filter(|token| opaque(token))
            {
                let hash = digest(token);
                let owner = state
                    .refresh
                    .get(&hash)
                    .filter(|token| token.client == client)
                    .map(|token| &token.owner)
                    .or_else(|| {
                        state
                            .spent
                            .get(&hash)
                            .filter(|spent| spent.record.client == client)
                            .map(|spent| &spent.record.owner)
                    });
                if let Some(owner) = owner
                    .filter(|owner| {
                        state
                            .grants
                            .get(*owner)
                            .is_some_and(|grant| grant.record.expires > now / 1000)
                    })
                    .cloned()
                {
                    drop(state);
                    return self.charge("connection", Some(owner), 600, TOKEN_WINDOW_MS);
                }
            }
        }
        let limits = &mut state.rate;
        let unauth = limits.service.entry("unauthenticated").or_default().charge(
            "unauthenticated",
            120,
            TOKEN_WINDOW_MS,
            now,
            true,
        );
        if unauth.exceeded() || fields.is_none() {
            return unauth;
        }
        limits.clients.retain(|_, bucket| bucket.reset > now);
        let key = if limits.clients.len() >= 4096 && !limits.clients.contains_key(client) {
            "*overflow"
        } else {
            client
        };
        limits.clients.entry(key.to_owned()).or_default().charge(
            "client",
            30,
            TOKEN_WINDOW_MS,
            now,
            true,
        )
    }
}

/// Presentation only. Expiry is in milliseconds, observations in provider seconds.
#[derive(Default)]
pub struct PortalGrant {
    pub id: String,
    pub client: String,
    pub expires: u64,
    pub host: String,
    pub created: Option<u64>,
    pub last_used: Option<u64>,
    /// What the person calls it. Empty when they gave it no name.
    pub name: String,
}

/// The longest name a person gives a connection.
pub const NAME_CHARS: usize = 40;

/// A name as it is kept: one line, no sign that is not seen or turns the reading direction. `None` when it cannot be one.
fn clean_name(name: &str) -> Option<String> {
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
    };
    if name.chars().any(hidden) {
        return None;
    }
    let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
    (name.chars().count() <= NAME_CHARS).then_some(name)
}

/// What kind of AI client a registered callback host stands for.
pub fn client_label(host: &str) -> &'static str {
    match host {
        "claude.ai" | "claude.com" => "Claude",
        "chatgpt.com" | "chat.openai.com" | "openai.com" => "ChatGPT",
        _ => "Unrecognized client",
    }
}

/// The one name of every connection of a person, as every page and viewer shows it: what the person called it, or its kind,
/// numbered in the order the connections were made. Two that would read alike carry the start of their client digest as well.
pub fn client_names(grants: &[PortalGrant]) -> HashMap<String, String> {
    let mut order: Vec<&PortalGrant> = grants.iter().collect();
    order.sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
    let mut kinds = HashMap::<&str, usize>::new();
    let mut names: Vec<(&PortalGrant, String)> = Vec::new();
    for grant in order {
        let kind = client_label(&grant.host);
        let nth = kinds.entry(kind).or_default();
        *nth += 1;
        names.push((
            grant,
            if !grant.name.is_empty() {
                grant.name.clone()
            } else if *nth == 1 {
                kind.to_owned()
            } else {
                format!("{kind} {nth}")
            },
        ));
    }
    let mut seen = HashMap::<String, usize>::new();
    for (_, name) in &names {
        *seen.entry(name.to_lowercase()).or_default() += 1;
    }
    names
        .into_iter()
        .map(|(grant, name)| {
            let alike = seen[&name.to_lowercase()] > 1;
            let name = if alike {
                format!("{name} ({})", &grant.id[..grant.id.len().min(8)])
            } else {
                name
            };
            (grant.id.clone(), name)
        })
        .collect()
}

fn callback_host(policy: &CallbackPolicy, redirect: &str) -> String {
    if !policy.allowed(redirect) {
        return String::new();
    }
    Url::parse(redirect)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .unwrap_or_default()
}

#[test]
fn portal_metadata_only_includes_allowed_hosts() {
    let policy = CallbackPolicy::new(&[]).unwrap();
    assert_eq!(
        callback_host(&policy, "https://claude.ai/api/mcp/auth_callback"),
        "claude.ai"
    );
    assert_eq!(
        callback_host(&policy, "https://chatgpt.com/connector/oauth/private-id"),
        "chatgpt.com"
    );
    assert!(callback_host(&policy, "https://claude.ai.invalid/secret").is_empty());
}
