//! OAuth discovery, callback policy and the legacy encrypted grant record.
use axum::{extract::State, response::IntoResponse, routing::get, Json, Router};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use reach_state::{
    legacy::{open_envelope, seal_envelope, OAUTH_AAD},
    StateStore, Txn,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io;
use subtle::ConstantTimeEq;
use url::Url;

const SCOPE: &str = "mcp:tools";
const METADATA: &str = "/.well-known/oauth-protected-resource";
const GRANT_KEY: &str = "oauth-grants.key";
const GRANT_DATA: &str = "oauth-grants.enc";
const RECEIPTS: &str = "rotation-receipts";
const RECEIPT_AAD: &[u8] = b"reach-grant-rotation-v1";
const JS_SAFE: u64 = (1 << 53) - 1;

#[derive(Clone)]
pub struct Discovery {
    resource: String,
    issuer: String,
    cimd: bool,
}

impl Discovery {
    pub fn new(resource: &str, cimd: bool) -> Result<Self, &'static str> {
        let url = Url::parse(resource).map_err(|_| "Exact HTTPS MCP resource required")?;
        if url.scheme() != "https"
            || url.path() != "/mcp"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.as_str() != resource
        {
            return Err("Exact HTTPS MCP resource required");
        }
        Ok(Self {
            resource: resource.to_owned(),
            issuer: url.origin().ascii_serialization(),
            cimd,
        })
    }

    pub fn resource_metadata(&self) -> Value {
        json!({"resource":self.resource,"authorization_servers":[self.issuer],
            "bearer_methods_supported":["header"],"scopes_supported":[SCOPE]})
    }

    pub fn authorization_metadata(&self) -> Value {
        let mut metadata = json!({
            "issuer":self.issuer,
            "authorization_endpoint":format!("{}/authorize", self.issuer),
            "response_types_supported":["code"],
            "code_challenge_methods_supported":["S256"],
            "token_endpoint":format!("{}/token", self.issuer),
            "token_endpoint_auth_methods_supported":["none"],
            "grant_types_supported":["authorization_code","refresh_token"],
            "scopes_supported":[SCOPE],
            "revocation_endpoint":format!("{}/revoke", self.issuer),
            "revocation_endpoint_auth_methods_supported":["none"],
            "registration_endpoint":format!("{}/register", self.issuer),
            "authorization_response_iss_parameter_supported":true,
        });
        if self.cimd {
            metadata["client_id_metadata_document_supported"] = json!(true);
        }
        metadata
    }

    /// Mount with the authorization provider that implements the advertised endpoints.
    pub fn router(&self) -> Router {
        Router::new()
            .route(METADATA, get(resource_metadata))
            .route(&format!("{METADATA}/mcp"), get(resource_metadata))
            .route(
                "/.well-known/oauth-authorization-server",
                get(authorization_metadata),
            )
            .with_state(self.clone())
    }
}

async fn resource_metadata(State(config): State<Discovery>) -> impl IntoResponse {
    (
        [("cache-control", "no-store")],
        Json(config.resource_metadata()),
    )
}

async fn authorization_metadata(State(config): State<Discovery>) -> impl IntoResponse {
    (
        [("cache-control", "no-store")],
        Json(config.authorization_metadata()),
    )
}

#[derive(Clone)]
pub struct CallbackPolicy {
    exact_https: Vec<String>,
}

impl CallbackPolicy {
    pub fn new(configured: &[String]) -> Result<Self, &'static str> {
        let mut exact_https: Vec<_> = [
            "https://chatgpt.com/connector_platform_oauth_redirect",
            "https://claude.ai/api/mcp/auth_callback",
            "https://claude.com/api/mcp/auth_callback",
            "https://www.cursor.com/agents/mcp/oauth/callback",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        if configured.len() > 16 {
            return Err("Trusted redirect configuration exceeds capacity");
        }
        for value in configured {
            match parse_callback(value) {
                Some(url) if url.scheme() == "https" => exact_https.push(value.clone()),
                Some(url) if loopback(&url) && url.port().is_none() => {}
                _ => return Err("Exact HTTPS or port-free HTTP loopback template required"),
            }
        }
        Ok(Self { exact_https })
    }

    pub fn allowed(&self, value: &str) -> bool {
        let Some(url) = parse_callback(value) else {
            return false;
        };
        self.exact_https.iter().any(|exact| exact == value)
            || loopback(&url)
            || value
                .strip_prefix("https://chatgpt.com/connector/oauth/")
                .is_some_and(|suffix| {
                    (1..=200).contains(&suffix.len())
                        && suffix
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
                })
    }

    pub fn registered(&self, registered: &[String], requested: &str) -> bool {
        if !self.allowed(requested) {
            return false;
        }
        let requested_url = parse_callback(requested).unwrap();
        registered
            .iter()
            .filter(|value| self.allowed(value))
            .any(|value| {
                if value == requested {
                    return true;
                }
                let url = parse_callback(value).unwrap();
                loopback(&url)
                    && loopback(&requested_url)
                    && url.host_str() == requested_url.host_str()
                    && url.path() == requested_url.path()
            })
    }
}

fn parse_callback(value: &str) -> Option<Url> {
    if value.len() > 2048 || value.contains(['?', '#']) {
        return None;
    }
    let url = Url::parse(value).ok()?;
    (url.as_str() == value
        && url.username().is_empty()
        && url.password().is_none()
        && url.port() != Some(0))
    .then_some(url)
}

fn loopback(url: &Url) -> bool {
    let path = url.path();
    url.scheme() == "http"
        && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
        && path.len() <= 128
        && path.starts_with('/')
        && !path.contains("//")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._~-".contains(&b))
}

/// Validate the OAuth code challenge without including either value in an error.
pub fn verify_s256(verifier: &str, challenge: &str) -> bool {
    let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier));
    bool::from(expected.as_bytes().ct_eq(challenge.as_bytes()))
}

#[derive(Clone)]
pub struct GrantStore {
    store: StateStore,
    namespace: String,
}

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
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct StoredClient {
    pub metadata: ClientMetadata,
    pub last_used: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientMetadata {
    pub client_id: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_value"
    )]
    pub client_id_issued_at: Option<u64>,
    pub redirect_uris: Vec<String>,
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

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshDigest {
    pub digest: String,
    pub owner: String,
    pub client: String,
    pub expires: u64,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpentDigest {
    // Only the sealed receipt file carries bearer material. The digest ledger stays safe to inspect.
    #[serde(skip)]
    receipt: Option<(String, String, u64)>,
    pub digest: String,
    pub owner: String,
    pub client: String,
    pub at: u64,
}

fn valid_id(text: &str) -> bool {
    (1..=2048).contains(&text.len()) && text.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn hex_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn invalid_grants() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "Invalid OAuth grant state")
}

impl GrantSnapshot {
    fn validate(&self) -> io::Result<()> {
        let valid = self.saved_at <= JS_SAFE
            && self.clients.len() <= MAX_GRANTS + 512
            && self.grants.len() <= MAX_GRANTS
            && self.refresh.len() <= MAX_GRANTS * 4
            && self.spent.len() <= MAX_GRANTS * 128
            && self.clients.iter().all(|client| {
                let metadata = &client.metadata;
                valid_id(&metadata.client_id)
                    && metadata
                        .client_id_issued_at
                        .is_none_or(|time| time <= JS_SAFE)
                    && client.last_used <= JS_SAFE
                    && metadata.redirect_uris.len() <= 4
                    && metadata
                        .redirect_uris
                        .iter()
                        .all(|uri| uri.encode_utf16().count() <= 2048)
            })
            && self.grants.iter().all(|grant| {
                valid_id(&grant.id)
                    && valid_id(&grant.client)
                    && grant.expires <= JS_SAFE
                    && grant.hard <= JS_SAFE
                    && grant
                        .extra
                        .as_ref()
                        .is_none_or(|extra| (1..=512).contains(&extra.encode_utf16().count()))
            })
            && self
                .refresh
                .iter()
                .all(|refresh| hex_digest(&refresh.digest) && refresh.expires <= JS_SAFE)
            && self
                .spent
                .iter()
                .all(|spent| hex_digest(&spent.digest) && spent.at <= JS_SAFE);
        if valid {
            Ok(())
        } else {
            Err(invalid_grants())
        }
    }
}

impl GrantStore {
    pub fn new(store: StateStore, namespace: String) -> Self {
        Self { store, namespace }
    }

    fn key(&self, txn: &Txn) -> io::Result<[u8; 32]> {
        txn.get(&self.namespace, GRANT_KEY)?
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(invalid_grants)
    }

    fn read(&self, txn: &Txn) -> io::Result<Option<GrantSnapshot>> {
        let Some(bytes) = txn.get(&self.namespace, GRANT_DATA)? else {
            return Ok(None);
        };
        let decoded =
            open_envelope(&self.key(txn)?, OAUTH_AAD, bytes).map_err(|_| invalid_grants())?;
        let mut snapshot: GrantSnapshot =
            serde_json::from_value(decoded).map_err(|_| invalid_grants())?;
        snapshot.validate()?;
        if let Some(bytes) = txn.get(&self.namespace, RECEIPTS)? {
            let mut receipts = open_envelope(&self.key(txn)?, RECEIPT_AAD, bytes)?;
            for spent in &mut snapshot.spent {
                if let Some(pair) = receipts.get_mut(&spent.digest) {
                    spent.receipt =
                        Some(serde_json::from_value(pair.take()).map_err(|_| invalid_grants())?);
                }
            }
        }
        Ok(Some(snapshot))
    }

    pub fn load(&self) -> io::Result<Option<GrantSnapshot>> {
        self.read(&*self.store.begin_read()?)
    }

    /// For a backup that is being restored: the connections stay as they are `now`, so one that was ended after the backup
    /// was taken does not come back and a refresh token used since is not good again. An empty live store also supersedes the backup.
    /// When they cannot be read any more, nobody can tell which of the backup's were ended since. Then none is good: every AI
    /// client connects anew, and the restore itself is not refused, because it may be what repairs the server (`false`).
    pub fn carry(&self, now: &Txn, restored: &mut Txn) -> io::Result<bool> {
        if self.read(now).is_err() {
            restored.delete(&self.namespace, GRANT_DATA)?;
            restored.delete(&self.namespace, RECEIPTS)?;
            for root in [self.display_root(), self.name_root()] {
                for id in restored.keys(&root)? {
                    restored.delete(&root, &id)?;
                }
            }
            return Ok(false);
        }
        restored.copy_namespace(now, &self.namespace)?;
        restored.copy_namespace(now, &self.display_root())?;
        restored.copy_namespace(now, &self.name_root())?;
        Ok(true)
    }

    /// Creates the sealing key on a first start. An existing key is never replaced, and grants without their key
    /// are an error: a new key would make them unreadable and the service would silently forget its clients.
    pub fn ensure_key(&self) -> io::Result<()> {
        let mut txn = self.store.begin()?;
        if txn.get(&self.namespace, GRANT_KEY)?.is_some() {
            return Ok(());
        }
        if txn.get(&self.namespace, GRANT_DATA)?.is_some() {
            return Err(invalid_grants());
        }
        let mut key = [0u8; 32];
        getrandom::fill(&mut key)
            .map_err(|_| io::Error::other("random bytes unavailable for the OAuth grant key"))?;
        txn.put(&self.namespace, GRANT_KEY, key.to_vec())?;
        txn.commit()
    }

    // Opaque files avoid the global .json/.enc startup validators. Only the
    // portal opens these envelopes, authenticated independently per grant.
    fn display_root(&self) -> String {
        format!("grant-display/{}", self.namespace)
    }

    fn displays(&self, rows: &mut [PortalGrant]) -> io::Result<()> {
        let txn = self.store.begin_read()?;
        let key = self.key(&txn)?;
        for row in rows {
            if let Ok(Some(bytes)) = txn.get(&self.name_root(), &row.id) {
                if let Ok(value) = open_envelope(&key, &name_aad(&row.id), bytes) {
                    row.name = value["name"].as_str().unwrap_or_default().into();
                }
            }
            let Ok(Some(bytes)) = txn.get(&self.display_root(), &row.id) else {
                continue;
            };
            if let Ok(value) = open_envelope(&key, &display_aad(&row.id), bytes) {
                row.host = value["host"].as_str().unwrap_or_default().into();
                row.created = value["created"].as_u64();
            }
        }
        Ok(())
    }

    fn name_root(&self) -> String {
        format!("grant-name/{}", self.namespace)
    }

    /// What the person calls this connection. It stands beside the grant and is no part of it: nothing of the grant changes.
    fn name_display(&self, id: &str, name: &str) -> io::Result<()> {
        let mut txn = self.store.begin()?;
        if name.is_empty() {
            txn.delete(&self.name_root(), id)?;
        } else {
            let sealed = seal_envelope(&self.key(&txn)?, &name_aad(id), &json!({"name":name}))?;
            txn.put(&self.name_root(), id, sealed)?;
        }
        txn.commit()
    }

    fn prune_displays(&self, txn: &mut Txn, grants: &[StoredGrant]) -> io::Result<()> {
        for root in [self.display_root(), self.name_root()] {
            for id in txn.keys(&root)? {
                if !grants.iter().any(|g| g.id == id) {
                    txn.delete(&root, &id)?;
                }
            }
        }
        Ok(())
    }

    /// Update a migrated grant file under the same transaction lock used for reading.
    pub fn change<T>(
        &self,
        apply: impl FnOnce(&mut GrantSnapshot) -> io::Result<T>,
    ) -> io::Result<T> {
        self.update(apply, None)
    }

    fn update<T>(
        &self,
        apply: impl FnOnce(&mut GrantSnapshot) -> io::Result<T>,
        display: Option<(&str, &str, u64)>,
    ) -> io::Result<T> {
        let mut txn = self.store.begin()?;
        let mut snapshot = self.read(&txn)?.unwrap_or_default();
        let result = apply(&mut snapshot)?;
        snapshot.validate()?;
        self.prune_displays(&mut txn, &snapshot.grants)?;
        if let Some((id, host, created)) = display {
            if snapshot.grants.iter().any(|g| g.id == id) {
                let value = json!({"host":host,"created":created});
                if let Ok(bytes) = seal_envelope(&self.key(&txn)?, &display_aad(id), &value) {
                    let _ = txn.put(&self.display_root(), id, bytes);
                }
            }
        }
        let mut receipts = serde_json::Map::new();
        for spent in &snapshot.spent {
            if let Some(pair) = &spent.receipt {
                receipts.insert(spent.digest.clone(), json!(pair));
            }
        }
        if receipts.is_empty() {
            txn.delete(&self.namespace, RECEIPTS)?;
        } else {
            let sealed = seal_envelope(&self.key(&txn)?, RECEIPT_AAD, &Value::Object(receipts))?;
            txn.put(&self.namespace, RECEIPTS, sealed)?;
        }
        let value = serde_json::to_value(snapshot).map_err(|_| invalid_grants())?;
        let bytes =
            seal_envelope(&self.key(&txn)?, OAUTH_AAD, &value).map_err(|_| invalid_grants())?;
        txn.put(&self.namespace, GRANT_DATA, bytes)?;
        txn.commit()?;
        Ok(result)
    }
}

mod provider;
pub use provider::{
    client_label, client_names, Approval, Enrollment, EnrollmentConfig, EnrollmentRuntime,
    GrantAuthorizer, GrantEnd, PortalGrant, MAX_GRANTS, NAME_CHARS,
};

impl GrantStore {
    fn save(&self, snapshot: GrantSnapshot, display: Option<(&str, &str, u64)>) -> io::Result<()> {
        self.update(
            |current| {
                *current = snapshot;
                Ok(())
            },
            display,
        )
    }

    fn clear(&self) -> io::Result<()> {
        let mut txn = self.store.begin()?;
        txn.delete(&self.namespace, GRANT_DATA)?;
        txn.delete(&self.namespace, RECEIPTS)?;
        self.prune_displays(&mut txn, &[])?;
        txn.commit()
    }
}

fn name_aad(id: &str) -> Vec<u8> {
    format!("reach-grant-name-v1\0{id}").into_bytes()
}

fn display_aad(id: &str) -> Vec<u8> {
    format!("reach-grant-display-v1\0{id}").into_bytes()
}
