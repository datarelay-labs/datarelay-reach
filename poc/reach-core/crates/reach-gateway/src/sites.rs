//! Registered site records and the trusted workspace's destination checks.
use reach_netproxy::{
    canonical_site_origin, DpPolicy, Mode, Prober, Refusal, Resolver, Target, Unavailable, Verifier,
};
use reach_state::{StateStore, Txn};
use reach_sync::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    net::ToSocketAddrs,
    sync::{mpsc, Arc},
    time::Duration,
};
use uuid::Uuid;

const NAMESPACE: &str = "registered-sites";
const LIMIT: usize = 50;
pub type Status = &'static str;
const INVALID: Status = "INVALID_INPUT";
const UNAVAILABLE: Status = "SITE_UNAVAILABLE";
const STORAGE: Status = "OUTCOME_UNKNOWN";

/// Bounded DNS worker pool admission. A timed-out system call keeps its slot until it exits.
pub struct SystemResolver {
    timeout: Duration,
    active: Arc<Mutex<usize>>,
}

impl SystemResolver {
    pub fn new(timeout: Duration) -> Self {
        Self {
            timeout,
            active: Default::default(),
        }
    }
}

impl Resolver for SystemResolver {
    fn resolve(&self, hostname: &str) -> Result<Vec<String>, Unavailable> {
        let slot = {
            let mut active = self.active.lock().unwrap();
            if *active >= 8 {
                return Err(Unavailable);
            }
            *active += 1;
            DnsSlot(self.active.clone())
        };
        let (tx, rx) = mpsc::sync_channel(1);
        let hostname = hostname.to_owned();
        std::thread::Builder::new()
            .spawn(move || {
                let _slot = slot;
                let answer = (hostname.as_str(), 443)
                    .to_socket_addrs()
                    .map(|addresses| {
                        let mut seen = HashSet::new();
                        addresses.filter_map(|addr| {
                    if matches!(addr, std::net::SocketAddr::V6(addr) if addr.scope_id() != 0) {
                        return Some(String::new());
                    }
                    let ip = addr.ip();
                    seen.insert(ip).then(|| ip.to_string())
                }).take(17).collect()
                    })
                    .map_err(|_| Unavailable);
                let _ = tx.send(answer);
            })
            .map_err(|_| Unavailable)?;
        rx.recv_timeout(self.timeout).map_err(|_| Unavailable)?
    }
}

struct DnsSlot(Arc<Mutex<usize>>);
impl Drop for DnsSlot {
    fn drop(&mut self) {
        *self.0.lock().unwrap() -= 1;
    }
}

#[derive(Clone)]
pub struct Registry {
    store: StateStore,
    destination: Destination,
    operations: Arc<Mutex<HashSet<Operation>>>,
}

#[derive(Clone)]
pub struct Destination {
    policy: Arc<DpPolicy>,
    resolver: Arc<dyn Resolver + Send + Sync>,
    prober: Arc<dyn Prober + Send + Sync>,
}

impl Destination {
    pub fn new(
        policy: Arc<DpPolicy>,
        resolver: Arc<dyn Resolver + Send + Sync>,
        prober: Arc<dyn Prober + Send + Sync>,
    ) -> Self {
        Self {
            policy,
            resolver,
            prober,
        }
    }

    pub async fn prepare(&self, kind: Kind, origin: String) -> Result<Target, Status> {
        self.checked(kind, origin).await?.map_err(|_| INVALID)
    }

    /// The same check, with the reason why an address is not accepted.
    async fn checked(&self, kind: Kind, origin: String) -> Result<Result<Target, Refusal>, Status> {
        let destination = self.clone();
        tokio::task::spawn_blocking(move || {
            let mode = match kind {
                Kind::Generic => Mode::Site,
                Kind::Dp => Mode::Dp,
            };
            let origin = if kind == Kind::Generic {
                canonical_site_origin(&origin)?
            } else {
                origin
            };
            let target = destination.policy.validate(
                mode,
                &origin,
                destination.resolver.as_ref(),
                destination.prober.as_ref(),
            )?;
            // Ensure only an origin and canonical SPKI accepted by the downstream verifier can be used.
            Verifier::new(&target.origin, &target.pin).map_err(|_| Refusal::TlsUntrusted)?;
            Ok(target)
        })
        .await
        .map_err(|_| STORAGE)
    }
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Generic,
    Dp,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Site {
    pub site_id: Uuid,
    pub alias: String,
    pub origin: String,
    pub kind: Kind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    pub created: String,
    pub updated: String,
}

pub struct Entry {
    pub origin: String,
    pub account: Option<String>,
    pub alias: Option<String>,
}

pub struct Change {
    pub alias: Option<String>,
    pub origin: Option<String>,
}

/// The sites a member has on record, for a command that has the state and no Core.
pub fn stored(store: &StateStore, member: &str) -> Result<Vec<Site>, Status> {
    read(&*store.begin_read().map_err(|_| STORAGE)?, &key(member))
}

impl Registry {
    pub fn new(
        store: StateStore,
        policy: Arc<DpPolicy>,
        resolver: Arc<dyn Resolver + Send + Sync>,
        prober: Arc<dyn Prober + Send + Sync>,
    ) -> Self {
        Self {
            store,
            destination: Destination::new(policy, resolver, prober),
            operations: Default::default(),
        }
    }

    pub fn list(&self, member: &str) -> Result<Vec<Site>, Status> {
        stored(&self.store, member)
    }

    pub async fn prepare(&self, kind: Kind, origin: String) -> Result<Target, Status> {
        self.destination.prepare(kind, origin).await
    }

    pub async fn check(&self, kind: Kind, origin: String) -> Result<Target, Refusal> {
        self.destination
            .checked(kind, origin)
            .await
            .unwrap_or(Err(Refusal::TlsUnreachable))
    }

    pub fn reserve(&self, member: &str, site: Option<Uuid>) -> Result<Reservation, Status> {
        let key = (member.to_owned(), site);
        if !self.operations.lock().unwrap().insert(key.clone()) {
            return Err("SITE_BUSY");
        }
        Ok(Reservation {
            registry: self.clone(),
            key,
        })
    }

    pub async fn prepare_entries(
        &self,
        member: &str,
        entries: Vec<Entry>,
        clock: fn() -> u64,
    ) -> Result<Vec<Site>, Status> {
        if entries.is_empty() || entries.len() > LIMIT {
            return Err(INVALID);
        }
        if self.list(member)?.len() + entries.len() > LIMIT {
            return Err("LIMIT_EXCEEDED");
        }
        let mut sites = Vec::with_capacity(entries.len());
        for mut entry in entries {
            // The words before the address, so that a wrong one costs no connection.
            entry.valid()?;
            entry.origin = self.prepare(entry.kind(), entry.origin).await?.origin;
            sites.push(self.made(entry, clock())?);
        }
        Ok(sites)
    }

    /// A new record for an address that was checked.
    pub fn made(&self, entry: Entry, now: u64) -> Result<Site, Status> {
        entry.valid()?;
        let kind = entry.kind();
        let time = iso_date(now);
        Ok(Site {
            site_id: Uuid::new_v4(),
            alias: entry.alias.map_or_else(
                || entry.origin.trim_start_matches("https://").to_owned(),
                |value| value.trim().to_owned(),
            ),
            origin: entry.origin,
            kind,
            account: entry.account,
            created: time.clone(),
            updated: time,
        })
    }

    pub async fn prepare_change(
        &self,
        previous: &Site,
        patch: Change,
        now: u64,
    ) -> Result<Site, Status> {
        let mut site = previous.clone();
        if let Some(alias) = patch.alias {
            if !valid_alias(&alias) {
                return Err(INVALID);
            }
            site.alias = alias.trim().to_owned();
        }
        site.updated = iso_date(now);
        if let Some(origin) = patch.origin {
            site.origin = self.prepare(previous.kind, origin).await?.origin;
        }
        Ok(site)
    }

    pub fn add(&self, member: &str, mut added: Vec<Site>) -> Result<(), Status> {
        let transaction = self.store.begin().map_err(|_| STORAGE)?;
        let key = key(member);
        let mut sites = read(&transaction, &key)?;
        if sites.len() + added.len() > LIMIT {
            return Err("LIMIT_EXCEEDED");
        }
        sites.append(&mut added);
        save(transaction, &key, &sites)
    }

    pub fn disconnect(&self, member: &str, id: &str, now: u64) -> Result<(), Status> {
        let mut tx = self.store.begin().map_err(|_| STORAGE)?;
        let owner = key(member);
        let mut sites = read(&tx, &owner)?;
        let site = sites
            .iter_mut()
            .find(|site| site.site_id.to_string() == id)
            .ok_or(UNAVAILABLE)?;
        let revision = iso_date(now);
        if revision <= site.updated {
            return Err("SITE_BUSY");
        }
        site.updated = revision;
        tx.delete(
            "session-state",
            &format!(
                "{:x}/{}.enc",
                Sha256::digest(member.as_bytes()),
                site.site_id
            ),
        )
        .map_err(|_| STORAGE)?;
        save(tx, &owner, &sites)
    }

    pub fn change(&self, member: &str, previous: &Site, next: Option<Site>) -> Result<(), Status> {
        let mut transaction = self.store.begin().map_err(|_| STORAGE)?;
        let key = key(member);
        let mut sites = read(&transaction, &key)?;
        let index = sites
            .iter()
            .position(|site| site == previous)
            .ok_or(UNAVAILABLE)?;
        if next
            .as_ref()
            .is_none_or(|next| next.origin != previous.origin)
        {
            transaction
                .delete(
                    "session-state",
                    &format!(
                        "{:x}/{}.enc",
                        Sha256::digest(member.as_bytes()),
                        previous.site_id
                    ),
                )
                .map_err(|_| STORAGE)?;
        }
        if let Some(next) = next {
            sites[index] = next;
        } else {
            sites.remove(index);
        }
        save(transaction, &key, &sites)
    }
}

impl Entry {
    fn valid(&self) -> Result<(), Status> {
        let account = self.account.as_deref().is_none_or(valid_account);
        let alias = self.alias.as_deref().is_none_or(valid_alias);
        (account && alias).then_some(()).ok_or(INVALID)
    }
    fn kind(&self) -> Kind {
        if self.account.is_some() {
            Kind::Dp
        } else {
            Kind::Generic
        }
    }
}

type Operation = (String, Option<Uuid>);
pub struct Reservation {
    registry: Registry,
    key: Operation,
}
impl Drop for Reservation {
    fn drop(&mut self) {
        self.registry.operations.lock().unwrap().remove(&self.key);
    }
}

fn key(member: &str) -> String {
    format!("{:x}.json", Sha256::digest(member.as_bytes()))
}

fn read(transaction: &Txn, key: &str) -> Result<Vec<Site>, Status> {
    transaction
        .get(NAMESPACE, key)
        .map_err(|_| STORAGE)?
        .map_or_else(|| Ok(Vec::new()), decode_registry)
}

fn save(mut transaction: Txn, key: &str, sites: &[Site]) -> Result<(), Status> {
    let mut bytes = encode_registry(sites)?;
    bytes.push(b'\n');
    transaction
        .put(NAMESPACE, key, bytes)
        .map_err(|_| STORAGE)?;
    transaction.commit().map_err(|_| STORAGE)
}

pub fn valid_account(account: &str) -> bool {
    (1..=256).contains(&account.chars().count())
        && !account.chars().any(|c| {
            c == '/'
                || c.is_ascii_control()
                || (c.is_whitespace() && c != '\u{85}')
                || c == '\u{feff}'
        })
}

fn valid_alias(alias: &str) -> bool {
    (1..=300).contains(&alias.trim().encode_utf16().count())
        && !alias.chars().any(|c| c.is_ascii_control())
}

pub fn iso_date(ms: u64) -> String {
    // Convert Unix days to the proleptic Gregorian calendar via March-based 400-year eras.
    let days = ms / 86_400_000 + 719_468;
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let march_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * march_month + 2) / 5 + 1;
    let month = if march_month < 10 {
        march_month + 3
    } else {
        march_month - 9
    };
    let year = era * 400 + year_of_era + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        ms / 3_600_000 % 24,
        ms / 60_000 % 60,
        ms / 1000 % 60,
        ms % 1000
    )
}

// Keep the legacy array and all Site fields readable by the rollback binary.
// A capability is a registration preference, never proof of a provider or sign-in.
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct ApplicationV1 {
    version: u8,
    browser: bool,
    native_candidate: bool,
}

impl Site {
    fn application(&self) -> ApplicationV1 {
        ApplicationV1 {
            version: 1,
            browser: true,
            native_candidate: self.kind == Kind::Dp,
        }
    }
}

fn decode_registry(bytes: &[u8]) -> Result<Vec<Site>, Status> {
    let rows: Vec<serde_json::Value> = serde_json::from_slice(bytes).map_err(|_| STORAGE)?;
    let mut ids = HashSet::new();
    rows.into_iter()
        .map(|mut row| {
            let capability = row.as_object_mut().ok_or(STORAGE)?.remove("application");
            let site: Site = serde_json::from_value(row).map_err(|_| STORAGE)?;
            if !ids.insert(site.site_id) {
                return Err(STORAGE);
            }
            if let Some(v) = capability {
                if serde_json::from_value::<ApplicationV1>(v).map_err(|_| STORAGE)?
                    != site.application()
                {
                    return Err(STORAGE);
                }
            }
            Ok(site)
        })
        .collect()
}

fn encode_registry(sites: &[Site]) -> Result<Vec<u8>, Status> {
    let mut rows = serde_json::to_value(sites).map_err(|_| STORAGE)?;
    for (row, site) in rows.as_array_mut().ok_or(STORAGE)?.iter_mut().zip(sites) {
        row["application"] = serde_json::to_value(site.application()).map_err(|_| STORAGE)?;
    }
    serde_json::to_vec(&rows).map_err(|_| STORAGE)
}

#[test]
fn portal_registry_rollback() {
    let legacy=include_bytes!("../../../contract/state/registered-sites/49268fb2628ef218a24534c9ce02cf9c893e0a01cfccf997190205c370e8a264.json");
    let mut sites = decode_registry(legacy).unwrap();
    for account in ["one", "two"] {
        let mut site = sites[0].clone();
        site.kind = Kind::Dp;
        site.account = Some(account.into());
        site.site_id = Uuid::new_v4();
        sites.push(site);
    }
    let v1 = encode_registry(&sites).unwrap();
    assert!(decode_registry(&v1).unwrap() == sites);
    let old: Vec<Site> = serde_json::from_slice(&v1).unwrap();
    assert!(decode_registry(&serde_json::to_vec(&old).unwrap()).unwrap() == sites);
    for bad in [
        serde_json::json!(null),
        serde_json::json!({"version":2,"browser":true,"native_candidate":false}),
        serde_json::json!({"version":1,"browser":true,"native_candidate":false,"unknown":true}),
    ] {
        let mut rows: serde_json::Value = serde_json::from_slice(&v1).unwrap();
        rows[0]["application"] = bad;
        assert!(decode_registry(&serde_json::to_vec(&rows).unwrap()).is_err());
    }
}

#[test]
fn capacity_site_registry_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let store = StateStore::open(dir.path().join("state")).unwrap();
    let rows: Vec<_> = (0..LIMIT)
        .map(|i| Site {
            site_id: Uuid::new_v4(),
            alias: format!("site{i}"),
            origin: format!("https://site{i}.invalid"),
            kind: Kind::Generic,
            account: None,
            created: iso_date(0),
            updated: iso_date(0),
        })
        .collect();
    let key = key("person");
    save(store.begin().unwrap(), &key, &rows).unwrap();
    assert_eq!(read(&store.begin().unwrap(), &key).unwrap().len(), LIMIT);
}
