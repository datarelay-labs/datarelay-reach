//! Registered site records and the trusted workspace's destination checks.
use reach_netproxy::{
    canonical_site_origin, DpPolicy, Mode, Prober, Resolver, Target, Unavailable, Verifier,
};
use reach_state::{StateStore, Txn};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    net::ToSocketAddrs,
    sync::{mpsc, Arc, Mutex},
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
        let destination = self.clone();
        tokio::task::spawn_blocking(move || {
            let mode = match kind {
                Kind::Generic => Mode::Site,
                Kind::Dp => Mode::Dp,
            };
            let origin = if kind == Kind::Generic {
                canonical_site_origin(&origin).map_err(|_| INVALID)?
            } else {
                origin
            };
            let target = destination
                .policy
                .validate(
                    mode,
                    &origin,
                    destination.resolver.as_ref(),
                    destination.prober.as_ref(),
                )
                .map_err(|_| INVALID)?;
            // Ensure only an origin and canonical SPKI accepted by the downstream verifier can be used.
            Verifier::new(&target.origin, &target.pin).map_err(|_| INVALID)?;
            Ok(target)
        })
        .await
        .map_err(|_| STORAGE)?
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

pub(crate) struct Change {
    pub(crate) alias: Option<String>,
    pub(crate) origin: Option<String>,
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
        read(&self.store.begin().map_err(|_| STORAGE)?, &key(member))
    }

    pub async fn prepare(&self, kind: Kind, origin: String) -> Result<Target, Status> {
        self.destination.prepare(kind, origin).await
    }

    pub(crate) fn reserve(&self, member: &str, site: Option<Uuid>) -> Result<Reservation, Status> {
        let key = (member.to_owned(), site);
        if !self.operations.lock().unwrap().insert(key.clone()) {
            return Err("SITE_BUSY");
        }
        Ok(Reservation {
            registry: self.clone(),
            key,
        })
    }

    pub(crate) async fn prepare_entries(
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
        for Entry {
            origin,
            account,
            alias,
        } in entries
        {
            if account
                .as_deref()
                .is_some_and(|account| !valid_account(account))
                || alias.as_deref().is_some_and(|alias| !valid_alias(alias))
            {
                return Err(INVALID);
            }
            let kind = if account.is_some() {
                Kind::Dp
            } else {
                Kind::Generic
            };
            let origin = self.prepare(kind, origin).await?.origin;
            let time = iso_date(clock());
            sites.push(Site {
                site_id: Uuid::new_v4(),
                alias: alias.map_or_else(
                    || origin.trim_start_matches("https://").to_owned(),
                    |value| value.trim().to_owned(),
                ),
                origin,
                kind,
                account,
                created: time.clone(),
                updated: time,
            });
        }
        Ok(sites)
    }

    pub(crate) async fn prepare_change(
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

    pub(crate) fn add(&self, member: &str, mut added: Vec<Site>) -> Result<(), Status> {
        let transaction = self.store.begin().map_err(|_| STORAGE)?;
        let key = key(member);
        let mut sites = read(&transaction, &key)?;
        if sites.len() + added.len() > LIMIT {
            return Err("LIMIT_EXCEEDED");
        }
        sites.append(&mut added);
        save(transaction, &key, &sites)
    }

    pub(crate) fn change(
        &self,
        member: &str,
        previous: &Site,
        next: Option<Site>,
    ) -> Result<(), Status> {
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

type Operation = (String, Option<Uuid>);
pub(crate) struct Reservation {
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
        .map_or_else(
            || Ok(Vec::new()),
            |bytes| serde_json::from_slice(bytes).map_err(|_| STORAGE),
        )
}

fn save(mut transaction: Txn, key: &str, sites: &[Site]) -> Result<(), Status> {
    let mut bytes = serde_json::to_vec(sites).map_err(|_| STORAGE)?;
    bytes.push(b'\n');
    transaction
        .put(NAMESPACE, key, bytes)
        .map_err(|_| STORAGE)?;
    transaction.commit().map_err(|_| STORAGE)
}

pub(crate) fn valid_account(account: &str) -> bool {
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

pub(crate) fn iso_date(ms: u64) -> String {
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
