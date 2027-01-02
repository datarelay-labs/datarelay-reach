//! Account-lockout protection for the desktop sign-in.
//!
//! Reach does not own the authentication policy of Windows or Active Directory. The target decides who may sign
//! in and when an account locks; Reach neither changes nor bypasses that. This module is an assistive guard: it
//! keeps the AI's and the person's own retries from spending an account's failed-sign-in allowance blindly, and it
//! says plainly what it did. What it shows is Reach's own budget, never Windows' lockout counter.
//!
//! * The record is kept per account, not per member or desktop: a domain account (a realm and an account name)
//!   that works on several desktops shares one record. An account whose realm cannot be told (no domain given and
//!   none in the name) is a local account of that one desktop and is kept per desktop; nothing is guessed.
//! * Only what is known counts. A wrong password (`AUTH_FAILED`) counts. A result the server never gave (the
//!   attempt was sent and the connection ended) counts too, as `AUTH_RESULT_UNKNOWN`, because the server may have
//!   judged it. A network, certificate or worker failure before the credentials were sent, and an answer that
//!   shows the password was right (expired, disabled, restricted), do not count as password failures.
//! * An attempt is reserved before the credentials are sent, so concurrent submissions cannot overspend the
//!   budget, and the record is written before the credentials leave Core, so a restart cannot forget it.
//! * Account names are kept only as keyed hashes (HMAC-SHA256 under a key derived from the state key); the state
//!   holds hashes and times, never a name, a password or any other credential.
//!
//! The limits are configuration (`rdp.auth_policy` in the Core configuration): one default for every desktop and
//! an override per desktop alias. The built-in defaults are conservative and are not AT Secu's policy or anyone
//! else's: a failure allowance of 2 per 30 minutes stays below the lowest threshold in common use (3) and leaves
//! room for failures that Reach cannot see (the person's own, elsewhere).
use crate::config::{invalid, AccountPolicyConfig, AuthPolicyConfig};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io,
};

pub(crate) const DEFAULT_FAILURES: u32 = 2;
pub(crate) const DEFAULT_WINDOW_S: u64 = 30 * 60;
pub(crate) const DEFAULT_HOLD_S: u64 = 30 * 60;
pub(crate) const DEFAULT_MEMBER_SUBMISSIONS: u32 = 12;
pub(crate) const DEFAULT_MEMBER_WINDOW_S: u64 = 60 * 60;

/// How many failures one account may have in the observation window, and how long a confirmed lockout is honoured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AccountLimit {
    pub failures: u32,
    pub window_ms: u64,
    pub hold_ms: u64,
}

/// The limits of the whole service: the account allowance (with per-desktop overrides) and the member's own
/// allowance of submissions, which is about abuse and not about any one account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Policies {
    longest_override: u64,
    default: AccountLimit,
    targets: HashMap<String, AccountLimit>,
    pub member_submissions: u32,
    pub member_window_ms: u64,
}

fn resolve(base: AccountLimit, config: &AccountPolicyConfig) -> io::Result<AccountLimit> {
    let limit = AccountLimit {
        failures: config.max_failures.unwrap_or(base.failures),
        window_ms: config.window_s.map_or(base.window_ms, |s| s * 1000),
        hold_ms: config.locked_hold_s.map_or(base.hold_ms, |s| s * 1000),
    };
    let seconds = |ms: u64| ms / 1000;
    if !(1..=20).contains(&limit.failures)
        || !(60..=86_400).contains(&seconds(limit.window_ms))
        || !(60..=86_400).contains(&seconds(limit.hold_ms))
    {
        return Err(invalid("invalid rdp auth_policy"));
    }
    Ok(limit)
}

impl Policies {
    pub(crate) fn builtin() -> Self {
        Self {
            longest_override: 0,
            default: AccountLimit {
                failures: DEFAULT_FAILURES,
                window_ms: DEFAULT_WINDOW_S * 1000,
                hold_ms: DEFAULT_HOLD_S * 1000,
            },
            targets: HashMap::new(),
            member_submissions: DEFAULT_MEMBER_SUBMISSIONS,
            member_window_ms: DEFAULT_MEMBER_WINDOW_S * 1000,
        }
    }

    /// Whether every desktop with limits of its own is one of these.
    pub(crate) fn fit(&self, aliases: &HashSet<String>) -> bool {
        self.targets.keys().all(|name| aliases.contains(name))
    }

    /// The limits the configuration asks for. With the desktops' aliases, an override for a desktop that does
    /// not exist is refused (a misspelt alias would otherwise silently leave a desktop on the default).
    pub(crate) fn from_config(
        config: Option<&AuthPolicyConfig>,
        aliases: Option<&HashSet<String>>,
    ) -> io::Result<Self> {
        let mut policies = Self::builtin();
        let Some(config) = config else {
            return Ok(policies);
        };
        policies.default = resolve(policies.default, &config.account)?;
        for (alias, overrides) in &config.targets {
            let name = alias.trim().to_lowercase();
            if name.is_empty()
                || aliases.is_some_and(|known| !known.contains(&name))
                || policies.targets.contains_key(&name)
            {
                return Err(invalid("invalid rdp auth_policy"));
            }
            policies
                .targets
                .insert(name, resolve(policies.default, overrides)?);
        }
        policies.member_submissions = config
            .member
            .max_submissions
            .unwrap_or(policies.member_submissions);
        policies.member_window_ms = config
            .member
            .window_s
            .map_or(policies.member_window_ms, |s| s * 1000);
        if !(1..=200).contains(&policies.member_submissions)
            || !(60..=86_400).contains(&(policies.member_window_ms / 1000))
        {
            return Err(invalid("invalid rdp auth_policy"));
        }
        Ok(policies)
    }

    pub(crate) fn account(&self, alias: &str) -> AccountLimit {
        self.targets
            .get(&alias.trim().to_lowercase())
            .copied()
            .unwrap_or(self.default)
    }

    pub(crate) fn include(&mut self, limit: AccountLimit) {
        self.longest_override = self
            .longest_override
            .max(limit.window_ms)
            .max(limit.hold_ms);
    }
    /// The longest time a record is of use to any desktop.
    fn longest_window_ms(&self) -> u64 {
        self.targets
            .values()
            .map(|limit| limit.window_ms.max(limit.hold_ms))
            .fold(
                self.longest_override
                    .max(self.default.window_ms)
                    .max(self.default.hold_ms),
                u64::max,
            )
    }
}

// ---- the account ------------------------------------------------------------------------------------------------

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > block.len() {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let pad = |byte: u8| block.map(|b| b ^ byte);
    let mut inner = Sha256::new();
    inner.update(pad(0x36));
    inner.update(message);
    let mut outer = Sha256::new();
    outer.update(pad(0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// An account as the record knows it: a keyed hash, and whether the realm was known (so the account is shared
/// between desktops) or the account is a local one of one desktop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AccountKey {
    id: String,
    shared: bool,
}

impl AccountKey {
    /// A short form for the journal; it identifies a record, not a name.
    pub(crate) fn short(&self) -> &str {
        &self.id[..8]
    }

    pub(crate) fn shared(&self) -> bool {
        self.shared
    }
}

/// The realm and the account name as the person gave them. A name with its own realm (`REALM\name`, `name@realm`)
/// and a separate domain field that disagree cannot be placed, so the realm is not claimed.
fn identity(domain: &str, username: &str) -> (Option<String>, String) {
    let domain = domain.trim().to_lowercase();
    let username = username.trim().to_lowercase();
    let embedded = username
        .split_once('\\')
        .map(|(realm, name)| (realm.to_owned(), name.to_owned()))
        .or_else(|| {
            username
                .rsplit_once('@')
                .map(|(name, realm)| (realm.to_owned(), name.to_owned()))
        });
    match (embedded, domain.is_empty()) {
        (Some((realm, name)), silent)
            if (silent || realm == domain) && !realm.is_empty() && !name.is_empty() =>
        {
            (Some(realm), name)
        }
        (Some(_), _) => (None, username),
        (None, false) => (Some(domain), username),
        (None, true) => (None, username),
    }
}

/// Derives the key of the records from the state key, so the hashes mean nothing to anyone without it.
pub(crate) fn record_key(state_key: &[u8; 32]) -> [u8; 32] {
    hmac_sha256(state_key, b"reach-desktop-account-record-v1")
}

pub(crate) fn account_key(
    record_key: &[u8; 32],
    target_id: &str,
    domain: &[u8],
    username: &[u8],
) -> Option<AccountKey> {
    let (domain, username) = (
        std::str::from_utf8(domain).ok()?,
        std::str::from_utf8(username).ok()?,
    );
    let (realm, name) = identity(domain, username);
    if name.is_empty() {
        return None;
    }
    let scope = match &realm {
        Some(realm) => format!("realm:{realm}"),
        None => format!("local:{target_id}"),
    };
    let digest = hmac_sha256(record_key, format!("{scope}\0{name}").as_bytes());
    Some(AccountKey {
        id: hex(&digest[..16]),
        shared: realm.is_some(),
    })
}

// ---- the record -------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Why {
    /// The failures in the window have spent the allowance.
    Failures,
    /// The target said the account is locked; its lockout is honoured for a while.
    Locked,
    /// The member has submitted more than the abuse allowance.
    Member,
    /// What was tried before could not be read. Until all of it would have been forgotten, nobody knows what is left.
    Unknown,
}

impl Why {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Why::Failures => "failures",
            Why::Locked => "locked",
            Why::Member => "member",
            Why::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Wait {
    pub until: u64,
    pub why: Why,
}

impl Wait {
    pub(crate) fn seconds(&self, now: u64) -> u64 {
        self.until.saturating_sub(now).div_ceil(1000).max(1)
    }
}

/// How an attempt ended, as far as anyone can know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// The sign-in worked: the target's own counter is reset, so is the record of what was answered before it.
    Success,
    /// A wrong password: one failure.
    Failed,
    /// The target reported the account locked.
    Locked,
    /// The credentials were sent and no answer came back: the server may have judged them, so it counts.
    Unknown,
    /// Not a password failure: nothing was judged, or the answer shows the password was right.
    Uncounted,
}

/// What an attempt that ended with `status` is, and the status the person and the AI are given. `delivered` is
/// whether the credentials reached the worker.
pub(crate) fn judge(status: &'static str, delivered: bool) -> (Verdict, &'static str) {
    match status {
        "ACTIVE" => (Verdict::Success, status),
        "AUTH_FAILED" => (Verdict::Failed, status),
        "ACCOUNT_LOCKED" => (Verdict::Locked, status),
        "CONNECT_FAILED" | "CONNECT_TIMEOUT" | "DISCONNECTED_BY_SERVER" | "CANCELLED"
            if delivered =>
        {
            (Verdict::Unknown, "AUTH_RESULT_UNKNOWN")
        }
        _ => (Verdict::Uncounted, status),
    }
}

/// One attempt: when it was made, and whether it is still under way.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Attempt {
    id: u64,
    at: u64,
    pending: bool,
}

#[derive(Default, Clone, Serialize, Deserialize)]
struct Record {
    #[serde(default, skip_serializing_if = "is_zero")]
    unknown_until: u64,
    /// The failures, and the attempts still unanswered, which count as failures until they are answered. Oldest first.
    failures: Vec<Attempt>,
    /// Until when a lockout the target reported is honoured.
    locked_until: u64,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// The attempt that was reserved; settling it says how it ended.
#[derive(Debug)]
pub(crate) struct Reservation {
    id: u64,
}

/// What the person may be told after an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Budget {
    pub left: u32,
    pub of: u32,
    pub window_s: u64,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Ledger {
    #[serde(default)]
    version: u32,
    accounts: BTreeMap<String, Record>,
    /// When each member submitted credentials.
    members: BTreeMap<String, Vec<u64>>,
    /// The account last tried by a member on a desktop, so a link is not issued to an account that cannot try.
    last: BTreeMap<String, String>,
    /// Counts the attempts, so that two of the same moment are two.
    #[serde(default)]
    made: u64,
    /// Until when nothing is tried, because an earlier record was lost.
    #[serde(default)]
    unknown_until: u64,
}

fn hold_id(key: &str, record: &Record) -> String {
    hex(&Sha256::digest(serde_json::to_vec(&(key, record)).unwrap()))
}

fn live(times: &[u64], window_ms: u64, now: u64) -> Vec<u64> {
    times
        .iter()
        .copied()
        .filter(|at| at.saturating_add(window_ms) > now)
        .collect()
}

/// When there is room again for one more among `times`, if there is none now.
fn room(times: &[u64], allowance: u32, window_ms: u64, now: u64) -> Option<u64> {
    let times = live(times, window_ms, now);
    let allowance = allowance as usize;
    (times.len() >= allowance).then(|| times[times.len() - allowance].saturating_add(window_ms))
}

impl Record {
    fn times(&self) -> Vec<u64> {
        self.failures.iter().map(|attempt| attempt.at).collect()
    }
}

impl Ledger {
    /// The record after an earlier one was lost. An account may have spent its allowance, or be locked, so nothing is tried until
    /// whatever stood there would no longer count.
    pub(crate) fn lost(policies: &Policies, now: u64) -> Self {
        Self {
            unknown_until: now.saturating_add(policies.longest_window_ms()),
            ..Self::default()
        }
    }

    pub(crate) fn unknown_until(&self) -> u64 {
        self.unknown_until
    }

    fn unknown_wait(&self, now: u64) -> Option<Wait> {
        (self.unknown_until > now).then_some(Wait {
            until: self.unknown_until,
            why: Why::Unknown,
        })
    }

    #[cfg(test)]
    fn load(bytes: &[u8]) -> io::Result<Self> {
        Self::restore(bytes, &Policies::builtin(), 0)
    }

    pub(crate) fn restore(bytes: &[u8], policies: &Policies, now: u64) -> io::Result<Self> {
        let bad = || invalid("invalid desktop attempt record");
        let mut data: serde_json::Value = serde_json::from_slice(bytes)?;
        let legacy = data.get("version").is_none() && data.get("made").is_none();
        if data.get("version").is_some_and(|v| v != 1) {
            return Err(bad());
        }
        let accounts = data["accounts"].as_object_mut().ok_or_else(bad)?;
        let entries = std::mem::take(accounts);
        let mut ledger: Self = serde_json::from_value(data)?;
        for (key, mut entry) in entries {
            if legacy {
                if let Some(times) = entry.get_mut("failures").and_then(|v| v.as_array_mut()) {
                    for time in times {
                        if let Some(at) = time.as_u64() {
                            ledger.made = ledger.made.checked_add(1).ok_or_else(bad)?;
                            *time = serde_json::to_value(Attempt {
                                id: ledger.made,
                                at,
                                pending: false,
                            })?;
                        }
                    }
                }
            }
            let mut record: Record = serde_json::from_value(entry).unwrap_or_else(|_| Record {
                unknown_until: now.saturating_add(policies.longest_window_ms()),
                ..Record::default()
            });
            for attempt in &mut record.failures {
                attempt.pending = false;
                ledger.made = ledger.made.max(attempt.id);
            }
            ledger.accounts.insert(key, record);
        }
        if ledger.made == u64::MAX {
            return Err(bad());
        }
        Ok(ledger)
    }

    pub(crate) fn save(&self) -> io::Result<Vec<u8>> {
        let mut data = serde_json::to_value(self)?;
        data["version"] = 1.into();
        Ok(serde_json::to_vec(&data)?)
    }

    pub(crate) fn holds(
        &self,
        rows: &[std::sync::Arc<super::Row>],
        settings: &crate::operating::Effective,
        now: u64,
    ) -> Vec<serde_json::Value> {
        let mut holds = BTreeMap::new();
        for (pair, key) in &self.last {
            let Some((member, target)) = pair.split_once('\0') else {
                continue;
            };
            let Some(row) = rows.iter().find(|row| row.id == target) else {
                continue;
            };
            let Some(wait) = self.account_wait(key, settings.account(target, &row.alias), now)
            else {
                continue;
            };
            if wait.why == Why::Unknown {
                continue;
            }
            let record = &self.accounts[key];
            let id = hold_id(key, record);
            let h=holds.entry((target,key)).or_insert_with(||serde_json::json!({"id":id,"alias":row.alias,"members":[],"why":wait.why.name(),"until":wait.until,"pending":record.failures.iter().any(|a|a.pending)}));
            h["members"].as_array_mut().unwrap().push(member.into());
        }
        holds.into_values().collect()
    }

    pub(crate) fn release(&mut self, txn: &mut reach_state::Txn, id: &str) -> io::Result<()> {
        let key = self
            .accounts
            .iter()
            .find(|(key, r)| hold_id(key, r) == id && !r.failures.iter().any(|a| a.pending))
            .map(|(k, _)| k.clone())
            .ok_or_else(|| invalid("Hold changed"))?;
        self.accounts.remove(&key);
        self.last.retain(|_, k| *k != key);
        txn.put(NAMESPACE, FILE, self.save()?)
    }

    pub(crate) fn accounts(&self) -> usize {
        self.accounts.len()
    }

    fn member_wait(&self, member: &str, policies: &Policies, now: u64) -> Option<Wait> {
        let times = self.members.get(member)?;
        room(
            times,
            policies.member_submissions,
            policies.member_window_ms,
            now,
        )
        .map(|until| Wait {
            until,
            why: Why::Member,
        })
    }

    fn account_wait(&self, key: &str, limit: AccountLimit, now: u64) -> Option<Wait> {
        let record = self.accounts.get(key)?;
        if record.unknown_until > now {
            return Some(Wait {
                until: record.unknown_until,
                why: Why::Unknown,
            });
        }
        if record.locked_until > now {
            return Some(Wait {
                until: record.locked_until,
                why: Why::Locked,
            });
        }
        room(&record.times(), limit.failures, limit.window_ms, now).map(|until| Wait {
            until,
            why: Why::Failures,
        })
    }

    pub(crate) fn budget(&self, key: &AccountKey, limit: AccountLimit, now: u64) -> Budget {
        let used = self.accounts.get(&key.id).map_or(0, |record| {
            live(&record.times(), limit.window_ms, now).len() as u32
        });
        Budget {
            left: limit.failures.saturating_sub(used),
            of: limit.failures,
            window_s: limit.window_ms / 1000,
        }
    }

    /// Whether a link may be issued: the member's own allowance, and the account this member last tried on this
    /// desktop, if its allowance is spent.
    pub(crate) fn form_wait(
        &self,
        member: &str,
        target_id: &str,
        limit: AccountLimit,
        policies: &Policies,
        now: u64,
    ) -> Option<Wait> {
        let wait = self
            .unknown_wait(now)
            .or_else(|| self.member_wait(member, policies, now));
        wait.or_else(|| {
            let key = self.last.get(&format!("{member}\0{target_id}"))?;
            self.account_wait(key, limit, now)
        })
    }

    /// Reserves an attempt: the member's allowance and the account's are both checked and the attempt is counted
    /// at once, as a failure until it is settled.
    pub(crate) fn reserve(
        &mut self,
        member: &str,
        target_id: &str,
        key: &AccountKey,
        limit: AccountLimit,
        policies: &Policies,
        now: u64,
    ) -> Result<Reservation, Wait> {
        if let Some(wait) = self
            .unknown_wait(now)
            .or_else(|| self.member_wait(member, policies, now))
        {
            return Err(wait);
        }
        if let Some(wait) = self.account_wait(&key.id, limit, now) {
            return Err(wait);
        }
        self.members.entry(member.to_owned()).or_default().push(now);
        self.accounts
            .entry(key.id.clone())
            .or_default()
            .failures
            .push(Attempt {
                id: self.made + 1,
                at: now,
                pending: true,
            });
        self.made += 1;
        self.last
            .insert(format!("{member}\0{target_id}"), key.id.clone());
        self.prune(policies, now);
        Ok(Reservation { id: self.made })
    }

    pub(crate) fn settle(
        &mut self,
        key: &AccountKey,
        reservation: Reservation,
        verdict: Verdict,
        limit: AccountLimit,
        now: u64,
    ) {
        let record = self.accounts.entry(key.id.clone()).or_default();
        // An attempt settles itself. Others that are still under way go on counting: their answer may be a failure.
        let own = record
            .failures
            .iter()
            .position(|attempt| attempt.id == reservation.id);
        if let Some(own) = own {
            record.failures[own].pending = false;
        }
        match verdict {
            Verdict::Success => {
                record.failures.retain(|attempt| attempt.pending);
                record.locked_until = 0;
            }
            Verdict::Failed | Verdict::Unknown => (),
            Verdict::Locked => {
                record.locked_until = record.locked_until.max(now.saturating_add(limit.hold_ms));
            }
            Verdict::Uncounted => {
                if let Some(own) = own {
                    record.failures.remove(own);
                }
            }
        }
    }

    /// Forgets what can no longer matter, so the record stays as small as the traffic it describes.
    fn prune(&mut self, policies: &Policies, now: u64) {
        let longest = policies.longest_window_ms();
        for record in self.accounts.values_mut() {
            record
                .failures
                .retain(|attempt| attempt.at.saturating_add(longest) > now);
        }
        self.accounts.retain(|_, record| {
            !record.failures.is_empty() || record.locked_until > now || record.unknown_until > now
        });
        for times in self.members.values_mut() {
            times.retain(|at| at.saturating_add(policies.member_window_ms) > now);
        }
        self.members.retain(|_, times| !times.is_empty());
        let accounts = &self.accounts;
        self.last.retain(|_, key| accounts.contains_key(key));
    }
}

// ---- where the record is kept -----------------------------------------------------------------------------------

/// Where the record lives between restarts.
pub(crate) trait LedgerStore: Send + Sync {
    fn load(&self) -> io::Result<Option<Vec<u8>>>;
    fn save(&self, bytes: Vec<u8>) -> io::Result<()>;
}

/// The record in the Core's own state store, beside everything else the Core keeps.
pub(crate) struct StateLedger(pub reach_state::StateStore);

const NAMESPACE: &str = "desktop-attempts";
const FILE: &str = "ledger";

impl LedgerStore for StateLedger {
    fn load(&self) -> io::Result<Option<Vec<u8>>> {
        let tx = self.0.begin_read()?;
        Ok(tx.get(NAMESPACE, FILE)?.map(<[u8]>::to_vec))
    }

    fn save(&self, bytes: Vec<u8>) -> io::Result<()> {
        let mut tx = self.0.begin()?;
        tx.put(NAMESPACE, FILE, bytes)?;
        tx.commit()
    }
}

/// What a recovered server knows of the attempts of before: nothing. The names in the record were hashed under the former key,
/// and what was tried after the backup is not in it. So it is as if the record was lost.
pub(crate) fn forget(txn: &mut reach_state::Txn, policies: &Policies, now: u64) -> io::Result<()> {
    for key in txn.keys(NAMESPACE)? {
        txn.delete(NAMESPACE, &key)?;
    }
    txn.put(NAMESPACE, FILE, Ledger::lost(policies, now).save()?)
}

/// A store that keeps nothing between runs, for tests (and, handed on, for a test's restart).
#[cfg(test)]
#[derive(Default)]
pub(crate) struct MemoryLedger(reach_sync::Mutex<Option<Vec<u8>>>);

#[cfg(test)]
impl LedgerStore for MemoryLedger {
    fn load(&self) -> io::Result<Option<Vec<u8>>> {
        Ok(self.0.lock().unwrap().clone())
    }

    fn save(&self, bytes: Vec<u8>) -> io::Result<()> {
        *self.0.lock().unwrap() = Some(bytes);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: u64 = 60_000;
    const T0: u64 = 1_000_000_000;

    fn key(domain: &str, name: &str, target: &str) -> AccountKey {
        account_key(&[7; 32], target, domain.as_bytes(), name.as_bytes()).unwrap()
    }

    fn limit() -> AccountLimit {
        Policies::builtin().account("any")
    }

    #[test]
    fn hmac_matches_the_published_vector() {
        // RFC 4231, test case 2.
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn a_domain_account_is_one_record_on_every_desktop_and_a_local_account_is_one_per_desktop() {
        let a = key("CORP", "Alice", "t1");
        assert_eq!(
            a,
            key("corp", " alice ", "t2"),
            "a realm is shared, case does not matter"
        );
        assert_eq!(
            a,
            key("", "CORP\\alice", "t3"),
            "a name with its realm is the same account"
        );
        assert_eq!(a, key("", "alice@corp", "t3"), "so is a principal name");
        assert!(a.shared());
        let local = key("", "alice", "t1");
        assert!(!local.shared());
        assert_ne!(
            local,
            key("", "alice", "t2"),
            "a local account belongs to one desktop"
        );
        assert_ne!(local, a);
        // A name with a realm and a different domain field cannot be placed: no realm is claimed.
        let unclear = key("OTHER", "corp\\alice", "t1");
        assert!(!unclear.shared());
    }

    #[test]
    fn the_hash_depends_on_the_state_key_and_shows_no_name() {
        let one = account_key(&[1; 32], "t", b"corp", b"alice").unwrap();
        let two = account_key(&[2; 32], "t", b"corp", b"alice").unwrap();
        assert_ne!(one, two);
        assert!(!one.id.contains("alice"));
        assert_eq!(one.short().len(), 8);
        let mut ledger = Ledger::default();
        ledger
            .reserve("rick", "t", &one, limit(), &Policies::builtin(), T0)
            .unwrap();
        let saved = String::from_utf8(ledger.save().unwrap()).unwrap();
        assert!(
            !saved.contains("alice") && !saved.contains("corp"),
            "{saved}"
        );
    }

    #[test]
    fn a_typo_with_allowance_left_waits_for_nothing() {
        let policies = Policies::builtin();
        let (mut ledger, key) = (Ledger::default(), key("corp", "alice", "t"));
        let first = ledger
            .reserve("rick", "t", &key, limit(), &policies, T0)
            .unwrap();
        ledger.settle(&key, first, Verdict::Failed, limit(), T0);
        assert_eq!(ledger.budget(&key, limit(), T0).left, 1);
        // The form is available at once, and the next attempt is not held.
        assert_eq!(
            ledger.form_wait("rick", "t", limit(), &policies, T0 + 1),
            None
        );
        let second = ledger
            .reserve("rick", "t", &key, limit(), &policies, T0 + 1)
            .unwrap();
        ledger.settle(&key, second, Verdict::Failed, limit(), T0 + 1);
        assert_eq!(ledger.budget(&key, limit(), T0 + 2).left, 0);
    }

    #[test]
    fn a_spent_allowance_waits_until_the_oldest_failure_leaves_the_window() {
        let policies = Policies::builtin();
        let (mut ledger, key) = (Ledger::default(), key("corp", "alice", "t"));
        for at in [T0, T0 + 5 * MIN] {
            let r = ledger
                .reserve("rick", "t", &key, limit(), &policies, at)
                .unwrap();
            ledger.settle(&key, r, Verdict::Failed, limit(), at);
        }
        let now = T0 + 6 * MIN;
        let wait = ledger
            .reserve("rick", "t", &key, limit(), &policies, now)
            .unwrap_err();
        assert_eq!(wait.why, Why::Failures);
        assert_eq!(wait.until, T0 + 30 * MIN);
        assert_eq!(wait.seconds(now), 24 * 60);
        // The form is not issued either, and the other accounts are not affected.
        assert_eq!(
            ledger
                .form_wait("rick", "t", limit(), &policies, now)
                .map(|w| w.why),
            Some(Why::Failures)
        );
        let other = self::key("corp", "bob", "t");
        assert!(ledger
            .reserve("rick", "t", &other, limit(), &policies, now)
            .is_ok());
        // Once the first failure is out of the window there is room for one more.
        assert!(ledger
            .reserve("rick", "t", &key, limit(), &policies, T0 + 30 * MIN + 1)
            .is_ok());
    }

    #[test]
    fn the_same_domain_account_on_another_desktop_shares_the_failures() {
        let policies = Policies::builtin();
        let mut ledger = Ledger::default();
        let (on_a, on_b) = (key("corp", "alice", "a"), key("corp", "alice", "b"));
        for at in [T0, T0 + 1] {
            let r = ledger
                .reserve("rick", "a", &on_a, limit(), &policies, at)
                .unwrap();
            ledger.settle(&on_a, r, Verdict::Failed, limit(), at);
        }
        assert!(ledger
            .reserve("rick", "b", &on_b, limit(), &policies, T0 + 2)
            .is_err());
        // A local account of the same name on the other desktop is another account.
        let local_b = key("", "alice", "b");
        assert!(ledger
            .reserve("rick", "b", &local_b, limit(), &policies, T0 + 2)
            .is_ok());
    }

    #[test]
    fn attempts_in_flight_count_so_concurrent_submissions_cannot_overspend() {
        let policies = Policies::builtin();
        let (mut ledger, key) = (Ledger::default(), key("corp", "alice", "t"));
        let one = ledger
            .reserve("rick", "t", &key, limit(), &policies, T0)
            .unwrap();
        let two = ledger
            .reserve("rick", "t", &key, limit(), &policies, T0)
            .unwrap();
        assert!(ledger
            .reserve("rick", "t", &key, limit(), &policies, T0)
            .is_err());
        // An attempt that never reached the target gives its place back.
        ledger.settle(&key, one, Verdict::Uncounted, limit(), T0);
        assert!(ledger
            .reserve("rick", "t", &key, limit(), &policies, T0)
            .is_ok());
        ledger.settle(&key, two, Verdict::Failed, limit(), T0);
    }

    #[test]
    fn a_confirmed_lockout_is_honoured_and_a_success_clears_the_record() {
        let policies = Policies::builtin();
        let (mut ledger, key) = (Ledger::default(), key("corp", "alice", "t"));
        let r = ledger
            .reserve("rick", "t", &key, limit(), &policies, T0)
            .unwrap();
        ledger.settle(&key, r, Verdict::Locked, limit(), T0);
        let wait = ledger
            .reserve("rick", "t", &key, limit(), &policies, T0 + MIN)
            .unwrap_err();
        assert_eq!((wait.why, wait.until), (Why::Locked, T0 + 30 * MIN));
        // After the hold the failure is out of the window as well.
        let later = T0 + 30 * MIN + 1;
        let r = ledger
            .reserve("rick", "t", &key, limit(), &policies, later)
            .unwrap();
        ledger.settle(&key, r, Verdict::Success, limit(), later);
        assert_eq!(ledger.budget(&key, limit(), later).left, 2);
    }

    #[test]
    fn a_success_settles_its_own_attempt_and_not_one_that_is_still_under_way() {
        let policies = Policies::builtin();
        let (mut ledger, key) = (Ledger::default(), key("corp", "alice", "t"));
        let attempt = |ledger: &mut Ledger| {
            ledger
                .reserve("rick", "t", &key, limit(), &policies, T0)
                .unwrap()
        };
        // Two at the same millisecond. The first works, and the other one's failure counts all the same.
        let (one, two) = (attempt(&mut ledger), attempt(&mut ledger));
        ledger.settle(&key, one, Verdict::Success, limit(), T0);
        assert_eq!(ledger.budget(&key, limit(), T0).left, 1);
        ledger.settle(&key, two, Verdict::Failed, limit(), T0);
        assert_eq!(ledger.budget(&key, limit(), T0).left, 1);
        // The record says as much after a restart, also of one that was under way then.
        let _under_way = attempt(&mut ledger);
        let again = Ledger::load(&ledger.save().unwrap()).unwrap();
        assert_eq!(again.budget(&key, limit(), T0).left, 0);
    }

    #[test]
    fn upgrading_keeps_each_members_and_accounts_exact_wait() {
        let bytes = br#"{"accounts":{"a":{"failures":[100,100],"locked_until":0},"b":{"failures":[130],"locked_until":900000}},"members":{"busy":[101,102,103,104,105,106,107,108,109,110,111,112]},"last":{"one\u0000desk":"a","two\u0000desk":"b"}}"#;
        let p = Policies::builtin();
        let ledger = Ledger::restore(bytes, &p, 200).unwrap();
        let saved = ledger.save().unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&saved).unwrap()["version"],
            1
        );
        for l in [ledger, Ledger::restore(&saved, &p, 200).unwrap()] {
            assert_eq!(l.made, 3);
            for (member, desktop, expected) in [
                ("one", "desk", Some((Why::Failures, 1800100))),
                ("two", "desk", Some((Why::Locked, 900000))),
                ("busy", "other", Some((Why::Member, 3600101))),
                ("one", "other", None),
                ("other", "desk", None),
            ] {
                assert_eq!(
                    l.form_wait(member, desktop, limit(), &p, 200)
                        .map(|w| (w.why, w.until)),
                    expected
                );
            }
        }
    }

    #[test]
    fn one_broken_account_only_holds_that_account_for_the_account_window() {
        let p = Policies::builtin();
        let bytes = br#"{"accounts":{"a":null,"b":{"failures":[10],"locked_until":0}},"members":{},"last":{"one\u0000desk":"a","two\u0000desk":"b"}}"#;
        let ledger = Ledger::restore(bytes, &p, T0).unwrap();
        assert_eq!(
            ledger.form_wait("one", "desk", limit(), &p, T0),
            Some(Wait {
                why: Why::Unknown,
                until: T0 + 30 * MIN
            })
        );
        assert_eq!(ledger.form_wait("two", "desk", limit(), &p, T0), None);
        assert_eq!(Ledger::lost(&p, T0).unknown_until(), T0 + 30 * MIN);
    }

    #[test]
    fn a_lost_record_lets_nobody_try_until_it_would_have_been_forgotten() {
        let policies = Policies::builtin();
        let mut ledger = Ledger::lost(&policies, T0);
        let key = key("corp", "alice", "t");
        let until = ledger.unknown_until();
        assert!(until >= T0 + 30 * MIN);
        let wait = ledger
            .reserve("rick", "t", &key, limit(), &policies, T0)
            .unwrap_err();
        assert_eq!((wait.why, wait.until), (Why::Unknown, until));
        assert!(ledger
            .form_wait("rick", "t", limit(), &policies, until - 1)
            .is_some());
        // The restart does not shorten it.
        let mut ledger = Ledger::load(&ledger.save().unwrap()).unwrap();
        assert!(ledger
            .reserve("rick", "t", &key, limit(), &policies, until - 1)
            .is_err());
        assert!(ledger
            .reserve("rick", "t", &key, limit(), &policies, until)
            .is_ok());
    }

    #[test]
    fn a_realm_that_is_given_twice_is_one() {
        let one = key("corp", "alice", "t");
        assert_eq!(key("CORP", "corp\\Alice", "t").id, one.id);
        assert_eq!(key("corp", "alice@corp", "t").id, one.id);
        assert!(!key("other", "corp\\alice", "t").shared());
    }

    #[test]
    fn the_members_own_allowance_is_about_submissions_and_not_about_accounts() {
        let mut policies = Policies::builtin();
        policies.member_submissions = 3;
        let mut ledger = Ledger::default();
        for n in 0..3 {
            let key = key("corp", &format!("user{n}"), "t");
            let r = ledger
                .reserve("rick", "t", &key, limit(), &policies, T0 + n)
                .unwrap();
            ledger.settle(&key, r, Verdict::Failed, limit(), T0 + n);
        }
        let fresh = key("corp", "someone", "t");
        let wait = ledger
            .reserve("rick", "t", &fresh, limit(), &policies, T0 + 10)
            .unwrap_err();
        assert_eq!((wait.why, wait.until), (Why::Member, T0 + 60 * MIN));
        assert!(ledger
            .reserve("tester2", "t", &fresh, limit(), &policies, T0 + 10)
            .is_ok());
    }

    #[test]
    fn what_cannot_matter_any_more_is_forgotten() {
        let policies = Policies::builtin();
        let (mut ledger, key) = (Ledger::default(), key("corp", "alice", "t"));
        let r = ledger
            .reserve("rick", "t", &key, limit(), &policies, T0)
            .unwrap();
        ledger.settle(&key, r, Verdict::Failed, limit(), T0);
        assert_eq!(ledger.accounts(), 1);
        let other = self::key("corp", "bob", "t");
        ledger
            .reserve("rick", "t", &other, limit(), &policies, T0 + 3 * 60 * MIN)
            .unwrap();
        assert_eq!(
            ledger.accounts(),
            1,
            "the old failure and its record are gone"
        );
    }

    #[test]
    fn the_record_survives_a_restart() {
        let policies = Policies::builtin();
        let (mut ledger, key) = (Ledger::default(), key("corp", "alice", "t"));
        for at in [T0, T0 + 1] {
            let r = ledger
                .reserve("rick", "t", &key, limit(), &policies, at)
                .unwrap();
            ledger.settle(&key, r, Verdict::Failed, limit(), at);
        }
        let store = MemoryLedger::default();
        store.save(ledger.save().unwrap()).unwrap();
        let again = Ledger::load(&store.load().unwrap().unwrap()).unwrap();
        assert_eq!(again.budget(&key, limit(), T0 + 2).left, 0);
        assert_eq!(
            again
                .form_wait("rick", "t", limit(), &policies, T0 + 2)
                .map(|w| w.why),
            Some(Why::Failures)
        );
        assert!(Ledger::load(b"not json").is_err());
    }

    #[test]
    fn only_what_is_known_counts_as_a_failure() {
        for (status, delivered, verdict, shown) in [
            ("ACTIVE", true, Verdict::Success, "ACTIVE"),
            ("AUTH_FAILED", true, Verdict::Failed, "AUTH_FAILED"),
            ("ACCOUNT_LOCKED", true, Verdict::Locked, "ACCOUNT_LOCKED"),
            (
                "ACCOUNT_DISABLED",
                true,
                Verdict::Uncounted,
                "ACCOUNT_DISABLED",
            ),
            (
                "PASSWORD_EXPIRED",
                true,
                Verdict::Uncounted,
                "PASSWORD_EXPIRED",
            ),
            (
                "ACCOUNT_RESTRICTED",
                true,
                Verdict::Uncounted,
                "ACCOUNT_RESTRICTED",
            ),
            ("SESSION_LIMIT", true, Verdict::Uncounted, "SESSION_LIMIT"),
            (
                "CERTIFICATE_MISMATCH",
                true,
                Verdict::Uncounted,
                "CERTIFICATE_MISMATCH",
            ),
            (
                "PROTOCOL_REJECTED",
                true,
                Verdict::Uncounted,
                "PROTOCOL_REJECTED",
            ),
            // The connection ended after the credentials were sent: the server may have judged them.
            (
                "CONNECT_FAILED",
                true,
                Verdict::Unknown,
                "AUTH_RESULT_UNKNOWN",
            ),
            (
                "CONNECT_TIMEOUT",
                true,
                Verdict::Unknown,
                "AUTH_RESULT_UNKNOWN",
            ),
            (
                "DISCONNECTED_BY_SERVER",
                true,
                Verdict::Unknown,
                "AUTH_RESULT_UNKNOWN",
            ),
            ("CANCELLED", true, Verdict::Unknown, "AUTH_RESULT_UNKNOWN"),
            // The credentials never left Core: nothing was tried.
            (
                "CONNECT_FAILED",
                false,
                Verdict::Uncounted,
                "CONNECT_FAILED",
            ),
            ("BAD_SECRET", false, Verdict::Uncounted, "BAD_SECRET"),
        ] {
            assert_eq!(
                judge(status, delivered),
                (verdict, shown),
                "{status} {delivered}"
            );
        }
    }

    #[test]
    fn the_configuration_is_checked_and_a_misspelt_desktop_is_refused() {
        let aliases: HashSet<String> = ["jump".to_owned()].into();
        let config = |json: &str| serde_json::from_str::<AuthPolicyConfig>(json).unwrap();
        let ok = Policies::from_config(
            Some(&config(
                r#"{"account":{"max_failures":3},"targets":{"Jump":{"window_s":600}},"member":{"max_submissions":5}}"#,
            )),
            Some(&aliases),
        )
        .unwrap();
        assert_eq!(ok.account("JUMP").failures, 3);
        assert_eq!(ok.account("JUMP").window_ms, 600_000);
        assert_eq!(ok.account("other").window_ms, DEFAULT_WINDOW_S * 1000);
        assert_eq!(ok.member_submissions, 5);
        for bad in [
            r#"{"account":{"max_failures":0}}"#,
            r#"{"account":{"max_failures":21}}"#,
            r#"{"account":{"window_s":59}}"#,
            r#"{"targets":{"nowhere":{"max_failures":1}}}"#,
            r#"{"targets":{"":{"max_failures":1}}}"#,
            r#"{"member":{"max_submissions":0}}"#,
        ] {
            assert!(
                Policies::from_config(Some(&config(bad)), Some(&aliases)).is_err(),
                "{bad}"
            );
        }
        assert!(serde_json::from_str::<AuthPolicyConfig>(r#"{"cooldown_s":1}"#).is_err());
        assert_eq!(
            Policies::from_config(None, None).unwrap(),
            Policies::builtin()
        );
    }
}
