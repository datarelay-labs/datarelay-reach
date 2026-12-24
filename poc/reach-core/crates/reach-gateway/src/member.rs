//! Invitation-backed member identity for the Native Login and consent surfaces.
//! The state here contains invitation digests and console-token digests only.
pub mod team;
use crate::viewer::AuthorizeOwner;
use axum::http::{header, request::Parts, HeaderMap, HeaderValue};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use futures_util::future::BoxFuture;
use reach_sync::Mutex;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio_util::sync::CancellationToken;
use url::Url;

const COOKIE: &str = "__Host-isoc_member";
type Hash = [u8; 32];

#[derive(Clone)]
pub struct MemberAuth {
    config: Arc<Config>,
    state: Arc<Mutex<State>>,
    /// Held while a change of the teams is made and written.
    changing: Arc<Mutex<()>>,
    guesses: Arc<Mutex<team::Guesses>>,
}

#[derive(Clone)]
pub struct Config {
    pub origin: String,
    pub idle_ms: u64,
    pub max_consoles_per_member: usize,
    pub max_failures: u32,
    pub lockout_ms: u64,
    pub clock: fn() -> u64,
}

impl Config {
    pub fn new(origin: String) -> Self {
        Self {
            origin,
            idle_ms: 86_400_000,
            max_consoles_per_member: 4,
            max_failures: 5,
            lockout_ms: 60_000,
            clock: now_ms,
        }
    }
}

#[derive(Clone)]
pub struct MemberRecord {
    pub id: String,
    pub code_hash: String,
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct MemberReload {
    pub added: usize,
    pub removed: usize,
    pub rotated: usize,
    pub ended: Vec<String>,
}

pub enum SignIn {
    Accepted(HeaderValue),
    Denied,
    RateLimited,
    Unavailable,
}

struct State {
    files: Vec<MemberRecord>,
    directory: team::Directory,
    store: Option<reach_state::StateStore>,
    roster: HashMap<String, Member>,
    order: Vec<String>,
    consoles: HashMap<Hash, Console>,
    unknown: Failures,
    closed: bool,
}

struct Member {
    invitation: Hash,
    failures: Failures,
}

struct Console {
    member: String,
    expires: u64,
    cancel: CancellationToken,
}

impl Drop for Console {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[derive(Default)]
struct Failures {
    count: u32,
    locked_until: u64,
}

impl Failures {
    fn missed(&mut self, max: u32, lockout_ms: u64, now: u64) {
        self.count += 1;
        if self.count >= max {
            self.count = 0;
            self.locked_until = now.saturating_add(lockout_ms);
        }
    }
}

impl MemberAuth {
    pub fn new(config: Config, members: &[MemberRecord]) -> Result<Self, &'static str> {
        if !Url::parse(&config.origin).is_ok_and(|url| {
            url.scheme() == "https" && url.origin().ascii_serialization() == config.origin
        }) || !(1..=64).contains(&config.max_consoles_per_member)
            || !(1..=64).contains(&config.max_failures)
            || !(1..=2_147_483_647).contains(&config.idle_ms)
            || !(1..=2_147_483_647).contains(&config.lockout_ms)
        {
            return Err("Trusted member channel configuration required");
        }
        Ok(Self {
            config: Arc::new(config),
            state: Arc::new(Mutex::new(State {
                files: members.to_vec(),
                directory: Default::default(),
                store: None,
                roster: roster(members)?,
                order: members.iter().map(|record| record.id.clone()).collect(),
                consoles: HashMap::new(),
                unknown: Failures::default(),
                closed: false,
            })),
            changing: Arc::default(),
            guesses: Arc::default(),
        })
    }

    pub fn origin(&self) -> &str {
        &self.config.origin
    }

    pub fn same_origin(&self, headers: &HeaderMap) -> bool {
        let mut origins = headers.get_all(header::ORIGIN).iter();
        origins
            .next()
            .is_some_and(|origin| origin.as_bytes() == self.config.origin.as_bytes())
            && origins.next().is_none()
    }

    pub fn sign_in(&self, headers: &HeaderMap, member: &str, invitation: &str) -> SignIn {
        if !self.same_origin(headers) {
            return SignIn::Denied;
        }
        let now = (self.config.clock)();
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return SignIn::Unavailable;
        }
        state.consoles.retain(|_, console| console.expires > now);
        let max_failures = self.config.max_failures;
        let lockout = self.config.lockout_ms;
        let unknown_locked = state.unknown.locked_until;
        let candidate = state.roster.get_mut(member);
        if now
            < candidate
                .as_ref()
                .map_or(unknown_locked, |member| member.failures.locked_until)
        {
            return SignIn::RateLimited;
        }
        if invitation.encode_utf16().count() > 256 {
            return SignIn::Denied;
        }
        let decoy = digest(b"not-a-member");
        let stored = candidate
            .as_ref()
            .map_or(&decoy, |member| &member.invitation);
        let matches = bool::from(stored.ct_eq(&digest(invitation.as_bytes())));
        match (matches, candidate) {
            (true, Some(entry)) => entry.failures.count = 0,
            (_, Some(entry)) => {
                entry.failures.missed(max_failures, lockout, now);
                return SignIn::Denied;
            }
            (_, None) => {
                state.unknown.missed(max_failures * 4, lockout, now);
                return SignIn::Denied;
            }
        }
        let Some(owner) = state.primary(member) else {
            return SignIn::Denied;
        };
        // One more device takes the place of the console that was used longest ago. A person who closed the others without
        // signing out must not wait for them to run out.
        while state
            .consoles
            .values()
            .filter(|console| console.member == owner)
            .count()
            >= self.config.max_consoles_per_member
        {
            let oldest = state
                .consoles
                .iter()
                .filter(|(_, console)| console.member == owner)
                .min_by_key(|(_, console)| console.expires)
                .map(|(key, _)| *key);
            let Some(oldest) = oldest else {
                break;
            };
            state.consoles.remove(&oldest);
        }
        let mut random = [0; 32];
        if getrandom::fill(&mut random).is_err() {
            return SignIn::Unavailable;
        }
        let token = URL_SAFE_NO_PAD.encode(random);
        state.consoles.insert(
            digest(token.as_bytes()),
            Console {
                member: owner,
                expires: now.saturating_add(self.config.idle_ms),
                cancel: CancellationToken::new(),
            },
        );
        SignIn::Accepted(cookie(&token, self.config.idle_ms))
    }

    pub(crate) fn clock_ms(&self) -> u64 {
        (self.config.clock)()
    }

    pub(crate) fn browser_session(
        &self,
        headers: &HeaderMap,
    ) -> Option<(String, Hash, HeaderValue)> {
        let (member, cookie) = self.renew(headers)?;
        Some((member, digest(console_token(headers)?.as_bytes()), cookie))
    }

    pub fn identify(&self, headers: &HeaderMap) -> Option<String> {
        self.session(headers, false).map(|(member, _, _)| member)
    }

    pub fn renew(&self, headers: &HeaderMap) -> Option<(String, HeaderValue)> {
        self.session(headers, true)
            .map(|(member, _, cookie)| (member, cookie))
    }

    pub(crate) fn renew_identity(
        &self,
        headers: &HeaderMap,
    ) -> Option<((String, String), HeaderValue)> {
        self.session(headers, true)
            .map(|(member, fingerprint, cookie)| ((member, fingerprint), cookie))
    }

    pub(crate) fn cancellation(&self, headers: &HeaderMap) -> Option<CancellationToken> {
        let key = digest(console_token(headers)?.as_bytes());
        let now = (self.config.clock)();
        let state = self.state.lock().unwrap();
        state
            .consoles
            .get(&key)
            .filter(|session| !state.closed && session.expires > now)
            .map(|session| session.cancel.clone())
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.state.lock().unwrap().closed
    }

    fn session(&self, headers: &HeaderMap, renew: bool) -> Option<(String, String, HeaderValue)> {
        let token = console_token(headers)?;
        let now = (self.config.clock)();
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return None;
        }
        state.consoles.retain(|_, console| console.expires > now);
        let session = state.consoles.get_mut(&digest(token.as_bytes()))?;
        if renew {
            session.expires = now.saturating_add(self.config.idle_ms);
        }
        let member = session.member.clone();
        let fingerprint = state.scoped(&member)?;
        Some((member, fingerprint, cookie(token, self.config.idle_ms)))
    }

    /// The caller revokes the returned member's MCP, viewer and workspace state before completing logout.
    /// Ends the console session the request carries.
    pub fn logout(&self, headers: &HeaderMap) -> Result<Option<String>, &'static str> {
        self.end_consoles(headers, false)
    }

    /// Ends every console session of the member the request carries a session of.
    pub fn logout_everywhere(&self, headers: &HeaderMap) -> Result<Option<String>, &'static str> {
        self.end_consoles(headers, true)
    }

    fn end_consoles(
        &self,
        headers: &HeaderMap,
        everywhere: bool,
    ) -> Result<Option<String>, &'static str> {
        if !self.same_origin(headers) {
            return Err("Member sign-out requires same origin");
        }
        let Some(token) = console_token(headers) else {
            return Ok(None);
        };
        let mut state = self.state.lock().unwrap();
        let now = (self.config.clock)();
        if state.closed {
            return Err("Member channel closed");
        }
        let this = digest(token.as_bytes());
        let member = state
            .consoles
            .get(&this)
            .filter(|console| console.expires > now)
            .map(|console| console.member.clone());
        if !everywhere {
            state.consoles.remove(&this);
        } else if let Some(member) = member.as_ref() {
            let keys = state.keys(state.directory.owner(member).map_or(member, |x| &x.member));
            state.consoles.retain(|_, c| !keys.contains(&c.member));
        }
        Ok(member)
    }

    pub fn clear_cookie() -> HeaderValue {
        cookie("", 0)
    }

    pub fn member_fingerprint(&self, member: &str) -> Option<String> {
        self.scope_access(member)
    }

    pub fn reload(&self, members: &[MemberRecord]) -> Result<MemberReload, &'static str> {
        roster(members)?;
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return Err("Member channel closed");
        }
        let mut all = members.to_vec();
        all.extend(
            state
                .directory
                .dynamic
                .iter()
                .filter(|(id, _)| !members.iter().any(|r| &r.id == *id))
                .map(|(id, h)| MemberRecord {
                    id: id.clone(),
                    code_hash: h.clone(),
                }),
        );
        let mut next = roster(&all)?;
        let mut change = MemberReload::default();
        // Preserve insertion ordering of rotated members, as the Node roster does.
        for record in &all {
            let Some(past) = state.roster.get(&record.id) else {
                change.added += 1;
                continue;
            };
            let fresh = next.get_mut(&record.id).unwrap();
            fresh.failures = Failures {
                count: past.failures.count,
                locked_until: past.failures.locked_until,
            };
            if !bool::from(past.invitation.ct_eq(&fresh.invitation)) {
                change.rotated += 1;
                change.ended.push(record.id.clone());
            }
        }
        let mut removed = state
            .order
            .iter()
            .filter(|id| !next.contains_key(*id))
            .cloned()
            .collect::<Vec<_>>();
        change.removed = removed.len();
        change.ended.append(&mut removed);
        state.files = members.to_vec();
        change.ended = change.ended.iter().flat_map(|id| state.keys(id)).collect();
        state
            .consoles
            .retain(|_, session| !change.ended.contains(&session.member));
        state.roster = next;
        state.order = members.iter().map(|record| record.id.clone()).collect();
        Ok(change)
    }

    pub fn close(&self) {
        let mut state = self.state.lock().unwrap();
        state.closed = true;
        state.consoles.clear();
    }
}

impl AuthorizeOwner for MemberAuth {
    fn authorize_owner<'a>(&'a self, request: &'a Parts) -> BoxFuture<'a, Option<String>> {
        Box::pin(async move { self.identify(&request.headers) })
    }

    fn authorize_with_cookie<'a>(
        &'a self,
        request: &'a Parts,
    ) -> BoxFuture<'a, Option<(String, Option<HeaderValue>)>> {
        Box::pin(async move {
            self.renew(&request.headers)
                .map(|(owner, cookie)| (owner, Some(cookie)))
        })
    }
}

fn roster(members: &[MemberRecord]) -> Result<HashMap<String, Member>, &'static str> {
    const INVALID: &str = "Trusted member channel configuration required";
    if !(1..=64).contains(&members.len()) {
        return Err(INVALID);
    }
    let mut roster = HashMap::new();
    let mut invitations = HashSet::new();
    for member in members {
        if !(1..=64).contains(&member.id.len())
            || !member
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || member.code_hash.len() != 64
            || !member
                .code_hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(INVALID);
        }
        let mut invitation = [0; 32];
        for (index, byte) in invitation.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&member.code_hash[index * 2..index * 2 + 2], 16)
                .map_err(|_| INVALID)?;
        }
        if !invitations.insert(invitation)
            || roster
                .insert(
                    member.id.clone(),
                    Member {
                        invitation,
                        failures: Failures::default(),
                    },
                )
                .is_some()
        {
            return Err(INVALID);
        }
    }
    Ok(roster)
}

fn cookie(token: &str, ttl: u64) -> HeaderValue {
    let mut value = HeaderValue::from_str(&format!(
        "{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}",
        ttl / 1000
    ))
    .expect("fixed cookie alphabet");
    value.set_sensitive(true);
    value
}

fn console_token(headers: &HeaderMap) -> Option<&str> {
    let token = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|cookies| cookies.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(key, value)| (key == COOKIE).then_some(value))?;
    (token.len() == 43
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)))
    .then_some(token)
}

fn digest(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub mod console;

/// Hash a provisioned invitation without retaining the plaintext.
pub fn hash_invitation(invitation: &str) -> Result<String, &'static str> {
    if !(32..=256).contains(&invitation.encode_utf16().count())
        || invitation.chars().any(|c| c.is_ascii_control())
    {
        return Err("Trusted member channel configuration required");
    }
    Ok(format!("{:x}", Sha256::digest(invitation.as_bytes())))
}

fn fingerprint(invitation: &Hash) -> String {
    let mut hash = Sha256::new();
    hash.update(b"isoc-member-fingerprint-v1\0");
    hash.update(invitation);
    format!("{:x}", hash.finalize())
}
