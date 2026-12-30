//! Who a person is on the Native Login and consent surfaces.
//! The state here contains password hashes, digests of earlier codes and console-token digests only.
pub mod accounts;
pub mod journal;
pub mod mfa;
pub mod sign_in;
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
use zeroize::Zeroizing;

const COOKIE: &str = "__Host-isoc_member";
type Hash = [u8; 32];

#[derive(Clone)]
pub struct MemberAuth {
    config: Arc<Config>,
    state: Arc<Mutex<State>>,
    /// Held while a change of the teams is made and written.
    changing: Arc<Mutex<()>>,
    /// Held while the sign-ins are written, so that a later state is never overwritten by an earlier one.
    saving: Arc<Mutex<()>>,
    /// Password work is slow on purpose, so it is done a few at a time.
    turns: Arc<accounts::slots::Turns>,
}

#[derive(Clone)]
pub struct Config {
    pub origin: String,
    /// A sign-in that was not used for this long is over.
    pub idle_ms: u64,
    /// The longest a sign-in lasts from the moment the code was entered, however much it is used.
    pub lifetime_ms: u64,
    /// So many wrong codes in a row pause signing in with that member name for `lockout_ms`. Browsers that are signed in,
    /// AI connections and Works go on.
    pub max_failures: u32,
    pub lockout_ms: u64,
    /// Everybody signs in with a password of their own: a password that was given, or a code from before, opens nothing but
    /// the page to choose one.
    pub passwords: bool,
    pub clock: fn() -> u64,
}

impl Config {
    pub fn new(origin: String) -> Self {
        Self {
            origin,
            idle_ms: 86_400_000,
            lifetime_ms: 30 * 86_400_000,
            max_failures: 5,
            lockout_ms: 60_000,
            passwords: false,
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
    Busy,
    Accepted(HeaderValue),
    /// The name and the password do not go together.
    Denied,
    /// They do, and an administrator disabled the account.
    Disabled,
    /// Too many wrong codes for this name. Nothing is looked at until the time is over.
    Locked {
        retry_after_ms: u64,
    },
    /// The password is right, and the account asks for a second factor. Nothing is open yet; this names the attempt.
    SecondFactor(String),
    /// The attempt a code was given for is over.
    Expired,
    Unavailable,
}

struct State {
    files: Vec<MemberRecord>,
    directory: team::Directory,
    accounts: accounts::Book,
    store: Option<reach_state::StateStore>,
    roster: HashMap<String, Member>,
    order: Vec<String>,
    consoles: HashMap<Hash, sign_in::Console>,
    book: sign_in::Book,
    unknown: Failures,
    desk: mfa::Desk,
    closed: bool,
}

#[derive(Clone)]
pub struct Caller {
    auth: MemberAuth,
    session: Hash,
    actor: console::portal::Actor,
    binding: (String, u64, u64, u64),
}

impl MemberAuth {
    pub(crate) fn caller(
        &self,
        actor: &console::portal::Actor,
        headers: &HeaderMap,
    ) -> Option<Caller> {
        let session = digest(console_token(headers)?.as_bytes());
        let binding = self.consent_binding(&actor.member)?;
        (binding.0 == actor.fingerprint && !actor.cancelled.is_cancelled()).then(|| Caller {
            auth: self.clone(),
            session,
            actor: actor.clone(),
            binding,
        })
    }
}

impl Caller {
    pub fn administrator<T>(&self, rdp: bool, write: impl FnOnce(&str) -> T) -> Option<T> {
        let _change = self.auth.changing.lock().unwrap();
        let state = self.auth.state.lock().unwrap();
        let key = &self.actor.member;
        if !state.accepts(self)
            || state.authority(key) != Some(accounts::Authority::Server)
            || (rdp && !MemberAuth::allowed(&state, key, team::Engine::Rdp))
        {
            return None;
        }
        Some(write(state.person_of(key)))
    }
}

impl State {
    fn accepts(&self, caller: &Caller) -> bool {
        let actor = &caller.actor;
        self.signed_in(&caller.auth.config, &caller.session, &actor.member)
            && self.live_browser(
                &caller.session,
                self.person_of(&actor.member),
                caller.auth.clock_ms(),
                &caller.auth.config,
            )
            && !actor.cancelled.is_cancelled()
            && self.binding(&actor.member).as_ref() == Some(&caller.binding)
    }

    fn binding(&self, key: &str) -> Option<(String, u64, u64, u64)> {
        let account = self.account(self.person_of(key));
        let team = self
            .directory
            .owner(key)
            .and_then(|x| self.directory.teams.get(&x.team))
            .map_or(0, |t| t.revision);
        Some((
            self.scoped(key)?,
            account.map_or(0, |a| a.authority_epoch),
            account.map_or(0, |a| a.credential),
            team,
        ))
    }
}

struct Member {
    /// What the access of the person is derived from.
    seed: Hash,
    secret: accounts::Secret,
    disabled: bool,
    failures: Failures,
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
        }) || !(1..=64).contains(&config.max_failures)
            || !(1..=2_147_483_647).contains(&config.idle_ms)
            || config.lifetime_ms < config.idle_ms
            || !(1..=2_147_483_647).contains(&config.lockout_ms)
        {
            return Err("Trusted member channel configuration required");
        }
        Ok(Self {
            config: Arc::new(config),
            state: Arc::new(Mutex::new(State {
                files: members.to_vec(),
                directory: Default::default(),
                accounts: Default::default(),
                store: None,
                roster: roster(members)?,
                order: members.iter().map(|record| record.id.clone()).collect(),
                consoles: HashMap::new(),
                book: Default::default(),
                unknown: Failures::default(),
                desk: Default::default(),
                closed: false,
            })),
            changing: Arc::default(),
            saving: Arc::default(),
            turns: Arc::default(),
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

    pub(crate) fn clock_ms(&self) -> u64 {
        (self.config.clock)()
    }

    pub(crate) fn lookup_browser(&self, headers: &HeaderMap) -> Option<(String, Hash)> {
        Some((
            self.identify(headers)?,
            digest(console_token(headers)?.as_bytes()),
        ))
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

    pub(crate) fn is_closed(&self) -> bool {
        self.state.lock().unwrap().closed
    }

    pub fn clear_cookie() -> HeaderValue {
        cookie("", 0)
    }

    pub fn member_fingerprint(&self, member: &str) -> Option<String> {
        self.scope_access(member)
    }

    pub fn reload(&self, members: &[MemberRecord]) -> Result<MemberReload, &'static str> {
        let change = self.replace_roster(members)?;
        // What is not written now is written by the upkeep, and checked again at the next start.
        let _ = self.save_sign_ins();
        Ok(change)
    }

    pub(crate) fn authority_guard(&self) -> std::sync::MutexGuard<'_, ()> {
        self.changing.lock().unwrap()
    }

    fn replace_roster(&self, members: &[MemberRecord]) -> Result<MemberReload, &'static str> {
        roster(members)?;
        let _guard = self.authority_guard();
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return Err("Member channel closed");
        }
        // A file that lost its content is not an order to end everybody it named.
        if members.is_empty()
            && state.roster.iter().any(|(id, member)| {
                matches!(member.secret, accounts::Secret::Code(_))
                    && !state.directory.dynamic.contains_key(id)
            })
        {
            return Err("the roster names nobody any more");
        }
        // Once a person has a password the file no longer says who they are: only those who still use a code are added,
        // removed and re-keyed by it.
        let next = {
            let state = &mut *state;
            accounts::merged(
                members,
                &state.directory,
                &state.accounts,
                &mut state.roster,
            )?
        };
        let mut change = MemberReload::default();
        // Preserve insertion ordering of rotated members, as the Node roster does.
        for record in members {
            let (Some(past), Some(fresh)) = (state.roster.get(&record.id), next.get(&record.id))
            else {
                change.added += usize::from(next.contains_key(&record.id));
                continue;
            };
            if !bool::from(past.seed.ct_eq(&fresh.seed)) {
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
        let now = (self.config.clock)();
        state.end_consoles(now, Some(sign_in::End::AccessChanged), |_, console| {
            change.ended.contains(&console.member)
        });
        state.roster = next;
        state.order = members.iter().map(|record| record.id.clone()).collect();
        Ok(change)
    }

    pub fn close(&self) {
        // The sign-ins go on in the next process.
        {
            let mut state = self.state.lock().unwrap();
            state.book.flush();
        }
        let _ = self.save_sign_ins();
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
    if members.len() > accounts::MAX_ACCOUNTS {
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
        let seed = parse_digest(&member.code_hash)?;
        if !invitations.insert(seed)
            || roster
                .insert(
                    member.id.clone(),
                    Member {
                        seed,
                        secret: accounts::Secret::Code(member.code_hash.clone()),
                        disabled: false,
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

fn parse_digest(text: &str) -> Result<Hash, &'static str> {
    const INVALID: &str = "Trusted member channel configuration required";
    if text.len() != 64 || !text.is_ascii() {
        return Err(INVALID);
    }
    let mut hash = [0; 32];
    for (index, byte) in hash.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).map_err(|_| INVALID)?;
    }
    Ok(hash)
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

impl MemberAuth {
    /// Where somebody who opened a link signs in first: the page everybody signs in at, which leads back to the link. The
    /// standalone console has codes and no such page, so there the link shows the form of the Node gateway itself.
    pub(crate) fn sign_in_for(&self, link: &str) -> Option<String> {
        self.config.passwords.then(|| {
            let to = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("next", link)
                .finish();
            format!("<meta http-equiv=\"refresh\" content=\"0;url=/native-login/member/?{to}\"><h1>Sign in to continue</h1><p><a href=\"/native-login/member/?{to}\">Sign in to Reach</a></p>")
        })
    }
}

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
