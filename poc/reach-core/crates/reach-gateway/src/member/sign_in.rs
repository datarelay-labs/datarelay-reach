//! The portal sign-ins of the members: which browser is signed in, as whom, and since when.
//!
//! A sign-in says who the person at a browser is, and nothing else. Connecting an AI client, opening a Work or signing in
//! to a target site uses the one that is there and never adds one. How many Works, browsers and desktops a member may run
//! is decided where they run, not here.
//!
//! A sign-in ends when it was not used for `idle_ms`, `lifetime_ms` after the code was entered, when its person ends it
//! from this or another browser, when the password changes, or when the member's access changes. It does not end with the
//! process: what is needed to recognise it (a digest of the cookie, never the cookie) is kept in the Core's state, bound to
//! the access it was made with.
use super::*;
use reach_state::StateStore;
use serde::{Deserialize, Serialize};
use std::io;
use uuid::Uuid;

/// Where the sign-ins are kept. A restore of an earlier state carries this over, so that it brings no ended one back.
pub const NAMESPACE: &str = "portal-sign-ins";
const KEY: &str = "sign-ins.json";
/// A browser follows the answer to its sign-in at once. One that never came back did not keep the cookie.
const UNCLAIMED_MS: u64 = 10 * 60_000;
/// For how long a browser is told why its sign-in ended.
const NOTE_MS: u64 = 7 * 86_400_000;
const NOTES: usize = 1024;
/// What the state file holds for one person at most. No sign-in is refused for it: the one used longest ago makes room.
const KEPT_PER_MEMBER: usize = 100;
const UPKEEP_MS: u64 = 60_000;
/// The time of last use is written at most this often.
const USE_GRAIN_MS: u64 = 5 * 60_000;

pub(super) struct Console {
    pub(super) member: String,
    id: Uuid,
    /// The member's access as it was when the code was entered.
    proof: String,
    pub(super) policy: (u64, u64),
    device: String,
    pub(super) since: u64,
    pub(super) used: u64,
    /// When the password was last asked for again.
    pub(super) confirmed: u64,
    claimed: bool,
    cancel: CancellationToken,
}

impl Drop for Console {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl Console {
    fn expires(&self, config: &Config) -> u64 {
        self.used
            .saturating_add(config.idle_ms)
            .min(self.since.saturating_add(config.lifetime_ms))
    }

    /// Why it is over by now, if it is.
    fn over(&self, config: &Config, now: u64) -> Option<Option<End>> {
        if self.since.saturating_add(config.lifetime_ms) <= now {
            Some(Some(End::Lifetime))
        } else if self.used.saturating_add(config.idle_ms) <= now {
            Some(Some(End::Idle))
        } else if !self.claimed && self.since.saturating_add(UNCLAIMED_MS) <= now {
            Some(None)
        } else {
            None
        }
    }
}

/// Why a sign-in ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum End {
    /// Not used for the idle time.
    Idle,
    /// The longest time a sign-in lasts was over.
    Lifetime,
    /// The person ended it from another browser.
    Ended,
    /// The member's team or access changed.
    AccessChanged,
    /// The password was changed, by the person elsewhere or by an administrator.
    PasswordChanged,
    /// The person had more sign-ins than are kept and this one was used longest ago.
    Displaced,
}

impl End {
    pub fn message(self) -> &'static str {
        match self {
            End::Idle => "This browser was signed out because it was not used for a while. Sign in again.",
            End::Lifetime => "This sign-in reached the longest time one lasts. Sign in again.",
            End::Ended => "This browser was signed out from another of your browsers. Sign in again if you still use it.",
            End::AccessChanged => "Your access changed, so this browser was signed out. Sign in again, or ask your administrator.",
            End::PasswordChanged => "Your password was changed, so this browser was signed out. Sign in with the current password.",
            End::Displaced => "This browser was signed out because you signed in on many others since. Sign in again.",
        }
    }
}

/// How the sign-in of a browser stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// It carries no sign-in.
    Absent,
    SignedIn,
    Over(End),
    /// It carries one that is not known here.
    Unknown,
    /// Signed in, and nothing is open until the person chose a password.
    PasswordNeeded,
}

impl Standing {
    pub fn message(self) -> Option<&'static str> {
        match self {
            Standing::Absent | Standing::SignedIn => None,
            Standing::Over(end) => Some(end.message()),
            Standing::Unknown => Some("Session expired. Sign in again."),
            Standing::PasswordNeeded => Some("Choose a password of your own first."),
        }
    }
}

/// One sign-in as its person sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInView {
    pub id: Uuid,
    pub device: String,
    pub since: u64,
    pub used: u64,
    pub expires: u64,
    /// The browser that asks.
    pub current: bool,
}

/// What was found of the sign-ins at a start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Restored {
    pub kept: usize,
    pub ended: usize,
    /// The record could not be read: everybody signs in again.
    pub unreadable: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Note {
    digest: String,
    why: End,
    at: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    id: Uuid,
    digest: String,
    member: String,
    proof: String,
    pub(super) policy: (u64, u64),
    device: String,
    since: u64,
    used: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u32,
    sign_ins: Vec<Kept>,
    ended: Vec<Note>,
}

/// What the state remembers about its sign-ins besides themselves.
#[derive(Default)]
pub(super) struct Book {
    notes: Vec<(Hash, End, u64)>,
    /// Something is not written yet that a restart must not lose.
    unsaved: bool,
    /// Since when a time of last use is not written.
    touched: Option<u64>,
    /// Since when they cannot be written. People go on working; a restart now would make them sign in again.
    failing: Option<u64>,
    next_upkeep: u64,
}

impl Book {
    pub(super) fn unsave(&mut self) {
        self.unsaved = true;
    }

    /// The next write takes the times of last use along.
    pub(super) fn flush(&mut self) {
        self.unsaved |= self.touched.is_some();
    }
}

impl State {
    /// Whether the member's access is still what it was with `proof`.
    pub(super) fn sign_in_policy(&self, member: &str) -> (u64, u64) {
        self.account(self.person_of(member))
            .map_or((0, 0), |a| (a.credential, a.policy))
    }

    pub(super) fn live_browser(&self, cookie: &Hash, id: &str, now: u64, config: &Config) -> bool {
        !self.closed
            && self.consoles.get(cookie).is_some_and(|c| {
                self.person_of(&c.member) == id
                    && c.expires(config) > now
                    && self.holds(&c.member, &c.proof, c.since, c.policy)
            })
    }

    fn holds(&self, member: &str, proof: &str, since: u64, policy: (u64, u64)) -> bool {
        if policy != self.sign_in_policy(member) {
            return false;
        }
        let person = self.directory.owner(member).map_or(member, |x| &x.member);
        if self
            .account(person)
            .is_some_and(|account| since < account.password_at)
        {
            return false;
        }
        self.scoped(member).is_some_and(|current| {
            current == proof
                || self
                    .roster
                    .get(member)
                    .is_some_and(|entry| fingerprint(&entry.seed) == proof)
        })
    }

    /// Ends the sign-ins `gone` picks. The browser is told `why` when it comes back.
    pub(super) fn end_consoles(
        &mut self,
        now: u64,
        why: Option<End>,
        gone: impl Fn(&Hash, &Console) -> bool,
    ) -> usize {
        let keys = self
            .consoles
            .iter()
            .filter(|(key, console)| gone(key, console))
            .map(|(key, _)| *key)
            .collect::<Vec<_>>();
        for key in &keys {
            self.consoles.remove(key);
            self.end_setup(key);
            if let Some(why) = why {
                self.book.notes.push((*key, why, now));
            }
        }
        if self.book.notes.len() > NOTES {
            let extra = self.book.notes.len() - NOTES;
            self.book.notes.drain(..extra);
        }
        self.book.unsaved |= !keys.is_empty();
        keys.len()
    }

    pub(super) fn sweep_consoles(&mut self, config: &Config, now: u64) {
        for why in [Some(End::Lifetime), Some(End::Idle), None] {
            self.end_consoles(now, why, |_, console| {
                console.over(config, now) == Some(why)
            });
        }
        self.book
            .notes
            .retain(|(_, _, at)| at.saturating_add(NOTE_MS) > now);
    }

    /// Whether the browser with this cookie is signed in as `member` now.
    pub(super) fn signed_in(&self, config: &Config, key: &Hash, member: &str) -> bool {
        !self.closed
            && self.consoles.get(key).is_some_and(|console| {
                console.member == member && console.over(config, (config.clock)()).is_none()
            })
    }

    /// Whether the member is signed in anywhere.
    pub(super) fn present(&self, config: &Config, member: &str) -> bool {
        self.consoles.values().any(|console| {
            console.member == member && console.over(config, (config.clock)()).is_none()
        })
    }

    fn person(&self, member: &str) -> Vec<String> {
        self.keys(self.directory.owner(member).map_or(member, |x| &x.member))
    }

    fn document(&self) -> Document {
        Document {
            version: 1,
            sign_ins: self
                .consoles
                .iter()
                .map(|(key, console)| Kept {
                    id: console.id,
                    digest: URL_SAFE_NO_PAD.encode(key),
                    member: console.member.clone(),
                    proof: console.proof.clone(),
                    policy: console.policy,
                    device: console.device.clone(),
                    since: console.since,
                    used: console.used,
                })
                .collect(),
            ended: self
                .book
                .notes
                .iter()
                .map(|(key, why, at)| Note {
                    digest: URL_SAFE_NO_PAD.encode(key),
                    why: *why,
                    at: *at,
                })
                .collect(),
        }
    }
}

fn key_of(text: &str) -> Option<Hash> {
    URL_SAFE_NO_PAD.decode(text).ok()?.try_into().ok()
}

fn read(store: &StateStore) -> io::Result<Option<Document>> {
    let txn = store.begin_read()?;
    let Some(bytes) = txn.get(NAMESPACE, KEY)? else {
        return Ok(None);
    };
    let document: Document = serde_json::from_slice(bytes)?;
    let sound = document.version == 1
        && document
            .sign_ins
            .iter()
            .map(|entry| &entry.digest)
            .chain(document.ended.iter().map(|note| &note.digest))
            .all(|digest| key_of(digest).is_some());
    if !sound {
        return Err(io::Error::other("invalid portal sign-ins"));
    }
    Ok(Some(document))
}

impl MemberAuth {
    /// Signs the browser in. One that is signed in as the same person keeps the sign-in it has.
    /// Takes a while when it is a password. Not for a thread that answers others.
    pub fn sign_in(&self, headers: &HeaderMap, member: &str, secret: &str) -> SignIn {
        let answer = self.admit(headers, member, secret);
        if matches!(answer, SignIn::Accepted(_)) {
            if self.config.passwords && self.adopt(member).is_err() {
                // Without the account the person could go on with the code. Nothing was opened with it yet.
                self.drop_sign_in(&answer);
                return SignIn::Unavailable;
            }
            if self.config.passwords {
                let _ = self.mark_signed_in(member);
            }
            // Not being able to write it now does not keep the person out. The upkeep writes it later.
            let _ = self.save_sign_ins();
        }
        answer
    }

    fn drop_sign_in(&self, answer: &SignIn) {
        let SignIn::Accepted(cookie) = answer else {
            return;
        };
        let mut headers = HeaderMap::new();
        if let Some(pair) = cookie.to_str().ok().and_then(|text| text.split(';').next()) {
            if let Ok(value) = HeaderValue::from_str(pair) {
                headers.insert(header::COOKIE, value);
            }
        }
        if let Some(token) = console_token(&headers) {
            let key = digest(token.as_bytes());
            let now = self.clock_ms();
            self.state
                .lock()
                .unwrap()
                .end_consoles(now, None, |other, _| *other == key);
        }
    }

    fn admit(&self, headers: &HeaderMap, member: &str, given: &str) -> SignIn {
        if !self.same_origin(headers) {
            return SignIn::Denied;
        }
        let now = self.clock_ms();
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return SignIn::Unavailable;
        }
        state.sweep_consoles(&self.config, now);
        let (max_failures, lockout) = (self.config.max_failures, self.config.lockout_ms);
        let secret = state.roster.get(member).map(|entry| entry.secret.clone());
        let locked = |state: &State| {
            let until = match state.roster.get(member) {
                Some(entry) => entry.failures.locked_until,
                None => state.unknown.locked_until,
            };
            (now < until).then(|| SignIn::Locked {
                retry_after_ms: until - now,
            })
        };
        if let Some(locked) = locked(&state) {
            return locked;
        }
        if given.encode_utf16().count() > 256 {
            return SignIn::Denied;
        }
        // A password takes its time. Everybody else asks this state who is calling meanwhile.
        drop(state);
        let fits = match &secret {
            Some(secret) => match secret.fits(given, &self.turns, member, false) {
                Some(ok) => ok,
                None => return SignIn::Busy,
            },
            None => {
                if self.config.passwords {
                    // As long as for a name somebody has.
                    if accounts::Secret::decoy()
                        .fits(given, &self.turns, member, false)
                        .is_none()
                    {
                        return SignIn::Busy;
                    }
                }
                false
            }
        };
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return SignIn::Unavailable;
        }
        // Tries that were looked at beside this one count.
        if let Some(locked) = locked(&state) {
            return locked;
        }
        match (secret, state.roster.get_mut(member)) {
            (Some(secret), Some(entry)) if entry.secret == secret => {
                if !fits {
                    entry.failures.missed(max_failures, lockout, now);
                    return SignIn::Denied;
                }
                entry.failures.count = 0;
                if entry.disabled {
                    return SignIn::Disabled;
                }
            }
            (None, None) => {
                state.unknown.missed(max_failures * 4, lockout, now);
                return SignIn::Denied;
            }
            // The account changed while the password was looked at.
            _ => return SignIn::Denied,
        }
        if state.account(member).is_some_and(|a| a.recovery_review) {
            return SignIn::Disabled;
        }
        if state.account(member).is_some_and(|a| a.mfa.is_some()) {
            return state.challenge(headers, member, now);
        }
        self.open(&mut state, headers, member, now)
    }

    /// Signs the browser in as the person, who gave everything that is asked for.
    pub(super) fn open(
        &self,
        state: &mut State,
        headers: &HeaderMap,
        member: &str,
        now: u64,
    ) -> SignIn {
        let Some(owner) = state.primary(member) else {
            return SignIn::Denied;
        };
        let Some(proof) = state.scoped(&owner) else {
            return SignIn::Denied;
        };
        let policy = state.sign_in_policy(&owner);
        let device = device(headers);
        if let Some(token) = console_token(headers) {
            let key = digest(token.as_bytes());
            if let Some(console) = state
                .consoles
                .get_mut(&key)
                .filter(|console| console.member == owner)
            {
                (console.since, console.used, console.claimed) = (now, now, true);
                console.policy = policy;
                console.confirmed = now;
                (console.proof, console.device) = (proof, device);
                state.book.unsaved = true;
                return SignIn::Accepted(cookie(token, self.config.idle_ms));
            }
            // Somebody else signs in on this browser: its cookie is replaced, so nobody could use or end the old one.
            state.end_consoles(now, None, |other, _| *other == key);
        }
        while state
            .consoles
            .values()
            .filter(|console| console.member == owner)
            .count()
            >= KEPT_PER_MEMBER
        {
            let oldest = state
                .consoles
                .iter()
                .filter(|(_, console)| console.member == owner)
                .min_by_key(|(_, console)| console.used)
                .map(|(key, _)| *key);
            state.end_consoles(now, Some(End::Displaced), |key, _| Some(*key) == oldest);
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
                id: Uuid::new_v4(),
                proof,
                policy,
                device,
                since: now,
                used: now,
                confirmed: now,
                claimed: false,
                cancel: CancellationToken::new(),
            },
        );
        state.book.unsaved = true;
        SignIn::Accepted(cookie(&token, self.config.idle_ms))
    }

    /// Who this browser is signed in as. Nobody, as long as the person has to choose a password first.
    pub(super) fn session(
        &self,
        headers: &HeaderMap,
        renew: bool,
    ) -> Option<(String, String, HeaderValue)> {
        self.session_any(headers, renew)
            .filter(|(member, _, _)| !self.must_change(member))
    }

    /// As `session`, for the one page that is open before a password was chosen.
    pub(super) fn session_any(
        &self,
        headers: &HeaderMap,
        renew: bool,
    ) -> Option<(String, String, HeaderValue)> {
        let token = console_token(headers)?;
        let key = digest(token.as_bytes());
        let now = self.clock_ms();
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return None;
        }
        state.sweep_consoles(&self.config, now);
        let console = state.consoles.get(&key)?;
        let member = console.member.clone();
        if !state.holds(&member, &console.proof, console.since, console.policy) {
            state.end_consoles(now, Some(End::AccessChanged), |other, _| *other == key);
            return None;
        }
        let fingerprint = state.scoped(&member)?;
        let console = state.consoles.get_mut(&key)?;
        let first = !std::mem::replace(&mut console.claimed, true);
        if renew {
            console.used = now;
        }
        let left = console.expires(&self.config).saturating_sub(now);
        if renew || first {
            state.book.touched.get_or_insert(now);
        }
        Some((member, fingerprint, cookie(token, left)))
    }

    pub(crate) fn cancellation(&self, headers: &HeaderMap) -> Option<CancellationToken> {
        let key = digest(console_token(headers)?.as_bytes());
        let now = self.clock_ms();
        let state = self.state.lock().unwrap();
        state
            .consoles
            .get(&key)
            .filter(|console| !state.closed && console.over(&self.config, now).is_none())
            .map(|console| console.cancel.clone())
    }

    /// How the sign-in this browser carries stands, for telling the person what to do.
    pub fn standing(&self, headers: &HeaderMap) -> Standing {
        let Some(token) = console_token(headers) else {
            return Standing::Absent;
        };
        if let Some((member, _, _)) = self.session_any(headers, false) {
            return if self.must_change(&member) {
                Standing::PasswordNeeded
            } else {
                Standing::SignedIn
            };
        }
        let key = digest(token.as_bytes());
        let state = self.state.lock().unwrap();
        state
            .book
            .notes
            .iter()
            .rev()
            .find(|(ended, _, _)| *ended == key)
            .map_or(Standing::Unknown, |(_, why, _)| Standing::Over(*why))
    }

    /// The sign-ins of the person this browser is signed in as, the most recently used first.
    pub fn sign_ins(&self, headers: &HeaderMap) -> Option<Vec<SignInView>> {
        let (member, _, _) = self.session(headers, false)?;
        let this = digest(console_token(headers)?.as_bytes());
        let state = self.state.lock().unwrap();
        let person = state.person(&member);
        let mut rows = state
            .consoles
            .iter()
            .filter(|(_, console)| person.contains(&console.member))
            .map(|(key, console)| SignInView {
                id: console.id,
                device: console.device.clone(),
                since: console.since,
                used: console.used,
                expires: console.expires(&self.config),
                current: *key == this,
            })
            .collect::<Vec<_>>();
        rows.sort_by_key(|row| (!row.current, std::cmp::Reverse(row.used), row.id));
        Some(rows)
    }

    /// The sign-ins under these keys, for the person or for who administers them. The caller decides who may ask.
    pub(crate) fn sign_ins_of(&self, headers: &HeaderMap, keys: &[String]) -> Vec<SignInView> {
        let this = console_token(headers).map(|token| digest(token.as_bytes()));
        let now = self.clock_ms();
        let mut state = self.state.lock().unwrap();
        state.sweep_consoles(&self.config, now);
        let mut rows = state
            .consoles
            .iter()
            .filter(|(_, console)| keys.contains(&console.member))
            .map(|(key, console)| SignInView {
                id: console.id,
                device: console.device.clone(),
                since: console.since,
                used: console.used,
                expires: console.expires(&self.config),
                current: Some(*key) == this,
            })
            .collect::<Vec<_>>();
        rows.sort_by_key(|row| (!row.current, std::cmp::Reverse(row.since), row.id));
        rows
    }

    /// Ends one sign-in under these keys. False: there is no such one.
    pub(crate) fn end_sign_in_of(
        &self,
        caller: &Caller,
        target: &str,
        keys: &[String],
        id: Uuid,
    ) -> Result<bool, &'static str> {
        let now = self.clock_ms();
        let _change = self.changing.lock().unwrap();
        let mut state = self.state.lock().unwrap();
        state.sweep_consoles(&self.config, now);
        let key = &caller.actor.member;
        let who = state.person_of(key);
        if !state.accepts(caller)
            || (who != target
                && state
                    .authority(key)
                    .is_none_or(|a| state.may_reach(who, a, target).is_err()))
        {
            return Err("FORBIDDEN");
        }
        let current = state.keys(target);
        let ended = state.end_consoles(now, Some(End::Ended), |_, console| {
            console.id == id && keys.contains(&console.member) && current.contains(&console.member)
        }) > 0;
        drop(state);
        self.save_sign_ins().map_err(|_| NOT_RECORDED)?;
        Ok(ended)
    }

    /// Ends one sign-in of the same person. False: there is no such one.
    pub fn end_sign_in(&self, headers: &HeaderMap, id: Uuid) -> Result<bool, &'static str> {
        if !self.same_origin(headers) {
            return Err("Member sign-out requires same origin");
        }
        let _authority = self.authority_guard();
        let Some((member, _, _)) = self.session(headers, false) else {
            return Err("Member sign-in required");
        };
        let now = self.clock_ms();
        let ended = {
            let mut state = self.state.lock().unwrap();
            let person = state.person(&member);
            state.end_consoles(now, Some(End::Ended), |_, console| {
                console.id == id && person.contains(&console.member)
            }) > 0
        };
        self.save_sign_ins().map_err(|_| NOT_RECORDED)?;
        Ok(ended)
    }

    /// Ends the sign-in this browser carries and nothing else.
    pub fn logout(&self, headers: &HeaderMap) -> Result<Option<String>, &'static str> {
        self.leave(headers, false)
    }

    /// Ends every sign-in of the person, on every browser. Connections, Works and saved target sign-ins stay.
    pub fn logout_everywhere(&self, headers: &HeaderMap) -> Result<Option<String>, &'static str> {
        self.leave(headers, true)
    }

    fn leave(&self, headers: &HeaderMap, everywhere: bool) -> Result<Option<String>, &'static str> {
        if !self.same_origin(headers) {
            return Err("Member sign-out requires same origin");
        }
        let _authority = self.authority_guard();
        let Some(token) = console_token(headers) else {
            return Ok(None);
        };
        let this = digest(token.as_bytes());
        let now = self.clock_ms();
        let member = {
            let mut state = self.state.lock().unwrap();
            if state.closed {
                return Err("Member channel closed");
            }
            state.sweep_consoles(&self.config, now);
            let member = state
                .consoles
                .get(&this)
                .map(|console| console.member.clone());
            state.end_consoles(now, None, |key, _| *key == this);
            if let Some(member) = member.as_ref().filter(|_| everywhere) {
                let person = state.person(member);
                state.end_consoles(now, Some(End::Ended), |_, console| {
                    person.contains(&console.member)
                });
            }
            member
        };
        self.save_sign_ins().map_err(|_| NOT_RECORDED)?;
        Ok(member)
    }

    /// Whether `upkeep` has something to do. Cheap: it is asked all the time.
    /// Since when the sign-ins could not be written, while that is so.
    pub fn sign_ins_unsaved_since(&self) -> Option<u64> {
        self.state.lock().unwrap().book.failing
    }

    pub fn upkeep_due(&self) -> bool {
        self.state.lock().unwrap().book.next_upkeep <= self.clock_ms()
    }

    /// Ends what ran out and writes what is not written yet.
    pub fn upkeep(&self) -> io::Result<()> {
        let now = self.clock_ms();
        {
            let mut state = self.state.lock().unwrap();
            state.book.next_upkeep = now.saturating_add(UPKEEP_MS);
            state.sweep_consoles(&self.config, now);
            state.book.unsaved |= state
                .book
                .touched
                .is_some_and(|since| since.saturating_add(USE_GRAIN_MS) <= now);
        }
        self.save_sign_ins()
    }

    /// Writes the sign-ins as they are now, if they changed. The state itself is not locked meanwhile: every call of
    /// every member asks it who is calling.
    pub(super) fn save_sign_ins(&self) -> io::Result<()> {
        let _one_at_a_time = self.saving.lock().unwrap();
        let (store, document) = {
            let mut state = self.state.lock().unwrap();
            if state.closed || !state.book.unsaved {
                return Ok(());
            }
            state.book.unsaved = false;
            state.book.touched = None;
            let Some(store) = state.store.clone() else {
                return Ok(());
            };
            (store, state.document())
        };
        let written = (|| {
            let bytes = serde_json::to_vec(&document)?;
            let mut txn = store.begin()?;
            txn.put(NAMESPACE, KEY, bytes)?;
            txn.commit()
        })();
        let now = self.clock_ms();
        let mut state = self.state.lock().unwrap();
        if written.is_err() {
            state.book.unsaved = true;
            state.book.failing.get_or_insert(now);
            // It is not left until the next round.
            state.book.next_upkeep = state.book.next_upkeep.min(now.saturating_add(10_000));
        } else {
            state.book.failing = None;
        }
        written
    }

    /// Takes over the sign-ins of the process before this one: those that still last and whose member still has the
    /// access they were made with.
    pub(super) fn restore_sign_ins(&self, store: &StateStore) -> Restored {
        let document = match read(store) {
            Ok(None) => return Restored::default(),
            Ok(Some(document)) => document,
            Err(_) => {
                return Restored {
                    unreadable: true,
                    ..Restored::default()
                }
            }
        };
        let now = self.clock_ms();
        let mut state = self.state.lock().unwrap();
        let found = document.sign_ins.len();
        for note in document.ended {
            if let Some(key) = key_of(&note.digest) {
                state.book.notes.push((key, note.why, note.at));
            }
        }
        for kept in document.sign_ins {
            let Some(key) = key_of(&kept.digest) else {
                continue;
            };
            state.consoles.insert(
                key,
                Console {
                    member: kept.member,
                    id: kept.id,
                    proof: kept.proof,
                    policy: kept.policy,
                    device: kept.device,
                    // A clock that was set back must not make one last longer.
                    since: kept.since.min(now),
                    used: kept.used.min(now),
                    confirmed: 0,
                    claimed: true,
                    cancel: CancellationToken::new(),
                },
            );
        }
        state.sweep_consoles(&self.config, now);
        let changed = state
            .consoles
            .iter()
            .filter(|(_, console)| {
                !state.holds(
                    &console.member,
                    &console.proof,
                    console.since,
                    console.policy,
                )
            })
            .map(|(key, _)| *key)
            .collect::<HashSet<_>>();
        state.end_consoles(now, Some(End::AccessChanged), |key, _| {
            changed.contains(key)
        });
        Restored {
            kept: state.consoles.len(),
            ended: found - state.consoles.len(),
            unreadable: false,
        }
    }
}

/// The sign-out holds in this process. After a restart before it is written, it would not.
pub(super) const NOT_RECORDED: &str = "Sign-out not recorded yet";

/// The kind of browser, for the person to tell their sign-ins apart. What the browser says about itself is not kept.
fn device(headers: &HeaderMap) -> String {
    let agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let named = |names: &[(&str, &'static str)]| {
        names
            .iter()
            .find(|(mark, _)| agent.contains(mark))
            .map(|(_, name)| *name)
    };
    let browser = named(&[
        ("Edg", "Edge"),
        ("OPR/", "Opera"),
        ("SamsungBrowser/", "Samsung Internet"),
        ("Firefox/", "Firefox"),
        ("FxiOS/", "Firefox"),
        ("CriOS/", "Chrome"),
        ("Chrome/", "Chrome"),
        ("Safari/", "Safari"),
    ]);
    let system = named(&[
        ("iPhone", "iPhone"),
        ("iPad", "iPad"),
        ("Android", "Android"),
        ("Windows", "Windows"),
        ("Mac OS X", "macOS"),
        ("CrOS", "ChromeOS"),
        ("Linux", "Linux"),
    ]);
    match (browser, system) {
        (Some(browser), Some(system)) => format!("{browser} on {system}"),
        (Some(name), None) | (None, Some(name)) => name.to_owned(),
        (None, None) => "Unrecognized browser".to_owned(),
    }
}

#[test]
fn a_browser_is_named_by_its_kind_only() {
    let mut headers = HeaderMap::new();
    assert_eq!(device(&headers), "Unrecognized browser");
    for (agent, name) in [
        ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36", "Chrome on Windows"),
        ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0", "Edge on Windows"),
        ("Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1", "Safari on iPhone"),
        ("Mozilla/5.0 (Linux; Android 16) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36", "Chrome on Android"),
        ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:140.0) Gecko/20100101 Firefox/140.0", "Firefox on macOS"),
    ] {
        headers.insert(header::USER_AGENT, HeaderValue::from_static(agent));
        assert_eq!(device(&headers), name);
    }
}
