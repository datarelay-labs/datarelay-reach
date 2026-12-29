//! The second factor: a code from an authenticator app (RFC 6238), or one of the recovery codes that were given with it.
//!
//! It is off until the person turns it on for the own account. The limits and steps are those of DataRelay Control: a right
//! password opens nothing but a challenge of three minutes, a code is good once, and an administrator can take the factor
//! away from somebody who lost it. What was given in the meantime (an attempt, a setup that is not confirmed) is kept in
//! memory only. The key of a factor is sealed under the key of the state, and of the recovery codes only digests are kept.
use super::{
    accounts::{Book, Proof},
    journal::{self, Entry},
    sign_in::End,
    team::{Directory, Refusal},
    *,
};
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm,
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use std::io;

pub const ISSUER: &str = "DataRelay Reach";
const STEP_MS: u64 = 30_000;
const CHALLENGE_MS: u64 = 180_000;
/// Attempts of one person that wait for a code at once.
const WAITING: usize = 5;
const SETUP_MS: u64 = 300_000;
/// So many wrong codes in a row pause the second factor of the person.
const MAX_MISSES: u32 = 8;
const PAUSE_MS: u64 = 300_000;
const RECOVERY_CODES: usize = 8;
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// The factor of an account.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Factor {
    /// The key the app holds too, sealed.
    secret: String,
    /// The time step of the last code that was taken. It and those before it are not taken again.
    pub(super) last: u64,
    /// Digests of the recovery codes that are left.
    pub(super) recovery: Vec<String>,
    since: u64,
}

struct Challenge {
    member: String,
    /// What the account was when the password was right.
    credential: u64,
    seed: String,
    since: u64,
    browser: Hash,
    until: u64,
}

struct Setup {
    member: String,
    credential: u64,
    secret: Zeroizing<Vec<u8>>,
    until: u64,
}

/// What waits for a code, and the key factors are sealed under.
#[derive(Default)]
pub(super) struct Desk {
    key: Option<Zeroizing<[u8; 32]>>,
    challenges: HashMap<Hash, Challenge>,
    setups: HashMap<Hash, Setup>,
    misses: HashMap<String, Failures>,
}

/// What the person typed as the second factor.
#[derive(Clone, Copy)]
pub enum Given<'a> {
    Code(&'a str),
    Recovery(&'a str),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Material {
    pub account: String,
    pub secret: String,
    pub uri: String,
    pub until: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub on: bool,
    pub since: u64,
    pub recovery_left: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FactorRefused {
    Proof(Proof),
    Already,
    /// There is no setup, or it ran out.
    NoSetup,
    Wrong,
    Paused {
        retry_after_ms: u64,
    },
    Unavailable,
}

fn encode32(bytes: &[u8]) -> String {
    let (mut text, mut held, mut bits) = (String::new(), 0u32, 0);
    for byte in bytes {
        held = held << 8 | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            text.push(ALPHABET[(held >> bits & 31) as usize] as char);
        }
    }
    if bits > 0 {
        text.push(ALPHABET[(held << (5 - bits) & 31) as usize] as char);
    }
    text
}

/// The code of a time step (RFC 4226, six digits).
fn code_at(secret: &[u8], step: u64) -> Option<String> {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret).ok()?;
    mac.update(&step.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let at = usize::from(hash[19] & 15);
    let word = u32::from_be_bytes(hash[at..at + 4].try_into().ok()?) & 0x7fff_ffff;
    Some(format!("{:06}", word % 1_000_000))
}

/// What an app shows for the key it was given.
#[cfg(test)]
pub(crate) fn code_of(secret: &str, now: u64) -> String {
    let (mut key, mut held, mut bits) = (Vec::new(), 0u32, 0);
    for c in secret.bytes() {
        held = held << 5 | ALPHABET.iter().position(|x| *x == c).unwrap() as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            key.push((held >> bits) as u8);
        }
    }
    code_at(&key, now / STEP_MS).unwrap()
}

/// The time step the code belongs to: this one, the one before or the one after, and later than `last`.
fn step_of(secret: &[u8], given: &str, now: u64, last: u64) -> Option<u64> {
    let given: String = given.chars().filter(|c| !c.is_whitespace()).collect();
    if given.len() != 6 || !given.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let step = now / STEP_MS;
    [step.saturating_sub(1), step, step + 1]
        .into_iter()
        .filter(|step| *step > last)
        .find(|step| {
            code_at(secret, *step)
                .is_some_and(|right| bool::from(right.as_bytes().ct_eq(given.as_bytes())))
        })
}

fn plain(code: &str) -> String {
    code.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn recovery_digest(key: &[u8; 32], id: &str, code: &str) -> Option<String> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).ok()?;
    mac.update(b"recovery\0");
    mac.update(id.as_bytes());
    mac.update(b"\0");
    mac.update(plain(code).as_bytes());
    Some(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

fn new_recovery_code() -> Option<String> {
    let mut random = [0; 10];
    getrandom::fill(&mut random).ok()?;
    let text = encode32(&random);
    Some(format!(
        "{}-{}-{}-{}",
        &text[..4],
        &text[4..8],
        &text[8..12],
        &text[12..16]
    ))
}

fn seal(key: &[u8; 32], id: &str, secret: &[u8]) -> Option<String> {
    let mut nonce = [0; 12];
    getrandom::fill(&mut nonce).ok()?;
    let sealed = Aes256Gcm::new(key.into())
        .encrypt(
            &nonce.into(),
            Payload {
                msg: secret,
                aad: format!("reach-mfa:{id}").as_bytes(),
            },
        )
        .ok()?;
    Some(URL_SAFE_NO_PAD.encode([nonce.as_slice(), &sealed].concat()))
}

fn unseal(key: &[u8; 32], id: &str, sealed: &str) -> Option<Zeroizing<Vec<u8>>> {
    let bytes = URL_SAFE_NO_PAD.decode(sealed).ok()?;
    let (nonce, sealed) = bytes.split_first_chunk::<12>()?;
    Aes256Gcm::new(key.into())
        .decrypt(
            &(*nonce).into(),
            Payload {
                msg: sealed,
                aad: format!("reach-mfa:{id}").as_bytes(),
            },
        )
        .ok()
        .map(Zeroizing::new)
}

fn sealing_key(state_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut hash = Sha256::new();
    hash.update(b"reach-mfa-key-v1");
    hash.update(state_key);
    Zeroizing::new(hash.finalize().into())
}

/// Puts the factor of an account under another key of the state. The app of the person goes on; the recovery codes do not,
/// because only digests of them under the former key are known. `None` when the former key does not open the factor.
pub(super) fn reseal(factor: &Factor, id: &str, from: &[u8; 32], to: &[u8; 32]) -> Option<Factor> {
    let secret = unseal(&sealing_key(from), id, &factor.secret)?;
    Some(Factor {
        secret: seal(&sealing_key(to), id, &secret)?,
        recovery: vec![],
        ..factor.clone()
    })
}

fn browser(headers: &HeaderMap) -> Hash {
    digest(
        headers
            .get(header::USER_AGENT)
            .map_or(&b""[..], |agent| agent.as_bytes()),
    )
}

impl State {
    fn sweep_desk(&mut self, now: u64) {
        self.desk.challenges.retain(|_, c| c.until > now);
        self.desk.setups.retain(|_, s| s.until > now);
    }

    fn paused(&self, id: &str, now: u64) -> Option<u64> {
        let until = self.desk.misses.get(id)?.locked_until;
        (now < until).then(|| until - now)
    }

    fn missed(&mut self, id: &str, now: u64) {
        self.desk
            .misses
            .entry(id.to_owned())
            .or_default()
            .missed(MAX_MISSES, PAUSE_MS, now);
    }

    pub(super) fn end_setup(&mut self, cookie: &Hash) {
        self.desk.setups.remove(cookie);
    }

    /// The password was right. Nothing is open yet: the browser gets a proof of that, and the code is asked for.
    pub(super) fn challenge(&mut self, headers: &HeaderMap, member: &str, now: u64) -> SignIn {
        self.sweep_desk(now);
        if let Some(retry_after_ms) = self.paused(member, now) {
            return SignIn::Locked { retry_after_ms };
        }
        let Some(account) = self.account(member) else {
            return SignIn::Denied;
        };
        let (Some(factor), true) = (&account.mfa, self.desk.key.is_some()) else {
            return SignIn::Unavailable;
        };
        let challenge = Challenge {
            member: member.to_owned(),
            credential: account.credential,
            seed: account.seed.clone(),
            since: factor.since,
            browser: browser(headers),
            until: now.saturating_add(CHALLENGE_MS),
        };
        while self
            .desk
            .challenges
            .values()
            .filter(|c| c.member == member)
            .count()
            >= WAITING
        {
            let oldest = self
                .desk
                .challenges
                .iter()
                .filter(|(_, c)| c.member == member)
                .min_by_key(|(_, c)| c.until)
                .map(|(key, _)| *key);
            self.desk.challenges.retain(|key, _| Some(*key) != oldest);
        }
        let mut random = [0; 32];
        if getrandom::fill(&mut random).is_err() {
            return SignIn::Unavailable;
        }
        let token = URL_SAFE_NO_PAD.encode(random);
        self.desk
            .challenges
            .insert(digest(token.as_bytes()), challenge);
        SignIn::SecondFactor(token)
    }
}

impl MemberAuth {
    /// Gives the key factors are sealed under. Without one nobody can turn a factor on, and nobody who has one gets in.
    pub fn seal_factors_with(&self, state_key: &[u8; 32]) {
        self.state.lock().unwrap().desk.key = Some(sealing_key(state_key));
    }

    /// Takes the code that belongs to a right password, and signs the browser in.
    pub fn second_factor(&self, headers: &HeaderMap, token: &str, given: Given<'_>) -> SignIn {
        if !self.same_origin(headers) {
            return SignIn::Denied;
        }
        let answer = self.second_factor_now(headers, token, given);
        if matches!(answer, SignIn::Accepted(_)) {
            let _ = self.save_sign_ins();
        }
        answer
    }

    fn second_factor_now(&self, headers: &HeaderMap, token: &str, given: Given<'_>) -> SignIn {
        let now = self.clock_ms();
        let proof = digest(token.as_bytes());
        // Two browsers that send the same code at once are looked at one after the other.
        let _one_at_a_time = self.changing.lock().unwrap();
        let (store, id, key, factor) = {
            let mut state = self.state.lock().unwrap();
            if state.closed {
                return SignIn::Unavailable;
            }
            state.sweep_desk(now);
            let Some(id) = state
                .desk
                .challenges
                .get(&proof)
                .filter(|c| c.browser == browser(headers))
                .map(|c| c.member.clone())
            else {
                return SignIn::Expired;
            };
            if let Some(retry_after_ms) = state.paused(&id, now) {
                return SignIn::Locked { retry_after_ms };
            }
            let challenge = &state.desk.challenges[&proof];
            let factor = state
                .account(&id)
                .filter(|a| {
                    a.disabled.is_none()
                        && a.credential == challenge.credential
                        && a.seed == challenge.seed
                })
                .and_then(|a| a.mfa.clone())
                .filter(|factor| factor.since == challenge.since);
            let Some(factor) = factor else {
                state.desk.challenges.remove(&proof);
                return SignIn::Expired;
            };
            let (Some(store), Some(key)) = (state.store.clone(), state.desk.key.clone()) else {
                return SignIn::Unavailable;
            };
            (store, id, key, factor)
        };
        let mut next = factor.clone();
        let mut recovered = false;
        match given {
            Given::Code(code) => {
                // A key that cannot be read opens nothing. An administrator takes the factor away then.
                let Some(secret) = unseal(&key, &id, &factor.secret) else {
                    return SignIn::Unavailable;
                };
                if let Some(step) = step_of(&secret, code, now, factor.last) {
                    next.last = step;
                } else {
                    self.state.lock().unwrap().missed(&id, now);
                    return SignIn::Denied;
                }
            }
            Given::Recovery(code) => {
                let digest = recovery_digest(&key, &id, code);
                match next
                    .recovery
                    .iter()
                    .position(|kept| Some(kept) == digest.as_ref())
                {
                    Some(at) => {
                        next.recovery.remove(at);
                        recovered = true;
                    }
                    None => {
                        self.state.lock().unwrap().missed(&id, now);
                        return SignIn::Denied;
                    }
                }
            }
        }
        // That the code was used is written before anything is open with it.
        let written = (|| {
            let mut txn = store.begin()?;
            let mut book = Book::load(&txn)?;
            let left = next.recovery.len();
            let account = book
                .accounts
                .get_mut(&id)
                .ok_or_else(|| io::Error::other("no such account"))?;
            account.mfa = Some(next);
            account.signed_in = Some(now);
            book.save(&mut txn)?;
            if recovered {
                let team = team_of(&Directory::read(&txn)?, &id);
                journal::append(
                    &mut txn,
                    now,
                    Entry {
                        actor: &id,
                        action: "recovery_code_used",
                        kind: "account",
                        target: &id,
                        team: team.as_deref(),
                        success: true,
                        summary: format!("Signed in with a recovery code, {left} left"),
                    },
                )?;
            }
            txn.commit()?;
            io::Result::Ok(book)
        })();
        let Ok(book) = written else {
            return SignIn::Unavailable;
        };
        let mut state = self.state.lock().unwrap();
        state.accounts = book;
        state.desk.challenges.remove(&proof);
        state.desk.misses.remove(&id);
        if state.closed {
            return SignIn::Unavailable;
        }
        self.open(&mut state, headers, &id, now)
    }

    pub fn factor_status(&self, key: &str) -> Status {
        let state = self.state.lock().unwrap();
        let factor = state
            .account(state.person_of(key))
            .and_then(|a| a.mfa.as_ref());
        Status {
            on: factor.is_some(),
            since: factor.map_or(0, |f| f.since),
            recovery_left: factor.map_or(0, |f| f.recovery.len()),
        }
    }

    /// Makes a key for the person's app. It counts from the moment a code of it was entered.
    pub fn start_factor(
        &self,
        headers: &HeaderMap,
        password: &str,
    ) -> Result<Material, FactorRefused> {
        let (id, cookie, credential) = self
            .prove(headers, password)
            .map_err(FactorRefused::Proof)?;
        let now = self.clock_ms();
        let _change = self.changing.lock().unwrap();
        let mut secret = Zeroizing::new(vec![0; 20]);
        getrandom::fill(&mut secret).map_err(|_| FactorRefused::Unavailable)?;
        let mut state = self.state.lock().unwrap();
        state.sweep_desk(now);
        let account = state
            .account(&id)
            .filter(|a| {
                !a.must_change
                    && a.credential == credential
                    && state.live_browser(&cookie, &id, now, &self.config)
            })
            .ok_or(FactorRefused::Proof(Proof::SignedOut))?;
        if account.mfa.is_some() {
            return Err(FactorRefused::Already);
        }
        if state.desk.key.is_none() {
            return Err(FactorRefused::Unavailable);
        }
        if let Some(retry_after_ms) = state.paused(&id, now) {
            return Err(FactorRefused::Paused { retry_after_ms });
        }
        let text = encode32(&secret);
        let label: String = url::form_urlencoded::byte_serialize(id.as_bytes()).collect();
        let material = Material {
            uri: format!(
                "otpauth://totp/DataRelay%20Reach:{label}?secret={text}&issuer=DataRelay%20Reach&algorithm=SHA1&digits=6&period=30"
            ),
            account: id.clone(),
            secret: text,
            until: now.saturating_add(SETUP_MS),
        };
        state.desk.setups.insert(
            cookie,
            Setup {
                member: id,
                credential,
                secret,
                until: material.until,
            },
        );
        Ok(material)
    }

    /// Turns the factor on with a code from the app. The recovery codes are in this answer and nowhere else. The person's
    /// other browsers sign in again; AI connections and Work go on.
    pub fn confirm_factor(
        &self,
        headers: &HeaderMap,
        code: &str,
    ) -> Result<(Vec<String>, String), FactorRefused> {
        let signed_out = FactorRefused::Proof(Proof::SignedOut);
        let (session, _, _) = self.session(headers, true).ok_or(signed_out)?;
        let cookie = digest(console_token(headers).ok_or(signed_out)?.as_bytes());
        let _one_at_a_time = self.changing.lock().unwrap();
        let now = self.clock_ms();
        let (store, id, key, secret) = {
            let mut state = self.state.lock().unwrap();
            state.sweep_desk(now);
            let id = state.person_of(&session).to_owned();
            if let Some(retry_after_ms) = state.paused(&id, now) {
                return Err(FactorRefused::Paused { retry_after_ms });
            }
            let secret = state
                .desk
                .setups
                .get(&cookie)
                .filter(|s| {
                    s.member == id
                        && state.live_browser(&cookie, &id, now, &self.config)
                        && state.sign_in_policy(&session).0 == s.credential
                })
                .map(|setup| setup.secret.clone())
                .ok_or(FactorRefused::NoSetup)?;
            let (Some(store), Some(key)) = (state.store.clone(), state.desk.key.clone()) else {
                return Err(FactorRefused::Unavailable);
            };
            (store, id, key, secret)
        };
        let Some(last) = step_of(&secret, code, now, 0) else {
            self.state.lock().unwrap().missed(&id, now);
            return Err(FactorRefused::Wrong);
        };
        let unavailable = FactorRefused::Unavailable;
        let codes = (0..RECOVERY_CODES)
            .map(|_| new_recovery_code())
            .collect::<Option<Vec<_>>>()
            .ok_or(unavailable)?;
        let factor = Factor {
            secret: seal(&key, &id, &secret).ok_or(unavailable)?,
            last,
            recovery: codes
                .iter()
                .map(|code| recovery_digest(&key, &id, code))
                .collect::<Option<Vec<_>>>()
                .ok_or(unavailable)?,
            since: now,
        };
        let done = self
            .write_factor(&store, &id, &id, Some(factor), now)
            .map_err(|_| unavailable)?;
        let audit = done.ok_or(FactorRefused::Already)?;
        {
            let mut state = self.state.lock().unwrap();
            state.desk.setups.retain(|_, s| s.member != id);
            let policy = state.sign_in_policy(&session);
            if let Some(c) = state.consoles.get_mut(&cookie) {
                c.policy = policy;
            }
            state.desk.misses.remove(&id);
            state.end_others(&id, now, Some(cookie));
        }
        let _ = self.save_sign_ins();
        Ok((codes, audit))
    }

    /// Takes the factor away from somebody who lost it. Their browsers sign in again, with the password alone. `None` as the
    /// asker is the operator on the server.
    pub fn reset_factor(&self, asker: Option<&str>, target: &str) -> Result<String, Refusal> {
        self.reset_as(None, asker, target)
    }

    pub(crate) fn reset_as(
        &self,
        caller: Option<&Caller>,
        asker: Option<&str>,
        target: &str,
    ) -> Result<String, Refusal> {
        let _one_at_a_time = self.changing.lock().unwrap();
        let now = self.clock_ms();
        let (store, actor) = {
            let mut state = self.state.lock().unwrap();
            if state.closed {
                return Err(Refusal::Unavailable);
            }
            if caller.is_some_and(|c| !state.accepts(c) || Some(c.actor.member.as_str()) != asker) {
                return Err(Refusal::Forbidden);
            }
            let actor = match asker {
                None => "operator".to_owned(),
                Some(key) => {
                    let authority = state.authority(key).ok_or(Refusal::Forbidden)?;
                    state.may_reach(state.person_of(key), authority, target)?;
                    state.person_of(key).to_owned()
                }
            };
            state.desk.setups.retain(|_, s| s.member != target);
            (state.store.clone().ok_or(Refusal::Unavailable)?, actor)
        };
        let audit = self
            .write_factor(&store, &actor, target, None, now)
            .map_err(|_| Refusal::Unavailable)?
            .ok_or(Refusal::Same)?;
        {
            let mut state = self.state.lock().unwrap();
            state.desk.challenges.retain(|_, c| c.member != target);
            state.desk.misses.remove(target);
            state.end_others(target, now, None);
        }
        let _ = self.save_sign_ins();
        Ok(audit)
    }

    /// Sets or removes a factor. Nothing is written when it already is that way.
    fn write_factor(
        &self,
        store: &reach_state::StateStore,
        actor: &str,
        id: &str,
        factor: Option<Factor>,
        now: u64,
    ) -> io::Result<Option<String>> {
        let mut txn = store.begin()?;
        let mut book = Book::load(&txn)?;
        let on = factor.is_some();
        match book.accounts.get_mut(id) {
            Some(account) if account.mfa.is_some() != on => {
                account.policy = account
                    .policy
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("factor policy exhausted"))?;
                account.mfa = factor;
            }
            _ => return Ok(None),
        }
        book.save(&mut txn)?;
        let team = team_of(&Directory::read(&txn)?, id);
        let audit = journal::append(
            &mut txn,
            now,
            Entry {
                actor,
                action: if on { "mfa_enabled" } else { "mfa_reset" },
                kind: "account",
                target: id,
                team: team.as_deref(),
                success: true,
                summary: if on {
                    "Signing in asks for a code from an authenticator app".into()
                } else {
                    "Authenticator app removed, signed out everywhere".into()
                },
            },
        )?;
        txn.commit()?;
        self.state.lock().unwrap().accounts = book;
        Ok(Some(audit))
    }
}

impl State {
    fn end_others(&mut self, id: &str, now: u64, but: Option<Hash>) {
        let keys = self.keys(id);
        self.end_consoles(now, Some(End::AccessChanged), |key, console| {
            keys.contains(&console.member) && Some(*key) != but
        });
    }
}

fn team_of(directory: &Directory, id: &str) -> Option<String> {
    directory
        .memberships
        .iter()
        .find(|x| x.member == id && x.removed.is_none())
        .map(|x| x.team.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_those_of_the_standard() {
        // RFC 6238, appendix B, the last six digits.
        let secret = b"12345678901234567890";
        for (seconds, code) in [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_111_111_111, "050471"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ] {
            assert_eq!(code_at(secret, seconds / 30).unwrap(), code);
        }
        assert_eq!(encode32(secret), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    }

    #[test]
    fn a_code_is_good_for_a_step_around_now_and_once() {
        let (secret, now) = (b"12345678901234567890", 1_234_567_890_000);
        let step = now / STEP_MS;
        let code = |step| code_at(secret, step).unwrap();
        for near in [step - 1, step, step + 1] {
            assert_eq!(step_of(secret, &code(near), now, 0), Some(near));
        }
        assert_eq!(step_of(secret, &code(step - 2), now, 0), None);
        assert_eq!(step_of(secret, &code(step + 2), now, 0), None);
        assert_eq!(step_of(secret, &code(step), now, step), None);
        let spaced = format!("{} {}", &code(step)[..3], &code(step)[3..]);
        assert_eq!(step_of(secret, &spaced, now, 0), Some(step));
        for wrong in ["", "12345", "1234567", "12345a", "１２３４５６"] {
            assert_eq!(step_of(secret, wrong, now, 0), None);
        }
    }

    #[test]
    fn a_sealed_key_opens_for_its_account_only() {
        let sealed = seal(&[7; 32], "rick", b"the key").unwrap();
        assert!(!sealed.contains("key"));
        assert_eq!(
            unseal(&[7; 32], "rick", &sealed).unwrap().as_slice(),
            b"the key"
        );
        assert!(unseal(&[7; 32], "tess", &sealed).is_none());
        assert!(unseal(&[8; 32], "rick", &sealed).is_none());
        assert!(unseal(&[7; 32], "rick", "short").is_none());
    }
}

#[test]
fn a_factor_goes_under_a_new_key_without_its_recovery_codes() {
    let (from, to) = ([1; 32], [2; 32]);
    let factor = Factor {
        secret: seal(&sealing_key(&from), "ann", b"the secret of the app").unwrap(),
        last: 7,
        recovery: vec!["digest".into()],
        since: 1,
    };
    let moved = reseal(&factor, "ann", &from, &to).unwrap();
    let opened = |key: &[u8; 32]| unseal(&sealing_key(key), "ann", &moved.secret);
    assert_eq!(opened(&to).unwrap().as_slice(), b"the secret of the app");
    assert!(opened(&from).is_none());
    assert_eq!((moved.last, moved.recovery.len()), (7, 0));
    assert!(reseal(&factor, "ann", &to, &from).is_none());
}
