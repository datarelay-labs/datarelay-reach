//! The second factor: a right password opens nothing by itself, a code is good once, and an administrator helps whoever lost
//! the app. The person who has none signs in as before.
use axum::http::{header, HeaderMap, HeaderValue};
use hmac::{Hmac, Mac};
use reach_gateway::member::{
    accounts::{Authority, Change, Draft, Grade, Proof},
    journal,
    mfa::{FactorRefused, Given},
    sign_in::{End, Standing},
    team::Refusal,
    Config, MemberAuth, MemberRecord, SignIn,
};
use reach_state::StateStore;
use sha2::{Digest, Sha256};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

const ORIGIN: &str = "https://fixture.invalid";
const FIRST: &str = "given-by-somebody";
const OWN: &str = "only-they-know-it";
const MINUTE: u64 = 60_000;

struct Root(PathBuf);
impl Root {
    fn new() -> Self {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("reach-mfa-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
    fn store(&self) -> StateStore {
        StateStore::open(self.0.join("metadata")).unwrap()
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn start(store: &StateStore, clock: fn() -> u64, key: Option<u8>) -> MemberAuth {
    let mut config = Config::new(ORIGIN.into());
    (config.passwords, config.clock) = (true, clock);
    let files = [MemberRecord {
        id: "rick".into(),
        code_hash: format!("{:x}", Sha256::digest("fixture-code-of-rick".repeat(3))),
    }];
    let auth = MemberAuth::new(config, &files).unwrap();
    if let Some(key) = key {
        auth.seal_factors_with(&[key; 32]);
    }
    auth.attach(store.clone()).unwrap();
    auth
}

macro_rules! clock {
    () => {{
        static NOW: AtomicU64 = AtomicU64::new(1_800_000_000_000);
        fn read() -> u64 {
            NOW.load(Ordering::Relaxed)
        }
        (&NOW, read as fn() -> u64)
    }};
}

fn browser(agent: &'static str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::ORIGIN, HeaderValue::from_static(ORIGIN));
    headers.insert(header::USER_AGENT, HeaderValue::from_static(agent));
    headers
}

fn signed(mut headers: HeaderMap, answer: SignIn) -> HeaderMap {
    let SignIn::Accepted(cookie) = answer else {
        panic!("not signed in")
    };
    let pair = cookie
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    headers.insert(header::COOKIE, HeaderValue::from_str(&pair).unwrap());
    headers
}

/// An account with a password of its own, signed in.
fn person(auth: &MemberAuth, id: &str, grade: Grade) -> HeaderMap {
    let draft = Draft {
        id: id.into(),
        team: Some("lab".into()),
        grade,
        disabled: false,
        engines_off: vec![],
        desktops: None,
    };
    auth.operate_account(&Change::Create(draft), Some(FIRST))
        .unwrap();
    let headers = browser("Firefox/140");
    let headers = signed(headers.clone(), auth.sign_in(&headers, id, FIRST));
    auth.change_password(&headers, FIRST, OWN).unwrap();
    headers
}

fn setting() -> &'static str {
    "lab"
}

fn decode32(text: &str) -> Vec<u8> {
    let (mut out, mut held, mut bits) = (vec![], 0u32, 0);
    for c in text.bytes() {
        let value = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
            .iter()
            .position(|x| *x == c)
            .unwrap() as u32;
        held = held << 5 | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((held >> bits) as u8);
        }
    }
    out
}

/// What the person's app shows, computed apart from the code under test.
fn app(secret: &str, now: u64) -> String {
    let mut mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(&decode32(secret)).unwrap();
    mac.update(&(now / 30_000).to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let at = usize::from(hash[19] & 15);
    let word = u32::from_be_bytes(hash[at..at + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", word % 1_000_000)
}

fn enroll(auth: &MemberAuth, headers: &HeaderMap, now: u64) -> (String, Vec<String>) {
    let material = auth.start_factor(headers, OWN).unwrap();
    let (codes, _) = auth
        .confirm_factor(headers, &app(&material.secret, now))
        .unwrap();
    (material.secret, codes)
}

fn attempt(auth: &MemberAuth, headers: &HeaderMap, id: &str) -> String {
    match auth.sign_in(headers, id, OWN) {
        SignIn::SecondFactor(token) => token,
        SignIn::Accepted(_) => panic!("signed in without the second factor"),
        _ => panic!("refused"),
    }
}

fn lab(auth: &MemberAuth) {
    auth.operate_account(&Change::CreateTeam(setting().into()), None)
        .unwrap();
}

#[test]
fn a_right_password_opens_nothing_until_the_code_was_given_and_a_code_is_good_once() {
    let (clock, read) = clock!();
    let root = Root::new();
    let store = root.store();
    let auth = start(&store, read, Some(7));
    lab(&auth);
    let desk = person(&auth, "uma", Grade::Member);
    let phone = browser("iPhone Safari/604");
    let phone = signed(phone.clone(), auth.sign_in(&phone, "uma", OWN));

    assert_eq!(
        auth.start_factor(&desk, "wrong"),
        Err(FactorRefused::Proof(Proof::Wrong))
    );
    assert_eq!(
        auth.confirm_factor(&desk, "123456"),
        Err(FactorRefused::NoSetup)
    );
    let material = auth.start_factor(&desk, OWN).unwrap();
    assert_eq!(
        auth.confirm_factor(&phone, "123456"),
        Err(FactorRefused::NoSetup)
    );
    assert!(material
        .uri
        .starts_with("otpauth://totp/DataRelay%20Reach:uma?secret="));
    // Before it is confirmed nothing asks for it.
    assert!(!auth.factor_status(&auth.identify(&desk).unwrap()).on);
    let now = clock.load(Ordering::Relaxed);
    let code = app(&material.secret, now);
    let (codes, _) = auth.confirm_factor(&desk, &code).unwrap();
    assert_eq!(codes.len(), 8);
    let status = auth.factor_status(&auth.identify(&desk).unwrap());
    assert!(status.on && status.recovery_left == 8);
    assert_eq!(auth.start_factor(&desk, OWN), Err(FactorRefused::Already));
    // This browser stays, the other one signs in again.
    assert!(auth.identify(&desk).is_some());
    assert_eq!(auth.standing(&phone), Standing::Over(End::AccessChanged));

    let new = browser("Chrome/140");
    let token = attempt(&auth, &new, "uma");
    // The attempt is no sign-in, whatever it is sent as.
    let mut posing = new.clone();
    posing.insert(
        header::COOKIE,
        HeaderValue::from_str(&format!("__Host-dr_member={token}")).unwrap(),
    );
    assert!(auth.identify(&posing).is_none());
    // The code that turned it on was used.
    assert!(matches!(
        auth.second_factor(&new, &token, Given::Code(&code)),
        SignIn::Denied
    ));
    clock.fetch_add(MINUTE, Ordering::Relaxed);
    let code = app(&material.secret, clock.load(Ordering::Relaxed));
    // Another browser cannot go on with it, nor can a page of another site.
    assert!(matches!(
        auth.second_factor(&browser("Edg/140"), &token, Given::Code(&code)),
        SignIn::Expired
    ));
    let mut foreign = new.clone();
    foreign.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://other.invalid"),
    );
    assert!(matches!(
        auth.second_factor(&foreign, &token, Given::Code(&code)),
        SignIn::Denied
    ));
    let second = attempt(&auth, &new, "uma");
    let new = signed(
        new.clone(),
        auth.second_factor(&new, &token, Given::Code(&code)),
    );
    assert!(auth.identify(&new).is_some());
    // The same code does not open a second one, and an attempt is good once.
    assert!(matches!(
        auth.second_factor(&new, &second, Given::Code(&code)),
        SignIn::Denied
    ));
    assert!(matches!(
        auth.second_factor(&new, &token, Given::Code(&code)),
        SignIn::Expired
    ));

    // It holds after a restart, and the key is not in the state.
    let kept = store.begin_read().unwrap();
    let book = String::from_utf8(
        kept.get("accounts", "accounts.json")
            .unwrap()
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!book.contains(&material.secret));
    assert!(codes.iter().all(|code| !book.contains(code)));
    drop(kept);
    drop(auth);
    let auth = start(&store, read, Some(7));
    assert!(auth.identify(&new).is_some());
    let again = browser("Chrome/140");
    let token = attempt(&auth, &again, "uma");
    clock.fetch_add(MINUTE, Ordering::Relaxed);
    let code = app(&material.secret, clock.load(Ordering::Relaxed));
    assert!(matches!(
        auth.second_factor(&again, &token, Given::Code(&code)),
        SignIn::Accepted(_)
    ));
}

#[test]
fn an_attempt_ends_with_its_time_and_with_a_change_of_the_account() {
    let (clock, read) = clock!();
    let root = Root::new();
    let auth = start(&root.store(), read, Some(7));
    lab(&auth);
    let desk = person(&auth, "uma", Grade::Member);
    let (secret, _) = enroll(&auth, &desk, clock.load(Ordering::Relaxed));
    let new = browser("Chrome/140");
    let token = attempt(&auth, &new, "uma");
    clock.fetch_add(3 * MINUTE, Ordering::Relaxed);
    let code = app(&secret, clock.load(Ordering::Relaxed));
    assert!(matches!(
        auth.second_factor(&new, &token, Given::Code(&code)),
        SignIn::Expired
    ));
    let token = attempt(&auth, &new, "uma");
    auth.change_password(&desk, OWN, "another-password")
        .unwrap();
    assert!(matches!(
        auth.second_factor(&new, &token, Given::Code(&code)),
        SignIn::Expired
    ));
    // A setup that is left lying is over too.
    let other = person(&auth, "vic", Grade::Member);
    let material = auth.start_factor(&other, OWN).unwrap();
    clock.fetch_add(5 * MINUTE, Ordering::Relaxed);
    let code = app(&material.secret, clock.load(Ordering::Relaxed));
    assert_eq!(
        auth.confirm_factor(&other, &code),
        Err(FactorRefused::NoSetup)
    );
}

#[test]
fn wrong_codes_pause_the_factor_and_a_recovery_code_is_good_once() {
    let (clock, read) = clock!();
    let root = Root::new();
    let store = root.store();
    let auth = start(&store, read, Some(7));
    lab(&auth);
    let desk = person(&auth, "uma", Grade::Member);
    let (secret, codes) = enroll(&auth, &desk, clock.load(Ordering::Relaxed));
    let new = browser("Chrome/140");
    let token = attempt(&auth, &new, "uma");
    for _ in 0..8 {
        assert!(matches!(
            auth.second_factor(&new, &token, Given::Recovery("AAAA-BBBB-CCCC-DDDD")),
            SignIn::Denied
        ));
    }
    clock.fetch_add(MINUTE, Ordering::Relaxed);
    let code = app(&secret, clock.load(Ordering::Relaxed));
    // Now the right one does not help, and neither does a new attempt.
    assert!(matches!(
        auth.second_factor(&new, &token, Given::Code(&code)),
        SignIn::Locked { .. }
    ));
    assert!(matches!(
        auth.sign_in(&new, "uma", OWN),
        SignIn::Locked { .. }
    ));
    assert!(auth.identify(&desk).is_some(), "who is signed in goes on");
    clock.fetch_add(5 * MINUTE, Ordering::Relaxed);
    let token = attempt(&auth, &new, "uma");
    let typed = codes[2].to_lowercase().replace('-', " ");
    assert!(matches!(
        auth.second_factor(&new, &token, Given::Recovery(&typed)),
        SignIn::Accepted(_)
    ));
    assert_eq!(
        auth.factor_status(&auth.identify(&desk).unwrap())
            .recovery_left,
        7
    );
    let token = attempt(&auth, &new, "uma");
    assert!(matches!(
        auth.second_factor(&new, &token, Given::Recovery(&codes[2])),
        SignIn::Denied
    ));
    let last = journal::events(&store).unwrap().pop().unwrap();
    assert_eq!(last.action, "recovery_code_used");
    assert!(!last.summary.contains(&codes[2]));
}

#[test]
fn an_administrator_resets_the_factor_of_the_own_people_only() {
    let (clock, read) = clock!();
    let root = Root::new();
    let store = root.store();
    let auth = start(&store, read, Some(7));
    lab(&auth);
    let boss = person(&auth, "boss", Grade::ServerAdmin);
    let lead = person(&auth, "lead", Grade::TeamAdmin);
    let uma = person(&auth, "uma", Grade::Member);
    let now = clock.load(Ordering::Relaxed);
    enroll(&auth, &uma, now);
    enroll(&auth, &boss, now);
    let key = |headers: &HeaderMap| auth.identify(headers).unwrap();
    assert_eq!(auth.authority(&key(&boss)), Some(Authority::Server));
    assert_eq!(
        auth.reset_factor(Some(&key(&uma)), "uma"),
        Err(Refusal::Forbidden)
    );
    assert_eq!(
        auth.reset_factor(Some(&key(&lead)), "boss"),
        Err(Refusal::Forbidden)
    );
    assert_eq!(
        auth.reset_factor(Some(&key(&lead)), "nobody"),
        Err(Refusal::Gone)
    );
    auth.reset_factor(Some(&key(&lead)), "uma").unwrap();
    assert!(auth.identify(&uma).is_none());
    assert_eq!(
        auth.reset_factor(Some(&key(&lead)), "uma"),
        Err(Refusal::Same)
    );
    let again = browser("Chrome/140");
    assert!(matches!(
        auth.sign_in(&again, "uma", OWN),
        SignIn::Accepted(_)
    ));
    // The operator helps the last administrator.
    auth.reset_factor(None, "boss").unwrap();
    let actions: Vec<_> = journal::events(&store)
        .unwrap()
        .into_iter()
        .filter(|e| e.action.starts_with("mfa"))
        .map(|e| (e.actor, e.action, e.target))
        .collect();
    assert_eq!(
        actions,
        [
            ("uma", "mfa_enabled", "uma"),
            ("boss", "mfa_enabled", "boss"),
            ("lead", "mfa_reset", "uma"),
            ("operator", "mfa_reset", "boss"),
        ]
        .map(|(a, b, c)| (a.to_owned(), b.to_owned(), c.to_owned()))
    );
}

#[test]
fn signing_in_is_seen_by_administrators_and_does_not_disturb_their_changes() {
    let (clock, read) = clock!();
    let root = Root::new();
    let auth = start(&root.store(), read, Some(7));
    lab(&auth);
    let uma = person(&auth, "uma", Grade::Member);
    let (secret, _) = enroll(&auth, &uma, clock.load(Ordering::Relaxed));
    let seen = auth.account_revision();
    clock.fetch_add(MINUTE, Ordering::Relaxed);
    let now = clock.load(Ordering::Relaxed);
    let new = browser("Chrome/140");
    let token = attempt(&auth, &new, "uma");
    assert!(matches!(
        auth.second_factor(&new, &token, Given::Code(&app(&secret, now))),
        SignIn::Accepted(_)
    ));
    let row = |id: &str| {
        auth.all_accounts()
            .into_iter()
            .find(|view| view.id == id)
            .unwrap()
    };
    assert_eq!((row("uma").signed_in, row("uma").mfa), (Some(now), true));
    assert_eq!((row("rick").signed_in, row("rick").mfa), (None, false));
    assert_eq!(auth.account_revision(), seen);
}

#[test]
fn without_the_key_nobody_gets_around_the_factor() {
    let (clock, read) = clock!();
    let root = Root::new();
    let store = root.store();
    let auth = start(&store, read, Some(7));
    lab(&auth);
    let uma = person(&auth, "uma", Grade::Member);
    let (secret, _) = enroll(&auth, &uma, clock.load(Ordering::Relaxed));
    drop(auth);
    clock.fetch_add(MINUTE, Ordering::Relaxed);
    let new = browser("Chrome/140");
    let auth = start(&store, read, None);
    assert!(matches!(
        auth.sign_in(&new, "uma", OWN),
        SignIn::Unavailable
    ));
    drop(auth);
    let auth = start(&store, read, Some(8));
    let token = attempt(&auth, &new, "uma");
    let code = app(&secret, clock.load(Ordering::Relaxed));
    assert!(matches!(
        auth.second_factor(&new, &token, Given::Code(&code)),
        SignIn::Unavailable
    ));
}

#[test]
fn stale_sign_in_file_cannot_reverse_a_factor_change() {
    let (_, read) = clock!();
    let root = Root::new();
    let store = root.store();
    let auth = start(&store, read, Some(7));
    lab(&auth);
    let desk = person(&auth, "uma", Grade::Member);
    let other = browser("Chrome/140");
    let other = signed(other.clone(), auth.sign_in(&other, "uma", OWN));
    let saved = || {
        store
            .begin_read()
            .unwrap()
            .get("portal-sign-ins", "sign-ins.json")
            .unwrap()
            .unwrap()
            .to_vec()
    };
    let restore = |bytes| {
        let mut txn = store.begin().unwrap();
        txn.put("portal-sign-ins", "sign-ins.json", bytes).unwrap();
        txn.commit().unwrap();
    };
    let before = saved();
    let desk_setup = auth.start_factor(&desk, OWN).unwrap();
    let _other_setup = auth.start_factor(&other, OWN).unwrap();
    auth.confirm_factor(&desk, &app(&desk_setup.secret, read()))
        .unwrap();
    let enabled = saved();
    restore(before);
    let restarted = start(&store, read, Some(7));
    assert!(restarted.identify(&other).is_none());
    assert!(restarted.identify(&desk).is_none());
    auth.reset_factor(None, "uma").unwrap();
    restore(enabled);
    assert!(start(&store, read, Some(7)).identify(&desk).is_none());
}
