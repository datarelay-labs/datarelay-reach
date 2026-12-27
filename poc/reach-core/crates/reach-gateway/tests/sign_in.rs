//! Portal sign-ins: one person on many browsers, what ends one, and what a restart keeps.
use axum::http::{header, HeaderMap, HeaderValue};
use reach_gateway::member::{
    accounts::{Change, Draft, Grade},
    sign_in::{End, Standing},
    team::Directory,
    Config, MemberAuth, MemberRecord, SignIn,
};
use reach_state::StateStore;
use sha2::{Digest, Sha256};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

const ORIGIN: &str = "https://fixture.invalid";
const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;

/// A clock of its own for each test, since they run at the same time.
macro_rules! clock {
    () => {{
        static NOW: AtomicU64 = AtomicU64::new(1_000_000_000_000);
        fn read() -> u64 {
            NOW.load(Ordering::Relaxed)
        }
        (&NOW, read as fn() -> u64)
    }};
}

struct Root(PathBuf);
impl Root {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("reach-sign-in-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path).unwrap();
        use std::os::unix::fs::PermissionsExt;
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

fn code(member: &str) -> String {
    format!("fixture-code-of-{member}").repeat(3)
}

fn record(member: &str, code: &str) -> MemberRecord {
    MemberRecord {
        id: member.to_owned(),
        code_hash: format!("{:x}", Sha256::digest(code)),
    }
}

fn roster() -> [MemberRecord; 2] {
    ["alice", "bob"].map(|member| record(member, &code(member)))
}

fn auth(clock: fn() -> u64) -> MemberAuth {
    let mut config = Config::new(ORIGIN.to_owned());
    config.clock = clock;
    MemberAuth::new(config, &roster()).unwrap()
}

fn browser(agent: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::ORIGIN, HeaderValue::from_static(ORIGIN));
    headers.insert(header::USER_AGENT, HeaderValue::from_str(agent).unwrap());
    headers
}

fn keep(headers: &mut HeaderMap, cookie: &HeaderValue) {
    let pair = cookie.to_str().unwrap().split(';').next().unwrap();
    headers.insert(header::COOKIE, HeaderValue::from_str(pair).unwrap());
}

fn enter(auth: &MemberAuth, headers: &mut HeaderMap, member: &str) {
    let SignIn::Accepted(cookie) = auth.sign_in(headers, member, &code(member)) else {
        panic!("sign-in of {member} refused")
    };
    keep(headers, &cookie);
}

fn signed_in(auth: &MemberAuth, member: &str) -> HeaderMap {
    let mut headers = browser("Mozilla/5.0 (X11; Linux x86_64) Chrome/140.0.0.0 Safari/537.36");
    enter(auth, &mut headers, member);
    assert_eq!(auth.identify(&headers).as_deref(), Some(member));
    headers
}

#[test]
fn one_person_signs_in_on_many_browsers_and_none_is_refused_or_ended() {
    let (_, clock) = clock!();
    let auth = auth(clock);
    let browsers = (0..30)
        .map(|_| signed_in(&auth, "alice"))
        .collect::<Vec<_>>();
    for headers in &browsers {
        assert_eq!(auth.identify(headers).as_deref(), Some("alice"));
    }
    assert_eq!(auth.sign_ins(&browsers[0]).unwrap().len(), 30);
}

#[test]
fn a_browser_that_signs_in_again_keeps_the_sign_in_it_has() {
    let (now, clock) = clock!();
    let auth = auth(clock);
    let mut headers = signed_in(&auth, "alice");
    let first = auth.sign_ins(&headers).unwrap();
    for _ in 0..10 {
        now.fetch_add(HOUR, Ordering::Relaxed);
        enter(&auth, &mut headers, "alice");
    }
    let rows = auth.sign_ins(&headers).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, first[0].id);
    assert_eq!(rows[0].since, first[0].since + 10 * HOUR);

    // Another person on the same browser takes its place. The first one's other browsers stay.
    let other = signed_in(&auth, "alice");
    enter(&auth, &mut headers, "bob");
    assert_eq!(auth.identify(&headers).as_deref(), Some("bob"));
    assert_eq!(auth.sign_ins(&headers).unwrap().len(), 1);
    assert_eq!(auth.sign_ins(&other).unwrap().len(), 1);
}

#[test]
fn wrong_codes_pause_the_name_and_leave_everything_that_is_signed_in() {
    let (now, clock) = clock!();
    let auth = auth(clock);
    let here = signed_in(&auth, "alice");
    let there = browser("");
    for _ in 0..5 {
        assert!(matches!(
            auth.sign_in(&there, "alice", "wrong"),
            SignIn::Denied
        ));
    }
    now.fetch_add(20_000, Ordering::Relaxed);
    // The right code is not looked at either, and the answer says for how long.
    assert!(matches!(
        auth.sign_in(&there, "alice", &code("alice")),
        SignIn::Locked {
            retry_after_ms: 40_000
        }
    ));
    assert_eq!(auth.identify(&here).as_deref(), Some("alice"));
    signed_in(&auth, "bob");
    now.fetch_add(40_000, Ordering::Relaxed);
    signed_in(&auth, "alice");
}

#[test]
fn a_sign_in_ends_when_it_is_idle_too_old_or_never_claimed_and_says_why() {
    let (now, clock) = clock!();
    let auth = auth(clock);
    let idle = signed_in(&auth, "alice");
    let used = signed_in(&auth, "alice");
    // An answer whose cookie nobody kept.
    assert!(matches!(
        auth.sign_in(&browser(""), "alice", &code("alice")),
        SignIn::Accepted(_)
    ));
    assert_eq!(auth.sign_ins(&used).unwrap().len(), 3);
    now.fetch_add(11 * 60_000, Ordering::Relaxed);
    assert_eq!(auth.sign_ins(&used).unwrap().len(), 2);
    for day in 0..29 {
        now.fetch_add(DAY - HOUR, Ordering::Relaxed);
        assert!(auth.renew(&used).is_some());
        // For a week the browser is told why; later it is only not known any more.
        assert_eq!(
            auth.standing(&idle),
            match day {
                0 => Standing::SignedIn,
                1..=8 => Standing::Over(End::Idle),
                _ => Standing::Unknown,
            },
            "{day}"
        );
    }
    assert_eq!(auth.standing(&used), Standing::SignedIn);
    // The cookie never outlasts the sign-in.
    now.fetch_add(DAY - HOUR, Ordering::Relaxed);
    let (_, cookie) = auth.renew(&used).unwrap();
    let left = 30 * DAY - 11 * 60_000 - 30 * (DAY - HOUR);
    assert!(cookie
        .to_str()
        .unwrap()
        .ends_with(&format!("Max-Age={}", (left / 1000).min(DAY / 1000))));
    now.fetch_add(DAY - HOUR, Ordering::Relaxed);
    assert!(auth.renew(&used).is_some());
    now.fetch_add(DAY - HOUR, Ordering::Relaxed);
    assert!(auth.renew(&used).is_none());
    assert_eq!(auth.standing(&used), Standing::Over(End::Lifetime));
    assert_eq!(auth.standing(&browser("")), Standing::Absent);
}

#[test]
fn a_person_ends_one_of_their_sign_ins_and_nobody_elses() {
    let (_, clock) = clock!();
    let auth = auth(clock);
    let here = signed_in(&auth, "alice");
    let lost = signed_in(&auth, "alice");
    let third = signed_in(&auth, "alice");
    let bob = signed_in(&auth, "bob");
    let id = |headers: &HeaderMap| {
        let rows = auth.sign_ins(headers).unwrap();
        rows.iter().find(|row| row.current).unwrap().id
    };
    let (lost_id, bob_id) = (id(&lost), id(&bob));
    assert_eq!(auth.end_sign_in(&here, bob_id), Ok(false));
    assert_eq!(auth.identify(&bob).as_deref(), Some("bob"));
    let mut foreign = here.clone();
    foreign.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://elsewhere.invalid"),
    );
    assert!(auth.end_sign_in(&foreign, lost_id).is_err());
    assert_eq!(auth.end_sign_in(&here, lost_id), Ok(true));
    assert_eq!(auth.end_sign_in(&here, lost_id), Ok(false));
    assert_eq!(auth.standing(&lost), Standing::Over(End::Ended));
    for headers in [&here, &third] {
        assert_eq!(auth.identify(headers).as_deref(), Some("alice"));
    }

    // This browser only, then all of them.
    assert_eq!(auth.logout(&here).unwrap().as_deref(), Some("alice"));
    assert_eq!(auth.identify(&third).as_deref(), Some("alice"));
    let fourth = signed_in(&auth, "alice");
    assert_eq!(
        auth.logout_everywhere(&third).unwrap().as_deref(),
        Some("alice")
    );
    assert!(auth.identify(&fourth).is_none());
    assert_eq!(auth.identify(&bob).as_deref(), Some("bob"));
}

#[test]
fn a_restart_keeps_the_sign_ins_that_last_and_brings_none_back_that_ended() {
    let (now, clock) = clock!();
    let root = Root::new();
    let first = auth(clock);
    assert_eq!(first.attach(root.store()).unwrap(), Default::default());
    let stays = signed_in(&first, "alice");
    let ended = signed_in(&first, "alice");
    let idle = signed_in(&first, "alice");
    let bob = signed_in(&first, "bob");
    assert_eq!(first.logout(&ended).unwrap().as_deref(), Some("alice"));
    now.fetch_add(20 * HOUR, Ordering::Relaxed);
    assert!(first.renew(&stays).is_some());
    assert!(first.renew(&bob).is_some());
    first.close();

    // What is kept cannot sign anybody in.
    let kept = std::fs::read_dir(root.0.join("metadata/portal-sign-ins"))
        .unwrap()
        .map(|entry| std::fs::read_to_string(entry.unwrap().path()).unwrap())
        .collect::<String>();
    for headers in [&stays, &ended, &idle, &bob] {
        let cookie = headers[header::COOKIE].to_str().unwrap();
        assert!(!kept.contains(cookie.split_once('=').unwrap().1));
    }
    assert!(!kept.contains("Mozilla"));

    now.fetch_add(5 * HOUR, Ordering::Relaxed);
    let second = auth(clock);
    // Bob's invitation was replaced while the service was down.
    second
        .reload(&[
            record("alice", &code("alice")),
            record("bob", "another code that bob was given since"),
        ])
        .unwrap();
    let restored = second.attach(root.store()).unwrap();
    assert_eq!(
        (restored.kept, restored.ended, restored.unreadable),
        (1, 2, false)
    );
    assert_eq!(second.identify(&stays).as_deref(), Some("alice"));
    assert_eq!(second.standing(&ended), Standing::Unknown);
    assert_eq!(second.standing(&idle), Standing::Over(End::Idle));
    assert_eq!(second.standing(&bob), Standing::Over(End::AccessChanged));

    // A process that is killed leaves what was written at the change.
    let late = signed_in(&second, "alice");
    let gone = signed_in(&second, "alice");
    second.logout(&gone).unwrap();
    drop(second);
    let third = auth(clock);
    third.attach(root.store()).unwrap();
    assert_eq!(third.identify(&late).as_deref(), Some("alice"));
    assert!(third.identify(&gone).is_none());
}

#[test]
fn a_damaged_record_signs_everybody_out_and_stops_nothing() {
    let (_, clock) = clock!();
    let root = Root::new();
    let first = auth(clock);
    first.attach(root.store()).unwrap();
    let before = signed_in(&first, "alice");
    first.close();
    let store = root.store();
    let mut txn = store.begin().unwrap();
    let key = txn.keys("portal-sign-ins").unwrap().remove(0);
    txn.put("portal-sign-ins", &key, b"{\"version\":1}".to_vec())
        .unwrap();
    txn.commit().unwrap();
    let second = auth(clock);
    assert!(second.attach(store.clone()).unwrap().unreadable);
    assert!(second.identify(&before).is_none());
    let after = signed_in(&second, "alice");
    second.close();
    let third = auth(clock);
    assert_eq!(third.attach(store).unwrap().kept, 1);
    assert!(third.identify(&after).is_some());
}

#[test]
fn a_state_that_cannot_be_written_keeps_nobody_out_and_does_not_hide_a_sign_out() {
    let (now, clock) = clock!();
    let root = Root::new();
    let first = auth(clock);
    first.attach(root.store()).unwrap();
    let here = signed_in(&first, "alice");
    let lost = signed_in(&first, "alice");
    let id = first
        .sign_ins(&lost)
        .unwrap()
        .iter()
        .find(|row| row.current)
        .unwrap()
        .id;
    let (metadata, away) = (root.0.join("metadata"), root.0.join("away"));
    std::fs::rename(&metadata, &away).unwrap();
    let new = signed_in(&first, "alice");
    assert!(first.end_sign_in(&here, id).is_err());
    assert!(first.identify(&lost).is_none());
    std::fs::rename(&away, &metadata).unwrap();
    now.fetch_add(61_000, Ordering::Relaxed);
    assert!(first.upkeep_due());
    first.upkeep().unwrap();
    assert!(!first.upkeep_due());
    drop(first);
    let second = auth(clock);
    second.attach(root.store()).unwrap();
    assert!(second.identify(&new).is_some());
    assert!(second.identify(&here).is_some());
    assert!(second.identify(&lost).is_none());
}

#[test]
fn a_person_whose_team_access_ends_is_signed_out_now_and_after_a_restart() {
    let (_, clock) = clock!();
    let root = Root::new();
    let store = root.store();
    for (member, add) in [("alice", false), ("bob", true)] {
        assert!(Directory::bootstrap(&store, &roster(), "lab", member, add)
            .unwrap()
            .is_ok());
    }
    let first = auth(clock);
    first.attach(store.clone()).unwrap();
    let alice = signed_in(&first, "alice");
    let bob = signed_in(&first, "bob");
    let actor = first.identify(&alice).unwrap();
    let change = |change: Change| {
        first
            .change_account(&actor, &first.account_revision(), &change, None)
            .unwrap()
    };
    change(Change::Update(Draft {
        id: "bob".into(),
        team: Some("lab".into()),
        grade: Grade::Member,
        disabled: false,
        engines_off: vec![],
        desktops: None,
    }));
    assert!(first.identify(&bob).is_some());
    change(Change::Delete("bob".into()));
    assert_eq!(first.standing(&bob), Standing::Over(End::AccessChanged));
    drop(first);
    let second = auth(clock);
    second.attach(store).unwrap();
    assert!(second.identify(&bob).is_none());
    assert_eq!(second.identify(&alice).as_deref(), Some("alice"));
}
