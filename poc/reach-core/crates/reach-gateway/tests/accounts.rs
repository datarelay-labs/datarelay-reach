//! Accounts: an administrator makes one, the person chooses a password, and what stops or changes one holds at once, after
//! a restart and against whoever may not ask for it.
use axum::http::{header, HeaderMap, HeaderValue};
use reach_gateway::member::{
    accounts::{Authority, Change, Credential, Draft, Grade, PasswordRefused, Proof},
    journal,
    sign_in::{End, Standing},
    team::{Directory, Engine, Refusal},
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

struct Root(PathBuf);
impl Root {
    fn new() -> Self {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("reach-accounts-{}", uuid::Uuid::new_v4()));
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

fn code(member: &str) -> String {
    format!("fixture-code-of-{member}").repeat(3)
}

/// The people of the roster file, as every Reach before accounts has them.
fn file() -> Vec<MemberRecord> {
    ["rick", "tess"]
        .map(|id| MemberRecord {
            id: id.into(),
            code_hash: format!("{:x}", Sha256::digest(code(id))),
        })
        .to_vec()
}

fn start(store: &StateStore, clock: fn() -> u64) -> MemberAuth {
    let mut config = Config::new(ORIGIN.into());
    (config.passwords, config.clock) = (true, clock);
    let auth = MemberAuth::new(config, &file()).unwrap();
    auth.attach(store.clone()).unwrap();
    auth
}

macro_rules! clock {
    () => {{
        static NOW: AtomicU64 = AtomicU64::new(1_000_000_000_000);
        fn read() -> u64 {
            NOW.fetch_add(1, Ordering::Relaxed)
        }
        (&NOW, read as fn() -> u64)
    }};
}

fn browser() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::ORIGIN, HeaderValue::from_static(ORIGIN));
    headers
}

fn enter(auth: &MemberAuth, id: &str, password: &str) -> Result<HeaderMap, &'static str> {
    let mut headers = browser();
    match auth.sign_in(&headers, id, password) {
        SignIn::Accepted(cookie) => {
            let pair = cookie.to_str().unwrap().split(';').next().unwrap();
            headers.insert(header::COOKIE, HeaderValue::from_str(pair).unwrap());
            Ok(headers)
        }
        SignIn::Denied => Err("denied"),
        SignIn::Disabled => Err("disabled"),
        SignIn::Locked { .. } => Err("locked"),
        SignIn::Unavailable => Err("unavailable"),
        SignIn::Busy => Err("busy"),
        SignIn::SecondFactor(_) | SignIn::Expired => Err("second factor"),
    }
}

fn draft(id: &str, team: &str, grade: Grade) -> Draft {
    Draft {
        id: id.into(),
        team: Some(team.into()),
        grade,
        disabled: false,
        engines_off: vec![],
        desktops: None,
    }
}

fn change(
    auth: &MemberAuth,
    asker: &str,
    change: Change,
    password: Option<&str>,
) -> Result<reach_gateway::member::accounts::Applied, Refusal> {
    auth.change_account(asker, &auth.account_revision(), &change, password)
}

/// A server with `rick` as its administrator, who has chosen a password, and the teams `red` and `blue`.
fn server(root: &Root, clock: fn() -> u64) -> (MemberAuth, String, HeaderMap) {
    let auth = start(&root.store(), clock);
    for team in ["red", "blue"] {
        auth.operate_account(&Change::CreateTeam(team.into()), None)
            .unwrap();
    }
    auth.operate_account(
        &Change::Update(draft("rick", "red", Grade::ServerAdmin)),
        None,
    )
    .unwrap();
    let mut headers = enter(&auth, "rick", &code("rick")).unwrap();
    headers = settled(&auth, headers, &code("rick"));
    let key = auth.identify(&headers).unwrap();
    assert_eq!(auth.authority(&key), Some(Authority::Server));
    (auth, key, headers)
}

fn settled(auth: &MemberAuth, headers: HeaderMap, given: &str) -> HeaderMap {
    assert_eq!(auth.standing(&headers), Standing::PasswordNeeded);
    auth.change_password(&headers, given, OWN).unwrap();
    assert_eq!(auth.standing(&headers), Standing::SignedIn);
    headers
}

#[test]
fn an_account_works_at_once_and_opens_nothing_before_its_person_chose_a_password() {
    let (_, clock) = clock!();
    let root = Root::new();
    let (auth, rick, _) = server(&root, clock);
    let done = change(
        &auth,
        &rick,
        Change::Create(draft("uat1", "red", Grade::Member)),
        Some(FIRST),
    )
    .unwrap();
    assert!(done.audit.starts_with("audit-"));
    let here = enter(&auth, "uat1", FIRST).unwrap();
    // Signed in, and nobody to any page, consent or viewer yet.
    assert_eq!(auth.standing(&here), Standing::PasswordNeeded);
    assert!(auth.identify(&here).is_none());
    assert!(auth.renew(&here).is_none());
    assert!(auth.sign_ins(&here).is_none());
    for (current, new, why) in [
        ("wrong-password", OWN, PasswordRefused::Proof(Proof::Wrong)),
        (
            FIRST,
            "short",
            PasswordRefused::Unfit("Use 10 to 128 characters."),
        ),
        (
            FIRST,
            "xx-uat1-xxxxx",
            PasswordRefused::Unfit("A password does not contain the username."),
        ),
        (
            FIRST,
            FIRST,
            PasswordRefused::Unfit("The new password is the one you have. Choose another one."),
        ),
    ] {
        assert_eq!(auth.change_password(&here, current, new), Err(why));
    }
    let elsewhere = enter(&auth, "uat1", FIRST).unwrap();
    let here = settled(&auth, here, FIRST);
    assert_ne!(
        auth.identify(&here).as_deref(),
        Some("uat1"),
        "a new person never stands on the storage of a name"
    );
    assert_eq!(auth.display_member(&auth.identify(&here).unwrap()), "uat1");
    assert_eq!(
        auth.standing(&elsewhere),
        Standing::Over(End::PasswordChanged)
    );
    assert_eq!(enter(&auth, "uat1", FIRST).err(), Some("denied"));
    assert!(enter(&auth, "uat1", OWN).is_ok());
    // The names of the journal, and none of the passwords or their hashes.
    let store = root.store();
    let told = serde_json::to_string(&journal::events(&store).unwrap()).unwrap();
    assert!(told.contains("account_created") && told.contains("password_changed"));
    for secret in [FIRST, OWN, "argon2"] {
        assert!(!told.contains(secret));
    }
}

#[test]
fn somebody_who_had_a_code_keeps_what_is_theirs_and_uses_the_code_only_until_there_is_a_password() {
    let (_, clock) = clock!();
    let root = Root::new();
    let store = root.store();
    // As it was: signed in with the code, no passwords.
    let mut config = Config::new(ORIGIN.into());
    config.clock = clock;
    let before = MemberAuth::new(config, &file()).unwrap();
    before.attach(store.clone()).unwrap();
    assert!(Directory::bootstrap(&store, &file(), "red", "rick", false)
        .unwrap()
        .is_ok());
    let old = enter(&before, "tess", &code("tess")).unwrap();
    let access = before.scope_access("tess").unwrap();
    before.close();
    drop(before);

    let auth = start(&store, clock);
    assert_eq!(auth.identify(&old).as_deref(), Some("tess"), "still in");
    assert_eq!(
        auth.scope_access("tess").as_ref(),
        Some(&access),
        "connections, Work and registrations hang on this"
    );
    assert!(auth
        .all_accounts()
        .iter()
        .all(|view| view.credential == Credential::Code));
    // The next sign-in with the code leads to a password, and the code is worth nothing after it.
    let here = enter(&auth, "tess", &code("tess")).unwrap();
    let here = settled(&auth, here, &code("tess"));
    assert_eq!(auth.identify(&here).as_deref(), Some("tess"));
    assert_eq!(auth.scope_access("tess").as_ref(), Some(&access));
    assert_eq!(enter(&auth, "tess", &code("tess")).err(), Some("denied"));
    assert_eq!(auth.standing(&old), Standing::Over(End::PasswordChanged));
    // The file does not bring the code back, neither by being read again nor at the next start.
    auth.reload(&file()).unwrap();
    assert_eq!(enter(&auth, "tess", &code("tess")).err(), Some("denied"));
    drop(auth);
    let auth = start(&store, clock);
    assert_eq!(auth.identify(&here).as_deref(), Some("tess"));
    assert_eq!(enter(&auth, "tess", &code("tess")).err(), Some("denied"));
    // A person who leaves the file after having a password stays; one who never had one goes.
    // An empty file is no such answer: it is refused.
    assert!(auth.reload(&[]).is_err());
    let mut other = file();
    other.truncate(1);
    other[0].id = "kim".into();
    let change = auth.reload(&other).unwrap();
    assert_eq!(change.ended, ["rick"]);
    assert!(auth.identify(&here).is_some());
}

#[test]
fn disabling_cuts_everything_for_good_and_enabling_starts_afresh() {
    let (_, clock) = clock!();
    let root = Root::new();
    let (auth, rick, _) = server(&root, clock);
    change(
        &auth,
        &rick,
        Change::Create(draft("uat1", "red", Grade::Member)),
        Some(FIRST),
    )
    .unwrap();
    let here = settled(&auth, enter(&auth, "uat1", FIRST).unwrap(), FIRST);
    let key = auth.identify(&here).unwrap();
    let access = auth.scope_access(&key).unwrap();
    let mut wanted = draft("uat1", "red", Grade::Member);
    wanted.disabled = true;
    let done = change(&auth, &rick, Change::Update(wanted.clone()), None).unwrap();
    assert_eq!(done.effects.cut, std::slice::from_ref(&key));
    assert!(done.effects.ended.is_empty());
    for auth in [&auth, &start(&root.store(), clock)] {
        assert!(auth.scope_access(&key).is_none());
        assert!(auth.identify(&here).is_none());
        assert!(!auth.allows(&key, Engine::Browser));
        assert_eq!(enter(auth, "uat1", OWN).err(), Some("disabled"));
        assert_eq!(
            enter(auth, "uat1", FIRST).err(),
            Some("denied"),
            "whether an account is disabled is told only to who has its password"
        );
    }
    wanted.disabled = false;
    change(&auth, &rick, Change::Update(wanted), None).unwrap();
    assert!(
        auth.identify(&here).is_none(),
        "the sign-in of before is not back"
    );
    let again = enter(&auth, "uat1", OWN).unwrap();
    assert_eq!(auth.identify(&again).as_ref(), Some(&key), "same storage");
    assert_ne!(
        auth.scope_access(&key),
        Some(access),
        "a grant from before never fits again"
    );
}

#[test]
fn a_deleted_account_is_gone_and_its_name_starts_empty() {
    let (_, clock) = clock!();
    let root = Root::new();
    let (auth, rick, _) = server(&root, clock);
    // One from the file without a team, whose storage is under the plain name.
    let tess = enter(&auth, "tess", &code("tess")).unwrap();
    let tess = settled(&auth, tess, &code("tess"));
    assert_eq!(auth.identify(&tess).as_deref(), Some("tess"));
    let done = change(&auth, &rick, Change::Delete("tess".into()), None).unwrap();
    assert_eq!(done.effects.ended, ["tess"]);
    assert!(auth.identify(&tess).is_none());
    for auth in [&auth, &start(&root.store(), clock)] {
        auth.reload(&file()).unwrap();
        assert!(auth.scope_access("tess").is_none());
        for password in [OWN, &code("tess")] {
            assert_eq!(enter(auth, "tess", password).err(), Some("denied"));
        }
    }
    change(
        &auth,
        &rick,
        Change::Create(draft("tess", "red", Grade::Member)),
        Some(FIRST),
    )
    .unwrap();
    let new = settled(&auth, enter(&auth, "tess", FIRST).unwrap(), FIRST);
    assert_ne!(auth.identify(&new).as_deref(), Some("tess"));
    assert!(auth.scope_access("tess").is_none());
}

#[test]
fn a_reset_gives_a_password_that_has_to_be_changed_and_ends_the_sign_ins() {
    let (_, clock) = clock!();
    let root = Root::new();
    let (auth, rick, _) = server(&root, clock);
    change(
        &auth,
        &rick,
        Change::Create(draft("uat1", "red", Grade::Member)),
        Some(FIRST),
    )
    .unwrap();
    let here = settled(&auth, enter(&auth, "uat1", FIRST).unwrap(), FIRST);
    let access = auth.scope_access(&auth.identify(&here).unwrap());
    change(
        &auth,
        &rick,
        Change::Update(draft("uat1", "red", Grade::Member)),
        Some("another-given-one"),
    )
    .unwrap();
    for auth in [&auth, &start(&root.store(), clock)] {
        assert!(auth.identify(&here).is_none());
        assert_eq!(enter(auth, "uat1", OWN).err(), Some("denied"));
        let next = enter(auth, "uat1", "another-given-one").unwrap();
        assert_eq!(auth.standing(&next), Standing::PasswordNeeded);
    }
    let key = auth
        .accounts(&rick)
        .unwrap()
        .1
        .into_iter()
        .find(|view| view.id == "uat1")
        .unwrap()
        .owners
        .remove(0);
    assert_eq!(auth.scope_access(&key), access, "AI connections go on");
}

#[test]
fn who_may_administer_whom_is_decided_by_the_server() {
    let (_, clock) = clock!();
    let root = Root::new();
    let (auth, rick, _) = server(&root, clock);
    for (id, team, grade) in [
        ("lead", "red", Grade::TeamAdmin),
        ("mate", "red", Grade::Member),
        ("far", "blue", Grade::Member),
    ] {
        change(
            &auth,
            &rick,
            Change::Create(draft(id, team, grade)),
            Some(FIRST),
        )
        .unwrap();
    }
    let key = |id: &str| {
        auth.all_accounts()
            .into_iter()
            .find(|view| view.id == id)
            .unwrap()
            .owners
            .remove(0)
    };
    let (lead, mate, far) = (key("lead"), key("mate"), key("far"));
    // A Team Administrator sees and manages the members of the own team only.
    let (authority, seen, teams) = auth.accounts(&lead).unwrap();
    assert_eq!(authority, Authority::Team("red".into()));
    assert_eq!(teams, ["red"]);
    let seen: Vec<_> = seen.into_iter().map(|view| view.id).collect();
    assert_eq!(
        seen,
        ["lead", "mate"],
        "not the platform administrator either"
    );
    assert!(auth.administers(&lead, &mate) && !auth.administers(&lead, &far));
    assert!(auth.administers(&rick, &far));
    let refused = |asker: &str, wanted: Change, password: Option<&str>| {
        change(&auth, asker, wanted, password).err()
    };
    use Refusal::*;
    for (wanted, password, why) in [
        (
            Change::Create(draft("x", "blue", Grade::Member)),
            Some(FIRST),
            Forbidden,
        ),
        (
            Change::Create(draft("x", "red", Grade::ServerAdmin)),
            Some(FIRST),
            Forbidden,
        ),
        (
            Change::Update(draft("mate", "red", Grade::ServerAdmin)),
            None,
            Forbidden,
        ),
        (
            Change::Update(draft("mate", "blue", Grade::Member)),
            None,
            Forbidden,
        ),
        (
            Change::Update(draft("far", "blue", Grade::Member)),
            Some(FIRST),
            Forbidden,
        ),
        (
            Change::Update(draft("rick", "red", Grade::Member)),
            None,
            Forbidden,
        ),
        (Change::Delete("rick".into()), None, Forbidden),
        (Change::Delete("far".into()), None, Forbidden),
        (Change::CreateTeam("green".into()), None, Forbidden),
        (Change::DeleteTeam("blue".into()), None, Forbidden),
        (Change::Delete("lead".into()), None, Own),
        (
            Change::Update(draft("lead", "red", Grade::Member)),
            None,
            Own,
        ),
    ] {
        assert_eq!(
            refused(&lead, wanted.clone(), password),
            Some(why),
            "{wanted:?}"
        );
        // A member may ask for nothing at all, whatever it is.
        assert_eq!(refused(&mate, wanted, password), Some(Forbidden));
    }
    assert!(auth.accounts(&mate).is_none());
    assert_eq!(
        auth.set_timezone(&lead, Some("Asia/Seoul"), true).err(),
        Some(Forbidden)
    );
    // What a Team Administrator may do, done.
    change(
        &auth,
        &lead,
        Change::Create(draft("new", "red", Grade::TeamAdmin)),
        Some(FIRST),
    )
    .unwrap();
    change(&auth, &lead, Change::Delete("mate".into()), None).unwrap();
    // The last platform administrator stays, whoever asks.
    assert_eq!(
        refused(&rick, Change::Delete("rick".into()), None),
        Some(Own)
    );
    assert_eq!(
        auth.operate_account(&Change::Delete("rick".into()), None)
            .err(),
        Some(LastServerAdmin)
    );
    let told = journal::events(&root.store()).unwrap();
    assert!(told
        .iter()
        .any(|e| e.actor == "mate" && !e.success && e.action == "account_deleted"));
}

#[test]
fn a_change_is_made_to_what_was_looked_at_and_names_are_free_of_doubt() {
    let (_, clock) = clock!();
    let root = Root::new();
    let (auth, rick, _) = server(&root, clock);
    let seen = auth.account_revision();
    change(
        &auth,
        &rick,
        Change::Create(draft("uat1", "red", Grade::Member)),
        Some(FIRST),
    )
    .unwrap();
    assert_eq!(
        auth.change_account(&rick, &seen, &Change::Delete("uat1".into()), None)
            .err(),
        Some(Refusal::Stale)
    );
    for (wanted, password, why) in [
        (
            draft("UAT1", "red", Grade::Member),
            Some(FIRST),
            Refusal::Taken,
        ),
        (
            draft("a b", "red", Grade::Member),
            Some(FIRST),
            Refusal::Invalid,
        ),
        (
            draft("operator", "red", Grade::Member),
            Some(FIRST),
            Refusal::Invalid,
        ),
        (
            draft("x1", "none", Grade::Member),
            Some(FIRST),
            Refusal::NoTeam,
        ),
        (draft("x1", "red", Grade::Member), None, Refusal::Password),
        (
            draft("x1", "red", Grade::Member),
            Some("short"),
            Refusal::Password,
        ),
    ] {
        assert_eq!(
            change(&auth, &rick, Change::Create(wanted), password).err(),
            Some(why)
        );
    }
    assert_eq!(
        change(&auth, &rick, Change::DeleteTeam("red".into()), None).err(),
        Some(Refusal::NotEmpty)
    );
    change(&auth, &rick, Change::DeleteTeam("blue".into()), None).unwrap();
    assert_eq!(auth.accounts(&rick).unwrap().2, ["red"]);
    // The name is free again, and the history of the old group is not continued by the new one.
    change(&auth, &rick, Change::CreateTeam("Blue".into()), None).unwrap();
    assert_eq!(auth.accounts(&rick).unwrap().2, ["Blue", "red"]);
    assert_eq!(
        change(&auth, &rick, Change::CreateTeam("blue".into()), None).err(),
        Some(Refusal::Taken)
    );
}

#[test]
fn an_engine_of_one_person_is_switched_off_for_that_person_only() {
    let (_, clock) = clock!();
    let root = Root::new();
    let (auth, rick, _) = server(&root, clock);
    for id in ["one", "two"] {
        change(
            &auth,
            &rick,
            Change::Create(draft(id, "red", Grade::Member)),
            Some(FIRST),
        )
        .unwrap();
    }
    let owner = |id: &str| {
        Directory::load(&root.store())
            .unwrap()
            .active(id, "red")
            .unwrap()
            .owner
            .clone()
    };
    let mut wanted = draft("one", "red", Grade::Member);
    wanted.engines_off = vec![Engine::Rdp, Engine::Api];
    wanted.desktops = Some(vec!["d1".into()]);
    let done = change(&auth, &rick, Change::Update(wanted), None).unwrap();
    assert_eq!(
        done.effects.engines,
        [(owner("one"), Engine::Rdp), (owner("one"), Engine::Api)]
    );
    for auth in [&auth, &start(&root.store(), clock)] {
        assert!(auth.allows(&owner("one"), Engine::Browser));
        assert!(!auth.allows(&owner("one"), Engine::Rdp));
        assert!(!auth.allows(&owner("one"), Engine::Api));
        assert!(auth.desktop_access(&owner("one")).is_none());
        assert_eq!(auth.chosen_desktops(&owner("one")).unwrap(), ["d1"]);
        for engine in [Engine::Browser, Engine::Rdp, Engine::Api] {
            assert!(auth.allows(&owner("two"), engine));
        }
        assert!(auth.chosen_desktops(&owner("two")).is_none());
    }
}

#[test]
fn wrong_passwords_pause_the_name_wherever_they_are_tried() {
    let (now, clock) = clock!();
    let root = Root::new();
    let (auth, _, rick) = server(&root, clock);
    assert_eq!(auth.confirm_password(&rick, OWN), Proof::Right);
    assert!(auth.password_confirmed(&rick));
    now.fetch_add(16 * 60_000, Ordering::Relaxed);
    assert!(!auth.password_confirmed(&rick), "only for a while");
    for _ in 0..4 {
        assert_eq!(auth.confirm_password(&rick, "not-it-at-all"), Proof::Wrong);
    }
    assert_eq!(enter(&auth, "rick", "not-it-at-all").err(), Some("denied"));
    assert_eq!(enter(&auth, "rick", OWN).err(), Some("locked"));
    assert!(matches!(
        auth.confirm_password(&rick, OWN),
        Proof::Locked { .. }
    ));
    assert!(auth.identify(&rick).is_some(), "who is in stays in");
    now.fetch_add(61_000, Ordering::Relaxed);
    assert_eq!(auth.confirm_password(&rick, OWN), Proof::Right);
    assert_eq!(auth.confirm_password(&browser(), OWN), Proof::SignedOut);
}
