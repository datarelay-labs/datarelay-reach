use axum::http::{header, HeaderMap};
use reach_gateway::member::{
    accounts::{Change, Draft, Grade},
    hash_invitation,
    team::{Action, Directory, Refusal},
    Config, MemberAuth, MemberRecord, SignIn,
};
use reach_state::StateStore;

const ORIGIN: &str = "https://example.test";
fn roster() -> Vec<MemberRecord> {
    ["admin", "second", "legacy", "other"]
        .into_iter()
        .map(|id| MemberRecord {
            id: id.into(),
            code_hash: hash_invitation(&id.repeat(10)).unwrap(),
        })
        .collect()
}
/// Puts somebody into one team, out of the first one they are in.
pub(crate) fn place(a: &MemberAuth, id: &str, team: &str, grade: Grade) -> Vec<String> {
    let change = Change::Update(Draft {
        id: id.into(),
        team: Some(team.into()),
        grade,
        disabled: false,
        engines_off: vec![],
        desktops: None,
    });
    a.operate_account(&change, None).unwrap().effects.ended
}
fn auth(store: &StateStore) -> MemberAuth {
    let a = MemberAuth::new(Config::new(ORIGIN.into()), &roster()).unwrap();
    a.attach(store.clone()).unwrap();
    a
}
fn bootstrap(store: &StateStore, m: &str, t: &str, add: bool) -> Result<(), Refusal> {
    Directory::bootstrap(store, &roster(), t, m, add)
        .unwrap()
        .map(|_| ())
}
/// What an administrator does to somebody of team `a`.
fn delete(a: &MemberAuth, asker: &str, id: &str) -> Result<Vec<String>, Refusal> {
    a.change_account(
        asker,
        &a.account_revision(),
        &Change::Delete(id.into()),
        None,
    )
    .map(|done| done.effects.ended)
}

#[test]
fn team_bootstrap_matrix_and_backup() {
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::open(tmp.path().join("metadata")).unwrap();
    let old = auth(&store);
    let f = old.access("legacy", None).unwrap();
    assert!(!old.admin("admin"));
    assert!(Directory::load(&store).unwrap().teams.is_empty());
    assert_eq!(
        bootstrap(&store, "missing", "a", false),
        Err(Refusal::Invalid)
    );
    bootstrap(&store, "admin", "a", false).unwrap();
    assert_eq!(
        bootstrap(&store, "second", "a", false),
        Err(Refusal::AlreadyAdmin)
    );
    bootstrap(&store, "other", "b", false).unwrap();
    let a = auth(&store);
    assert_eq!(a.access("legacy", None), Some(f));
    for actor in ["other", "missing", "legacy"] {
        assert!(matches!(
            a.apply_membership_change(actor, "a", "admin", Action::Read),
            Err(Refusal::Forbidden)
        ));
    }
    let backup = tmp.path().join("backup");
    store.snapshot_backup(&backup).unwrap();
    let restored = StateStore::open(tmp.path().join("restored")).unwrap();
    restored
        .restore_backup_checked(&backup, |_| Ok(()))
        .unwrap();
    assert_eq!(
        auth(&restored).access("admin", Some("a")),
        a.access("admin", Some("a"))
    );
}

#[test]
fn team_epochs_never_reassign_first_storage_key() {
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::open(tmp.path().join("metadata")).unwrap();
    bootstrap(&store, "admin", "a", false).unwrap();
    let legacy = reach_lease::work::WorkRegistry::new(store.clone(), 4, None).unwrap();
    let original = legacy.open("second", "legacy", "old").unwrap();
    assert!(serde_json::to_value(&original)
        .unwrap()
        .get("team")
        .is_none());
    bootstrap(&store, "second", "a", true).unwrap();
    bootstrap(&store, "second", "b", false).unwrap();
    assert_eq!(
        legacy
            .peek("second", "legacy", &original.id)
            .unwrap()
            .team
            .as_deref(),
        Some("a")
    );
    let a = auth(&store);
    let before = a.access("second", Some("b")).unwrap();
    let key = Directory::load(&store)
        .unwrap()
        .active("second", "b")
        .unwrap()
        .owner
        .clone();
    let works = reach_lease::work::WorkRegistry::new(store.clone(), 4, None).unwrap();
    let wa = works.open("second", "first", "A").unwrap();
    let wb = works.open(&key, "second", "B").unwrap();
    let mut h = HeaderMap::new();
    h.insert(header::ORIGIN, ORIGIN.parse().unwrap());
    let SignIn::Accepted(v) = a.sign_in(&h, "second", &"second".repeat(10)) else {
        panic!()
    };
    h.insert(
        header::COOKIE,
        v.to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .parse()
            .unwrap(),
    );
    assert_eq!(a.identify(&h).unwrap(), "second");
    // Somebody of two teams is no one Team Administrator's to delete.
    assert_eq!(delete(&a, "admin", "second"), Err(Refusal::Forbidden));
    a.operate_account(&Change::CreateTeam("c".into()), None)
        .unwrap();
    let ended = place(&a, "second", "c", Grade::TeamAdmin);
    assert_eq!(ended, ["second"]);
    let ended = &ended[0];
    assert_eq!(wa.team.as_deref(), Some("a"));
    assert_eq!(wb.team.as_deref(), Some("b"));
    assert!(works.open(ended, "stale", "late").is_err());
    assert!(a.identify(&h).is_none());
    let fresh = auth(&store);
    assert!(fresh.scope_access("second").is_none());
    assert_eq!(fresh.scope_access(&key), Some(before));
    assert!(works.peek("second", "first", &wa.id).is_err());
    assert!(works.peek("second", "legacy", &original.id).is_err());
    let signed = fresh.sign_in(&h, "second", &"second".repeat(10));
    let SignIn::Accepted(v) = signed else {
        panic!()
    };
    h.insert(
        header::COOKIE,
        v.to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .parse()
            .unwrap(),
    );
    assert_eq!(fresh.identify(&h).as_ref(), Some(&key));
    assert!(works.peek(&key, "second", &wb.id).is_ok());
}

#[test]
fn team_engine_policy() {
    use reach_gateway::member::team::Engine;
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::open(tmp.path().join("metadata")).unwrap();
    bootstrap(&store, "admin", "a", false).unwrap();
    bootstrap(&store, "other", "b", false).unwrap();
    let a = auth(&store);
    for e in [Engine::Browser, Engine::Rdp, Engine::Api] {
        assert!(a.allows("admin", e));
        a.apply_membership_change("admin", "a", "admin", Action::Engine(e, false))
            .unwrap();
        assert!(!auth(&store).allows("admin", e));
        assert!(a.allows("other", e));
    }
    assert!(a.desktop_access("admin").is_none());
}

#[test]
fn signing_in_to_a_dp_goes_with_native_api_and_everything_else_with_the_browser() {
    use reach_gateway::{member::team::Engine, sites::Kind};
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::open(tmp.path().join("metadata")).unwrap();
    bootstrap(&store, "admin", "a", false).unwrap();
    let a = auth(&store);
    let set = |engine, on| {
        a.apply_membership_change("admin", "a", "admin", Action::Engine(engine, on))
            .unwrap();
    };
    let may = || {
        (
            a.signs_in("admin"),
            a.signs_in_to("admin", Kind::Dp),
            a.signs_in_to("admin", Kind::Generic),
        )
    };
    assert_eq!(may(), (true, true, true));
    set(Engine::Browser, false);
    assert_eq!(may(), (true, true, false));
    set(Engine::Api, false);
    assert_eq!(may(), (false, false, false));
    // A desktop is another matter altogether.
    assert!(a.allows("admin", Engine::Rdp));
    set(Engine::Browser, true);
    assert_eq!(may(), (true, true, true));
}

#[test]
fn team_history_records_actions_and_stays_bounded() {
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::open(tmp.path().join("metadata")).unwrap();
    bootstrap(&store, "admin", "a", false).unwrap();
    let a = auth(&store);
    let history = || Directory::load(&store).unwrap().audit;
    let start = history().len();
    // Viewing the page is not an administrative action.
    a.apply_membership_change("admin", "a", "admin", Action::Read)
        .unwrap();
    assert_eq!(history().len(), start);
    // Repeated refusals are bounded and never push applied actions out.
    for _ in 0..520 {
        assert!(a
            .apply_membership_change("other", "a", "admin", Action::Read)
            .is_err());
    }
    let after = history();
    assert_eq!(
        after
            .iter()
            .filter(|e| e.outcome.starts_with("refused:"))
            .count(),
        500
    );
    assert_eq!(
        after
            .iter()
            .filter(|e| !e.outcome.starts_with("refused:"))
            .count(),
        start
    );
}

#[test]
fn team_cross_team_admin_actions_are_refused_and_audited() {
    use reach_gateway::member::team::Engine;
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::open(tmp.path().join("metadata")).unwrap();
    bootstrap(&store, "admin", "a", false).unwrap();
    bootstrap(&store, "second", "a", true).unwrap();
    bootstrap(&store, "second", "b", false).unwrap();
    let a = auth(&store);
    place(&a, "second", "a", Grade::Member);
    let d = Directory::load(&store).unwrap();
    let other = &d.active("second", "b").unwrap().owner;
    assert!(a.admin(other));
    for actor in ["second", other.as_str()] {
        for action in [
            Action::Read,
            Action::EndWork,
            Action::Disconnect,
            Action::Engine(Engine::Browser, false),
            Action::Engine(Engine::Api, false),
            Action::Engine(Engine::Rdp, false),
        ] {
            let before = Directory::load(&store).unwrap().audit.len();
            assert!(matches!(
                a.apply_membership_change(actor, "a", "admin", action),
                Err(Refusal::Forbidden)
            ));
            let after = Directory::load(&store).unwrap();
            assert_eq!(after.audit.len(), before + 1);
            let event = after.audit.last().unwrap();
            assert_eq!(event.actor, "second");
            assert_eq!(event.team, "a");
            assert_eq!(event.target, "admin");
            assert_eq!(event.outcome, "refused:Forbidden");
            assert_eq!(event.before, event.after);
        }
    }
}
