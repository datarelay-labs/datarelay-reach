use axum::http::{header, HeaderMap};
use reach_gateway::member::{
    hash_invitation,
    team::{Action, Directory, Refusal, Role},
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
#[test]
fn an_enrollment_code_can_be_tried_only_so_often_and_one_invitation_does_not_block_another() {
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::open(tmp.path().join("metadata")).unwrap();
    let auth = {
        bootstrap(&store, "admin", "a", false).unwrap();
        auth(&store)
    };
    let invite = |member: &str| {
        auth.apply_membership_change("admin", "a", member, Action::Invite)
            .unwrap()
            .secret
            .unwrap()
    };
    let (first, second) = (invite("one"), invite("two"));
    // Nobody was invited under these names: turned away, whatever the code.
    assert_eq!(
        auth.redeem("a", "nobody", &first).err(),
        Some(Refusal::Forbidden)
    );
    assert_eq!(
        auth.redeem("b", "one", &first).err(),
        Some(Refusal::Forbidden)
    );
    let mut refused = Vec::new();
    for _ in 0..12 {
        refused.push(auth.redeem("a", "one", "not-the-code").err().unwrap());
    }
    assert!(refused[..10].iter().all(|why| *why != Refusal::Limited));
    assert_eq!(refused[10..], [Refusal::Limited, Refusal::Limited]);
    assert_eq!(
        auth.redeem("a", "one", &first).err(),
        Some(Refusal::Limited)
    );
    assert!(auth.redeem("a", "two", &second).is_ok());
}

#[test]
fn team_bootstrap_matrix_enrollment_and_backup() {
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
    let apply = |action| a.apply_membership_change("admin", "a", "new", action);
    let first = apply(Action::Invite).unwrap().secret.unwrap();
    apply(Action::Cancel).unwrap();
    assert!(apply(Action::Redeem(&first)).is_err());
    let second = apply(Action::Invite).unwrap().secret.unwrap();
    let code = apply(Action::Redeem(&second)).unwrap().secret.unwrap();
    assert!(apply(Action::Redeem(&second)).is_err());
    let mut h = HeaderMap::new();
    h.insert(header::ORIGIN, ORIGIN.parse().unwrap());
    assert!(matches!(a.sign_in(&h, "new", &code), SignIn::Accepted(_)));
    let invited = Directory::load(&store)
        .unwrap()
        .active("new", "a")
        .unwrap()
        .owner
        .clone();
    assert_ne!(invited, "new");
    assert!(a.scope_access("new").is_none());
    for actor in [invited.as_str(), "other", "missing", "legacy"] {
        assert!(matches!(
            a.apply_membership_change(actor, "a", "new", Action::Read),
            Err(Refusal::Forbidden)
        ));
    }
    let d = apply(Action::Read).unwrap().directory;
    assert_eq!(
        d.audit
            .iter()
            .filter(|e| e.outcome == "refused:Forbidden")
            .count(),
        4
    );
    let log = serde_json::to_string(&d.audit).unwrap();
    for s in [&first, &second, &code] {
        assert!(!log.contains(s));
        assert!(!log.contains(&hash_invitation(s).unwrap()))
    }
    let backup = tmp.path().join("backup");
    store.snapshot_backup(&backup).unwrap();
    let restored = StateStore::open(tmp.path().join("restored")).unwrap();
    restored
        .restore_backup_checked(&backup, |_| Ok(()))
        .unwrap();
    assert_eq!(
        auth(&restored).access("new", Some("a")),
        a.access("new", Some("a"))
    );
    apply(Action::Remove).unwrap();
    assert!(matches!(
        auth(&store).sign_in(&h, "new", &code),
        SignIn::Denied
    ));
}
#[test]
fn team_concurrent_last_admin_guard() {
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::open(tmp.path().join("metadata")).unwrap();
    bootstrap(&store, "admin", "a", false).unwrap();
    for action in [Action::Remove, Action::Role(Role::Member)] {
        assert!(matches!(
            auth(&store).apply_membership_change("admin", "a", "admin", action),
            Err(Refusal::LastAdmin)
        ))
    }
    bootstrap(&store, "second", "a", true).unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let threads = ["admin", "second"].map(|m| {
        let a = auth(&store);
        let b = barrier.clone();
        std::thread::spawn(move || {
            b.wait();
            a.apply_membership_change(
                m,
                "a",
                m,
                if m == "admin" {
                    Action::Remove
                } else {
                    Action::Role(Role::Member)
                },
            )
            .map(|_| ())
        })
    });
    let results = threads.map(|x| x.join().unwrap());
    assert!(results.contains(&Ok(())));
    assert!(results.contains(&Err(Refusal::LastAdmin)));
    assert_eq!(
        Directory::load(&store)
            .unwrap()
            .memberships
            .iter()
            .filter(|x| x.removed.is_none() && x.role == Role::TeamAdmin)
            .count(),
        1
    )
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
    let ended = a
        .apply_membership_change("admin", "a", "second", Action::Remove)
        .unwrap()
        .ended
        .unwrap();
    assert_eq!(ended, "second");
    assert_eq!(wa.team.as_deref(), Some("a"));
    assert_eq!(wb.team.as_deref(), Some("b"));
    assert!(works.open(&ended, "stale", "late").is_err());
    assert!(a.identify(&h).is_none());
    let fresh = auth(&store);
    assert!(fresh.scope_access("second").is_none());
    assert_eq!(fresh.scope_access(&key), Some(before));
    assert!(works.peek("second", "first", &wa.id).is_err());
    assert!(works.peek("second", "legacy", &original.id).is_err());
    let SignIn::Accepted(v) = fresh.sign_in(&h, "second", &"second".repeat(10)) else {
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
    bootstrap(&store, "second", "a", true).unwrap();
    assert!(auth(&store).scope_access("second").is_none());
}

#[test]
fn team_enrollment_expiry_and_engine_policy() {
    use reach_gateway::member::team::Engine;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NOW: AtomicU64 = AtomicU64::new(10);
    let tmp = tempfile::tempdir().unwrap();
    let store = StateStore::open(tmp.path().join("metadata")).unwrap();
    bootstrap(&store, "admin", "a", false).unwrap();
    bootstrap(&store, "other", "b", false).unwrap();
    let mut config = Config::new(ORIGIN.into());
    config.clock = || NOW.load(Ordering::Relaxed);
    let a = MemberAuth::new(config, &roster()).unwrap();
    a.attach(store.clone()).unwrap();
    let code = a
        .apply_membership_change("admin", "a", "new", Action::Invite)
        .unwrap()
        .secret
        .unwrap();
    NOW.store(86400010, Ordering::Relaxed);
    assert!(matches!(
        a.apply_membership_change("", "a", "new", Action::Redeem(&code)),
        Err(Refusal::Expired)
    ));
    assert_eq!(
        Directory::load(&store)
            .unwrap()
            .audit
            .last()
            .unwrap()
            .outcome,
        "refused:Expired"
    );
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
    // A join attempt that matches no pending enrollment leaves stored state alone.
    assert!(a
        .apply_membership_change("", "a", "nobody", Action::Redeem("guess"))
        .is_err());
    assert!(a
        .apply_membership_change("", "zz", "nobody", Action::Redeem("guess"))
        .is_err());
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
    a.apply_membership_change("admin", "a", "second", Action::Role(Role::Member))
        .unwrap();
    let d = Directory::load(&store).unwrap();
    let other = &d.active("second", "b").unwrap().owner;
    assert!(a.admin(other));
    for actor in ["second", other.as_str()] {
        for action in [
            Action::Read,
            Action::Invite,
            Action::Cancel,
            Action::Remove,
            Action::Role(Role::Member),
            Action::Role(Role::TeamAdmin),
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
