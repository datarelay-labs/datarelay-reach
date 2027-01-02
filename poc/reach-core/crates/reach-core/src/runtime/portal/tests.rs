use super::*;
use reach_gateway::{
    member::MemberRecord,
    oauth::{CallbackPolicy, Discovery, EnrollmentConfig, GrantStore, RefreshDigest, StoredClient},
    sites::{Kind, Site},
};

fn fixture(root: &std::path::Path) -> MemberPortal {
    let app = crate::tests::central::portal_fixture(root);
    let store = GrantStore::new(app.workers.settings.store.clone(), "portal-test".into());
    store.ensure_key().unwrap();
    let expires = crate::now() / 1000 + 3600;
    store
        .change(|snapshot| {
            for (i, name) in ["alice", "alice", "bob", "bob"].iter().enumerate() {
                let client = format!("client-{i}");
                let id = uuid::Uuid::new_v4().to_string();
                snapshot.clients.push(StoredClient {
                    last_used: expires - 3600,
                    metadata: ClientMetadata {
                        client_id: client.clone(),
                        client_id_issued_at: None,
                        redirect_uris: vec!["https://claude.ai/api/mcp/auth_callback".into()],
                    },
                });
                snapshot.grants.push(StoredGrant {
                    id: id.clone(),
                    client: client.clone(),
                    expires,
                    hard: expires,
                    extra: Some(record(name, &app.auth.scope_access(name).unwrap())),
                });
                snapshot.refresh.push(RefreshDigest {
                    digest: format!("{i:064x}"),
                    owner: id,
                    client,
                    expires,
                });
            }
            Ok(())
        })
        .unwrap();
    let enrollment = Enrollment::new(
        EnrollmentConfig::new(
            Discovery::new("https://reach.example/mcp", false).unwrap(),
            CallbackPolicy::new(&[]).unwrap(),
        ),
        app.runtime.clone(),
        Some(store),
    )
    .unwrap();
    MemberPortal {
        runtime: app.runtime,
        workers: app.workers,
        enrollment,
    }
}

async fn refused(p: &MemberPortal, a: &Actor, s: &Scope, target: &str, reason: &str) {
    let desktop = Scope {
        desktop: true,
        id: target.into(),
        site: target.into(),
        ..s.clone()
    };
    for op in [
        Action::End(s.work.clone(), s.generation),
        Action::EndDesktop(desktop.clone()),
        Action::Retain(s.clone()),
        Action::Delete(s.clone()),
    ] {
        assert_eq!(p.act(a, op).await, Err(reason));
    }
    assert_eq!(p.desktop_login(a, &desktop).await.err(), Some(reason));
    for file in [
        s,
        &Scope {
            desktop: true,
            site: target.into(),
            ..s.clone()
        },
    ] {
        assert_eq!(p.acquire(a, file, 0).await.err(), Some(reason));
        assert_eq!(p.file(a, file, Operation::List).await.err(), Some(reason));
    }
}

#[tokio::test]
async fn restoring_api_access_does_not_restore_write_openings() {
    use reach_gateway::member::team::{Action as Change, Directory};
    use reach_lease::openings;
    let root = tempfile::tempdir().unwrap();
    let p = fixture(root.path());
    let auth = &p.runtime.auth;
    let settings = &p.workers.settings;
    let store = &settings.store;
    let members = crate::Config::load(&root.path().join("core.json"))
        .unwrap()
        .roster()
        .unwrap()
        .members;
    Directory::bootstrap(store, &members, "red", "alice", false)
        .unwrap()
        .unwrap();
    auth.attach(store.clone()).unwrap();
    let work = settings.works.open("alice", "conn", "one").unwrap();
    let now = crate::now();
    openings::open_in(
        store.begin().unwrap(),
        &work.id,
        "site",
        "tenant",
        "case.comment",
        "case:1",
        1,
        3600000,
        now,
        String::new(),
    )
    .unwrap();
    let active = || openings::of_work(store, "alice", &work.id, crate::now()).unwrap();
    assert_eq!(active().len(), 1);
    let set = |on| {
        auth.apply_membership_change("alice", "red", "alice", Change::Engine(Engine::Api, on))
            .unwrap()
    };
    set(false);
    assert!(p.disable_engine("alice", Engine::Api).await);
    set(true);
    assert!(auth.allows("alice", Engine::Api));
    assert!(active().is_empty());
}

#[tokio::test]
async fn portal_member_boundaries() {
    let root = tempfile::tempdir().unwrap();
    let p = fixture(root.path());
    let settings = &p.workers.settings;
    let actor = |member: &str| Actor {
        member: member.into(),
        fingerprint: p.runtime.auth.scope_access(member).unwrap(),
        cancelled: CancellationToken::new(),
    };
    let alice = actor("alice");
    let bob = actor("bob");
    for a in [&alice, &bob] {
        let grants = p.summary(a).await.unwrap().grants;
        assert_eq!(grants.len(), 2);
        for (i, grant) in grants.iter().enumerate() {
            assert!(grant.host.is_empty() && grant.created.is_none() && grant.last_used.is_none());
            let id = &grant.id;
            settings
                .works
                .open(&a.member, id, &format!("{}-{i}", a.member))
                .unwrap();
        }
    }
    let data = p.summary(&alice).await.unwrap();
    let other = p.summary(&bob).await.unwrap();
    assert_eq!(data.works.len(), 2);
    // Alice may use a desktop. None of her Works has asked for it, so none has one.
    assert!(data.desktops.is_empty() && other.desktops.is_empty());
    assert_eq!(other.works.len(), 2);
    assert!(other.works.iter().all(|w| w.label.starts_with("bob-")));
    let grant = data.grants[0].id.clone();
    assert_eq!(
        p.act(&bob, Action::Revoke(grant.clone())).await,
        Err("DENIED")
    );
    assert!(p
        .summary(&alice)
        .await
        .unwrap()
        .grants
        .iter()
        .any(|g| g.id == grant));
    let site = Site {
        site_id: uuid::Uuid::new_v4(),
        alias: "fixture".into(),
        origin: "https://site.example".into(),
        kind: Kind::Generic,
        account: None,
        created: String::new(),
        updated: String::new(),
    };
    let id = site.site_id.to_string();
    settings.registry.add("alice", vec![site.clone()]).unwrap();
    assert!(crate::workers::persist(&settings.store,&settings.state_key,"alice",&site,json!({"state":{"cookies":[{"name":"session","expires":-1}],"origins":[]},"sessionExpiresAt":crate::now()+60000})).unwrap());
    let check_saved = || {
        assert_eq!(
            settings.registry.list("alice").unwrap()[0].site_id,
            site.site_id
        );
        assert_eq!(
            p.workers.saved_standing("alice", &id),
            crate::workers::Saved::Usable
        );
    };
    check_saved();
    let w = &data.works[0];
    let targets = &p.runtime.desktop.as_ref().unwrap().targets;
    let target = &targets.for_member("alice")[0].id;
    let mut live = crate::evidence::tests::session(&Default::default(), "alice");
    let file = crate::evidence::tests::take(&mut live, 1);
    let s = Scope {
        work: w.id.clone(),
        generation: w.generation,
        site: id.clone(),
        id: file.clone(),
        desktop: false,
    };
    assert_eq!(
        p.workers
            .evidence()
            .keep_for(&mut live, "alice", &id, &w.id, &file)
            .status,
        "OK"
    );
    refused(&p, &bob, &s, target, "DENIED").await;
    refused(
        &p,
        &alice,
        &Scope {
            generation: s.generation + 1,
            ..s.clone()
        },
        target,
        "DENIED",
    )
    .await;
    let files = p.files(&alice).await.unwrap();
    assert_eq!(files.len(), 1);
    let kept = &files[0].scope;
    assert_eq!(files[0].kind, "capture");
    assert_eq!(kept.site, id);
    assert_eq!(kept.id, file);
    assert!(p.files(&bob).await.unwrap().is_empty());
    for (a, scope) in [
        (&bob, kept.clone()),
        (
            &alice,
            Scope {
                site: "other".into(),
                ..kept.clone()
            },
        ),
    ] {
        assert_eq!(p.acquire(a, &scope, 0).await.err(), Some("DENIED"));
        assert_eq!(p.act(a, Action::Delete(scope)).await, Err("DENIED"));
    }
    let chunk = p.acquire(&alice, kept, 0).await.unwrap();
    assert_eq!(chunk.kind, "capture");
    assert_eq!(chunk.mime, "image/png");
    assert_eq!(chunk.sha, files[0].sha);
    assert_eq!(chunk.sha.len(), 64);
    p.act(&alice, Action::End(w.id.clone(), w.generation))
        .await
        .unwrap();
    refused(&p, &alice, &s, target, "DENIED").await;
    let left = p.summary(&alice).await.unwrap();
    assert_eq!(left.works.len(), 1);
    assert_eq!(left.works[0].id, data.works[1].id);
    check_saved();
    assert_eq!(p.files(&alice).await.unwrap().len(), 1);
    p.runtime
        .auth
        .reload(&[MemberRecord {
            id: "alice".into(),
            code_hash: reach_gateway::member::hash_invitation(
                "replacement synthetic invitation 123456",
            )
            .unwrap(),
        }])
        .unwrap();
    refused(
        &p,
        &alice,
        &Scope {
            work: left.works[0].id.clone(),
            generation: left.works[0].generation,
            ..s
        },
        target,
        "EXPIRED",
    )
    .await;
    assert_eq!(p.summary(&alice).await.err(), Some("EXPIRED"));
    assert_eq!(p.files(&alice).await.err(), Some("EXPIRED"));
    assert_eq!(p.acquire(&alice, kept, 0).await.err(), Some("EXPIRED"));
    assert_eq!(p.act(&alice, Action::Revoke(grant)).await, Err("EXPIRED"));
}

#[tokio::test]
async fn desktop_login_is_bound_to_the_exact_same_name_work() {
    use sha2::{Digest, Sha256};

    let root = tempfile::tempdir().unwrap();
    let p = fixture(root.path());
    let actor = |member: &str| Actor {
        member: member.into(),
        fingerprint: p.runtime.auth.scope_access(member).unwrap(),
        cancelled: CancellationToken::new(),
    };
    let alice = actor("alice");
    let bob = actor("bob");
    let grant = &p.summary(&alice).await.unwrap().grants[0].id;
    let works = &p.workers.settings.works;
    let first = works.open("alice", grant, "Report").unwrap();
    // New Works start at generation one. Renew A before opening B.
    assert_eq!(works.renew_all().unwrap(), 1);
    let second = works.open("alice", grant, "Report").unwrap();
    works
        .open(
            "bob",
            &p.summary(&bob).await.unwrap().grants[0].id,
            "Report",
        )
        .unwrap();
    let data = p.summary(&alice).await.unwrap();
    // She may use the desktop, and no Work has asked for it: it is a part of none.
    assert_eq!(data.desktops.len(), 0);
    let desktop = p.runtime.desktop.as_ref().unwrap();
    let target = &desktop.targets.for_member("alice")[0].id;
    let scope = |id: &str| {
        let work = data.works.iter().find(|work| work.id == id).unwrap();
        assert_eq!(work.label, "Report");
        Scope {
            work: id.into(),
            generation: work.generation,
            id: target.clone(),
            desktop: true,
            site: String::new(),
        }
    };
    let a = scope(&first.id);
    let b = scope(&second.id);
    assert_ne!(a.work, b.work);
    assert_eq!(a.generation, first.generation + 1);
    assert_eq!(b.generation, second.generation);
    let calls = || std::mem::take(&mut *desktop.login_calls.lock().unwrap());
    let check_issue = |request: &Scope, url: String| {
        assert_eq!(
            calls(),
            vec![Some(WorkScope {
                member: "alice".into(),
                work: request.work.clone(),
                generation: request.generation
            })]
        );
        let digest: [u8; 32] = Sha256::digest(url).into();
        assert!(desktop.issued_digest.lock().unwrap().take() == Some(digest));
    };
    for (who, request, generation) in [
        (&alice, &a, b.generation),
        (&alice, &b, a.generation),
        (&alice, &a, a.generation + 1),
        (&bob, &a, a.generation),
    ] {
        let invalid = Scope {
            generation,
            ..request.clone()
        };
        assert_eq!(p.desktop_login(who, &invalid).await.err(), Some("DENIED"));
        assert!(calls().is_empty());
    }
    check_issue(&a, p.desktop_login(&alice, &a).await.unwrap());
    let after = p.summary(&alice).await.unwrap();
    // Only the Work it was asked for in.
    let row = match after.desktops.as_slice() {
        [row] => row,
        rows => panic!("{} rows", rows.len()),
    };
    assert_eq!((&row.work, &row.id), (&a.work, &a.id));
    assert_eq!(
        (row.generation, row.login),
        (a.generation, Some("link_pending"))
    );
    assert_eq!(
        (row.work_label.as_str(), row.state.as_str()),
        ("Report", "none")
    );

    p.act(&alice, Action::End(a.work.clone(), a.generation))
        .await
        .unwrap();
    assert_eq!(p.desktop_login(&alice, &a).await.err(), Some("DENIED"));
    assert!(calls().is_empty());
    check_issue(&b, p.desktop_login(&alice, &b).await.unwrap());
    let left = p.summary(&alice).await.unwrap();
    assert_eq!(left.desktops.len(), 1);
    assert_eq!(left.desktops[0].work, b.work);
    assert_eq!(left.desktops[0].login, Some("link_pending"));
}

#[tokio::test]
async fn team_legacy_and_second_grant_are_bound_to_distinct_epochs() {
    use reach_gateway::member::team::Directory;
    let tmp = tempfile::tempdir().unwrap();
    let p = fixture(tmp.path());
    let auth = &p.runtime.auth;
    let store = &p.workers.settings.store;
    let files = crate::Config::load(&tmp.path().join("core.json"))
        .unwrap()
        .roster()
        .unwrap()
        .members;
    let old = record("alice", &auth.scope_access("alice").unwrap());
    for (id, t, add) in [
        ("bob", "red", false),
        ("alice", "red", true),
        ("alice", "blue", false),
    ] {
        Directory::bootstrap(store, &files, t, id, add)
            .unwrap()
            .unwrap();
    }
    auth.attach(store.clone()).unwrap();
    let d = Directory::load(store).unwrap();
    let blue = &d.active("alice", "blue").unwrap().owner;
    let extra = json!({"m":blue,"f":auth.scope_access(blue).unwrap(),"team":"blue"}).to_string();
    let bob = Actor {
        member: "bob".into(),
        fingerprint: auth.scope_access("bob").unwrap(),
        cancelled: CancellationToken::new(),
    };
    assert_eq!(p.runtime.member_of(&old).as_deref(), Some("alice"));
    assert!(p.team_resources(&bob, blue).is_err());
    let grants = p.team_resources(&bob, "alice").unwrap().grants;
    assert_eq!(grants.len(), 2);
    p.manage(&bob, "alice", Action::Revoke(grants[0].id.clone()))
        .await
        .unwrap();
    assert_eq!(p.team_resources(&bob, "alice").unwrap().grants.len(), 1);
    let works = &p.workers.settings.works;
    let first = works.open("alice", "one", "one").unwrap();
    let second = works.open(blue, "two", "two").unwrap();
    assert!(p
        .manage(
            &bob,
            "alice",
            Action::End(second.id.clone(), second.generation)
        )
        .await
        .is_err());
    p.manage(
        &bob,
        "alice",
        Action::End(first.id.clone(), first.generation),
    )
    .await
    .unwrap();
    assert!(works.open_of("alice").unwrap().is_empty());
    let grade = reach_gateway::member::accounts::Grade::TeamAdmin;
    assert_eq!(
        crate::team_tests::place(auth, "alice", "blue", grade),
        ["alice"]
    );
    assert!(p.end_scope("alice").await);
    assert!(p.runtime.member_of(&old).is_none());
    assert_eq!(p.runtime.member_of(&extra).as_ref(), Some(blue));
    assert!(works.peek(blue, "two", &second.id).is_ok());
    let fresh = MemberAuth::new(
        reach_gateway::member::Config::new("https://reach.example".into()),
        &files,
    )
    .unwrap();
    fresh.attach(store.clone()).unwrap();
    let runtime = CoreRuntime::new(fresh);
    assert!(runtime.member_of(&old).is_none());
    assert_eq!(runtime.member_of(&extra).as_ref(), Some(blue));
}

#[tokio::test]
async fn team_upgrade_removal_and_process_restart() {
    use crate::workers::Saved;
    use reach_gateway::member::{
        accounts::Grade,
        console::Workspace,
        team::{Action as Change, Directory, Engine},
        SignIn,
    };
    use std::fs;
    let refresh_fixture = "x".repeat(43);
    const CHILD: &str = "REACH_TEAM_RESTART_FIXTURE";
    let Some(path) = std::env::var_os(CHILD) else {
        let tmp = tempfile::tempdir().unwrap();
        for phase in ["legacy", "upgrade", "restart"] {
            assert!(std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "runtime::portal::tests::team_upgrade_removal_and_process_restart",
                    "--nocapture"
                ])
                .env(CHILD, tmp.path())
                .env("REACH_TEAM_PHASE", phase)
                .status()
                .unwrap()
                .success());
        }
        assert!(tmp.path().join("verified").exists());
        return;
    };
    let root = std::path::Path::new(&path);
    let phase = std::env::var("REACH_TEAM_PHASE").unwrap();
    let config = || crate::Config::load(&root.join("core.json")).unwrap();
    let manifest = root.join("fixture.json");
    if phase == "legacy" {
        let p = fixture(root);
        let settings = &p.workers.settings;
        assert!(Directory::load(&settings.store).unwrap().teams.is_empty());
        let grants = GrantStore::new(settings.store.clone(), "portal-test".into())
            .load()
            .unwrap()
            .unwrap();
        GrantStore::new(settings.store.clone(), "oauth".into())
            .change(|s| {
                *s = grants.clone();
                Ok(())
            })
            .unwrap();
        let grant = &grants.grants[0].id;
        let w = settings.works.open("alice", grant, "legacy").unwrap();
        let site = Site {
            site_id: uuid::Uuid::new_v4(),
            alias: "fixture".into(),
            origin: "https://site.example".into(),
            kind: Kind::Generic,
            account: None,
            created: String::new(),
            updated: String::new(),
        };
        settings.registry.add("alice", vec![site.clone()]).unwrap();
        let id = site.site_id.to_string();
        save_fixture_login(settings, "alice", &site);
        let mut live = crate::evidence::tests::session(&Default::default(), "alice");
        let file = crate::evidence::tests::take(&mut live, 1);
        assert_eq!(
            p.workers
                .evidence()
                .keep_for(&mut live, "alice", &id, &w.id, &file)
                .status,
            "OK"
        );
        fs::write(
            manifest,
            json!({"grant":grant,"work":w.id,"site":id,"file":file}).to_string(),
        )
        .unwrap();
        return;
    }
    let mut data: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    if phase == "upgrade" {
        let backup = root.join("before");
        crate::backup_state(&config(), &backup).unwrap();
        {
            let store =
                reach_state::StateStore::open_existing(root.join("state/metadata")).unwrap();
            let mut txn = store.begin().unwrap();
            reach_state::guard::mark(&mut txn, "evidence-collections").unwrap();
            txn.commit().unwrap();
        }
        fs::write(
            root.join("state/metadata/oauth/oauth-grants.enc"),
            b"damaged",
        )
        .unwrap();
        assert!(crate::assemble(config(), "127.0.0.1:0".parse().unwrap()).is_err());
        crate::restore_state(&config(), &backup).unwrap();
        // Which connections were ended since the backup cannot be told any more, so none came back. Both connect again.
        let store = reach_state::StateStore::open_existing(root.join("state/metadata")).unwrap();
        assert!(store
            .begin()
            .unwrap()
            .get("state-guard", "evidence-collections")
            .unwrap()
            .is_some());
        let grants = GrantStore::new(store.clone(), "oauth".into());
        assert!(grants.load().unwrap().is_none_or(|g| g.grants.is_empty()));
        let again = GrantStore::new(store, "portal-test".into())
            .load()
            .unwrap()
            .unwrap();
        grants
            .change(|s| {
                *s = again.clone();
                Ok(())
            })
            .unwrap();
    }
    let app = crate::assemble(config(), "127.0.0.1:0".parse().unwrap()).unwrap();
    let settings = &app.workers.settings;
    let store = &settings.store;
    let auth = &app.auth;
    let works = &settings.works;
    let id = data["site"].as_str().unwrap().to_owned();
    let first = data["work"].as_str().unwrap().to_owned();
    let grant = data["grant"].as_str().unwrap().to_owned();
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("origin", "https://reach.example".parse().unwrap());
    // The code of before lets a person in once, to choose the password that counts from then on.
    const CODE: &str = "fixture-invitation-a-1234567890123456";
    const OWN: &str = "one that nobody else has";
    let secret = if phase == "upgrade" { CODE } else { OWN };
    let SignIn::Accepted(cookie) = auth.sign_in(&headers, "alice", secret) else {
        panic!("sign-in")
    };
    headers.insert(
        "cookie",
        cookie
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .parse()
            .unwrap(),
    );
    if phase == "upgrade" {
        assert!(auth.identify(&headers).is_none());
        auth.change_password(&headers, CODE, OWN).unwrap();
    }
    let grants = GrantStore::new(store.clone(), "oauth".into());
    if phase == "upgrade" {
        assert!(Directory::load(store).unwrap().teams.is_empty());
        assert!(!auth.admin("alice"));
        assert_eq!(auth.identify(&headers).as_deref(), Some("alice"));
        assert_eq!(app.workers.saved_standing("alice", &id), Saved::Usable);
        assert!(works.peek("alice", &grant, &first).is_ok());
        let p = MemberPortal {
            runtime: app.runtime.clone(),
            workers: app.workers.clone(),
            enrollment: app.enrollment.clone(),
        };
        let actor = Actor {
            member: "alice".into(),
            fingerprint: auth.scope_access("alice").unwrap(),
            cancelled: CancellationToken::new(),
        };
        assert_eq!(p.summary(&actor).await.unwrap().grants.len(), 2);
        let files = p.files(&actor).await.unwrap();
        assert_eq!(files[0].scope.id, data["file"]);
        assert_eq!(
            p.acquire(&actor, &files[0].scope, 0).await.unwrap().mime,
            "image/png"
        );
        let roster = config().roster().unwrap().members;
        for (m, t, add) in [
            ("bob", "red", false),
            ("alice", "red", true),
            ("alice", "blue", false),
        ] {
            Directory::bootstrap(store, &roster, t, m, add)
                .unwrap()
                .unwrap();
        }
        auth.attach(store.clone()).unwrap();
        crate::team_tests::place(auth, "alice", "red", Grade::Member);
        auth.apply_membership_change("bob", "red", "bob", Change::Engine(Engine::Api, false))
            .unwrap();
        let blue = auth
            .global_keys("alice")
            .into_iter()
            .find(|k| auth.team_of(k).is_some_and(|x| x.team == "blue"))
            .unwrap();
        assert!(!auth.admin("alice") && auth.admin(&blue));
        assert!(!auth.allows("alice", Engine::Api) && auth.allows(&blue, Engine::Api));
        let site = settings.registry.list("alice").unwrap().remove(0);
        settings.registry.add(&blue, vec![site.clone()]).unwrap();
        save_fixture_login(settings, &blue, &site);
        let extra =
            json!({"m":blue,"f":auth.scope_access(&blue).unwrap(),"team":"blue"}).to_string();
        let second = grants
            .change(|s| {
                use sha2::{Digest, Sha256};
                s.grants[1].extra = Some(extra);
                let refresh = s
                    .refresh
                    .iter_mut()
                    .find(|r| r.owner == s.grants[1].id)
                    .unwrap();
                refresh.digest = format!("{:x}", Sha256::digest(refresh_fixture.as_bytes()));
                Ok(s.grants[1].id.clone())
            })
            .unwrap();
        let w = works.open(&blue, &second, "blue").unwrap();
        data["second"] = json!(second);
        data["other"] = json!(w.id);
        data["blue"] = json!(blue);
        // Reload enrollment from the sealed store containing both scopes.
        let p = MemberPortal {
            enrollment: Enrollment::new(
                EnrollmentConfig::new(
                    Discovery::new("https://reach.example/mcp", false).unwrap(),
                    CallbackPolicy::new(&[]).unwrap(),
                ),
                app.runtime.clone(),
                Some(grants.clone()),
            )
            .unwrap(),
            ..p
        };
        crate::team_tests::place(auth, "alice", "blue", Grade::TeamAdmin);
        assert!(app.workers.revoke_scope("alice").await);
        assert!(p.end_scope("alice").await);
        assert!(auth.identify(&headers).is_none());
        assert_eq!(
            p.acquire(&actor, &files[0].scope, 0).await.err(),
            Some("EXPIRED")
        );
        data["audit"] = json!(Directory::load(store).unwrap().audit);
        fs::write(&manifest, data.to_string()).unwrap();
    }
    let blue = data["blue"].as_str().unwrap();
    let second = data["second"].as_str().unwrap();
    if phase == "restart" {
        assert_eq!(auth.identify(&headers).as_deref(), Some(blue));
    }
    assert!(auth.scope_access("alice").is_none());
    assert!(auth.admin(blue) && auth.allows(blue, Engine::Api));
    assert!(works.peek("alice", &grant, &first).is_err());
    assert!(works
        .peek(blue, second, data["other"].as_str().unwrap())
        .is_ok());
    assert_eq!(app.workers.saved_standing("alice", &id), Saved::Absent);
    assert_eq!(app.workers.saved_standing(blue, &id), Saved::Usable);
    let snapshot = grants.load().unwrap().unwrap();
    assert!(!snapshot.grants.iter().any(|g| g.id == grant));
    let kept = snapshot.grants.iter().find(|g| g.id == second).unwrap();
    assert_eq!(
        app.runtime
            .member_of(kept.extra.as_ref().unwrap())
            .as_deref(),
        Some(blue)
    );
    assert!(snapshot.refresh.iter().any(|r| r.owner == second));
    assert_eq!(json!(Directory::load(store).unwrap().audit), data["audit"]);
    let vault = app.workers.evidence();
    assert_eq!(vault.owner_items("alice", &id, &first).len(), 1);
    assert!(vault.owner_items(blue, &id, &first).is_empty());
    // Storage readability is independent of authorization. An expired console never gets a download.
    assert!(matches!(
        vault
            .peek("alice")
            .unwrap()
            .lock()
            .unwrap()
            .read(data["file"].as_str().unwrap(), &ReadOptions::default()),
        ReadOutcome::Data { .. }
    ));
    if phase == "restart" {
        use tower::ServiceExt;
        // A legitimate red admin supplies valid blue resource IDs under a
        // legitimate red target. Both refusals must reach the durable audit.
        const BOB: &str = "fixture-invitation-b-1234567890123456";
        let SignIn::Accepted(admin) = auth.sign_in(&headers, "bob", BOB) else {
            panic!("admin sign-in")
        };
        let mut as_admin = headers.clone();
        let cookie = admin.to_str().unwrap().split(';').next().unwrap();
        as_admin.insert("cookie", cookie.parse().unwrap());
        auth.change_password(&as_admin, BOB, OWN).unwrap();
        let other = works
            .peek(blue, second, data["other"].as_str().unwrap())
            .unwrap();
        for (action, resource, label) in [
            ("end-work", other.id.as_str(), "end_work"),
            ("disconnect", second, "disconnect"),
        ] {
            let request = axum::http::Request::post(format!("/native-login/member/api/groups/{action}"))
                .header("host", "127.0.0.1:0")
                .header("origin", "https://reach.example")
                .header("cookie", admin.to_str().unwrap().split(';').next().unwrap())
                .header("content-type", "application/json")
                .body(axum::body::Body::from(
                    if label == "end_work" {
                        json!({"group":"red","person":"bob","work":resource,"generation":other.generation.to_string()})
                    } else {
                        json!({"group":"red","person":"bob","connection":resource})
                    }
                    .to_string(),
                ))
                .unwrap();
            let response = app.router.clone().oneshot(request).await.unwrap();
            assert!(response.status().is_client_error());
            let directory = Directory::load(store).unwrap();
            let last = directory.audit.last().unwrap();
            assert_eq!(last.team, "red");
            assert_eq!(last.actor, "bob");
            assert_eq!(last.action, label);
            assert_eq!(last.outcome, "refused:Forbidden");
        }
        let request=axum::http::Request::post("/token")
            .header("content-type","application/x-www-form-urlencoded")
            .body(axum::body::Body::from(format!("grant_type=refresh_token&client_id={}&refresh_token={refresh_fixture}&resource=https%3A%2F%2Freach.example%2Fmcp",kept.client))).unwrap();
        let response = app.enrollment.router().oneshot(request).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let principal = app
            .enrollment
            .authorize_token(payload["access_token"].as_str().unwrap())
            .unwrap();
        assert_eq!(principal, second);
        assert!(works
            .peek(blue, &principal, data["other"].as_str().unwrap())
            .is_ok());
        fs::write(root.join("verified"), b"ok").unwrap();
    }
}

fn save_fixture_login(settings: &crate::workers::Settings, owner: &str, site: &Site) {
    assert!(crate::workers::persist(
        &settings.store,
        &settings.state_key,
        owner,
        site,
        json!({
            "state":{"cookies":[{"name":"session","value":owner,"expires":-1}],"origins":[]},
            "sessionExpiresAt":crate::now()+3600000
        })
    )
    .unwrap());
}

#[test]
fn public_files_need_no_registered_application() {
    let scopes = browser_files("work", 7, std::iter::empty(), Some("context".into()));
    assert_eq!(scopes.len(), 1);
    assert_eq!(scopes[0].site, "context");
    assert_eq!(scopes[0].work, "work");
    assert_eq!(scopes[0].generation, 7);
}

#[tokio::test]
async fn a_revoked_connection_leaves_its_last_name_on_kept_collections() {
    let root = tempfile::tempdir().unwrap();
    let p = fixture(root.path());
    let a = Actor {
        member: "alice".into(),
        fingerprint: p.runtime.auth.scope_access("alice").unwrap(),
        cancelled: CancellationToken::new(),
    };
    let grant = p.summary(&a).await.unwrap().grants[0].id.clone();
    let w = p
        .workers
        .settings
        .works
        .open("alice", &grant, "Checks")
        .unwrap();
    let mut live = crate::evidence::tests::session(&Default::default(), "alice");
    // The page is named as an earlier version stored it.
    let source = json!({"url":"https://reports.example/one","title":"Your code is ABCD"});
    let id = crate::evidence::tests::take_of(&mut live, 5, Some(&source));
    let mut facts = serde_json::Map::from_iter([(
        "connection_ref".into(),
        json!(crate::evidence::digest(&grant)),
    )]);
    live.describe_collection(&id, &mut facts);
    assert_eq!(
        p.workers
            .evidence()
            .keep_for(&mut live, "alice", "site", &w.id, &id)
            .status,
        "OK"
    );
    p.act(&a, Action::Name(grant.clone(), "Research".into()))
        .await
        .unwrap();
    p.act(&a, Action::Revoke(grant.clone())).await.unwrap();
    assert!(!p
        .summary(&a)
        .await
        .unwrap()
        .grants
        .iter()
        .any(|r| r.id == grant));
    let listed = p.files(&a).await.unwrap();
    assert_eq!(listed[0].client, "Research");
    assert_eq!(listed[0].page, "https://reports.example/one");
    assert_eq!(
        p.acquire(&a, &listed[0].scope, 0).await.unwrap().sha,
        listed[0].sha
    );
}

/// The connections are busy while a person asks for a name, and by the time it can be written that person has signed out.
#[tokio::test]
async fn a_name_asked_for_before_signing_out_is_not_written_afterwards() {
    let root = tempfile::tempdir().unwrap();
    let p = fixture(root.path());
    let a = Actor {
        member: "alice".into(),
        fingerprint: p.runtime.auth.scope_access("alice").unwrap(),
        cancelled: CancellationToken::new(),
    };
    let grant = p.summary(&a).await.unwrap().grants[0].id.clone();
    let before = p.enrollment.portal_grants(|_| true)[0].name.clone();
    let (held, holds) = std::sync::mpsc::channel::<()>();
    let (go, waits) = std::sync::mpsc::channel::<()>();
    let waits = std::sync::Mutex::new(waits);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            p.enrollment.portal_grants(|_| {
                let _ = held.send(());
                let _ = waits.lock().unwrap().recv();
                true
            })
        });
        holds.recv().unwrap();
        let asked = scope.spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(p.act(&a, Action::Name(grant.clone(), "Late".into())))
        });
        std::thread::sleep(std::time::Duration::from_millis(200));
        a.cancelled.cancel();
        drop(go);
        assert!(asked.join().unwrap().is_err());
    });
    assert_eq!(p.enrollment.portal_grants(|_| true)[0].name, before);
}

#[tokio::test]
async fn forgetting_a_login_and_removing_an_application_leave_kept_bytes() {
    let root = tempfile::tempdir().unwrap();
    let p = fixture(root.path());
    let settings = &p.workers.settings;
    let site = Site {
        site_id: uuid::Uuid::new_v4(),
        alias: "Reports".into(),
        origin: "https://reports.example".into(),
        kind: Kind::Generic,
        account: None,
        created: String::new(),
        updated: String::new(),
    };
    settings.registry.add("alice", vec![site.clone()]).unwrap();
    save_fixture_login(settings, "alice", &site);
    let app = site.site_id.to_string();
    let mut live = crate::evidence::tests::session(&Default::default(), "alice");
    let id = crate::evidence::tests::take(&mut live, 5);
    assert_eq!(
        p.workers
            .evidence()
            .keep_for(&mut live, "alice", &app, "work", &id)
            .status,
        "OK"
    );
    let a = Actor {
        member: "alice".into(),
        fingerprint: p.runtime.auth.scope_access("alice").unwrap(),
        cancelled: CancellationToken::new(),
    };
    let scope = &p.files(&a).await.unwrap()[0].scope;
    let bytes = p.acquire(&a, scope, 0).await.unwrap().bytes;
    assert!(p.workers.forget_saved_sign_in("alice", &app));
    assert_eq!(p.acquire(&a, scope, 0).await.unwrap().bytes, bytes);
    settings.registry.change("alice", &site, None).unwrap();
    assert_eq!(p.acquire(&a, scope, 0).await.unwrap().bytes, bytes);
}
