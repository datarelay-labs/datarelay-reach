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
    assert_eq!(data.desktops.len(), 2);
    assert!(other.desktops.is_empty());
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
    let target = &data.desktops[0].id;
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
    assert_eq!(left.desktops.len(), 1);
    assert_eq!(left.desktops[0].work, left.works[0].id);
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
    assert_eq!(data.desktops.len(), 2);
    let target = &data.desktops[0].id;
    let scope = |id: &str| {
        let row = data.desktops.iter().find(|d| d.work == id).unwrap();
        assert_eq!(row.work_label, "Report");
        assert_eq!(&row.id, target);
        assert_eq!(row.state, "none");
        assert_eq!(row.login, None);
        Scope {
            work: id.into(),
            generation: row.generation,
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
    let desktop = p.runtime.desktop.as_ref().unwrap();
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
    assert_eq!(after.desktops.len(), 2);
    let progress = |s: &Scope| {
        after
            .desktops
            .iter()
            .find(|d| d.work == s.work && d.generation == s.generation && d.id == s.id)
            .unwrap()
            .login
    };
    assert_eq!(progress(&a), Some("link_pending"));
    assert_eq!(progress(&b), None);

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
    use reach_gateway::member::team::{Action as TeamAction, Directory};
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
    auth.apply_membership_change("bob", "red", "alice", TeamAction::Remove)
        .unwrap();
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
