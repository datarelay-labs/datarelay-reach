use super::*;
use crate::oauth::{GrantStore, RefreshDigest, StoredClient, StoredGrant};
use reach_scheduler::{Limits, Policy, Scheduler, Usage};
use std::time::{Duration, Instant};

#[tokio::test]
async fn capacity_mixed_load() {
    let dir = tempfile::tempdir().unwrap();
    let store = reach_state::StateStore::open(dir.path().join("state")).unwrap();
    let grants = GrantStore::new(store, "oauth".into());
    grants.ensure_key().unwrap();
    assert_eq!(MAX_GRANTS, reach_state::legacy::MAX_CONNECTIONS);
    grants
        .change(|snapshot| {
            for i in 0..300 {
                let id = format!("connection-{i}");
                let client = format!("client-{i}");
                snapshot.clients.push(StoredClient {
                    metadata: ClientMetadata {
                        client_id: client.clone(),
                        client_id_issued_at: None,
                        redirect_uris: vec!["https://callback.invalid/".into()],
                    },
                    last_used: 1,
                });
                snapshot.grants.push(StoredGrant {
                    id: id.clone(),
                    client: client.clone(),
                    extra: Some(format!("person{}", i / 3)),
                    expires: 4_000_000_000,
                    hard: 4_000_000_000,
                });
                snapshot.refresh.push(RefreshDigest {
                    digest: format!("{i:064x}"),
                    client,
                    owner: id,
                    expires: 4_000_000_000,
                });
            }
            Ok(())
        })
        .unwrap();
    // They are there after a restart as well, which is what a store is for.
    let again = GrantStore::new(
        reach_state::StateStore::open(dir.path().join("state")).unwrap(),
        "oauth".into(),
    );
    assert_eq!(again.load().unwrap().unwrap().grants.len(), 300);
    let mut config = crate::member::Config::new("https://reach.invalid".into());
    config.passwords = true;
    let people: Vec<_> = (0..100)
        .map(|i| crate::member::MemberRecord {
            id: format!("person{i}"),
            code_hash: format!("{i:064x}"),
        })
        .collect();
    let auth = crate::member::MemberAuth::new(config, &people).unwrap();
    assert_eq!(auth.account_count(), 100);
    let mut checks = vec![];
    for i in 0..12 {
        let auth = auth.clone();
        checks.push(tokio::task::spawn_blocking(move || {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert("origin", HeaderValue::from_static("https://reach.invalid"));
            assert!(matches!(
                auth.sign_in(&headers, &format!("absent{i}"), "invalid"),
                crate::member::SignIn::Denied
                    | crate::member::SignIn::Busy
                    | crate::member::SignIn::Locked { .. }
            ));
        }));
    }
    let flood = tokio::task::spawn_blocking(|| {
        let mut pending = HashMap::new();
        for i in 0..5000 {
            let source = format!("client{}", i % 20);
            make_room(&mut pending, &source, 128);
            pending.insert(
                i.to_string(),
                Timed {
                    source,
                    order: Instant::now(),
                    value: (),
                    expires: 1,
                },
            );
        }
        assert_eq!(pending.len(), 128);
        assert!(pending.contains_key("4999"));
        assert!(!pending.contains_key("0"));
    });
    let scheduler = Arc::new(
        Scheduler::new(
            Limits {
                max_workers: 10,
                min_free_memory_bytes: 0,
                max_tree_rss_bytes: None,
                max_open_fds: None,
                max_spool_bytes: None,
                retry_after_seconds: 1,
                cpu: None,
            },
            |_| {
                Ok(Usage {
                    mem_available_bytes: 1,
                    tree_rss_bytes: 0,
                    open_fds: 0,
                    spool_bytes: 0,
                    cpu_usage_usec: None,
                })
            },
        )
        .unwrap(),
    );
    scheduler.apply(Policy {
        generation: 1,
        total: 10,
        personal: 10,
        personal_desktops: 2,
        browser_floor: 2,
        desktop_floor: 2,
        places: 3,
    });
    let mut held: Vec<_> = (0..8)
        .map(|_| scheduler.admit("person0").unwrap())
        .collect();
    assert!(scheduler.admit("person0").is_err());
    for i in 1..=2 {
        held.push(scheduler.admit_additional(&format!("person{i}")).unwrap());
    }
    let order = Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut jobs = vec![];
    for i in std::iter::once(0).chain(3..100) {
        let s = scheduler.clone();
        let order = order.clone();
        jobs.push(tokio::spawn(async move {
            let start = Instant::now();
            let mut worker = s
                .wait(
                    &format!("person{i}"),
                    i != 0 && i % 4 == 0,
                    Duration::from_secs(5),
                )
                .await
                .unwrap();
            let elapsed = start.elapsed();
            order.lock().unwrap().push(i);
            assert!(s.status().0 <= 10);
            tokio::time::sleep(Duration::from_millis(2)).await;
            worker.release();
            (i, elapsed)
        }));
    }
    while scheduler.report()["browser"]["waiting"]
        .as_array()
        .unwrap()
        .len()
        + scheduler.report()["desktop"]["waiting"]
            .as_array()
            .unwrap()
            .len()
        < 98
    {
        tokio::task::yield_now().await;
    }

    for grant in held.iter_mut().skip(1) {
        grant.release();
    }
    let mut times = vec![];
    for job in jobs {
        times.push(job.await.unwrap());
    }
    held[0].release();
    assert_eq!(scheduler.status().0, 0);
    times.sort_by_key(|(_, t)| *t);
    assert_eq!(times.len(), 98);
    let rank = order.lock().unwrap().iter().position(|&i| i == 0).unwrap() + 1;
    assert!(
        rank > 70,
        "the caller already holding a browser is served after all other browser callers"
    );
    eprintln!("Greedy caller served at rank {rank} of 98");
    eprintln!(
        "100 people, 300 connections, 98 queued starts, p50 {:?}, p95 {:?}, max {:?}",
        times[49].1, times[93].1, times[97].1
    );
    flood.await.unwrap();
    for check in checks {
        check.await.unwrap();
    }
    assert_eq!(grants.load().unwrap().unwrap().grants.len(), 300);
}
