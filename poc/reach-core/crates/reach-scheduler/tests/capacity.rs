use reach_scheduler::{Cleanup, Grant, Limits, Policy, Scheduler, Usage, UsageReader};
use std::{sync::Arc, time::Duration};

fn budget() -> Arc<Scheduler<impl UsageReader + Send + Sync>> {
    let s = Scheduler::new(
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
    .unwrap()
    .with_identity(|key| key.split('/').next().unwrap().into());
    s.apply(Policy {
        generation: 1,
        total: 10,
        personal: 6,
        personal_desktops: 4,
        browser_floor: 3,
        desktop_floor: 2,
        places: 2,
    });
    Arc::new(s)
}

#[test]
fn capacity_random_orders_preserve_floors_and_exact_accounting() {
    let s = budget();
    let mut held: Vec<(usize, usize, Grant)> = vec![];
    let mut seed = 13u64;
    for _ in 0..20000 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let n = (seed >> 32) as usize;
        if n.is_multiple_of(3) && !held.is_empty() {
            let mut g = held.swap_remove(n % held.len()).2;
            g.observe_cleanup(Cleanup::ConfirmedGone);
            g.release();
        } else {
            let p = (n / 7) % 5;
            let c = n % 2;
            let key = format!("{p}/{}", n % 7);
            let result = if c == 0 {
                s.admit(&key)
            } else {
                s.admit_additional(&key)
            };
            let count = |which| held.iter().filter(|(_, class, _)| *class == which).count();
            let own = held.iter().filter(|(person, _, _)| *person == p).count();
            let desks = held
                .iter()
                .filter(|(person, class, _)| *person == p && *class == 1)
                .count();
            assert_eq!(
                result.is_ok(),
                held.len() < 10 && count(c) < [8, 7][c] && own < 6 && (c == 0 || desks < 4)
            );
            if let Ok(mut grant) = result {
                if n.is_multiple_of(11) {
                    grant.observe_cleanup(Cleanup::ConfirmedGone)
                } else {
                    held.push((p, c, grant))
                }
            }
        }
        assert_eq!(s.status().0, held.len());
    }
    for (_, _, mut g) in held {
        g.release();
    }
    assert_eq!(s.status().0, 0);
}

#[tokio::test]
async fn capacity_turns_cancel_deadline_and_lowering() {
    let s = budget();
    let mut held: Vec<_> = (0..6).map(|_| s.admit("a/team").unwrap()).collect();
    held.push(s.admit("b").unwrap());
    held.push(s.admit("c").unwrap());
    let start = |key: &'static str| {
        let s = s.clone();
        tokio::spawn(async move { s.wait(key, false, Duration::from_secs(2)).await })
    };
    let first = start("a/other");
    let cancelled = start("d");
    let next = start("e");
    tokio::task::yield_now().await;
    cancelled.abort();
    let _ = cancelled.await;
    assert_eq!(
        s.report()["browser"]["waiting"].as_array().unwrap().len(),
        2
    );
    held[0].release();
    let mut e = tokio::time::timeout(Duration::from_secs(1), next)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(!first.is_finished());
    let r = s
        .wait("f", false, Duration::from_millis(5))
        .await
        .unwrap_err();
    assert_eq!(r.reason, "class_full");
    assert!(r.place > 0);
    s.apply(Policy {
        generation: 2,
        total: 5,
        ..s.policy()
    });
    assert_eq!(s.status().0, 8);
    assert!(s.admit_additional("new").is_err());
    e.release();
    for mut g in held {
        g.release();
    }
    let mut a = first.await.unwrap().unwrap();
    a.release();
    assert_eq!(s.status().0, 0);
}
