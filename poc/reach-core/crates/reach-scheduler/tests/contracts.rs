use reach_scheduler::{
    cgroup_memory_current_path, BackendConfig, Cleanup, CpuBudget, Grant, Limits, Scheduler, Usage,
};
use serde_json::{json, Value};
use std::{cell::Cell, collections::HashMap, io, time::Duration};

fn read(usage: [u64; 4]) -> Usage {
    Usage {
        mem_available_bytes: usage[0],
        tree_rss_bytes: usage[1],
        open_fds: usage[2],
        spool_bytes: usage[3],
        cpu_usage_usec: None,
    }
}

fn count(value: &Value, key: &str) -> u64 {
    value[key].as_u64().unwrap()
}

fn config(value: &Value) -> Limits {
    Limits {
        max_workers: count(value, "maxWorkers") as usize,
        min_free_memory_bytes: count(value, "minFreeMemoryBytes"),
        max_tree_rss_bytes: Some(count(value, "maxTreeRssBytes")),
        max_open_fds: Some(count(value, "maxOpenFds")),
        max_spool_bytes: Some(count(value, "maxSpoolBytes")),
        retry_after_seconds: count(value, "retryAfterSeconds"),
        cpu: None,
    }
}

fn settings(limits: &Limits) -> Value {
    json!({
        "maxWorkers":limits.max_workers,
        "minFreeMemoryBytes":limits.min_free_memory_bytes,
        "maxTreeRssBytes":limits.max_tree_rss_bytes,
        "maxOpenFds":limits.max_open_fds,
        "maxSpoolBytes":limits.max_spool_bytes,
        "retryAfterSeconds":limits.retry_after_seconds
    })
}

fn vectors() -> Value {
    // Keep replaying the Node decisions with the public WP2 names.
    let mut data: Value =
        serde_json::from_str(include_str!("../../../contract/capacity.vectors.json")).unwrap();
    for field in ["outcomes", "backendOutcomes"] {
        for row in data[field].as_array_mut().unwrap() {
            let reason = if row.is_object() {
                let Some(value) = row.get_mut("reason") else {
                    continue;
                };
                value
            } else {
                row
            };
            match reason.as_str() {
                Some("member_in_use") => *reason = json!("personal_limit"),
                Some("worker_limit") => *reason = json!("class_full"),
                Some("fds" | "spool") => *reason = json!("files"),
                _ => (),
            }
        }
    }
    data
}

#[test]
fn replays_node_capacity() {
    let vectors = vectors();
    let usage = Cell::new(Some([131072, 255, 3, 511]));
    let scheduler = Scheduler::new(config(&vectors["limits"]), |_| {
        usage
            .get()
            .map(read)
            .ok_or_else(|| io::Error::other("fixture unavailable"))
    })
    .unwrap();
    let mut grants: Vec<Grant> = Vec::new();
    for (step, outcome) in vectors["steps"]
        .as_array()
        .unwrap()
        .iter()
        .zip(vectors["outcomes"].as_array().unwrap())
    {
        let actual = match step[0].as_str().unwrap() {
            "usage" => {
                usage.set(serde_json::from_value(step[1].clone()).unwrap());
                Value::Null
            }
            "release" => {
                grants[step[1].as_u64().unwrap() as usize].release();
                Value::Null
            }
            "admit" => match scheduler.admit(step[1].as_str().unwrap()) {
                Ok(grant) => {
                    grants.push(grant);
                    json!({"ok":true})
                }
                Err(refusal) => {
                    json!({"ok":false,"reason":refusal.reason,"retry_after_seconds":refusal.retry_after_seconds})
                }
            },
            action => panic!("unknown action {action}"),
        };
        assert_eq!(&actual, outcome, "{step}");
    }
    let (workers, max, refused) = scheduler.status();
    assert_eq!(
        json!({"workers":workers,"max_workers":max,"refused":refused}),
        vectors["status"]
    );
}

#[test]
fn replays_node_backend_and_usage_paths() {
    let vectors = vectors();
    let host = &vectors["host"];
    let cpus = count(host, "cpus") as usize;
    let memory = count(host, "totalMemoryBytes");
    let env: HashMap<String, String> = serde_json::from_value(vectors["env"].clone()).unwrap();
    let backend = BackendConfig::from_environment(&env, cpus, memory)
        .unwrap()
        .unwrap();
    assert_eq!(settings(&backend.limits), vectors["settings"]);
    let mut defaults = HashMap::from([("ISOC_BROWSER_WORKER_MAX".into(), "bad".into())]);
    assert!(BackendConfig::from_environment(&defaults, cpus, memory)
        .unwrap()
        .is_none());
    defaults.insert("ISOC_BROWSER_WORKER_MEMBERS".into(), "fixture".into());
    assert!(BackendConfig::from_environment(&defaults, cpus, memory).is_err());
    defaults.remove("ISOC_BROWSER_WORKER_MAX");
    assert_eq!(
        settings(
            &BackendConfig::from_environment(&defaults, cpus, memory)
                .unwrap()
                .unwrap()
                .limits
        ),
        vectors["defaults"]
    );
    assert_eq!(
        json!(["a", "b", "c"].map(|id| if backend.uses_worker(id) {
            "worker"
        } else {
            "inproc"
        })),
        vectors["selected"]
    );
    let reader = |_| Ok(read([memory, 0, 1, 1]));
    let scheduler = Scheduler::new(backend.limits.clone(), reader).unwrap();
    let mut results = Vec::new();
    for step in vectors["backendSteps"].as_array().unwrap() {
        let result = match scheduler.admit(step[1].as_str().unwrap()) {
            Ok(mut grant) => {
                grant.observe_cleanup(Cleanup::Incomplete);
                "NATIVE_CLEANUP_INCOMPLETE"
            }
            Err(refusal) => refusal.reason,
        };
        results.push(result);
    }
    assert_eq!(json!(results), vectors["backendOutcomes"]);
    let scheduler = Scheduler::new(backend.limits, reader).unwrap();
    scheduler.admit("a").unwrap().release(); // Failed start with confirmed cleanup.
    let mut binding = scheduler.admit("a").unwrap();
    let mut counts = vec![scheduler.status().0];
    binding.observe_cleanup(Cleanup::Incomplete);
    counts.push(scheduler.status().0);
    binding.observe_cleanup(Cleanup::ConfirmedGone);
    counts.push(scheduler.status().0);
    let mut replacement = scheduler.admit("a").unwrap();
    binding.release(); // Disposing the earlier binding cannot release the replacement.
    counts.push(scheduler.status().0);
    replacement.observe_cleanup(Cleanup::ConfirmedGone);
    counts.push(scheduler.status().0);
    assert_eq!(json!(counts), vectors["cleanupWorkers"]);
    for pair in vectors["usagePaths"].as_array().unwrap() {
        assert_eq!(
            json!(cgroup_memory_current_path(pair[0].as_str().unwrap())),
            pair[1]
        );
    }
}

#[test]
fn cpu_is_opt_in_and_missing_stats_fail_closed() {
    let mut limits = config(&vectors()["limits"]);
    let counter = Cell::new(Some(0));
    let reader = |enabled| {
        let mut usage = read([131072, 0, 0, 0]);
        if enabled {
            usage.cpu_usage_usec = counter.get();
        }
        Ok(usage)
    };
    let disabled = Scheduler::new(limits.clone(), reader).unwrap();
    counter.set(None);
    disabled.admit("a").unwrap().release();
    limits.cpu = Some(CpuBudget {
        window: Duration::from_secs(60),
        cpu_time: Duration::from_secs(1),
    });
    let enabled = Scheduler::new(limits, reader).unwrap();
    assert_eq!(enabled.admit("a").unwrap_err().reason, "usage_unavailable");
    counter.set(Some(800));
    enabled.admit("a").unwrap().release();
    counter.set(Some(1_000_800));
    assert_eq!(enabled.admit("a").unwrap_err().reason, "cpu");
    counter.set(Some(1000));
    assert_eq!(enabled.admit("a").unwrap_err().reason, "usage_unavailable");
}
