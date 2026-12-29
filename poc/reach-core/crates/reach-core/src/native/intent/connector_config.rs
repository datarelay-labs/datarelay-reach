//! Closed connector configuration transformations. The worker validates the native schema before any effect.
use super::{bounded, eligible, revision, valid_id, watchlist_digest, Site};
use serde_json::{json, Value};
use std::collections::HashSet;

fn keys(v: &Value, k: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|m| m.len() == k.len() && k.iter().all(|x| m.contains_key(*x)))
}
fn ids(v: &Value) -> bool {
    let mut seen = HashSet::new();
    v.as_array().is_some_and(|a| {
        a.len() <= 256
            && a.iter()
                .all(|x| x.as_str().is_some_and(|s| valid_id(s) && seen.insert(s)))
    })
}
fn minutes(v: &Value) -> bool {
    v.as_u64()
        .is_some_and(|n| (1..=9_007_199_254_740_991).contains(&n))
}
pub(super) fn valid_input(p: &Value) -> bool {
    p["id"].as_str().is_some_and(valid_id)
        && match p["kind"].as_str() {
            Some("ad_interval") => {
                keys(p, &["id", "kind", "expected_minutes", "interval_minutes"])
                    && minutes(&p["expected_minutes"])
                    && minutes(&p["interval_minutes"])
                    && p["expected_minutes"] != p["interval_minutes"]
            }
            Some("filters") => {
                keys(p, &["id", "kind", "expected", "filter_ids"])
                    && ids(&p["expected"])
                    && ids(&p["filter_ids"])
                    && p["expected"] != p["filter_ids"]
            }
            _ => false,
        }
}
fn digest(p: &Value, d: &Value, b: &Value) -> Option<String> {
    let mut v = b.clone();
    v["conf"] = serde_json::from_str(v["conf"].as_str()?).ok()?;
    v["id"] = p["id"].clone();
    v["org_id"] = d["organization_id"].clone();
    v["active"] = d["active"].clone();
    watchlist_digest(&v)
}
pub(super) fn valid_plan(site: &Site, p: &Value, result: &Value) -> bool {
    let d = &result["data"];
    let b = &d["before"];
    let a = &d["body"];
    if !eligible(site)
        || !valid_input(p)
        || result["status"] != "NATIVE_PLAN"
        || !keys(result, &["status", "data"])
        || !keys(
            d,
            &[
                "body",
                "before",
                "definition_revision",
                "desired_revision",
                "build_revision",
                "tenant_id",
                "organization_id",
                "body_json",
                "identity_binding",
                "registry_revision",
                "active",
            ],
        )
        || !d["active"].is_boolean()
        || !d["tenant_id"]
            .as_str()
            .is_some_and(super::super::valid_selected_tenant)
        || !d["organization_id"]
            .as_str()
            .is_some_and(|s| bounded(s, 256))
        || ![
            "definition_revision",
            "desired_revision",
            "build_revision",
            "identity_binding",
            "registry_revision",
        ]
        .iter()
        .all(|k| d[*k].as_str().is_some_and(revision))
        || d["definition_revision"] == d["desired_revision"]
        || !keys(
            b,
            &[
                "cust_id",
                "name",
                "category",
                "type",
                "is_collect",
                "is_respond",
                "run_on",
                "conf",
                "filter_list",
                "advanced_setting",
            ],
        )
        || b["cust_id"] != d["tenant_id"]
        || b["is_collect"] != true
        || !b["is_respond"].is_boolean()
        || b["type"] == "webhook-ingest"
        || !["name", "category", "type", "run_on"].iter().all(|k| {
            b[*k]
                .as_str()
                .is_some_and(|s| bounded(s, 256) && !s.trim().is_empty())
        })
        || !ids(&b["filter_list"])
        || !b["advanced_setting"].is_boolean()
        || ![a, b]
            .iter()
            .all(|v| serde_json::to_vec(v).is_ok_and(|x| x.len() <= 12000))
    {
        return false;
    }
    let Some(conf) = b["conf"]
        .as_str()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
    else {
        return false;
    };
    if !conf.is_object() {
        return false;
    }
    let mut desired = b.clone();
    if p["kind"] == "ad_interval" {
        if b["type"] != "ad" || b["is_respond"] != false {
            return false;
        }
        let old = &conf["interval"];
        if old != &p["expected_minutes"]
            && old.as_str() != Some(p["expected_minutes"].to_string().as_str())
        {
            return false;
        }
        let mut next = conf.clone();
        next["interval"] = p["interval_minutes"].clone();
        let Some(actual) = a["conf"]
            .as_str()
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
        else {
            return false;
        };
        if actual != next {
            return false;
        }
        desired["conf"] = a["conf"].clone();
    } else {
        if b["filter_list"] != p["expected"] {
            return false;
        }
        desired["filter_list"] = p["filter_ids"].clone();
    }
    *a == desired
        && digest(p, d, b).as_deref() == d["definition_revision"].as_str()
        && digest(p, d, a).as_deref() == d["desired_revision"].as_str()
        && d["body_json"].as_str().is_some_and(|s| {
            s.len() <= 12000 && serde_json::from_str::<Value>(s).is_ok_and(|v| v == *a)
        })
        && serde_json::to_vec(&json!({"parameters":p,"evidence":d})).is_ok_and(|b| b.len() <= 65536)
}
