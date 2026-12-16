//! Exact direct JSON receiver endpoint changes; managed and packet destinations remain separate.
use super::{bounded, eligible, revision, valid_id, watchlist_digest, Site};
use serde_json::{json, Value};
fn keys(v: &Value, k: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|m| m.len() == k.len() && k.iter().all(|x| m.contains_key(*x)))
}
fn endpoint(v: &Value) -> bool {
    keys(v, &["host", "port", "transport"])
        && v["host"].as_str().is_some_and(|s| {
            !s.is_empty()
                && s.len() <= 253
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".:%_-".contains(&b))
        })
        && v["port"].as_u64().is_some_and(|n| (1..=65535).contains(&n))
        && matches!(v["transport"].as_str(), Some("http" | "https"))
}
pub(super) fn valid_input(p: &Value) -> bool {
    keys(p, &["id", "selected_tenant_id", "expected", "endpoint"])
        && p["id"].as_str().is_some_and(valid_id)
        && p["selected_tenant_id"]
            .as_str()
            .is_some_and(super::super::valid_selected_tenant)
        && endpoint(&p["expected"])
        && endpoint(&p["endpoint"])
        && p["expected"] != p["endpoint"]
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
            ],
        )
        || d["tenant_id"] != p["selected_tenant_id"]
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
                "id",
                "tenant_id",
                "organization_id",
                "name",
                "host",
                "port",
                "receiver_conf",
            ],
        )
        || b["id"] != p["id"]
        || b["tenant_id"] != d["tenant_id"]
        || b["organization_id"] != d["organization_id"]
        || !b["name"]
            .as_str()
            .is_some_and(|s| bounded(s, 256) && !s.trim().is_empty())
        || b["host"] != p["expected"]["host"]
        || b["port"] != p["expected"]["port"]
        || !b["receiver_conf"].is_object()
        || b["receiver_conf"]["transport"] != p["expected"]["transport"]
        || !serde_json::to_vec(b).is_ok_and(|x| x.len() <= 8192)
    {
        return false;
    }
    let mut desired = b.clone();
    desired["host"] = p["endpoint"]["host"].clone();
    desired["port"] = p["endpoint"]["port"].clone();
    desired["receiver_conf"]["transport"] = p["endpoint"]["transport"].clone();
    let Some(conf) = a["receiver_conf"]
        .as_str()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
    else {
        return false;
    };
    conf == desired["receiver_conf"]
        && *a
            == json!({"cust_id":d["tenant_id"],"type":"json","dr_name":"","ip":desired["host"],
  "port":desired["port"],"receiver_conf":a["receiver_conf"]})
        && watchlist_digest(b).as_deref() == d["definition_revision"].as_str()
        && watchlist_digest(&desired).as_deref() == d["desired_revision"].as_str()
        && d["body_json"].as_str().is_some_and(|s| {
            s.len() <= 12000 && serde_json::from_str::<Value>(s).is_ok_and(|v| v == *a)
        })
        && serde_json::to_vec(&json!({"parameters":p,"evidence":d})).is_ok_and(|b| b.len() <= 65536)
}
