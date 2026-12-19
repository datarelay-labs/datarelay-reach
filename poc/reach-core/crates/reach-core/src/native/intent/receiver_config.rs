//! Exact direct and managed JSON receiver endpoint changes; packet destinations remain separate.
use super::{bounded, eligible, revision, valid_id, watchlist_digest, Site};
use serde_json::{json, Value};
fn keys(v: &Value, k: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|m| m.len() == k.len() && k.iter().all(|x| m.contains_key(*x)))
}
fn address(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        !s.is_empty()
            && s.len() <= 253
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".:%_-".contains(&b))
    })
}
fn endpoint(v: &Value) -> bool {
    matches!(v["transport"].as_str(), Some("http" | "https"))
        && if v.get("data_analyzer").is_some() {
            keys(v, &["data_analyzer", "analyzer_address", "transport"])
                && v["data_analyzer"]
                    .as_str()
                    .is_some_and(|s| bounded(s, 256) && !s.is_empty() && s.trim() == s)
                && address(&v["analyzer_address"])
        } else {
            keys(v, &["host", "port", "transport"])
                && address(&v["host"])
                && v["port"].as_u64().is_some_and(|n| (1..=65535).contains(&n))
        }
}
fn destination(v: &Value) -> Value {
    if v.get("data_analyzer").is_some() {
        json!({"data_analyzer":v["data_analyzer"],"analyzer_address":v["analyzer_address"]})
    } else {
        json!({"host":v["host"],"port":v["port"]})
    }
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
        || b.as_object().is_none_or(|m| m.len() != 7)
        || b["id"] != p["id"]
        || b["tenant_id"] != d["tenant_id"]
        || b["organization_id"] != d["organization_id"]
        || !b["name"]
            .as_str()
            .is_some_and(|s| bounded(s, 256) && !s.trim().is_empty())
        || destination(b) != destination(&p["expected"])
        || !b["receiver_conf"].is_object()
        || b["receiver_conf"]["transport"] != p["expected"]["transport"]
        || !serde_json::to_vec(b).is_ok_and(|x| x.len() <= 8192)
    {
        return false;
    }
    let common = json!({"id":p["id"],"tenant_id":d["tenant_id"],"organization_id":d["organization_id"],
        "name":b["name"],"receiver_conf":b["receiver_conf"]});
    let mut expected = common.clone();
    expected.as_object_mut().expect("object").extend(
        destination(&p["expected"])
            .as_object()
            .expect("object")
            .clone(),
    );
    if expected != *b {
        return false;
    }
    let mut desired = common;
    desired.as_object_mut().expect("object").extend(
        destination(&p["endpoint"])
            .as_object()
            .expect("object")
            .clone(),
    );
    desired["receiver_conf"]["transport"] = p["endpoint"]["transport"].clone();
    let mut wire =
        json!({"cust_id":d["tenant_id"],"type":"json","receiver_conf":a["receiver_conf"]});
    if p["endpoint"].get("data_analyzer").is_some() {
        wire["dr_name"] = p["endpoint"]["data_analyzer"].clone();
    } else {
        wire["dr_name"] = json!("");
        wire["ip"] = p["endpoint"]["host"].clone();
        wire["port"] = p["endpoint"]["port"].clone();
    }
    let Some(conf) = a["receiver_conf"]
        .as_str()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
    else {
        return false;
    };
    conf == desired["receiver_conf"]
        && *a == wire
        && watchlist_digest(b).as_deref() == d["definition_revision"].as_str()
        && watchlist_digest(&desired).as_deref() == d["desired_revision"].as_str()
        && d["body_json"].as_str().is_some_and(|s| {
            s.len() <= 12000 && serde_json::from_str::<Value>(s).is_ok_and(|v| v == *a)
        })
        && serde_json::to_vec(&json!({"parameters":p,"evidence":d})).is_ok_and(|b| b.len() <= 65536)
}
