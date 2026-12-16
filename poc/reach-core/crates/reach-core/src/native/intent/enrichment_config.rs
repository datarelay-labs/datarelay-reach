//! Typed add-only enrichment lists; exact wire body and sorted set digest.
use super::{bounded, eligible, revision, watchlist_digest, Site};
use serde_json::{json, Value};
use std::collections::HashSet;
fn keys(v: &Value, k: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|m| m.len() == k.len() && k.iter().all(|x| m.contains_key(*x)))
}
pub(super) fn valid_id(v: &Value) -> bool {
    matches!(v.as_str(), Some("private-ip-ranges" | "dns-tracking"))
}
fn cidr(s: &str) -> bool {
    let Some((ip, bits)) = s.split_once('/') else {
        return false;
    };
    ip.parse::<std::net::Ipv4Addr>()
        .is_ok_and(|a| a.to_string() == ip)
        && bits
            .parse::<u8>()
            .is_ok_and(|n| n <= 32 && n.to_string() == bits)
}
fn domain(s: &str) -> bool {
    let d = s.strip_suffix('.').unwrap_or(s);
    !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|x| {
            !x.is_empty()
                && x.len() <= 63
                && x.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                && x.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric)
                && x.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
fn values(id: &Value, v: &Value, empty: bool) -> bool {
    let mut seen = HashSet::new();
    v.as_array().is_some_and(|rows| {
        (empty || !rows.is_empty())
            && rows.len() <= 256
            && rows.iter().all(|x| {
                x.as_str().is_some_and(|s| {
                    seen.insert(s)
                        && if id == "private-ip-ranges" {
                            cidr(s)
                        } else {
                            domain(s)
                        }
                })
            })
    }) && serde_json::to_vec(v).is_ok_and(|b| b.len() <= 10000)
}
pub(super) fn valid_input(p: &Value) -> bool {
    keys(p, &["id", "values"]) && valid_id(&p["id"]) && values(&p["id"], &p["values"], false)
}
fn digest(b: &Value, values: &[Value]) -> Option<String> {
    let mut projection = b.clone();
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    projection["values"] = json!(sorted);
    watchlist_digest(&projection)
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
        || !d["tenant_id"]
            .as_str()
            .is_some_and(super::super::valid_selected_tenant)
        || !d["organization_id"]
            .as_str()
            .is_some_and(|s| bounded(s, 256) && !s.trim().is_empty())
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
        || !keys(b, &["id", "tenant_id", "organization_id", "values"])
        || b["id"] != p["id"]
        || b["tenant_id"] != d["tenant_id"]
        || b["organization_id"] != d["organization_id"]
        || !values(&p["id"], &b["values"], true)
    {
        return false;
    }
    let before = b["values"].as_array().expect("validated");
    let mut merged = before.clone();
    for v in p["values"].as_array().expect("validated") {
        if !merged.contains(v) {
            merged.push(v.clone());
        }
    }
    let field = if p["id"] == "private-ip-ranges" {
        "cidr"
    } else {
        "domains"
    };
    let mut row = json!({"cust_id":d["tenant_id"]});
    row[field] = json!(merged);
    merged.len() > before.len()
        && values(&p["id"], &json!(merged), false)
        && *a == json!({"upsert":[row]})
        && digest(b, before).as_deref() == d["definition_revision"].as_str()
        && digest(b, &merged).as_deref() == d["desired_revision"].as_str()
        && d["body_json"].as_str().is_some_and(|s| {
            s.len() <= 12000 && serde_json::from_str::<Value>(s).is_ok_and(|v| v == *a)
        })
        && serde_json::to_vec(&json!({"parameters":p,"evidence":d})).is_ok_and(|b| b.len() <= 65536)
}
