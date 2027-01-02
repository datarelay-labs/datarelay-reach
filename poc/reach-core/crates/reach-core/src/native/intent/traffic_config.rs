//! Closed, unassigned Traffic Application / Group transformations.
use super::{bounded, eligible, revision, valid_id, watchlist_digest, Site};
use serde_json::{json, Value};
fn keys(v: &Value, k: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|m| m.len() == k.len() && k.iter().all(|x| m.contains_key(*x)))
}
fn text(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| bounded(s, 256) && !s.trim().is_empty())
}
pub(super) fn valid_kind(v: &Value) -> bool {
    matches!(v.as_str(), Some("application" | "group"))
}
fn apps(v: &Value) -> bool {
    let mut seen = std::collections::HashSet::new();
    v.as_array().is_some_and(|a| {
        !a.is_empty()
            && a.len() <= 256
            && a.iter().all(|x| {
                x.as_str().is_some_and(|s| {
                    !s.is_empty()
                        && s.len() <= 20
                        && s.bytes().all(|b| b.is_ascii_digit())
                        && seen.insert(s)
                })
            })
    })
}
fn range(v: &Value) -> bool {
    let Some(s) = v.as_str() else {
        return false;
    };
    if s == "any" {
        return true;
    }
    let (ip, bits) = s.split_once('/').map_or((s, None), |(a, b)| (a, Some(b)));
    ip.parse::<std::net::Ipv4Addr>()
        .is_ok_and(|a| a.to_string() == ip)
        && bits.is_none_or(|b| b.parse::<u8>().is_ok_and(|n| n <= 32 && n.to_string() == b))
}
fn port(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| s == "any" || s.parse::<u16>().is_ok_and(|n| n > 0 && n.to_string() == s))
}
pub(super) fn criteria(v: &Value) -> bool {
    let Some(m) = v.as_object() else {
        return false;
    };
    let proto = v["proto"].as_str().unwrap_or("");
    let attrs = matches!(proto, "http" | "https");
    if !matches!(proto, "http" | "https" | "tcp" | "udp" | "any")
        || !v["is_src"].is_boolean()
        || !range(&v["dst_ip"])
        || !port(&v["dst_port"])
        || !v.get("src_ip").is_none_or(range)
        || !m.keys().all(|k| {
            ["proto", "is_src", "src_ip", "dst_ip", "dst_port"].contains(&k.as_str())
                || attrs && ["attribute", "operate", "pattern"].contains(&k.as_str())
        })
    {
        return false;
    }
    let src = v["src_ip"].as_str().unwrap_or("any");
    if attrs {
        (if proto == "http" {
            matches!(v["attribute"].as_str(), Some("server" | "uri"))
        } else {
            matches!(v["attribute"].as_str(), Some("common_name" | "server_name"))
        }) && matches!(
            v["operate"].as_str(),
            Some("contains" | "begins_with" | "ends_with")
        ) && text(&v["pattern"])
            && v["dst_ip"] == "any"
            && v["dst_port"] == "any"
            && src == "any"
            && v["is_src"] == false
    } else {
        v["dst_ip"] != "any" || v["dst_port"] != "any" || src != "any"
    }
}
fn normalize(v: &Value) -> Value {
    let mut x = v.clone();
    if x.get("src_ip").is_none() {
        x["src_ip"] = json!("any");
    }
    x
}
fn sorted(v: &Value) -> Value {
    let mut a = v.as_array().expect("validated").clone();
    a.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    json!(a)
}
pub(super) fn valid_input(p: &Value) -> bool {
    p["id"].as_str().is_some_and(valid_id)
        && p["cust_id"]
            .as_str()
            .is_some_and(super::super::valid_selected_tenant)
        && match p["kind"].as_str() {
            Some("application") => {
                keys(p, &["id", "kind", "cust_id", "expected", "criteria"])
                    && criteria(&p["expected"])
                    && criteria(&p["criteria"])
                    && normalize(&p["expected"]) != normalize(&p["criteria"])
            }
            Some("group") => {
                keys(p, &["id", "kind", "cust_id", "name", "apps", "expected"])
                    && text(&p["name"])
                    && p["name"].as_str().is_some_and(|s| s.trim() == s)
                    && apps(&p["apps"])
                    && keys(&p["expected"], &["name", "apps"])
                    && text(&p["expected"]["name"])
                    && apps(&p["expected"]["apps"])
                    && (p["name"] != p["expected"]["name"]
                        || sorted(&p["apps"]) != sorted(&p["expected"]["apps"]))
            }
            _ => false,
        }
}
pub(super) fn witness(p: &Value, d: &Value) -> Value {
    let mut w = super::sensor_config::witness(p, d);
    w["kind"] = p["kind"].clone();
    w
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
        || d["tenant_id"] != p["cust_id"]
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
        || !serde_json::to_vec(b).is_ok_and(|x| x.len() <= 12000)
    {
        return false;
    }
    let mut before = json!({"id":p["id"],"kind":p["kind"],"tenant_id":p["cust_id"],"organization_id":d["organization_id"],"in_use":[]});
    let desired;
    let body;
    if p["kind"] == "group" {
        before["name"] = p["expected"]["name"].clone();
        before["apps"] = sorted(&p["expected"]["apps"]);
        before["system"] = json!(false);
        let mut next = before.clone();
        next["name"] = p["name"].clone();
        next["apps"] = sorted(&p["apps"]);
        desired = next;
        body = json!({"name":p["name"],"cust_id":p["cust_id"],"apps":p["apps"]});
    } else {
        if !text(&b["app_name"])
            || !b["app_id"]
                .as_u64()
                .is_some_and(|n| n > 0 && n <= 9_007_199_254_740_991)
        {
            return false;
        }
        before["app_name"] = b["app_name"].clone();
        before["app_id"] = b["app_id"].clone();
        before["criteria"] = normalize(&p["expected"]);
        let mut next = before.clone();
        next["criteria"] = normalize(&p["criteria"]);
        desired = next;
        let mut payload = normalize(&p["criteria"]);
        payload["cust_id"] = p["cust_id"].clone();
        body = payload;
    }
    *b == before
        && *a == body
        && watchlist_digest(b).as_deref() == d["definition_revision"].as_str()
        && watchlist_digest(&desired).as_deref() == d["desired_revision"].as_str()
        && d["body_json"].as_str().is_some_and(|s| {
            s.len() <= 12000 && serde_json::from_str::<Value>(s).is_ok_and(|v| v == *a)
        })
        && serde_json::to_vec(&json!({"parameters":p,"evidence":d})).is_ok_and(|b| b.len() <= 65536)
}
