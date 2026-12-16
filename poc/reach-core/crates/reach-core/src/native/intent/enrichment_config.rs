//! Typed add-only enrichment lists; exact wire body and sorted set digest.
use super::{bounded, eligible, revision, watchlist_digest, Site};
use serde_json::{json, Value};
use std::collections::HashSet;
fn keys(v: &Value, k: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|m| m.len() == k.len() && k.iter().all(|x| m.contains_key(*x)))
}
pub(super) fn valid_id(v: &Value) -> bool {
    matches!(
        v.as_str(),
        Some("private-ip-ranges" | "dns-tracking" | "custom-geo")
    )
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
const GEO_LABELS: [&str; 4] = ["countryName", "countryCode", "city", "region"];
pub(super) fn valid_ip(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| s.len() <= 45 && s.parse::<std::net::IpAddr>().is_ok())
}
fn same_ip(a: &Value, b: &Value) -> bool {
    a.as_str()
        .and_then(|s| s.parse::<std::net::IpAddr>().ok())
        .is_some_and(|v| b.as_str().and_then(|s| s.parse::<std::net::IpAddr>().ok()) == Some(v))
}
fn coord(v: &Value, limit: f64) -> bool {
    v.as_f64()
        .is_some_and(|n| n.is_finite() && n.abs() <= limit)
}
fn stored_coord(v: &Value, limit: f64) -> Option<f64> {
    let n = v.as_str()?.parse::<f64>().ok()?;
    (n.is_finite() && n.abs() <= limit).then_some(n)
}
fn label(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| s.len() <= 256 && !s.chars().any(char::is_control))
}
fn country_code(n: &str) -> Option<String> {
    if n.is_empty() {
        return Some(String::new());
    }
    let map: Value = serde_json::from_str(include_str!(
        "../../../../../../browser/custom_geo_countries.json"
    ))
    .ok()?;
    map["countries"]
        .as_object()?
        .iter()
        .find_map(|(code, name)| (name.as_str() == Some(n)).then(|| code.clone()))
}
fn geo_input(p: &Value) -> bool {
    let Some(m) = p.as_object() else {
        return false;
    };
    if !valid_ip(&p["ip"]) || !coord(&p["latitude"], 90.0) || !coord(&p["longitude"], 180.0) {
        return false;
    }
    let base = ["id", "kind", "ip", "latitude", "longitude"];
    if p["kind"] == "create" {
        if !m
            .keys()
            .all(|k| base.contains(&k.as_str()) || GEO_LABELS.contains(&k.as_str()))
            || !GEO_LABELS.iter().all(|k| p.get(k).is_none_or(label))
        {
            return false;
        }
        let Some(code) = country_code(p["countryName"].as_str().unwrap_or("")) else {
            return false;
        };
        return p.get("countryCode").is_none_or(|v| v == &json!(code));
    }
    if p["kind"] != "update"
        || !coord(&p["expected_latitude"], 90.0)
        || !coord(&p["expected_longitude"], 180.0)
        || !m.keys().all(|k| {
            base.contains(&k.as_str())
                || [
                    "expected_latitude",
                    "expected_longitude",
                    "labels",
                    "expected_labels",
                ]
                .contains(&k.as_str())
        })
    {
        return false;
    }
    match (p.get("labels"), p.get("expected_labels")) {
        (None, None) => true,
        (Some(l), Some(e)) => l.as_object().is_some_and(|l| {
            !l.is_empty()
                && e.as_object().is_some_and(|e| e.len() == l.len())
                && l.iter().all(|(k, v)| {
                    ["countryName", "city", "region"].contains(&k.as_str())
                        && label(v)
                        && label(&e[k])
                })
                && l.get("countryName")
                    .is_none_or(|v| v.as_str().and_then(country_code).is_some())
        }),
        _ => false,
    }
}
fn geo_plan(p: &Value, d: &Value) -> bool {
    let b = &d["before"];
    let old = &b["record"];
    if !keys(b, &["id", "ip", "tenant_id", "organization_id", "record"])
        || b["id"] != p["id"]
        || b["ip"] != p["ip"]
        || b["tenant_id"] != d["tenant_id"]
        || b["organization_id"] != d["organization_id"]
    {
        return false;
    }
    let a = &d["body"];
    let wire = &a["upsert"][0];
    if !keys(a, &["upsert"])
        || !a["upsert"].as_array().is_some_and(|v| v.len() == 1)
        || !wire.is_object()
        || stored_coord(&wire["latitude"], 90.0) != p["latitude"].as_f64()
        || stored_coord(&wire["longitude"], 180.0) != p["longitude"].as_f64()
    {
        return false;
    }
    let mut next;
    if p["kind"] == "create" {
        if !old.is_null() {
            return false;
        }
        let Some(code) = country_code(p["countryName"].as_str().unwrap_or("")) else {
            return false;
        };
        next = json!({"ip":p["ip"],"latitude":wire["latitude"],"longitude":wire["longitude"],"countryName":p["countryName"].as_str().unwrap_or(""),
      "countryCode":code,"city":p["city"].as_str().unwrap_or(""),"region":p["region"].as_str().unwrap_or("")});
    } else {
        if !old.as_object().is_some_and(|m| {
            m.keys().all(|k| {
                ["ip", "latitude", "longitude"].contains(&k.as_str())
                    || GEO_LABELS.contains(&k.as_str())
            })
        }) || !same_ip(&old["ip"], &p["ip"])
            || stored_coord(&old["latitude"], 90.0) != p["expected_latitude"].as_f64()
            || stored_coord(&old["longitude"], 180.0) != p["expected_longitude"].as_f64()
            || !GEO_LABELS.iter().all(|k| old.get(k).is_none_or(label))
        {
            return false;
        }
        next = old.clone();
        next["latitude"] = wire["latitude"].clone();
        next["longitude"] = wire["longitude"].clone();
        if let Some(labels) = p["labels"].as_object() {
            for (k, v) in labels {
                if old[k].as_str().unwrap_or("") != p["expected_labels"][k].as_str().unwrap_or("") {
                    return false;
                }
                next[k] = v.clone();
                if k == "countryName" {
                    let Some(code) = v.as_str().and_then(country_code) else {
                        return false;
                    };
                    if *v == p["expected_labels"][k]
                        && old["countryCode"].as_str().unwrap_or("") != code
                    {
                        return false;
                    }
                    next["countryCode"] = json!(code);
                }
            }
        }
    }
    let mut row = next.clone();
    row["cust_id"] = d["tenant_id"].clone();
    let mut desired = b.clone();
    desired["record"] = next;
    *wire == row
        && watchlist_digest(b).as_deref() == d["definition_revision"].as_str()
        && watchlist_digest(&desired).as_deref() == d["desired_revision"].as_str()
        && d["body_json"].as_str().is_some_and(|s| {
            s.len() <= 4096 && serde_json::from_str::<Value>(s).is_ok_and(|v| v == *a)
        })
        && serde_json::to_vec(&json!({"parameters":p,"evidence":d})).is_ok_and(|b| b.len() <= 65536)
}
pub(super) fn witness(p: &Value, d: &Value) -> Value {
    let mut witness = super::sensor_config::witness(p, d);
    if p["id"] == "custom-geo" {
        witness["ip"] = p["ip"].clone();
    }
    witness
}
pub(super) fn valid_input(p: &Value) -> bool {
    if p["id"] == "custom-geo" {
        return geo_input(p);
    }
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
    {
        return false;
    }
    if p["id"] == "custom-geo" {
        return geo_plan(p, d);
    }
    if !keys(b, &["id", "tenant_id", "organization_id", "values"])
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
