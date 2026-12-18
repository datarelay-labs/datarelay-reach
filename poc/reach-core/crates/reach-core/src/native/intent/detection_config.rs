//! Organization-scoped Detection Profile settings, using exact reviewed changes.
use super::{bounded, eligible, revision, valid_id, watchlist_digest, Site};
use serde_json::{json, Value};
fn keys(v: &Value, k: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|m| m.len() == k.len() && k.iter().all(|x| m.contains_key(*x)))
}
fn name(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        bounded(s, 256)
            && !s.is_empty()
            && s.trim() == s
            && s != "Default Profile"
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_ -".contains(&b))
    })
}
fn mode(v: &Value) -> bool {
    matches!(v.as_str(), Some("on" | "silent" | "off"))
}
pub(super) fn valid_input(p: &Value) -> bool {
    p["id"].as_str().is_some_and(valid_id)
        && match p["kind"].as_str() {
            Some("assign") => {
                keys(p, &["id", "kind", "tenants"])
                    && p["tenants"].as_array().is_some_and(|rows| {
                        let mut seen = std::collections::HashSet::new();
                        !rows.is_empty()
                            && rows.len() <= 256
                            && rows.iter().all(|r| {
                                keys(r, &["tenant_id", "expected_profile_id"])
                                    && r["tenant_id"]
                                        .as_str()
                                        .is_some_and(|id| valid_id(id) && seen.insert(id))
                                    && r["expected_profile_id"].as_str().is_some_and(valid_id)
                            })
                            && rows.iter().any(|r| r["expected_profile_id"] != p["id"])
                    })
            }
            Some("rename") => {
                keys(p, &["id", "kind", "name", "expected"])
                    && name(&p["name"])
                    && name(&p["expected"])
                    && p["name"] != p["expected"]
            }
            Some("preference") => {
                keys(p, &["id", "kind", "preference", "expected", "mode"])
                    && matches!(
                        p["preference"].as_str(),
                        Some("ml" | "3rd party" | "tier1" | "tier2" | "experimental")
                    )
                    && mode(&p["expected"])
                    && mode(&p["mode"])
                    && p["expected"] != p["mode"]
            }
            _ => false,
        }
}
pub(super) fn valid_projection(d: &Value, k: &str) -> bool {
    d["id"].as_str().is_some_and(valid_id)
        && d[k].as_str().is_some_and(revision)
        && d["build_revision"].as_str().is_some_and(revision)
        && d["organization_id"]
            .as_str()
            .is_some_and(|s| bounded(s, 256) && !s.trim().is_empty())
        && d["propagation"] == "NOT_VERIFIED"
}
pub(super) fn witness(p: &Value, d: &Value) -> Value {
    let mut v = json!({"id":p["id"],"desired_revision":d["desired_revision"],"build_revision":d["build_revision"],"organization_id":d["organization_id"],
  "propagation":"NOT_VERIFIED","identity_binding":d["identity_binding"],"registry_revision":d["registry_revision"]});
    if p["kind"] == "assign" {
        v["kind"] = json!("assign");
    }
    v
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
                "organization_id",
                "body_json",
                "identity_binding",
                "registry_revision",
            ],
        )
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
        || ![a, b]
            .iter()
            .all(|v| serde_json::to_vec(v).is_ok_and(|x| x.len() <= 12000))
    {
        return false;
    }
    if p["kind"] == "assign" {
        let profile = &b["profile"];
        if !keys(b, &["profile", "assignments"])
            || !keys(profile, &["_id", "org_id", "name", "settings"])
            || profile["_id"] != p["id"]
            || profile["org_id"] != d["organization_id"]
            || !profile["name"]
                .as_str()
                .is_some_and(|s| bounded(s, 256) && !s.trim().is_empty())
            || !profile["settings"].is_object()
            || !b["assignments"].as_array().is_some_and(|rows| {
                rows.len() <= 256
                    && rows.iter().all(|r| {
                        keys(r, &["tenant_id", "profile_id"])
                            && r["tenant_id"].as_str().is_some_and(valid_id)
                            && r["profile_id"].as_str().is_some_and(valid_id)
                    })
                    && rows
                        .windows(2)
                        .all(|w| w[0]["tenant_id"].as_str() < w[1]["tenant_id"].as_str())
            })
        {
            return false;
        }
        let mut desired = b.clone();
        let mut changes = Vec::new();
        let rows = desired["assignments"].as_array_mut().expect("validated");
        for t in p["tenants"].as_array().expect("validated") {
            let Some(row) = rows.iter_mut().find(|r| r["tenant_id"] == t["tenant_id"]) else {
                return false;
            };
            if row["profile_id"] != t["expected_profile_id"] {
                return false;
            }
            if row["profile_id"] != p["id"] {
                row["profile_id"] = p["id"].clone();
                changes.push(t["tenant_id"].clone());
            }
        }
        return !changes.is_empty()
            && *a == json!({"profile_id":p["id"],"tenants":changes})
            && watchlist_digest(b).as_deref() == d["definition_revision"].as_str()
            && watchlist_digest(&desired).as_deref() == d["desired_revision"].as_str()
            && d["body_json"].as_str().is_some_and(|s| {
                s.len() <= 12000 && serde_json::from_str::<Value>(s).is_ok_and(|v| v == *a)
            })
            && serde_json::to_vec(&json!({"parameters":p,"evidence":d}))
                .is_ok_and(|b| b.len() <= 65536);
    }
    if !keys(b, &["_id", "org_id", "name", "tenants", "settings"])
        || b["_id"] != p["id"]
        || b["org_id"] != d["organization_id"]
        || !name(&b["name"])
        || !b["settings"].is_object()
        || !b["tenants"].as_array().is_some_and(|v| {
            v.len() <= 256
                && v.iter().all(|x| x.as_str().is_some_and(valid_id))
                && v.windows(2).all(|pair| pair[0].as_str() < pair[1].as_str())
        })
        || ![a, b]
            .iter()
            .all(|v| serde_json::to_vec(v).is_ok_and(|x| x.len() <= 12000))
    {
        return false;
    }
    let prefs = &b["settings"]["new_detection_preference"];
    if !prefs.is_object()
        || !prefs["rule"].is_object()
        || ![
            &prefs["ml"],
            &prefs["3rd party"],
            &prefs["rule"]["tier1"],
            &prefs["rule"]["tier2"],
            &prefs["rule"]["experimental"],
        ]
        .iter()
        .all(|v| mode(v))
    {
        return false;
    }
    let mut desired = b.clone();
    if p["kind"] == "rename" {
        if b["name"] != p["expected"] {
            return false;
        }
        desired["name"] = p["name"].clone();
    } else {
        if b["tenants"] != json!([]) {
            return false;
        }
        let Some(k) = p["preference"].as_str() else {
            return false;
        };
        let pref = &mut desired["settings"]["new_detection_preference"];
        let group = if matches!(k, "ml" | "3rd party") {
            pref
        } else {
            &mut pref["rule"]
        };
        if group[k] != p["expected"] {
            return false;
        }
        group[k] = p["mode"].clone();
    }
    *a == json!({"_id":p["id"],"profile_id":p["id"],"name":desired["name"],"settings":desired["settings"]})
        && watchlist_digest(b).as_deref() == d["definition_revision"].as_str()
        && watchlist_digest(&desired).as_deref() == d["desired_revision"].as_str()
        && d["body_json"].as_str().is_some_and(|s| {
            s.len() <= 12000 && serde_json::from_str::<Value>(s).is_ok_and(|v| v == *a)
        })
        && serde_json::to_vec(&json!({"parameters":p,"evidence":d})).is_ok_and(|b| b.len() <= 65536)
}
