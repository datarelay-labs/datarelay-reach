//! Closed changes to one ATH, saved query, Case or Alert of an explicitly selected
//! tenant. Core derives the request and the resulting state again from the
//! observed object. A Worker plan that differs in any field is refused.
use super::{bounded, eligible, revision, valid_id, watchlist_digest, Site};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

pub(super) const PLAN: &str = "internal.object.change.plan";
pub(super) const RECONCILE: &str = "internal.object.change.reconcile";
pub(super) const EFFECT: &str = "object.definition.change";
const MAX_SAFE: u64 = 9_007_199_254_740_991;
const SCHEDULED: &str = "{{ctx.trigger.scheduled_time}}";
const HITS: &str = "ctx.payload.hits.total.value";
const ALERT_STATUSES: [&str; 4] = ["New", "In Progress", "Ignored", "Closed"];
const SCOPE: [&str; 7] = [
    "definition_revision",
    "desired_revision",
    "build_revision",
    "tenant_id",
    "organization_id",
    "identity_binding",
    "registry_revision",
];

fn only(v: &Value, required: &[&str], optional: &[&str]) -> bool {
    v.as_object().is_some_and(|m| {
        required.iter().all(|k| m.contains_key(*k))
            && m.keys()
                .all(|k| required.contains(&k.as_str()) || optional.contains(&k.as_str()))
    })
}
fn name(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        (1..=128).contains(&s.len())
            && s.starts_with(|c: char| c.is_ascii_alphanumeric())
            && !s.ends_with(' ')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" _.-".contains(&b))
    })
}
fn text(v: &Value, max: usize) -> bool {
    v.as_str()
        .is_some_and(|s| s.len() <= max && !s.chars().any(char::is_control))
}
fn count(v: &Value, max: u64) -> bool {
    v.as_u64().is_some_and(|n| (1..=max).contains(&n))
}
fn storage_id(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == 24
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}
/// A dated Alert index names its tenant. An index without that proof is never written to.
fn own_index(index: &Value, tenant: &Value) -> bool {
    index
        .as_str()
        .and_then(|s| s.strip_prefix("aella-ser-"))
        .and_then(|s| s.split_at_checked(11))
        .is_some_and(|(date, scope)| {
            *tenant == *scope
                && date.bytes().enumerate().all(|(i, b)| match i {
                    4 | 7 => b == b'.',
                    10 => b == b'-',
                    _ => b.is_ascii_digit(),
                })
        })
}
fn unique(list: &[Value]) -> bool {
    list.iter().enumerate().all(|(i, v)| !list[..i].contains(v))
}
fn conditions(node: &Value, depth: usize, leaves: &mut usize) -> bool {
    if only(node, &["modifier", "conditions"], &[]) {
        return depth < 3
            && matches!(node["modifier"].as_str(), Some("and" | "or"))
            && node["conditions"].as_array().is_some_and(|list| {
                (1..=16).contains(&list.len())
                    && list.iter().all(|n| conditions(n, depth + 1, leaves))
            });
    }
    *leaves += 1;
    let kind = node["type"].as_str().unwrap_or_default();
    let field = || {
        node["field"].as_str().is_some_and(|s| {
            (1..=128).contains(&s.len())
                && s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        })
    };
    // Whether a field is there at all. The product keeps no value and no case for it.
    if matches!(node["op"].as_str(), Some("exists" | "does not exist")) {
        return depth > 0
            && *leaves <= 16
            && only(node, &["field", "type", "op"], &[])
            && matches!(kind, "string" | "number" | "ip")
            && field();
    }
    let operators: &[&str] = match kind {
        "string" => &[
            "==",
            "!=",
            "contains",
            "does not contain",
            "matches",
            "does not match",
            "starts with",
            "ends with",
        ],
        "number" => &["==", "!=", ">", ">=", "<", "<="],
        "ip" => &["matches", "does not match"],
        "boolean" => &["==", "!="],
        _ => return false,
    };
    depth > 0
        && *leaves <= 16
        && only(
            node,
            &["field", "type", "op", "value", "caseSensitive"],
            &[],
        )
        && field()
        && node["op"]
            .as_str()
            .is_some_and(|op| operators.contains(&op))
        && node["caseSensitive"].is_boolean()
        && node["value"].as_array().is_some_and(|list| {
            (1..=16).contains(&list.len())
                && unique(list)
                && list.iter().all(|v| match kind {
                    "number" => v.as_i64().is_some_and(|n| n.unsigned_abs() <= MAX_SAFE),
                    "boolean" => v.is_boolean(),
                    _ => text(v, 256) && v.as_str().is_some_and(|s| !s.trim().is_empty()),
                })
        })
}
pub(crate) fn valid_conditions(v: &Value) -> bool {
    v.get("modifier").is_some() && conditions(v, 0, &mut 0)
}
fn tags(v: Option<&Value>) -> bool {
    v.is_none_or(|v| {
        v.as_array().is_some_and(|list| {
            (1..=16).contains(&list.len())
                && unique(list)
                && list.iter().all(|t| {
                    text(t, 64) && t.as_str().is_some_and(|s| !s.is_empty() && s.trim() == s)
                })
        })
    })
}
fn each(v: Option<&Value>, f: impl Fn(&Value) -> bool) -> bool {
    v.is_none_or(f)
}

pub(super) fn needs_receipt(p: &Value) -> bool {
    creates(p) || p["action"] == "run"
}
pub(crate) fn creates(p: &Value) -> bool {
    matches!(p["action"].as_str(), Some("create" | "clone"))
}
pub(crate) fn valid_input(p: &Value) -> bool {
    const BASE: [&str; 3] = ["selected_tenant_id", "object", "action"];
    let with = |more: &[&'static str]| {
        BASE.iter()
            .copied()
            .chain(more.iter().copied())
            .collect::<Vec<_>>()
    };
    if !p["selected_tenant_id"]
        .as_str()
        .is_some_and(super::super::valid_selected_tenant)
        || !serde_json::to_vec(p).is_ok_and(|b| b.len() <= 16384)
    {
        return false;
    }
    let query_id = |v: &Value| v.as_str().is_some_and(valid_id);
    match (p["object"].as_str(), p["action"].as_str()) {
        (Some("case"), Some("tags")) => {
            let (add, remove) = (p.get("add"), p.get("remove"));
            only(p, &with(&["id"]), &["add", "remove"])
                && storage_id(&p["id"])
                && (add.is_some() || remove.is_some())
                && tags(add)
                && tags(remove)
                && !add.and_then(Value::as_array).is_some_and(|a| {
                    remove
                        .and_then(Value::as_array)
                        .is_some_and(|r| a.iter().any(|t| r.contains(t)))
                })
        }
        (Some("alert"), Some(action)) => {
            let reference = own_index(&p["index"], &p["selected_tenant_id"])
                && super::super::soc::ser_reference(&p["id"], &p["index"]);
            let tag = |k: &str| p.get(k).is_none_or(|t| tags(Some(&json!([t]))));
            reference
                && match action {
                    "status" => {
                        only(p, &with(&["id", "index", "status"]), &[])
                            && p["status"]
                                .as_str()
                                .is_some_and(|s| ALERT_STATUSES.contains(&s))
                    }
                    "tag" => {
                        only(p, &with(&["id", "index"]), &["add", "remove"])
                            && p.get("add").is_some() != p.get("remove").is_some()
                            && tag("add")
                            && tag("remove")
                    }
                    _ => false,
                }
        }
        (Some("alert_type"), Some("delete")) => {
            only(p, &with(&["id"]), &[])
                && p["id"]
                    .as_str()
                    .is_some_and(|s| s.len() > 7 && s.starts_with("custom_") && valid_id(s))
        }
        (Some("alert_type"), Some("create")) => {
            only(
                p,
                &with(&["name", "stage", "tactic", "technique"]),
                &["description"],
            ) && name(&p["name"])
                && p["name"].as_str().is_some_and(|s| {
                    s.len() <= 75 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b' ')
                })
                && ["stage", "tactic", "technique"].iter().all(|k| {
                    text(&p[*k], 128)
                        && p[*k]
                            .as_str()
                            .is_some_and(|s| !s.is_empty() && s.trim() == s)
                })
                && each(p.get("description"), |v| text(v, 250))
        }
        (Some("query"), Some("create")) => {
            only(
                p,
                &with(&["name", "conditions"]),
                &["description", "data_source"],
            ) && name(&p["name"])
                && each(p.get("data_source"), super::super::lookup::data_source)
                && valid_conditions(&p["conditions"])
                && each(p.get("description"), |v| text(v, 512))
        }
        (Some(object @ ("ath" | "query")), Some(action)) => {
            let ath = object == "ath";
            let id = if ath {
                storage_id(&p["id"])
            } else {
                query_id(&p["id"])
            };
            id && match action {
                "clone" => only(p, &with(&["id", "name"]), &[]) && name(&p["name"]),
                "edit" => {
                    let s = &p["set"];
                    only(p, &with(&["id", "set"]), &[])
                        && s.as_object().is_some_and(|m| !m.is_empty())
                        && each(s.get("name"), name)
                        && if ath {
                            only(
                                s,
                                &[],
                                &["interval_minutes", "minimum_hits", "query_id", "alert"],
                            ) && each(s.get("interval_minutes"), |v| count(v, 10_080))
                                && each(s.get("minimum_hits"), |v| count(v, MAX_SAFE))
                                && each(s.get("query_id"), query_id)
                                && each(s.get("alert"), |a| {
                                    only(a, &["type", "fidelity", "severity"], &[])
                                        && count(&a["fidelity"], 100)
                                        && count(&a["severity"], 100)
                                        && a["type"].as_str().is_some_and(|t| {
                                            (1..=128).contains(&t.len())
                                                && t.bytes()
                                                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                                        })
                                })
                        } else {
                            only(
                                s,
                                &[],
                                &["name", "description", "conditions", "data_source"],
                            ) && each(s.get("data_source"), super::super::lookup::data_source)
                                && each(s.get("description"), |v| text(v, 512))
                                && each(s.get("conditions"), valid_conditions)
                        }
                }
                "delete" => only(p, &with(&["id"]), &[]),
                "enable" | "disable" | "run" if ath => only(p, &with(&["id"]), &[]),
                _ => false,
            }
        }
        _ => false,
    }
}

pub(super) fn resource_kind(p: &Value) -> &'static str {
    match (p["object"].as_str(), creates(p)) {
        (Some("ath"), true) => "ath.creation-name",
        (Some("ath"), false) => "ath.definition",
        (Some("query"), true) => "query.creation-name",
        (Some("query"), false) => "query.definition",
        (Some("alert"), _) => "alert",
        (Some("alert_type"), true) => "alert_type.creation-name",
        (Some("alert_type"), false) => "alert_type.definition",
        _ => "case",
    }
}
/// A creation excludes others by its name, every other change by its object.
pub(super) fn resource_id(p: &Value) -> Option<&str> {
    p[if creates(p) { "name" } else { "id" }].as_str()
}

fn single(v: &Value) -> Option<&str> {
    let m = v.as_object()?;
    if m.len() == 1 {
        m.keys().next().map(String::as_str)
    } else {
        None
    }
}
/// Only Create Alert actions. An ATH that mails, blocks or calls out is never
/// enabled, copied or run from here.
fn alert_actions(conf: &Value) -> bool {
    let m = &conf["metadata"];
    conf["actions"].as_object().is_some_and(|actions| {
        !actions.is_empty()
            && actions.values().all(|a| {
                only(
                    a,
                    &["condition", "event"],
                    &["deduplication", "transform", "additionalExtractedFields"],
                ) && a["event"]["name"].is_string()
                    && a["event"]["event_source"] == "playbook"
            })
    }) && m.is_object()
        && m.get("correlation").is_none()
        && ["firewall", "slack"]
            .iter()
            .all(|k| m.get(*k).is_none_or(|v| v == "[]"))
}
fn edit_ath(before: &Value, set: &Value) -> Option<Value> {
    let mut next = before.clone();
    let conf = &mut next["conf"];
    if !alert_actions(conf) {
        return None;
    }
    if let Some(minutes) = set.get("interval_minutes") {
        let old = conf["trigger"]["schedule"]["interval"].as_str()?.to_owned();
        let interval = format!("{minutes}m");
        let range = &mut conf["input"]["search"]["time_range"]["range"]["write_time"];
        if range["gte"] != format!("{SCHEDULED}||-{old}") || range["lte"] != SCHEDULED {
            return None;
        }
        range["gte"] = json!(format!("{SCHEDULED}||-{interval}"));
        single(&conf["trigger"]["schedule"])?;
        conf["trigger"]["schedule"]["interval"] = json!(interval);
        conf["metadata"]["interval"] = json!({"type":"m","value":minutes});
    }
    if let Some(hits) = set.get("minimum_hits") {
        let action = single(&conf["actions"])?.to_owned();
        let condition = single(&conf["metadata"]["conditions"])?.to_owned();
        let compare = &mut conf["actions"][&action]["condition"]["compare"];
        if single(compare) != Some(HITS) || single(&compare[HITS]) != Some("gte") {
            return None;
        }
        compare[HITS]["gte"] = hits.clone();
        let c = &mut conf["metadata"]["conditions"][&condition];
        if c["type"] != "compare_value"
            || c["condition_value_path"] != "hits.total.value"
            || c["input_comparator"] != "gte"
        {
            return None;
        }
        c["input_value"] = hits.clone();
    }
    if let Some(query) = set.get("query_id") {
        if !conf["input"]["search"]["reference"].is_string()
            || conf["input"]["search"]["reference"] != conf["metadata"]["query_id"]
        {
            return None;
        }
        conf["input"]["search"]["reference"] = query.clone();
        conf["metadata"]["query_id"] = query.clone();
    }
    if let Some(alert) = set.get("alert") {
        let action = single(&conf["actions"])?.to_owned();
        let event = &mut conf["actions"][&action]["event"];
        event["name"] = alert["type"].clone();
        event["event_fidelity"] = alert["fidelity"].clone();
        event["event_severity"] = alert["severity"].clone();
    }
    if let Some(query) = set.get("query_id") {
        next["query_ids"] = json!([query]);
    }
    if let Some(alert) = set.get("alert") {
        next["custom_sec_events"] = json!([alert["type"]]);
    }
    Some(next)
}
fn clone_ath(before: &Value, p: &Value, account: &str) -> Option<Value> {
    let mut next = before.clone();
    let conf = &mut next["conf"];
    if !alert_actions(conf) {
        return None;
    }
    let renamed = |key: &str| -> Option<String> {
        let seed = serde_json::to_vec(&json!([p["id"], key, p["name"]])).ok()?;
        Some(format!(
            "Reach{}",
            &format!("{:x}", Sha256::digest(seed))[..20]
        ))
    };
    let rename = |v: &Value| -> Option<Map<String, Value>> {
        v.as_object()?
            .iter()
            .map(|(k, v)| Some((renamed(k)?, v.clone())))
            .collect()
    };
    let (actions, labels) = (
        rename(&conf["actions"])?,
        rename(&conf["metadata"]["actions"])?,
    );
    if !actions.keys().eq(labels.keys()) {
        return None;
    }
    conf["actions"] = Value::Object(actions);
    conf["metadata"]["actions"] = Value::Object(labels);
    conf["metadata"]["name"] = p["name"].clone();
    let tenant = &p["selected_tenant_id"];
    for (key, value) in [
        ("name", p["name"].clone()),
        ("active", json!(false)),
        ("cust_id", tenant.clone()),
        ("tenants", json!([tenant])),
        ("tenant_grps", json!([])),
        ("created_user", json!(account)),
    ] {
        next[key] = value;
    }
    Some(next)
}
/// `conf` is JSON text that holds its condition form as JSON text again.
fn conf_data(raw: &Value) -> Option<Value> {
    let mut conf: Value = serde_json::from_str(raw.as_str()?).ok()?;
    let nested = serde_json::from_str(conf["metadata"]["conditions"].as_str()?).ok()?;
    conf["metadata"]["conditions"] = nested;
    Some(conf)
}
fn query_body(q: &Value, tenant: &Value) -> Value {
    json!({"name":q["name"],"conditions":q["conditions"],"cust_id":tenant,"data":{"description":q["description"]},
        "metadata":{"lookups":q["lookups"],"data_source":q["data_source"],"is_expensive":q["is_expensive"],"time_range":q["time_range"]}})
}
fn encoded(id: &str) -> String {
    use std::fmt::Write;
    // encodeURIComponent, as the product itself builds this path.
    id.bytes().fold(String::new(), |mut out, b| {
        if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
        out
    })
}

struct Derived {
    method: &'static str,
    path: String,
    /// `conf` as data. The submitted text is compared after parsing.
    body: Value,
    raw_conf: bool,
    before: Value,
    desired: Value,
}
fn derive(p: &Value, d: &Value, account: &str) -> Option<Derived> {
    let (before, aux, context) = (&d["before"], &d["aux"], &d["context"]);
    let (object, action) = (p["object"].as_str()?, p["action"].as_str()?);
    let tenant = &p["selected_tenant_id"];
    let ath = object == "ath";
    let root = match object {
        "ath" => "/api/alert_watchers",
        "query" => "/api/queries",
        "alert" => "/api/events/update_batch",
        "alert_type" => "/api/custom_security_events",
        _ => "/api/cases",
    };
    if action == "create" {
        if !before.is_null() || !aux.is_null() {
            return None;
        }
        if object == "alert_type" {
            let c = &context["chain"];
            let tactic = json!({"name":p["tactic"],"id":c["tactic_id"]});
            let technique = json!({"name":p["technique"],"id":c["technique_id"]});
            let description = p.get("description").cloned().unwrap_or(json!(""));
            return Some(Derived {
                method: "POST",
                path: root.into(),
                body: json!({"display_name":p["name"],"name":"","cust_id":tenant,"tenants":[tenant],"tenant_grps":[],"key_fields":[],
                    "xdr_event":{"xdr_killchain_stage":p["stage"],"tactic":tactic,"technique":technique,"scope":c["scope"],"tags":["Custom"],
                        "framework_version":c["framework_version"],"xdr_killchain_version":c["xdr_killchain_version"],"description":description}}),
                raw_conf: false,
                before: json!({"absent":p["name"]}),
                desired: json!({"display_name":p["name"],"cust_id":tenant,"tenants":[tenant],"tenant_grps":[],"stage":p["stage"],
                    "tactic":tactic,"technique":technique,"description":description}),
            });
        }
        let desired = json!({"name":p["name"],"cust_id":tenant,"conditions":p["conditions"],"description":p.get("description").cloned().unwrap_or(json!("")),
            "data_source":p.get("data_source").cloned().unwrap_or(json!(["aella-ser-*"])),"lookups":[],"is_expensive":false,"time_range":{"type":"relative","period":"24h"}});
        return Some(Derived {
            method: "POST",
            path: root.into(),
            body: query_body(&desired, tenant),
            raw_conf: false,
            before: json!({"absent":p["name"]}),
            desired,
        });
    }
    let own = before["cust_id"] == *tenant
        && (!ath || before["tenants"] == json!([tenant]) && before["tenant_grps"] == json!([]));
    if !before.is_object()
        || !own && !(action == "clone" && before["cust_id"] == "all-tenants")
        || ath
            && (!before["active"].is_boolean()
                || !before["per_tenant"].is_boolean()
                || conf_data(&aux["conf"]).as_ref() != Some(&before["conf"]))
    {
        return None;
    }
    let id = if ath { &aux["logical_id"] } else { &p["id"] }.as_str()?;
    let route = format!("{root}/{}", encoded(id));
    let scoped = format!("{route}?cust_id={}", encoded(tenant.as_str()?));
    let inactive = before["active"] == false;
    let user = |mut body: Value| {
        if !aux["last_modified_user"].is_null() {
            body["last_modified_user"] = aux["last_modified_user"].clone();
        }
        body
    };
    let deleted = json!({"deleted":p["id"]});
    let (method, path, body, desired) = match (object, action) {
        ("case", _) => {
            let old = before["tags"].as_array()?;
            let list = |k: &str| {
                p.get(k)
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
            };
            let (add, remove) = (list("add"), list("remove"));
            if remove.iter().any(|t| !old.contains(t)) {
                return None;
            }
            let next: Vec<Value> = old
                .iter()
                .filter(|t| !remove.contains(t))
                .chain(add.iter().filter(|t| !old.contains(t)))
                .cloned()
                .collect();
            let mut desired = before.clone();
            desired["tags"] = json!(next);
            ("PUT", route, json!({"tags":next}), desired)
        }
        ("alert", _) => {
            let mut desired = before.clone();
            let (name, data) = if action == "status" {
                desired["status"] = p["status"].clone();
                ("Status", json!({"user":account,"event_status":p["status"]}))
            } else {
                let (tag, option) = match p.get("add") {
                    Some(tag) => (tag.as_str()?, "apply"),
                    None => (p["remove"].as_str()?, "delete"),
                };
                let old = before["tags"]
                    .as_array()?
                    .iter()
                    .map(Value::as_str)
                    .collect::<Option<Vec<_>>>()?;
                if option == "delete" && !old.contains(&tag) {
                    return None;
                }
                let mut next: Vec<&str> = old.into_iter().filter(|t| *t != tag).collect();
                if option == "apply" {
                    next.push(tag);
                }
                // JavaScript sorts by UTF-16 units.
                next.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
                desired["tags"] = json!(next);
                (
                    "Event Tags",
                    json!({"user":account,"event_tag":tag,"option":option}),
                )
            };
            let body = json!({"action":name,"bulk":"selected-items","data":data,
                "events":[format!("{}/_doc/{id}", p["index"].as_str()?)]});
            ("POST", root.into(), body, desired)
        }
        ("query", "clone") => {
            let mut desired = before.clone();
            desired["name"] = p["name"].clone();
            desired["cust_id"] = tenant.clone();
            ("POST", root.into(), query_body(&desired, tenant), desired)
        }
        ("query", "edit") => {
            let mut desired = before.clone();
            for (k, v) in p["set"].as_object()? {
                desired[k] = v.clone();
            }
            ("PUT", route, query_body(&desired, tenant), desired)
        }
        ("alert_type", "delete") if context["in_use"] == false => {
            ("DELETE", scoped, Value::Null, deleted)
        }
        ("query", "delete") if context["in_use"] == false => {
            ("DELETE", route, Value::Null, deleted)
        }
        ("ath", "delete") if inactive => ("DELETE", scoped, Value::Null, deleted),
        ("ath", "edit") if inactive => {
            let desired = edit_ath(before, &p["set"])?;
            if p["set"]
                .get("query_id")
                .is_some_and(|q| context["query"]["id"] != *q)
            {
                return None;
            }
            let body = json!({"name":desired["name"],"description":before["description"],"cust_id":tenant,"tenants":before["tenants"],"tenant_grps":[],
                "per_tenant":before["per_tenant"],"conf":desired["conf"],"last_modified_user":account});
            ("PUT", scoped, body, desired)
        }
        ("ath", "enable" | "disable") => {
            let active = action == "enable";
            if active == !inactive || active && !alert_actions(&before["conf"]) {
                return None;
            }
            let mut desired = before.clone();
            desired["active"] = json!(active);
            let body = user(
                json!({"active":active,"conf":before["conf"],"cust_id":tenant,"name":before["name"],"per_tenant":before["per_tenant"],
                "tenant_grps":[],"tenants":before["tenants"]}),
            );
            ("PUT", scoped, body, desired)
        }
        ("ath", "clone") => {
            let desired = clone_ath(before, p, account)?;
            let body = json!({"active":false,"name":desired["name"],"description":desired["description"],"cust_id":tenant,"tenants":[tenant],"tenant_grps":[],
                "per_tenant":desired["per_tenant"],"created_user":account,"conf":desired["conf"]});
            ("POST", root.into(), body, desired)
        }
        ("ath", "run") => {
            let query = &before["conf"]["input"]["search"]["reference"];
            if !alert_actions(&before["conf"])
                || !query.is_string()
                || context["query"]["id"] != *query
            {
                return None;
            }
            let body = user(
                json!({"_id":p["id"],"id":id,"name":before["name"],"description":before["description"],"cust_id":tenant,"org_id":d["organization_id"],
                "conf":before["conf"],"active":before["active"],"created_user":before["created_user"],"per_tenant":before["per_tenant"],"query_ids":before["query_ids"],
                "tenants":before["tenants"],"tenant_grps":[],"recipients":before["recipients"],"custom_sec_events":before["custom_sec_events"],
                "data":serde_json::from_str::<Value>(aux["conf"].as_str()?).ok()?,"disp_status":if inactive {"Inactive"} else {"Active"},
                "last_checked":"","last_triggered":"","query_id":query,"query_name":context["query"]["name"],
                "hiddenNameSort":format!("1{}", before["name"].as_str()?),"tenant_names":[context["tenant_name"]],
                "is_using_built_in_detection":before["conf"]["actions"].as_object()?.values()
                    .any(|a| !a["event"]["name"].as_str().is_some_and(|n| n.starts_with("custom_")))}),
            );
            (
                "POST",
                format!("{root}/run_playbook/{}", encoded(id)),
                body,
                json!({"run_after":context["run"]}),
            )
        }
        _ => return None,
    };
    Some(Derived {
        method,
        path,
        body,
        raw_conf: matches!(action, "enable" | "disable" | "run") && ath,
        before: before.clone(),
        desired,
    })
}
fn valid_run(v: &Value) -> bool {
    v.is_null()
        || only(v, &["run_id_sha256", "start_ts"], &[])
            && v["run_id_sha256"].as_str().is_some_and(revision)
            && count(&v["start_ts"], MAX_SAFE)
}
/// Product IDs of the chosen stage, tactic and technique. Only a new Alert type has them.
fn valid_chain(p: &Value, chain: Option<&Value>) -> bool {
    const KEYS: [&str; 5] = [
        "tactic_id",
        "technique_id",
        "scope",
        "framework_version",
        "xdr_killchain_version",
    ];
    if p["object"] != "alert_type" || p["action"] != "create" {
        return chain.is_none();
    }
    chain.is_some_and(|c| only(c, &KEYS, &[]) && KEYS.iter().all(|k| text(&c[*k], 128)))
}
/// Fields a request repeats but that never decide what changed.
fn valid_aux(p: &Value, aux: &Value) -> bool {
    if p["object"] != "ath" {
        return aux.is_null();
    }
    only(aux, &["logical_id", "conf", "last_modified_user"], &[])
        && text(&aux["logical_id"], 256)
        && aux["logical_id"] != ""
        && aux["conf"].is_string()
        && (aux["last_modified_user"].is_null() || text(&aux["last_modified_user"], 256))
}
fn valid_scope(d: &Value, tenant: &Value) -> bool {
    [
        "definition_revision",
        "desired_revision",
        "build_revision",
        "identity_binding",
        "registry_revision",
    ]
    .iter()
    .all(|k| d[*k].as_str().is_some_and(revision))
        && d["tenant_id"] == *tenant
        && d["organization_id"]
            .as_str()
            .is_some_and(|s| bounded(s, 256) && !s.trim().is_empty())
}

pub(super) fn valid_plan(site: &Site, p: &Value, result: &Value) -> bool {
    let d = &result["data"];
    let mut keys = vec![
        "method",
        "path",
        "body",
        "body_json",
        "before",
        "aux",
        "context",
    ];
    keys.extend(SCOPE);
    if !eligible(site)
        || !valid_input(p)
        || !only(result, &["status", "data"], &[])
        || result["status"] != "NATIVE_PLAN"
        || !only(d, &keys, &[])
        || !valid_scope(d, &p["selected_tenant_id"])
        || !valid_chain(p, d["context"].get("chain"))
        || !only(&d["context"], &["in_use", "query", "run", "build_admits_change"], &["chain", "tenant_name", "dependencies"])
        || !d["context"]["build_admits_change"].is_boolean()
        // Only a run repeats the tenant's display name, as the product's list does.
        || (p["action"] == "run")
            != d["context"]
                .get("tenant_name")
                .is_some_and(|n| text(n, 256) && *n != "")
        || p["action"] != "run" && d["context"].get("tenant_name").is_some()
        || !d["context"]["in_use"].is_boolean()
        || !valid_aux(p, &d["aux"])
        || !(d["context"]["query"].is_null()
            || only(&d["context"]["query"], &["id", "name"], &[])
                && d["context"]["query"]["id"].as_str().is_some_and(valid_id)
                && d["context"]["query"]["name"].is_string())
        || !valid_run(&d["context"]["run"])
        || p["action"] != "run" && !d["context"]["run"].is_null()
        || !serde_json::to_vec(&json!({"parameters":p,"evidence":d}))
            .is_ok_and(|b| b.len() <= 65_536)
    {
        return false;
    }
    let Some(account) = site.account.as_deref() else {
        return false;
    };
    let Some(want) = derive(p, d, account) else {
        return false;
    };
    let mut body = d["body"].clone();
    if p["object"] == "ath" && !body.is_null() {
        // An unchanged definition is sent back as the text it was read as.
        let Some(conf) = conf_data(&body["conf"]) else {
            return false;
        };
        if want.raw_conf && body["conf"] != d["aux"]["conf"] {
            return false;
        }
        body["conf"] = conf;
    }
    let definition = if p["object"] == "ath" {
        let Some(ids) = want.before["query_ids"].as_array() else {
            return false;
        };
        let expected = ids
            .iter()
            .chain([
                &want.before["conf"]["input"]["search"]["reference"],
                &p["set"]["query_id"],
            ])
            .filter_map(Value::as_str)
            .collect::<std::collections::BTreeSet<_>>();
        let Some(deps) = d["context"]["dependencies"].as_array() else {
            return false;
        };
        if deps.len() != expected.len()
            || !deps.iter().zip(expected).all(|(q, id)| {
                only(q, &["id", "revision"], &[])
                    && q["id"] == id
                    && valid_id(id)
                    && q["revision"].as_str().is_some_and(revision)
            })
        {
            return false;
        }
        json!({"before":want.before,"dependencies":deps})
    } else {
        want.before.clone()
    };
    d["method"] == want.method
        && d["path"] == want.path
        && body == want.body
        && want.before != want.desired
        && d["body_json"]
            .as_str()
            .is_some_and(|s| serde_json::from_str::<Value>(s).is_ok_and(|v| v == d["body"]))
        && watchlist_digest(&definition).as_deref() == d["definition_revision"].as_str()
        && watchlist_digest(&want.desired).as_deref() == d["desired_revision"].as_str()
}

fn scope(d: &Value) -> Value {
    Value::Object(
        SCOPE
            .iter()
            .map(|k| ((*k).to_owned(), d[*k].clone()))
            .collect(),
    )
}
pub(super) fn recovery(p: &Value, d: &Value, assigned: Option<&str>) -> Option<Value> {
    if needs_receipt(p) != assigned.is_some()
        || assigned.is_some_and(|id| !valid_id(id) || p["id"] == id)
    {
        return None;
    }
    // The tenant is repeated at the top, where the Work's tenant binding is checked for every native call.
    let mut value = json!({"selected_tenant_id":p["selected_tenant_id"],"change":p,"scope":scope(d),"run":d["context"]["run"]});
    if let Some(id) = assigned {
        value["assigned_id"] = json!(id);
    }
    Some(value)
}
pub(super) fn witness(parameters: &Value) -> Value {
    json!({"status":"OK","data":parameters})
}
pub(super) fn valid_recovery(site: &Site, parameters: &Value, body: &Value) -> bool {
    let p = &parameters["change"];
    eligible(site)
        && only(
            parameters,
            &["selected_tenant_id", "change", "scope", "run"],
            &["assigned_id"],
        )
        && valid_input(p)
        && parameters["selected_tenant_id"] == p["selected_tenant_id"]
        && only(&parameters["scope"], &SCOPE, &[])
        && valid_scope(&parameters["scope"], &p["selected_tenant_id"])
        && valid_run(&parameters["run"])
        && needs_receipt(p) == parameters["assigned_id"].as_str().is_some_and(valid_id)
        && witnessed(parameters, body)
}
/// The confirmed change exactly, and for a run also the later manual run that confirmed it.
pub(super) fn witnessed(parameters: &Value, body: &Value) -> bool {
    if parameters["change"]["action"] != "run" {
        return *body == witness(parameters);
    }
    let (before, seen) = (&parameters["run"], &body["observed_run"]);
    only(body, &["status", "data", "observed_run"], &[])
        && body["status"] == "OK"
        && body["data"] == *parameters
        && !seen.is_null()
        && valid_run(seen)
        && seen["run_id_sha256"] == parameters["assigned_id"]
        && (before.is_null()
            || seen["run_id_sha256"] != before["run_id_sha256"]
                && seen["start_ts"].as_u64() > before["start_ts"].as_u64())
}

/// What the caller is shown before anything is sent.
pub(crate) fn preview(p: &Value, d: &Value) -> Value {
    let account = "";
    let after = derive(p, d, account)
        .map(|x| x.desired)
        .unwrap_or(Value::Null);
    let view = |v: &Value| match p["object"].as_str() {
        Some("ath") if v["conf"].is_object() => {
            let c = &v["conf"];
            json!({"name":v["name"],"active":v["active"],"tenants":v["tenants"],"query_ids":v["query_ids"],"schedule":c["trigger"]["schedule"],
                "alert_types":v["custom_sec_events"],"thresholds":c["actions"].as_object().map(|a| a.values().map(|a| a["condition"].clone()).collect::<Vec<_>>())})
        }
        Some("case" | "query" | "alert" | "alert_type") => v.clone(),
        _ => Value::Null,
    };
    json!({"object":p["object"],"action":p["action"],"id":p["id"],"query_revisions":d["context"]["dependencies"],"method":d["method"],"before":view(&d["before"]),
        "after":if matches!(p["action"].as_str(), Some("delete" | "run")) {Value::Null} else {view(&after)}})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::intent::{
        LeaseManager, NativeIntentKey, PinnedDefinitionPlan, StateStore, WriteKind, WritePlan,
    };
    use reach_gateway::sites::Kind;
    use uuid::Uuid;

    fn vectors() -> Value {
        serde_json::from_str(include_str!(
            "../../../tests/support/object_change_plans.json"
        ))
        .unwrap()
    }
    fn dp(account: &str) -> Site {
        crate::tools::tests::site("DP", "https://aio.isoc.ooo", Kind::Dp, Some(account))
    }
    fn lab_run(before: &Value) -> Value {
        let start = before["start_ts"].as_u64().unwrap_or(0) + 1;
        json!({"run_id_sha256":"e".repeat(64),"start_ts":start})
    }
    fn lab_witness(parameters: &Value) -> Value {
        let mut body = witness(parameters);
        if parameters["change"]["action"] == "run" {
            body["observed_run"] = lab_run(&parameters["run"]);
        }
        body
    }
    #[test]
    fn a_run_requires_the_receipt_even_for_a_later_manual_run() {
        let before = json!({"run_id_sha256":"d".repeat(64),"start_ts":5});
        let p = json!({"change":{"action":"run"},"assigned_id":"e".repeat(64),"run":before});
        let body = |run: Value| json!({"status":"OK","data":p,"observed_run":run});
        let run = |id: &str, start: u64| json!({"run_id_sha256":id.repeat(64),"start_ts":start});
        assert!(witnessed(&p, &body(run("e", 6))));
        for wrong in [
            run("d", 6),
            run("f", 6),
            run("e", 5),
            run("e", 4),
            run("x", 6),
            json!(null),
        ] {
            assert!(!witnessed(&p, &body(wrong.clone())), "{wrong}");
        }
        assert!(!witnessed(&p, &witness(&p)));
        let first = json!({"change":{"action":"run"},"assigned_id":"e".repeat(64),"run":null});
        let seen = json!({"status":"OK","data":first,"observed_run":run("e", 1)});
        assert!(witnessed(&first, &seen));
        // Any other change carries no run.
        let other = json!({"change":{"action":"enable"},"run":null});
        assert!(witnessed(&other, &witness(&other)));
        let extra = json!({"status":"OK","data":other,"observed_run":run("e", 1)});
        assert!(!witnessed(&other, &extra));
    }

    fn planned(data: &Value) -> Value {
        json!({"status":"NATIVE_PLAN","data":data})
    }

    #[test]
    fn core_derives_every_recorded_worker_plan_and_refuses_any_change() {
        let v = vectors();
        let owner = v["owner"].as_str().unwrap();
        let mut seen = std::collections::BTreeSet::new();
        for (label, case) in v["plans"].as_object().unwrap() {
            let (p, d) = (&case["parameters"], &case["data"]);
            seen.insert(format!(
                "{}.{}",
                p["object"].as_str().unwrap(),
                p["action"].as_str().unwrap()
            ));
            assert!(valid_input(p), "{label}");
            assert!(valid_plan(&dp(owner), p, &planned(d)), "{label}");
            // Another account is another author of a creation or edit.
            if d["body"].get("created_user").is_some_and(|u| u == owner) && creates(p)
                || p["action"] == "edit" && p["object"] == "ath"
            {
                assert!(!valid_plan(&dp("other"), p, &planned(d)), "{label}");
            }
            for key in d.as_object().unwrap().keys() {
                let mut bad = d.clone();
                bad[key] = json!("changed");
                let equal = matches!(
                    key.as_str(),
                    "build_revision" | "identity_binding" | "registry_revision" | "organization_id"
                );
                // Digests of the surroundings are opaque here, but they still have to be digests.
                assert_eq!(
                    valid_plan(&dp(owner), p, &planned(&bad)),
                    equal && key == "organization_id" && p["action"] != "run",
                    "{label} {key}"
                );
            }
            let mut extra = d.clone();
            extra["extra"] = json!(1);
            assert!(!valid_plan(&dp(owner), p, &planned(&extra)), "{label}");
            for (key, value) in d["body"].as_object().into_iter().flatten() {
                let mut bad = d.clone();
                bad["body"][key] = if value.is_boolean() {
                    json!(value == false)
                } else {
                    json!(["changed"])
                };
                bad["body_json"] = json!(bad["body"].to_string());
                assert!(!valid_plan(&dp(owner), p, &planned(&bad)), "{label} {key}");
            }
            if !d["body"].is_null() {
                let mut bad = d.clone();
                bad["body"]["active_elsewhere"] = json!(true);
                bad["body_json"] = json!(bad["body"].to_string());
                assert!(!valid_plan(&dp(owner), p, &planned(&bad)), "{label}");
            }
            let mut foreign = p.clone();
            foreign["selected_tenant_id"] = json!("2".repeat(32));
            assert!(!valid_plan(&dp(owner), &foreign, &planned(d)), "{label}");
        }
        for action in crate::native::CHANGE_ACTIONS {
            assert!(
                seen.contains(action) || action == "ath.disable",
                "{action} has no recorded plan"
            );
        }
    }

    #[test]
    fn closed_inputs() {
        let id = "a".repeat(24);
        let base = |more: Value| {
            let mut p = json!({"selected_tenant_id":"tenant-a"});
            p.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            p
        };
        for good in [
            json!({"object":"ath","action":"disable","id":id}),
            json!({"object":"query","action":"create","name":"q","conditions":{"modifier":"and","conditions":[
                {"field":"a","type":"string","op":"exists"},{"field":"b","type":"number","op":"does not exist"},
                {"field":"c","type":"ip","op":"exists"}]}}),
            json!({"object":"alert","action":"status","id":"a","index":"aella-ser-2026.12.22-tenant-a","status":"In Progress"}),
            json!({"object":"alert","action":"tag","id":"a","index":"aella-ser-2026.12.22-tenant-a","remove":"x"}),
        ] {
            assert!(valid_input(&base(good.clone())), "{good}");
        }
        for bad in [
            json!({"object":"query","action":"create","name":"q","conditions":{"modifier":"and","conditions":[{"field":"a","type":"boolean","op":"exists"}]}}),
            json!({"object":"query","action":"create","name":"q","conditions":{"modifier":"and","conditions":[{"field":"a","type":"string","op":"exists","value":["x"],"caseSensitive":false}]}}),
            json!({"object":"query","action":"create","name":"q","conditions":{"field":"a","type":"string","op":"exists"}}),
            json!({"object":"ath","action":"enable","id":"logical"}),
            json!({"object":"ath","action":"enable","id":id,"extra":1}),
            json!({"object":"ath","action":"create","name":"x"}),
            json!({"object":"ath","action":"edit","id":id,"set":{}}),
            json!({"object":"ath","action":"edit","id":id,"set":{"active":true}}),
            json!({"object":"ath","action":"edit","id":id,"set":{"name":"New"}}),
            json!({"object":"ath","action":"edit","id":id,"set":{"interval_minutes":10081}}),
            json!({"object":"ath","action":"clone","id":id,"name":"trail "}),
            json!({"object":"query","action":"run","id":"q"}),
            json!({"object":"query","action":"create","name":"q","conditions":{"field":"a","type":"string","op":"==","value":["x"],"caseSensitive":false}}),
            json!({"object":"case","action":"tags","id":id}),
            json!({"object":"case","action":"tags","id":id,"add":["a"],"remove":["a"]}),
            json!({"object":"case","action":"tags","id":id,"add":["a","a"]}),
            json!({"object":"sensor","action":"delete","id":id}),
            json!({"object":"alert","action":"status","id":"a","index":"aella-ser-2026.12.22-tenant-b","status":"Closed"}),
            json!({"object":"alert","action":"status","id":"a","index":"aella-ser-fixture","status":"Closed"}),
            json!({"object":"alert","action":"status","id":"a","index":"aella-ser-2026.12.22-tenant-a","status":"Resolved"}),
            json!({"object":"alert","action":"status","id":"a/b","index":"aella-ser-2026.12.22-tenant-a","status":"Closed"}),
            json!({"object":"alert","action":"tag","id":"a","index":"aella-ser-2026.12.22-tenant-a"}),
            json!({"object":"alert","action":"tag","id":"a","index":"aella-ser-2026.12.22-tenant-a","add":"x","remove":"y"}),
            json!({"object":"alert","action":"tag","id":"a","index":"aella-ser-2026.12.22-tenant-a","add":["x"]}),
            json!({"object":"alert","action":"delete","id":"a","index":"aella-ser-2026.12.22-tenant-a"}),
            json!({"object":"alert_type","action":"delete","id":"brute_force"}),
            json!({"object":"alert_type","action":"create","name":"no-dash","stage":"a","tactic":"b","technique":"c"}),
            json!({"object":"alert_type","action":"create","name":"Lab","stage":"a","tactic":"b"}),
            json!({"object":"alert_type","action":"edit","id":"custom_lab"}),
        ] {
            assert!(!valid_input(&base(bad.clone())), "{bad}");
        }
        let mut shared = base(json!({"object":"ath","action":"enable","id":id}));
        shared["selected_tenant_id"] = json!("all-tenants");
        assert!(!valid_input(&shared));
    }

    /// The durable record restores the exact plan, and one object takes one
    /// unfinished change at a time whatever the action.
    #[test]
    fn a_reserved_change_is_restored_exactly_and_holds_its_object() {
        let v = vectors();
        let owner = v["owner"].as_str().unwrap();
        for (label, case) in v["plans"].as_object().unwrap() {
            let (p, d) = (&case["parameters"], &case["data"]);
            let dir = tempfile::tempdir().unwrap();
            let store = StateStore::open(dir.path()).unwrap();
            let key = NativeIntentKey::from_state_key(&[42; 32]);
            key.provision_new(&store).unwrap();
            let manager = LeaseManager::new(store.clone(), 5, 5, None).unwrap();
            let site = dp(owner);
            let session = manager.open_session("a", "conn-a").unwrap();
            let lease = manager
                .acquire_site(&session, &site.site_id.to_string())
                .unwrap();
            let parse = || {
                PinnedDefinitionPlan::parse(WriteKind::ObjectChange, &site, p, &planned(d)).unwrap()
            };
            let request = Uuid::new_v4();
            let intent = parse()
                .with_material(|m| {
                    assert_eq!(m.partition, &[p["selected_tenant_id"].as_str().unwrap()]);
                    key.derive_from_store(&store, request, m)
                })
                .unwrap();
            let admission = manager.reserve_native(&key, &lease, &intent).unwrap();
            assert!(matches!(
                admission,
                crate::native::intent::Admission::Reserved(_)
            ));
            let second = parse()
                .with_material(|m| key.derive_from_store(&store, Uuid::new_v4(), m))
                .unwrap();
            assert_eq!(
                manager.reserve_native(&key, &lease, &second).unwrap(),
                crate::native::intent::Admission::TargetBusy,
                "{label}"
            );
            let recovered = manager
                .recover_native(&key, &lease, request)
                .unwrap()
                .unwrap();
            let plan = WritePlan::restore(&site, &lease, &recovered).unwrap();
            assert!(plan.matches(WriteKind::ObjectChange, p), "{label}");
            let effect = plan.effect();
            assert!(effect.to_string().len() < 4096, "{label}");
            assert_eq!(
                effect["plan"],
                json!({"sha256":watchlist_digest(d)}),
                "{label}"
            );
            let run_id = "e".repeat(64);
            let assigned = if p["action"] == "run" {
                Some(run_id.as_str())
            } else {
                creates(p).then_some("assigned-42")
            };
            let back = plan.readback(assigned).unwrap();
            assert!(back.to_string().len() < 4096, "{label}");
            let answer = lab_witness(&back["parameters"]);
            assert!(valid_recovery(&site, &back["parameters"], &answer));
            assert!(plan.witness(&answer, assigned).is_ok(), "{label}");
            for wrong in [
                json!({"status":"NOT_OBSERVED"}),
                json!({"status":"OK","data":{}}),
            ] {
                assert!(plan.witness(&wrong, assigned).is_err());
            }
            let flipped = if needs_receipt(p) {
                None
            } else {
                Some("assigned-42")
            };
            assert!(plan.readback(flipped).is_err(), "{label}");
        }
    }

    /// Every planned change through the real executor and ledger. The Worker
    /// answers are scripted, the durable outcome is not.
    #[tokio::test]
    async fn the_executor_settles_frees_or_holds_the_object() {
        use crate::{
            native::intent::{NativeScheduleTransport, ScheduleExecution},
            pages::Bounds,
            tools::{PageCall, PageOutcome},
        };
        use futures_util::future::BoxFuture;
        use std::{
            sync::Mutex,
            time::{Duration, Instant},
        };
        struct Script {
            tenant: Value,
            plan: Value,
            effect: Value,
            witness: Option<Value>,
            sent: Mutex<usize>,
        }
        impl NativeScheduleTransport for Script {
            fn current(&self) -> BoxFuture<'_, bool> {
                Box::pin(async { true })
            }
            fn call(&self, call: PageCall) -> BoxFuture<'_, PageOutcome> {
                // The real transport refuses a call that does not name the tenant the Work is bound to.
                assert_eq!(
                    call.input["parameters"]["selected_tenant_id"], self.tenant,
                    "{}",
                    call.input["operation"]
                );
                let body = match (
                    call.operation.as_str(),
                    call.input["operation"].as_str().unwrap(),
                ) {
                    ("native_read", PLAN) => self.plan.clone(),
                    ("native_effect", EFFECT) => {
                        *self.sent.lock().unwrap() += 1;
                        self.effect.clone()
                    }
                    ("native_read", RECONCILE) => self
                        .witness
                        .clone()
                        .unwrap_or_else(|| lab_witness(&call.input["parameters"])),
                    other => panic!("{other:?}"),
                };
                Box::pin(async move {
                    PageOutcome::Done {
                        body,
                        pages: vec!["p1".into()],
                    }
                })
            }
        }
        let quiesced = |data: Value| json!({"status":"NATIVE_EFFECT_QUIESCED","data":data});
        let v = vectors();
        let owner = v["owner"].as_str().unwrap();
        for (label, case) in v["plans"].as_object().unwrap() {
            let (p, d) = (&case["parameters"], &case["data"]);
            let good = if needs_receipt(p) {
                json!({"admitted":true,"evaluator_status":"NATIVE_CREATION_RECEIPT","assigned_id":if p["action"]=="run"{"e".repeat(64)}else{"assigned-42".to_owned()}})
            } else {
                json!({"admitted":true,"evaluator_status":"OK"})
            };
            let unread = Some(json!({"status":"NOT_OBSERVED"}));
            for (effect, seen, expected, next) in [
                (quiesced(good.clone()), None, "VERIFIED", "VERIFIED"),
                // Sent, but the object is not what was planned: held until a person looks.
                (quiesced(good), unread.clone(), "PENDING", "TARGET_BUSY"),
                // Refused before the request: nothing left, so the object is free for a new plan.
                (
                    quiesced(json!({"admitted":false,"evaluator_status":"REVISION_CHANGED"})),
                    None,
                    "REVISION_CHANGED",
                    "VERIFIED",
                ),
                // The product refused it and the object was read again unchanged: free as well.
                (
                    quiesced(
                        json!({"admitted":true,"evaluator_status":"UPSTREAM_REFUSED","reason":"no"}),
                    ),
                    None,
                    "UPSTREAM_REFUSED",
                    "VERIFIED",
                ),
                (
                    quiesced(json!({"admitted":true,"evaluator_status":"UPSTREAM_REFUSED"})),
                    unread.clone(),
                    "PENDING",
                    "TARGET_BUSY",
                ),
                // Neither an unknown outcome nor a refusal without the gate's word is that proof.
                (
                    quiesced(json!({"admitted":false,"evaluator_status":"OUTCOME_UNKNOWN"})),
                    None,
                    "PENDING",
                    "TARGET_BUSY",
                ),
                (
                    json!({"status":"REVISION_CHANGED"}),
                    None,
                    "PENDING",
                    "TARGET_BUSY",
                ),
                (
                    quiesced(json!({"admitted":true,"evaluator_status":"REVISION_CHANGED"})),
                    unread,
                    "PENDING",
                    "TARGET_BUSY",
                ),
            ] {
                let dir = tempfile::tempdir().unwrap();
                let store = StateStore::open(dir.path()).unwrap();
                let key = NativeIntentKey::from_state_key(&[42; 32]);
                key.provision_new(&store).unwrap();
                let manager = LeaseManager::new(store.clone(), 5, 5, None).unwrap();
                let site = dp(owner);
                let session = manager.open_session("a", "conn-a").unwrap();
                let lease = manager
                    .acquire_site(&session, &site.site_id.to_string())
                    .unwrap();
                let run = |request| ScheduleExecution {
                    store: &store,
                    ledger: manager.native_ledger(&lease),
                    key: &key,
                    lease: &lease,
                    site: &site,
                    page: "p1",
                    request,
                    parameters: p.clone(),
                    bounds: Bounds {
                        deadline: Instant::now() + Duration::from_secs(30),
                        cancellation: tokio_util::sync::CancellationToken::new(),
                    },
                };
                let script = |effect: &Value, witness: Option<Value>| Script {
                    tenant: p["selected_tenant_id"].clone(),
                    plan: planned(d),
                    effect: effect.clone(),
                    witness,
                    sent: Mutex::new(0),
                };
                let (first, request) = (script(&effect, seen), Uuid::new_v4());
                let answer = run(request).run_planned_change(&first, d).await;
                assert_eq!(answer["status"], expected, "{label} {effect}");
                if expected == "VERIFIED" {
                    let seen = (p["action"] == "run").then(|| lab_run(&d["context"]["run"]));
                    assert_eq!(answer["data"].get("observed_run"), seen.as_ref(), "{label}");
                }
                if expected == "VERIFIED" && creates(p) {
                    assert_eq!(answer["data"]["id"], "assigned-42");
                }
                // The same request never sends a second time.
                run(request).run_planned_change(&first, d).await;
                assert_eq!(*first.sent.lock().unwrap(), 1, "{label} {effect}");
                let ok = if needs_receipt(p) {
                    json!({"admitted":true,"evaluator_status":"NATIVE_CREATION_RECEIPT","assigned_id":if p["action"]=="run"{"e".repeat(64)}else{"assigned-43".to_owned()}})
                } else {
                    json!({"admitted":true,"evaluator_status":"OK"})
                };
                let second = script(&quiesced(ok), None);
                let answer = run(Uuid::new_v4()).run_planned_change(&second, d).await;
                assert_eq!(answer["status"], next, "{label} after {effect}");
                // A plan other than the one that was shown is never sent.
                let mut shown = d.clone();
                shown["desired_revision"] = json!("0".repeat(64));
                let third = script(&effect, None);
                run(Uuid::new_v4()).run_planned_change(&third, &shown).await;
                assert_eq!(*third.sent.lock().unwrap(), 0);
            }
        }
    }
}
