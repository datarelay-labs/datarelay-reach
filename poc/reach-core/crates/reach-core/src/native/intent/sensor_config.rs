//! Independently reconstruct supported Sensor Profile changes. No generic JSON patch.
use super::{bounded, eligible, revision, valid_id, watchlist_digest, Site};
use serde_json::{json, Value};
use std::collections::HashSet;

fn keys(v: &Value, names: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|m| m.len() == names.len() && names.iter().all(|k| m.contains_key(*k)))
}
fn uint(v: &Value, min: u64, max: u64) -> bool {
    v.as_u64().is_some_and(|n| (min..=max).contains(&n))
}
fn opt_int(v: &Value) -> bool {
    v.is_null()
        || v.as_i64()
            .is_some_and(|n| n.unsigned_abs() <= 9_007_199_254_740_991)
}
fn cidr(v: &Value) -> bool {
    let Some(s) = v.as_str() else {
        return false;
    };
    let (ip, prefix) = s.split_once('/').map_or((s, None), |(i, p)| (i, Some(p)));
    ip.parse::<std::net::Ipv4Addr>().is_ok()
        && prefix.is_none_or(|p| p.parse::<u8>().is_ok_and(|n| n <= 32 && n.to_string() == p))
}
fn unique_array(v: &Value, check: impl Fn(&Value) -> bool) -> bool {
    let mut seen = HashSet::new();
    v.as_array()
        .is_some_and(|a| a.len() <= 256 && a.iter().all(|x| check(x) && seen.insert(x.to_string())))
}
const PRIVATE: [&str; 4] = [
    "192.168.0.0/16",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "169.254.0.0/16",
];
fn network(v: &Value) -> bool {
    keys(v, &["mode", "cidrs"])
        && unique_array(&v["cidrs"], cidr)
        && match v["mode"].as_str() {
            Some("specific") => !v["cidrs"].as_array().unwrap().is_empty(),
            Some("any" | "private" | "public") => v["cidrs"] == json!([]),
            _ => false,
        }
}
fn pair(v: &Value) -> bool {
    keys(v, &["home", "external"]) && network(&v["home"]) && network(&v["external"])
}
fn buffer_fields(k: &str) -> Option<(&'static str, &'static str, &'static str)> {
    match k {
        "log_forwarder" => Some((
            "log forwarder",
            "log_forwarder_metadata_buffer",
            "log_forwarder_metadata_size",
        )),
        "network_traffic" => Some((
            "network traffic",
            "traffic_metadata_buffer",
            "traffic_metadata_size",
        )),
        "sandbox" => Some((
            "sandbox",
            "maltrace_metadata_buffer",
            "maltrace_buffer_size",
        )),
        _ => None,
    }
}
fn buffers(p: &Value) -> bool {
    p["sizes"].as_object().is_some_and(|m| {
        !m.is_empty()
            && m.len() <= 3
            && p["expected"]
                .as_object()
                .is_some_and(|e| e.len() == m.len())
            && m.iter().all(|(k, v)| {
                let b = &p["expected"][k];
                buffer_fields(k).is_some()
                    && uint(v, 1024, 32768)
                    && keys(b, &["enabled", "size_mb"])
                    && b["enabled"].is_boolean()
                    && opt_int(&b["size_mb"])
            })
    })
}
fn forwarder(v: &Value) -> bool {
    v.as_object().is_some_and(|m| {
        ["enabled", "worker_count", "batch_size"]
            .iter()
            .all(|k| m.contains_key(*k))
            && m.keys().all(|k| {
                matches!(
                    k.as_str(),
                    "enabled"
                        | "worker_count"
                        | "batch_size"
                        | "compression_enabled"
                        | "raw_log_capture"
                )
            })
    }) && v["enabled"].is_boolean()
        && ["worker_count", "batch_size"]
            .iter()
            .all(|k| v[*k].is_null() || uint(&v[*k], 1, 9_007_199_254_740_991))
        && ["compression_enabled", "raw_log_capture"]
            .iter()
            .all(|k| v.get(k).is_none_or(Value::is_boolean))
}
fn filter(v: &Value) -> bool {
    keys(v, &["enabled", "action", "expressions"])
        && v["enabled"].is_boolean()
        && matches!(v["action"].as_str(), Some("accept" | "drop"))
        && unique_array(&v["expressions"], |x| {
            x.as_str()
                .is_some_and(|s| bounded(s, 2048) && s.trim() == s)
        })
}
// Fixed names and bounds from the existing reviewed editor contract.
type TuningField = (&'static str, &'static str, Option<(u64, u64)>);
fn tuning(
    section: &str,
) -> Option<(
    &'static str,
    &'static [&'static str],
    &'static [TuningField],
)> {
    Some(match section {
        "metadata_summarization" => (
            "dpi",
            &["classify_enabled", "metadata_enabled"],
            &[("enabled", "metadata_summarization_enabled", None)],
        ),
        "packet_deduplication" => (
            "dedupe",
            &[],
            &[
                ("enabled", "dedupe_enabled", None),
                ("window_ms", "timewindow", Some((1, 1000))),
            ],
        ),
        "stream_slicing" => (
            "stream_slicing",
            &[],
            &[
                ("enabled", "stream_slicing_enabled", None),
                (
                    "max_size_bytes",
                    "stream_slicing_max_size",
                    Some((2048, 4294967295)),
                ),
            ],
        ),
        "handshake_failure" => (
            "scan",
            &[],
            &[
                ("enabled", "portscan_enabled", None),
                ("time_seconds", "time", Some((1, 86400))),
                ("threshold", "threshold", Some((1, 4294967296))),
                ("report_interval_seconds", "report_interval", Some((10, 60))),
                (
                    "memory_limit_percent",
                    "portscan_memory_limit",
                    Some((10, 30)),
                ),
            ],
        ),
        "flood_detection" => (
            "flood",
            &[],
            &[
                ("enabled", "flood_enabled", None),
                (
                    "source_threshold",
                    "flood_threshold_src",
                    Some((1, 4294967295)),
                ),
                (
                    "destination_threshold",
                    "flood_threshold_dst",
                    Some((1, 4294967295)),
                ),
                ("expire_time_seconds", "flood_expire_time", Some((1, 86400))),
                (
                    "report_interval_seconds",
                    "flood_report_interval",
                    Some((1, 86400)),
                ),
                ("memory_limit_percent", "flood_memory_limit", Some((2, 10))),
                ("tcp_syn_only", "flood_tcp_syn_only", None),
            ],
        ),
        _ => return None,
    })
}
fn tuning_input(p: &Value) -> bool {
    p["settings"].as_object().is_some_and(|sections| {
        !sections.is_empty()
            && sections.len() <= 5
            && p["expected"]
                .as_object()
                .is_some_and(|m| m.len() == sections.len())
            && sections.iter().all(|(section, desired)| {
                let Some((_, _, fields)) = tuning(section) else {
                    return false;
                };
                let names = fields.iter().map(|(k, _, _)| *k).collect::<Vec<_>>();
                let before = &p["expected"][section];
                keys(before, &names)
                    && keys(desired, &names)
                    && fields.iter().all(|(k, _, range)| match range {
                        None => before[*k].is_boolean() && desired[*k].is_boolean(),
                        Some((min, max)) => {
                            opt_int(&before[*k])
                                && if desired[*k].is_null() {
                                    desired["enabled"] == false
                                } else {
                                    uint(&desired[*k], *min, *max)
                                }
                        }
                    })
            })
    })
}
fn forwarding_input(p: &Value) -> bool {
    let before = &p["expected"];
    let next = &p["settings"];
    let valid = |v: &Value| {
        keys(v, &["enabled", "ingress_bytes", "egress_bytes"])
            && v["enabled"].is_boolean()
            && opt_int(&v["ingress_bytes"])
            && opt_int(&v["egress_bytes"])
    };
    valid(before)
        && valid(next)
        && before != next
        && ((next["enabled"] == false && next["ingress_bytes"] == before["ingress_bytes"])
            || next["ingress_bytes"]
                .as_u64()
                .is_some_and(|n| [1024, 2048, 4096, 8192, 16384].contains(&n)))
        && ((next["enabled"] == false && next["egress_bytes"] == before["egress_bytes"])
            || uint(&next["egress_bytes"], 64, 16384))
}
pub(super) fn valid_input(p: &Value) -> bool {
    let kind = p["kind"].as_str().unwrap_or("");
    let field = match kind {
        "ids_networks" => "networks",
        "buffering" => "sizes",
        "log_forwarder" | "traffic_filter" | "network_tuning" | "forwarding" => "settings",
        "log_filters" => "filter_ids",
        _ => return false,
    };
    keys(p, &["id", "kind", "expected", field])
        && p["id"].as_str().is_some_and(valid_id)
        && serde_json::to_vec(p).is_ok_and(|b| b.len() <= 8192)
        && match kind {
            "ids_networks" => pair(&p["expected"]) && pair(&p["networks"]),
            "buffering" => buffers(p),
            "log_forwarder" => {
                let b = &p["expected"];
                let a = &p["settings"];
                forwarder(b)
                    && forwarder(a)
                    && ["compression_enabled", "raw_log_capture"]
                        .iter()
                        .all(|k| b.get(k).is_some() == a.get(k).is_some())
                    && (a["worker_count"].is_null() || uint(&a["worker_count"], 1, 32))
                    && (a["batch_size"].is_null() || uint(&a["batch_size"], 1, 1000))
                    && (a["enabled"] == false
                        || (!a["worker_count"].is_null() && !a["batch_size"].is_null()))
            }
            "network_tuning" => tuning_input(p),
            "forwarding" => forwarding_input(p),
            "log_filters" => [&p["expected"], &p["filter_ids"]]
                .iter()
                .all(|v| unique_array(v, |x| x.as_str().is_some_and(valid_id))),
            "traffic_filter" => {
                filter(&p["expected"])
                    && filter(&p["settings"])
                    && (p["settings"]["enabled"]
                        == json!(!p["settings"]["expressions"].as_array().unwrap().is_empty()))
            }
            _ => false,
        }
}
fn plain_or_empty(v: Option<&Value>) -> Option<Value> {
    match v {
        None => Some(json!({})),
        Some(x) if x.is_object() => Some(x.clone()),
        _ => None,
    }
}
fn flag(v: Option<&Value>) -> Option<bool> {
    match v {
        None => Some(false),
        Some(x) if x == 0 => Some(false),
        Some(x) if x == 1 => Some(true),
        _ => None,
    }
}
fn same_network(a: &Value, b: &Value) -> bool {
    a["mode"] == b["mode"]
        && a["cidrs"]
            .as_array()
            .zip(b["cidrs"].as_array())
            .is_some_and(|(x, y)| x.len() == y.len() && x.iter().all(|v| y.contains(v)))
}
fn preset(a: &[Value]) -> bool {
    [3, 4].contains(&a.len()) && PRIVATE[..a.len()].iter().all(|s| a.contains(&json!(s)))
}
fn decode(v: Option<&Value>, fallback: &str) -> Option<Value> {
    let Some(v) = v else {
        return Some(json!({"mode":fallback,"cidrs":[]}));
    };
    let raw = v.as_str()?.trim().replace("\\/", "/");
    if raw == "any" {
        return Some(json!({"mode":"any","cidrs":[]}));
    }
    let (neg, body) = if let Some(s) = raw.strip_prefix("![") {
        (true, s)
    } else {
        (false, raw.strip_prefix('[')?)
    };
    let a = body
        .strip_suffix(']')?
        .split(',')
        .map(|x| json!(x.trim()))
        .collect::<Vec<_>>();
    let arr = json!(a);
    if !unique_array(&arr, cidr) {
        return None;
    }
    if preset(&a) {
        return Some(json!({"mode":if neg{"public"}else{"private"},"cidrs":[]}));
    }
    (!neg).then(|| json!({"mode":"specific","cidrs":a}))
}
fn rebuild(p: &Value, b: &Value) -> Option<Value> {
    let mut conf: Value = serde_json::from_str(b["dev_conf"].as_str()?).ok()?;
    if !conf.is_object()
        || conf["tenable"]["is_linking_key_configured"].as_bool() == Some(true)
        || conf["tenable"].get("linking_key").is_some()
    {
        return None;
    }
    let kind = p["kind"].as_str()?;
    let mut next = conf.clone();
    if kind == "ids_networks" {
        let mut groups = plain_or_empty(conf.get("ipport_groups"))?;
        for (k, f, fallback) in [
            ("home", "HOME_NET", "private"),
            ("external", "EXTERNAL_NET", "public"),
        ] {
            let from = decode(groups.get(f), fallback)?;
            let to = &p["networks"][k];
            if !same_network(&from, &p["expected"][k])
                || to["mode"] == "specific" && preset(to["cidrs"].as_array()?)
            {
                return None;
            }
            if !same_network(&from, to) {
                let mode = to["mode"].as_str()?;
                let value = if mode == "any" {
                    "any".into()
                } else {
                    let ranges = if mode == "specific" {
                        to["cidrs"]
                            .as_array()?
                            .iter()
                            .map(Value::as_str)
                            .collect::<Option<Vec<_>>>()?
                    } else {
                        PRIVATE.to_vec()
                    };
                    format!(
                        "{}[{}]",
                        if mode == "public" { "!" } else { "" },
                        ranges.join(",").replace('/', "\\/")
                    )
                };
                groups[f] = json!(value);
            }
        }
        next["ipport_groups"] = groups;
    } else {
        let modules = conf["enabled_modules"]
            .get("module_list")
            .cloned()
            .unwrap_or(json!([]));
        if !modules.as_array()?.iter().all(Value::is_string) {
            return None;
        }
        let modules = modules.as_array()?;
        let traffic = conf["network_traffic_setting"].get("network_traffic_enabled");
        let traffic_on = flag(traffic)?;
        let module = |name: &str| modules.contains(&json!(name));
        if kind == "buffering" {
            if b["type"] != "modular_sensor" {
                return None;
            }
            if conf["network_traffic_setting"]
                .get("clean_buffer")
                .is_some_and(|v| v != 0 && v != false)
            {
                return None;
            }
            let mut sensor = plain_or_empty(conf.get("sensor"))?;
            let mut buffers = plain_or_empty(sensor.get("metadata_buffer"))?;
            for (k, size) in p["sizes"].as_object()? {
                let (m, n, f) = buffer_fields(k)?;
                if !module(m) && !(m == "network traffic" && traffic_on) {
                    return None;
                }
                let mut old = plain_or_empty(buffers.get(n))?;
                let enabled = flag(old.get("metadata_buffer_enabled"))?;
                let amount = old.get(f).cloned().unwrap_or(Value::Null);
                if !opt_int(&amount)
                    || p["expected"][k] != json!({"enabled":enabled,"size_mb":amount})
                {
                    return None;
                }
                if !enabled || &amount != size {
                    old["metadata_buffer_enabled"] = json!(1);
                    old[f] = size.clone();
                    buffers[n] = old;
                }
            }
            sensor["metadata_buffer"] = buffers;
            next["sensor"] = sensor;
        } else if kind == "log_forwarder" {
            if b["type"] != "modular_sensor"
                || modules.iter().collect::<HashSet<_>>().len() != modules.len()
            {
                return None;
            }
            let mut sensor = plain_or_empty(conf.get("sensor"))?;
            let mut lf = plain_or_empty(sensor.get("log_forwarder"))?;
            let mut enabled_modules = plain_or_empty(conf.get("enabled_modules"))?;
            let before = &p["expected"];
            let desired = &p["settings"];
            if before["enabled"] != json!(module("log forwarder")) {
                return None;
            }
            for (i, f) in [("worker_count", "worker_num"), ("batch_size", "batch_size")] {
                let old = lf.get(f).cloned().unwrap_or(Value::Null);
                if before[i] != old {
                    return None;
                }
                if desired[i] != old {
                    if desired[i].is_null() {
                        lf.as_object_mut()?.remove(f);
                    } else {
                        lf[f] = desired[i].clone();
                    }
                }
            }
            for k in ["compression_enabled", "raw_log_capture"] {
                if let Some(v) = desired.get(k) {
                    let old = flag(lf.get(k))?;
                    if before[k] != json!(old) {
                        return None;
                    }
                    if *v != json!(old) {
                        lf[k] = json!(u8::from(v.as_bool()?));
                    }
                }
            }
            let mut list = modules.clone();
            if before["enabled"] != desired["enabled"] {
                if desired["enabled"] == true {
                    list.push(json!("log forwarder"));
                } else {
                    list.retain(|x| x != "log forwarder");
                }
            }
            enabled_modules["module_list"] = json!(list);
            sensor["log_forwarder"] = lf;
            next["enabled_modules"] = enabled_modules;
            next["sensor"] = sensor;
        } else if kind == "forwarding" {
            if b["type"] != "modular_sensor" || !module("network traffic") && !traffic_on {
                return None;
            }
            let mut vxlan = plain_or_empty(conf.get("vxlan"))?;
            let mut nic = plain_or_empty(conf.get("nic"))?;
            let current = json!({"enabled":flag(vxlan.get("vxlan_enabled"))?,
                "ingress_bytes":nic.get("max_rx_pktlen").cloned().unwrap_or(Value::Null),
                "egress_bytes":nic.get("max_tx_pktlen").cloned().unwrap_or(Value::Null)});
            if current != p["expected"] {
                return None;
            }
            let desired = &p["settings"];
            vxlan["vxlan_enabled"] = json!(u8::from(desired["enabled"].as_bool()?));
            for (key, field) in [
                ("ingress_bytes", "max_rx_pktlen"),
                ("egress_bytes", "max_tx_pktlen"),
            ] {
                if current[key] != desired[key] {
                    nic[field] = desired[key].clone();
                }
            }
            next["vxlan"] = vxlan;
            next["nic"] = nic;
        } else if kind == "network_tuning" {
            if b["type"] != "modular_sensor" || !module("network traffic") && !traffic_on {
                return None;
            }
            for (section, desired) in p["settings"].as_object()? {
                let (native, requires, fields) = tuning(section)?;
                let mut replacement = plain_or_empty(conf.get(native))?;
                if requires.iter().any(|k| replacement[*k] != 1) {
                    return None;
                }
                let mut changed = false;
                for (key, field, range) in fields {
                    let current = if range.is_none() {
                        json!(flag(replacement.get(*field))?)
                    } else {
                        let v = replacement.get(*field).cloned().unwrap_or(Value::Null);
                        if !opt_int(&v) {
                            return None;
                        }
                        v
                    };
                    if current != p["expected"][section][*key] {
                        return None;
                    }
                    if current == desired[*key] {
                        continue;
                    }
                    if desired[*key].is_null() {
                        replacement.as_object_mut()?.remove(*field);
                    } else {
                        replacement[*field] = if range.is_none() {
                            json!(u8::from(desired[*key].as_bool()?))
                        } else {
                            desired[*key].clone()
                        };
                    }
                    changed = true;
                }
                if changed {
                    next[native] = replacement;
                }
            }
        } else if kind == "log_filters" {
            if !matches!(b["type"].as_str(), Some("modular_sensor" | ""))
                || (b["type"] == "modular_sensor"
                    && p["filter_ids"] != json!([])
                    && !module("log forwarder"))
            {
                return None;
            }
            let mut sensor = plain_or_empty(conf.get("sensor"))?;
            let mut lf = plain_or_empty(sensor.get("log_forwarder"))?;
            let old = lf.get("filter_list").cloned().unwrap_or(json!([]));
            if old != p["expected"] {
                return None;
            }
            lf["filter_list"] = p["filter_ids"].clone();
            sensor["log_forwarder"] = lf;
            next["sensor"] = sensor;
        } else if kind == "traffic_filter" {
            if !matches!(b["type"].as_str(), Some("modular_sensor" | ""))
                || !module("network traffic") && !traffic_on
            {
                return None;
            }
            let mut filter = plain_or_empty(conf.get("pre_dpi"))?;
            let enabled = flag(filter.get("traffic_filtering_enabled"))?;
            let action = filter
                .get("traffic_filtering_select")
                .cloned()
                .unwrap_or(json!("accept"));
            let expressions = filter
                .get("traffic_filtering_expression")
                .cloned()
                .unwrap_or(json!([]));
            if p["expected"] != json!({"enabled":enabled,"action":action,"expressions":expressions})
            {
                return None;
            }
            filter["traffic_filtering_enabled"] =
                json!(u8::from(p["settings"]["enabled"].as_bool()?));
            filter["traffic_filtering_select"] = p["settings"]["action"].clone();
            filter["traffic_filtering_expression"] = p["settings"]["expressions"].clone();
            next["pre_dpi"] = filter;
        } else {
            return None;
        }
    }
    if next == conf {
        return None;
    }
    conf = next;
    Some(conf)
}
fn digest(body: &Value, org: &Value) -> Option<String> {
    let mut v = body.clone();
    v["dev_conf"] = serde_json::from_str(v["dev_conf"].as_str()?).ok()?;
    v["org_id"] = org.clone();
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
            ],
        )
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
        || b["id"] != p["id"]
        || b["cust_id"] != d["tenant_id"]
        || !b.as_object().is_some_and(|m| {
            ["id", "cust_id", "name", "type", "receiver_ids", "dev_conf"]
                .iter()
                .all(|k| m.contains_key(*k))
                && m.keys().all(|k| {
                    matches!(
                        k.as_str(),
                        "id" | "cust_id"
                            | "name"
                            | "type"
                            | "receiver_ids"
                            | "dev_conf"
                            | "mt_excl_mime"
                            | "mt_sig_categories"
                            | "mt_max_file_size"
                            | "prefilter_disable"
                    )
                })
        })
        || !b["name"].as_str().is_some_and(|s| bounded(s, 256))
        || !b["type"].is_string()
        || !unique_array(&b["receiver_ids"], |v| v.as_str().is_some_and(valid_id))
        || b["receiver_ids"] == json!([])
        || ![a, b]
            .iter()
            .all(|v| serde_json::to_vec(v).is_ok_and(|x| x.len() <= 12000))
    {
        return false;
    }
    let mut unchanged = a.clone();
    unchanged["dev_conf"] = b["dev_conf"].clone();
    if unchanged != *b {
        return false;
    }
    let Some(expected) = rebuild(p, b) else {
        return false;
    };
    a["dev_conf"]
        .as_str()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .as_ref()
        == Some(&expected)
        && digest(b, &d["organization_id"]).as_deref() == d["definition_revision"].as_str()
        && digest(a, &d["organization_id"]).as_deref() == d["desired_revision"].as_str()
        && d["body_json"].as_str().is_some_and(|s| {
            s.len() <= 12000 && serde_json::from_str::<Value>(s).is_ok_and(|v| v == *a)
        })
        && serde_json::to_vec(&json!({"parameters":p,"evidence":d})).is_ok_and(|b| b.len() <= 65536)
}
pub(super) fn valid_projection(d: &Value, k: &str) -> bool {
    d["id"].as_str().is_some_and(valid_id)
        && d[k].as_str().is_some_and(revision)
        && d["build_revision"].as_str().is_some_and(revision)
        && d["tenant_id"]
            .as_str()
            .is_some_and(super::super::valid_selected_tenant)
        && d["organization_id"]
            .as_str()
            .is_some_and(|s| bounded(s, 256))
        && d["propagation"] == "NOT_VERIFIED"
}
pub(super) fn witness(p: &Value, d: &Value) -> Value {
    json!({"id":p["id"],"desired_revision":d["desired_revision"],"build_revision":d["build_revision"],"tenant_id":d["tenant_id"],
      "organization_id":d["organization_id"],"propagation":"NOT_VERIFIED","identity_binding":d["identity_binding"],"registry_revision":d["registry_revision"]})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn six_families_reconstruct_only_reviewed_fields() {
        let original = json!({"enabled_modules":{"module_list":["network traffic","log forwarder","sandbox"]},
          "ipport_groups":{"HOME_NET":"any","EXTERNAL_NET":"any"},
          "sensor":{"log_forwarder":{"worker_num":2,"batch_size":100,"filter_list":[],"other":42}},
          "pre_dpi":{"traffic_filtering_enabled":0,"traffic_filtering_select":"accept","traffic_filtering_expression":[]},
          "dpi":{"classify_enabled":1,"metadata_enabled":1},"other":{"preserve":true}});
        let body = |conf: &Value| {
            json!({"id":"profile-1","cust_id":"tenant-a","name":"Lab","type":"modular_sensor",
          "receiver_ids":["r1"],"dev_conf":conf.to_string()})
        };
        let any = json!({"mode":"any","cidrs":[]});
        let cases = [
            json!({"id":"profile-1","kind":"ids_networks","expected":{"home":any,"external":any},
            "networks":{"home":{"mode":"private","cidrs":[]},"external":any}}),
            json!({"id":"profile-1","kind":"buffering","expected":{"log_forwarder":{"enabled":false,"size_mb":null}},
            "sizes":{"log_forwarder":2048}}),
            json!({"id":"profile-1","kind":"log_forwarder","expected":{"enabled":true,"worker_count":2,"batch_size":100},
            "settings":{"enabled":true,"worker_count":4,"batch_size":100}}),
            json!({"id":"profile-1","kind":"traffic_filter","expected":{"enabled":false,"action":"accept","expressions":[]},
            "settings":{"enabled":true,"action":"accept","expressions":["tcp port 443"]}}),
            json!({"id":"profile-1","kind":"network_tuning","expected":{"packet_deduplication":{"enabled":false,"window_ms":null}},
            "settings":{"packet_deduplication":{"enabled":true,"window_ms":10}}}),
            json!({"id":"profile-1","kind":"log_filters","expected":[],"filter_ids":["filter-1"]}),
        ];
        let mut conf = original.clone();
        for p in &cases {
            assert!(valid_input(p));
            let next = rebuild(p, &body(&conf)).unwrap();
            assert_eq!(next["other"], original["other"]);
            assert_eq!(next["sensor"]["log_forwarder"]["other"], 42);
            assert!(rebuild(p, &body(&next)).is_none());
            conf = next;
        }
        assert_eq!(conf["sensor"]["log_forwarder"]["worker_num"], 4);
        assert_eq!(
            conf["sensor"]["log_forwarder"]["filter_list"],
            json!(["filter-1"])
        );
        assert_eq!(conf["dedupe"]["timewindow"], 10);
        let mut bad = original.clone();
        bad["tenable"] = json!({"is_linking_key_configured":true});
        assert!(rebuild(&cases[0], &body(&bad)).is_none());
    }
}
