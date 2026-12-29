//! What a tenant's detection rules are and what they would find: saved queries, Custom Alert Types, an ATH with its runs,
//! and how many events a query matches in a window. The page reads it (`poc/browser/native_lookup.mjs`) and the worker
//! checks it. This is the check of Core, which knows only what was asked for and what came back.
use super::{valid_id, valid_selected_tenant, valid_watcher_handle};
use serde_json::{json, Value};

pub(crate) const OPERATION: &str = "internal.lookup";
/// The public name of `native_preview_query` for a tenant. It is not in the catalog of `execute_operation`.
pub(crate) const PREVIEW: &str = "query.preview";
pub(crate) const PREVIEW_SPAN: u64 = 7 * 86_400_000;
const PAGE: u64 = 100;
const MAX_SAFE: u64 = 9_007_199_254_740_991;
const MAX_ANSWER: usize = 1 << 20;

pub(crate) fn alert_type_name(name: &str) -> bool {
    (1..=128).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// The indexes a query or an ATH looks in, by the names the product has for them: `aella-ser-*`, `aella-adr-*` and so on.
pub(crate) fn data_source(value: &Value) -> bool {
    let name = |v: &Value| {
        v.as_str()
            .and_then(|s| s.strip_prefix("aella-")?.strip_suffix("-*"))
            .is_some_and(|s| {
                (2..=32).contains(&s.len())
                    && s.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            })
    };
    value.as_array().is_some_and(|rows| {
        (1..=8).contains(&rows.len())
            && rows.iter().all(name)
            && rows.iter().enumerate().all(|(i, v)| !rows[..i].contains(v))
    })
}

fn only(value: &Value, required: &[&str], optional: &[&str]) -> bool {
    value.as_object().is_some_and(|o| {
        required.iter().all(|k| o.contains_key(*k))
            && o.keys()
                .all(|k| required.contains(&k.as_str()) || optional.contains(&k.as_str()))
    })
}
fn whole(value: &Value) -> Option<u64> {
    value.as_u64().filter(|n| *n <= MAX_SAFE)
}

/// One lookup for the worker, or `None` when its parameters are not ones.
pub(crate) fn input(view: &str, parameters: &Value) -> Option<Value> {
    let mut p = parameters.clone();
    p.as_object_mut()?.insert("view".into(), json!(view));
    valid_input(&p).then(|| json!({"operation": OPERATION, "parameters": p}))
}

fn valid_input(p: &Value) -> bool {
    let (id, base) = (p["id"].as_str().unwrap_or_default(), "selected_tenant_id");
    p[base].as_str().is_some_and(valid_selected_tenant)
        && match p["view"].as_str() {
            Some("queries" | "alert_types") => {
                only(p, &[base, "view"], &["offset"])
                    && p.get("offset")
                        .is_none_or(|n| n.as_u64().is_some_and(|n| n <= 100_000))
            }
            Some("query") => only(p, &[base, "view", "id"], &[]) && valid_id(id),
            Some("ath") => only(p, &[base, "view", "id"], &[]) && valid_watcher_handle(id),
            Some("plan") => {
                only(p, &[base, "view", "query_id", "alert_type"], &[])
                    && p["query_id"].as_str().is_some_and(valid_id)
                    && p["alert_type"].as_str().is_some_and(alert_type_name)
            }
            Some("preview") => {
                only(p, &[base, "view", "kind", "id", "start", "end"], &[])
                    && match p["kind"].as_str() {
                        Some("saved_query") => valid_id(id),
                        Some("ath") => valid_watcher_handle(id),
                        _ => false,
                    }
                    && whole(&p["start"])
                        .zip(whole(&p["end"]))
                        .is_some_and(|(start, end)| {
                            end > start && end - start <= PREVIEW_SPAN && end <= crate::now()
                        })
            }
            _ => false,
        }
}

/// Whether this is an answer to that lookup, for that tenant, and whether its numbers agree with each other.
pub(crate) fn valid_result(p: &Value, body: &Value) -> bool {
    let d = &body["data"];
    let scope = |v: &Value| v["scope"] == "selected" || v["scope"] == "shared";
    valid_input(p)
        && only(body, &["status", "data"], &[])
        && d["selected_tenant_id"] == p["selected_tenant_id"]
        && d["view"] == p["view"]
        && serde_json::to_vec(d).is_ok_and(|bytes| bytes.len() <= MAX_ANSWER)
        && match p["view"].as_str() {
            Some(view @ ("queries" | "alert_types")) => {
                let more: &[&str] = if view == "queries" {
                    &[]
                } else {
                    &["built_in_types"]
                };
                let at = p["offset"].as_u64().unwrap_or(0);
                let rows = d["items"].as_array().map_or(&[][..], Vec::as_slice);
                let next = at + rows.len() as u64;
                only(
                    d,
                    &[
                        "selected_tenant_id",
                        "view",
                        "items",
                        "total",
                        "offset",
                        "next_offset",
                    ],
                    more,
                ) && d["items"].is_array()
                    && rows.len() as u64 <= PAGE
                    && rows.iter().all(scope)
                    && d["offset"] == at
                    && whole(&d["total"]).is_some_and(|total| {
                        d["next_offset"]
                            == if next < total {
                                json!(next)
                            } else {
                                Value::Null
                            }
                    })
            }
            Some("query") => {
                only(d, &["selected_tenant_id", "view", "query"], &[])
                    && d["query"]["id"] == p["id"]
                    && scope(&d["query"])
            }
            Some("ath") => {
                let w = &d["definition"];
                only(
                    d,
                    &[
                        "selected_tenant_id",
                        "view",
                        "definition",
                        "queries",
                        "history",
                    ],
                    &[],
                ) && w["id"] == p["id"]
                    && scope(w)
                    && w["active"].is_boolean()
                    && d["queries"].is_array()
                    && match d["history"]["state"].as_str() {
                        Some("read") => d["history"]["runs"].as_array().is_some_and(|runs| {
                            runs.len() <= 20
                                && runs.iter().all(|run| whole(&run["started_at"]).is_some())
                        }),
                        Some("no_runs_recorded") => true,
                        Some("not_read") => d["history"]["reason"].is_string(),
                        _ => false,
                    }
            }
            Some("plan") => {
                only(
                    d,
                    &["selected_tenant_id", "view", "query", "alert_type"],
                    &[],
                ) && d["query"]["id"] == p["query_id"]
                    && scope(&d["query"])
                    && d["alert_type"]["name"] == p["alert_type"]
                    && matches!(
                        d["alert_type"]["state"].as_str(),
                        Some("available" | "built_in" | "not_found")
                    )
            }
            Some("preview") => counted(p, d),
            _ => false,
        }
}

/// The parts lie side by side from the start of the window on, what was not counted is named, and the sum is the total.
fn counted(p: &Value, d: &Value) -> bool {
    let ath = p["kind"] == "ath";
    let mut required = vec![
        "selected_tenant_id",
        "view",
        "kind",
        "id",
        "name",
        "query",
        "data_source",
        "window_start",
        "window_end",
        "reported_total",
        "match_observed",
        "total_is_a_minimum",
        "time_basis",
        "completeness",
        "whole_window_count",
        "segments",
        "requests",
    ];
    if ath {
        required.extend([
            "minimum_hits",
            "interval_minutes",
            "threshold_met",
            "threshold_basis",
            "average_per_interval",
        ]);
    }
    let (Some(segments), Some(start), Some(end), Some(total)) = (
        d["segments"].as_array(),
        whole(&p["start"]),
        whole(&p["end"]),
        whole(&d["reported_total"]),
    ) else {
        return false;
    };
    let none = Vec::new();
    let gaps = match d.get("gaps") {
        None => &none,
        Some(Value::Array(rows)) if !rows.is_empty() => rows,
        Some(_) => return false,
    };
    let next = match d.get("next_start") {
        None => end + 1,
        Some(at) => match whole(at).filter(|at| (start..=end).contains(at)) {
            Some(at) => at,
            None => return false,
        },
    };
    let mut parts = Vec::with_capacity(segments.len() + gaps.len());
    for row in segments {
        let (Some(from), Some(to), Some(count)) = (
            whole(&row["start"]),
            whole(&row["end"]),
            whole(&row["count"]),
        ) else {
            return false;
        };
        parts.push((from, to, count));
    }
    for row in gaps {
        let (Some(from), Some(to), true) = (
            whole(&row["start"]),
            whole(&row["end"]),
            row["reason"].is_string(),
        ) else {
            return false;
        };
        parts.push((from, to, 0));
    }
    parts.sort_unstable();
    let (mut at, mut sum) = (start, 0u64);
    for (from, to, count) in &parts {
        if *from != at || to < from {
            return false;
        }
        at = to + 1;
        sum = sum.saturating_add(*count);
    }
    let partial = d.get("next_start").is_some() || !gaps.is_empty();
    let entire = whole(&d["whole_window_count"]);
    let completeness = if partial {
        "partial"
    } else {
        match entire {
            None => "counted_by_segments",
            Some(n) if n == total => "verified",
            Some(_) => "differs",
        }
    };
    only(d, &required, &["gaps", "next_start"])
        && parts.len() <= 400
        && at == next
        && sum == total
        && d["kind"] == p["kind"]
        && d["id"] == p["id"]
        && d["window_start"] == start
        && d["window_end"] == end
        && d["match_observed"] == json!(total > 0)
        && d["total_is_a_minimum"]
            == json!(partial || segments.iter().any(|s| s["at_least"] == true))
        && (d["whole_window_count"].is_null() || entire.is_some() && !partial)
        && d["completeness"] == completeness
        && (!ath
            || match whole(&d["minimum_hits"]) {
                Some(hits)
                    if total < hits
                        && (d["total_is_a_minimum"] == true || completeness == "differs") =>
                {
                    d["threshold_met"].is_null()
                }
                Some(hits) => d["threshold_met"] == json!(total >= hits),
                None => d["minimum_hits"].is_null() && d["threshold_met"].is_null(),
            })
}

/// Why the lookup was not answered, as the page said it: a status and, when it has one, its reason in one word.
pub(crate) fn refusal(body: &Value) -> Value {
    let code = body["status"]
        .as_str()
        .filter(|code| {
            matches!(
                *code,
                "AUTH_REQUIRED"
                    | "UNSUPPORTED_BUILD"
                    | "OPERATION_UNAVAILABLE_ON_BUILD"
                    | "DEFINITION_UNSUPPORTED"
                    | "FORBIDDEN"
                    | "NOT_OBSERVED"
                    | "REVISION_CHANGED"
                    | "LIMIT_EXCEEDED"
                    | "DEADLINE_REACHED"
                    | "BROWSER_BUSY"
                    | "ROUTE_UNAVAILABLE"
            )
        })
        .unwrap_or("UPSTREAM_ERROR");
    match told(body) {
        Some(reason) => json!({"status": code, "data": {"reason": reason, "effect": "none"}}),
        None => crate::tools::status(code),
    }
}

/// Why something was refused, where the page said it in one of its own words.
pub(super) fn told(body: &Value) -> Option<&str> {
    body["data"]["reason"].as_str().filter(|reason| {
        (1..=80).contains(&reason.len())
            && reason
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked() -> Value {
        json!({"selected_tenant_id":"t","view":"preview","kind":"ath","id":"a".repeat(24),"start":0,"end":99})
    }
    fn answer() -> Value {
        json!({"status":"OK","data":{"selected_tenant_id":"t","view":"preview","kind":"ath","id":"a".repeat(24),"name":"n",
            "query":{"id":"q","name":"q","scope":"selected"},"data_source":["aella-adr-*"],"window_start":0,"window_end":99,
            "reported_total":3,"match_observed":true,"total_is_a_minimum":false,"time_basis":"event_time","completeness":"verified",
            "whole_window_count":3,"segments":[{"start":0,"end":49,"count":1},{"start":50,"end":99,"count":2}],"requests":3,
            "minimum_hits":2,"interval_minutes":5,"threshold_met":true,"threshold_basis":"whole_window","average_per_interval":1.5}})
    }

    #[test]
    fn a_window_is_at_most_seven_days_and_never_ends_ahead() {
        let now = crate::now();
        let mut p = json!({"selected_tenant_id":"t","kind":"saved_query","id":"q","start":now-PREVIEW_SPAN,"end":now});
        assert!(input("preview", &p).is_some());
        p["start"] = json!(now - PREVIEW_SPAN - 1);
        assert!(input("preview", &p).is_none());
        p["start"] = json!(now);
        assert!(input("preview", &p).is_none());
        p = json!({"selected_tenant_id":"t","kind":"saved_query","id":"q","start":now-1,"end":now+60_000});
        assert!(input("preview", &p).is_none());
    }

    #[test]
    fn numbers_that_do_not_agree_are_no_answer() {
        let p = asked();
        assert!(valid_result(&p, &answer()));
        for (key, wrong) in [
            ("reported_total", json!(4)),
            ("match_observed", json!(false)),
            ("whole_window_count", json!(4)),
            ("completeness", json!("differs")),
            ("threshold_met", json!(false)),
            ("minimum_hits", json!(4)),
            ("selected_tenant_id", json!("other")),
            ("window_end", json!(98)),
            ("segments", json!([{"start":0,"end":49,"count":3}])),
            (
                "segments",
                json!([{"start":0,"end":50,"count":1},{"start":50,"end":99,"count":2}]),
            ),
            ("next_start", json!(50)),
            ("gaps", json!([])),
            ("extra", json!(1)),
        ] {
            let mut body = answer();
            body["data"][key] = wrong.clone();
            assert!(!valid_result(&p, &body), "{key}: {wrong}");
        }
        let mut partial = answer();
        partial["data"]["segments"] = json!([{"start":0,"end":49,"count":3}]);
        partial["data"]["gaps"] = json!([{"start":50,"end":69,"reason":"slow"}]);
        partial["data"]["next_start"] = json!(70);
        partial["data"]["whole_window_count"] = Value::Null;
        partial["data"]["completeness"] = json!("partial");
        // A gap makes the observed sum a lower bound even without a capped segment.
        partial["data"]["total_is_a_minimum"] = json!(true);
        assert!(valid_result(&p, &partial));
        partial["data"]["minimum_hits"] = json!(4);
        partial["data"]["threshold_met"] = json!(false);
        assert!(!valid_result(&p, &partial));
        partial["data"]["threshold_met"] = Value::Null;
        assert!(valid_result(&p, &partial));
        partial["data"]["completeness"] = json!("counted_by_segments");
        assert!(!valid_result(&p, &partial));
    }

    #[test]
    fn a_page_of_a_list_says_where_the_next_one_starts() {
        let p = json!({"selected_tenant_id":"t","view":"queries","offset":100});
        let mut body = json!({"status":"OK","data":{"selected_tenant_id":"t","view":"queries","total":102,"offset":100,"next_offset":101,
            "items":[{"id":"q","scope":"shared"}]}});
        assert!(valid_result(&p, &body));
        body["data"]["next_offset"] = Value::Null;
        assert!(!valid_result(&p, &body));
        body["data"]["total"] = json!(101);
        assert!(valid_result(&p, &body));
        body["data"]["items"][0]["scope"] = json!("other");
        assert!(!valid_result(&p, &body));
    }

    #[test]
    fn a_refusal_keeps_its_reason_and_nothing_else() {
        assert_eq!(
            refusal(
                &json!({"status":"OPERATION_UNAVAILABLE_ON_BUILD","data":{"reason":"not_approved_for_this_tenant","tenant":"x"}})
            ),
            json!({"status":"OPERATION_UNAVAILABLE_ON_BUILD","data":{"reason":"not_approved_for_this_tenant","effect":"none"}})
        );
        assert_eq!(
            refusal(&json!({"status":"FORBIDDEN","data":{"reason":"Text with <b>"}})),
            json!({"status":"FORBIDDEN"})
        );
        assert_eq!(
            refusal(&json!({"status":"SOMETHING"})),
            json!({"status":"UPSTREAM_ERROR"})
        );
    }

    #[test]
    fn a_data_source_is_a_family_of_the_product_by_name() {
        assert!(data_source(&json!(["aella-adr-*", "aella-ser-*"])));
        for bad in [
            json!([]),
            json!("aella-adr-*"),
            json!(["aella-*"]),
            json!(["*"]),
            json!(["aella-adr-*", "aella-adr-*"]),
            json!(["aella-adr-2026.12.28-x"]),
        ] {
            assert!(!data_source(&bad), "{bad}");
        }
    }
}
