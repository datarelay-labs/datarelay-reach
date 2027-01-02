//! Private tenant-bound SOC reads, shared registered Worker transport.
use super::{valid_id, valid_preview_window, valid_selected_tenant};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
const MAX_SAFE: u64 = 9_007_199_254_740_991;
mod analysis;
pub(crate) use analysis::{
    analysis_segments, case_comment_room, load_alert_comment_observation,
    load_alert_comment_observation_page, load_alert_comment_observations, load_alert_comment_plans,
    load_analysis_review, load_case_comment_plan, load_case_evidence_prefix,
    load_original_reference_projection, load_period_source_followup, load_selected_report_period,
    load_soc_handoff, load_source_followup, original_events_of, original_evidence, original_input,
    package_from_receipts, public_analysis_fault, read_admitted_analysis, valid_public_analysis,
    valid_ser_source_batch, valid_source_bundle, verify_soc_handoff, writeback_capabilities,
    AlertCommentObservation, AnalysisSource, NativeSourceWitness, SourceFollowup,
    DURABLE_ANALYSIS_REVIEW_LIMIT, INLINE_ANALYSIS_REVIEW_LIMIT, MAX_SER_SOURCE_BATCH,
};
#[allow(dead_code)]
pub(crate) enum SocRead<'a> {
    Cases,
    SelectedCollection {
        tenant: &'a str,
        start: u64,
        end: u64,
        min_score: Option<f64>,
    },
    SelectedReport {
        tenant: &'a str,
        start: u64,
        end_exclusive: u64,
        min_score: Option<f64>,
    },
    SelectedEvents {
        tenant: &'a str,
        start: u64,
        end: u64,
        limit: u64,
        offset: u64,
        min_score: Option<f64>,
    },
    SelectedAssetContext {
        tenant: &'a str,
        id: &'a str,
    },
    SelectedAlert {
        tenant: &'a str,
        id: &'a str,
        index: &'a str,
    },
    SelectedAlertSource {
        tenant: &'a str,
        id: &'a str,
        index: &'a str,
    },
    SelectedInvestigation {
        tenant: &'a str,
        case_id: &'a str,
        alert: (&'a str, &'a str),
        start: u64,
        end: u64,
        min_score: Option<f64>,
        include_source: bool,
    },
    SelectedCases(&'a str),
    SelectedCaseInventory {
        tenant: &'a str,
        id: &'a str,
    },
    SelectedCaseSourcePage {
        tenant: &'a str,
        id: &'a str,
        offset: u64,
        revision: &'a str,
    },
    SelectedCaseAlertsPage {
        tenant: &'a str,
        id: &'a str,
        offset: u64,
        revision: &'a str,
    },
    SelectedCaseAlerts {
        tenant: &'a str,
        id: &'a str,
    },
    SelectedCase {
        tenant: &'a str,
        id: &'a str,
    },
    Case {
        id: &'a str,
        alert: Option<(&'a str, &'a str)>,
    },
    Alert {
        id: &'a str,
        index: &'a str,
    },
    Events {
        start: u64,
        end: u64,
        limit: u64,
        offset: u64,
        min_score: Option<f64>,
    },
    Report {
        start: u64,
        end_exclusive: u64,
        min_score: Option<f64>,
    },
    Collection {
        start: u64,
        end: u64,
        min_score: Option<f64>,
    },
    Timeline {
        start: u64,
        end: u64,
        min_score: Option<f64>,
    },
    Investigation {
        case_id: &'a str,
        alert: (&'a str, &'a str),
        start: u64,
        end: u64,
        limit: u64,
        min_score: Option<f64>,
    },
}
/// How many cited sources one read asks for. Matches the Worker's own bound.
pub(crate) const SOURCES_AT_ONCE: usize = 6;

fn fields(v: &Value, required: &[&str], optional: &[&str]) -> bool {
    v.as_object().is_some_and(|o| {
        required.iter().all(|k| o.contains_key(*k))
            && o.keys()
                .all(|k| required.contains(&k.as_str()) || optional.contains(&k.as_str()))
    })
}
fn index(v: &Value) -> bool {
    v.as_str()
        .and_then(|s| s.strip_prefix("aella-ser-"))
        .is_some_and(|s| {
            !s.is_empty()
                && s.len() <= 123
                && s.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
                })
        })
}
fn id(v: &Value) -> bool {
    v.as_str().is_some_and(valid_id)
}
fn asset_id(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        !s.is_empty()
            && s.len() <= 200
            && !matches!(s, "." | "..")
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'-'))
    })
}
/// What the receipt of a long inventory says of the Alerts in its file, as the short answer does.
pub(crate) fn inventory_counts(inventory: &Value, receipt: &mut Value) {
    receipt["reported_alert_count"] = inventory["reported_alert_count"].clone();
    receipt["observed_alert_count"] = inventory["verified_alert_count"].clone();
    receipt["association_coverage"] = inventory["association_coverage"].clone();
    let Some(unread) = inventory.get("unread_alert_count") else {
        return;
    };
    let mut reasons = std::collections::BTreeMap::<&str, u64>::new();
    for row in inventory["pages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|page| page["unread_alerts"].as_array())
        .flatten()
    {
        *reasons
            .entry(row["reason"].as_str().unwrap_or("unknown"))
            .or_default() += 1;
    }
    receipt["unread_alert_count"] = unread.clone();
    receipt["unread_reasons"] = json!(reasons);
}
/// The evidence of a Case is whole or none. A Case with Alerts that cannot be read is refused by its inventory, with what kept
/// them, and is never told as one without Alerts.
pub(crate) fn evidence_refusal(receipt: &Value) -> Option<Value> {
    receipt["unread_alert_count"].as_u64().filter(|n| *n > 0)?;
    Some(
        json!({"status":"FORBIDDEN","data":{"reason":"alerts_of_the_case_cannot_be_read","effect":"none",
        "reported_alert_count":receipt["reported_alert_count"],"observed_alert_count":receipt["observed_alert_count"],
        "unread_alert_count":receipt["unread_alert_count"],"unread_reasons":receipt["unread_reasons"],
        "next":"soc.case.inventory names them with the reason; soc.alert.detail reads the others one by one"}}),
    )
}
/// Why an inventory has all Alerts of its Case, or not.
pub(crate) fn inventory_reason(data: &Value) -> &'static str {
    match data["association_coverage"].as_str() {
        Some("count_matched") => "every_alert_the_case_counted_at_observed_at_was_read_twice_alike; a later one can be added at any time: compare relation_revision",
        _ if data.get("unread_alert_count").is_some() => "some_alerts_of_the_case_could_not_be_read; unread_alerts of each page names them with the reason, and verified_alert_count leaves them out",
        _ => "the_case_counts_other_alerts_than_its_list_gives",
    }
}
/// Whether an Alert is named by the index of the product behind the dated one: `stellar-index-v1-ser-<owner>-YYYY.MM.DD-<n>`. It
/// names no tenant. The record read from it has to, and is checked for it with every answer.
pub(crate) fn backing_ser(index: &str) -> bool {
    backing_of(index, "ser")
}
fn backing_of(index: &str, family: &str) -> bool {
    let Some(tail) = index
        .strip_prefix("stellar-index-v1-")
        .and_then(|rest| rest.strip_prefix(family))
        .and_then(|rest| rest.strip_prefix('-'))
    else {
        return false;
    };
    let digits = |s: &str| !s.is_empty() && s.len() <= 9 && s.bytes().all(|b| b.is_ascii_digit());
    let mut parts = tail.rsplitn(3, '-');
    let (Some(number), Some(date), Some(owner)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    digits(number)
        && date.len() == 10
        && date.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'.',
            _ => b.is_ascii_digit(),
        })
        && (1..=160).contains(&owner.len())
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}
/// An id that is a part of a path as it stands.
fn path_id(id: &str) -> bool {
    (1..=230).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'='))
}
pub(super) fn ser_reference(id_value: &Value, index_value: &Value) -> bool {
    use base64::{engine::general_purpose::STANDARD, Engine};
    if index_value.as_str().is_some_and(backing_ser) {
        return id_value.as_str().is_some_and(path_id);
    }
    if !index(index_value) {
        return false;
    }
    let (Some(id_value), Some(index_value)) = (id_value.as_str(), index_value.as_str()) else {
        return false;
    };
    if let (Some(uuid), Some(ts), Some(suffix)) =
        (id_value.get(..36), id_value.get(36..49), id_value.get(49..))
    {
        if uuid::Uuid::parse_str(uuid).is_ok()
            && ts.bytes().all(|b| b.is_ascii_digit())
            && suffix.starts_with('-')
        {
            return suffix[1..] == STANDARD.encode(index_value);
        }
    }
    valid_id(id_value)
}
fn reference(v: &Value) -> bool {
    fields(v, &["id", "index"], &[]) && ser_reference(&v["id"], &v["index"])
}
fn time(v: &Value) -> bool {
    v.as_u64().is_some_and(|n| n <= MAX_SAFE)
}
fn num(v: &Value) -> bool {
    v.as_f64()
        .is_some_and(|n| n.is_finite() && n.abs() <= MAX_SAFE as f64)
}
fn text(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control))
}
fn state(v: &Value) -> bool {
    matches!(
        v.as_str(),
        Some("New" | "In Progress" | "Escalated" | "Resolved" | "Cancelled")
    )
}
fn severity(v: &Value) -> bool {
    matches!(v.as_str(), Some("Low" | "Medium" | "High" | "Critical"))
}
fn window(p: &Value) -> bool {
    p["start"]
        .as_u64()
        .zip(p["end"].as_u64())
        .is_some_and(|(s, e)| valid_preview_window(s, e))
        && p.get("min_score")
            .is_none_or(|v| v.as_f64().is_some_and(|n| (0.0..=100.0).contains(&n)))
}
fn report_input(p: &Value) -> bool {
    fields(p, &["start", "end_exclusive"], &["min_score"])
        && p["start"]
            .as_u64()
            .zip(p["end_exclusive"].as_u64())
            .is_some_and(|(s, e)| {
                s % 60000 == 0
                    && e % 60000 == 0
                    && e > s
                    && e - s <= 14400000
                    && e <= crate::now()
                    && e <= MAX_SAFE
            })
        && p.get("min_score")
            .is_none_or(|v| v.as_f64().is_some_and(|n| (0.0..=100.0).contains(&n)))
}
fn page(p: &Value) -> bool {
    p["limit"]
        .as_u64()
        .zip(p["offset"].as_u64())
        .is_some_and(|(l, o)| (1..=50).contains(&l) && o <= 499 && o + l <= 500)
}
pub(super) fn selected_cases_input(p: &Value) -> Option<Value> {
    let op = "internal.soc.selected_cases";
    input_ok(op, p).then(|| json!({"operation":op,"parameters":p}))
}
/// The Alerts of a tenant, newest first. Without a window it is the last 24 hours.
pub(super) fn selected_alerts_input(p: &Value) -> Option<Value> {
    let op = "internal.soc.selected_alerts";
    let mut asked = p.clone();
    let object = asked.as_object_mut()?;
    if !object.contains_key("start") && !object.contains_key("end") {
        // A page after the first is of the window the first one had.
        if p.get("offset").is_some_and(|offset| *offset != 0) {
            return None;
        }
        let end = crate::now();
        object.insert("start".into(), json!(end - 86_400_000));
        object.insert("end".into(), json!(end));
    }
    object.entry("limit").or_insert(json!(20));
    object.entry("offset").or_insert(json!(0));
    input_ok(op, &asked).then(|| json!({"operation":op,"parameters":asked}))
}
fn alert_list(p: &Value, d: &Value) -> bool {
    let (Some(rows), Some(offset), Some(total), Some(limit)) = (
        d["items"].as_array(),
        d["offset"].as_u64(),
        d["total"].as_u64(),
        d["limit"].as_u64(),
    ) else {
        return false;
    };
    let next = offset + rows.len() as u64;
    let more = next < total;
    let mut previous = p["end"].as_u64().unwrap_or(0);
    let mut seen = HashSet::new();
    fields(
        d,
        &[
            "selected_tenant_id",
            "items",
            "window",
            "offset",
            "limit",
            "total",
            "total_is_exact",
            "has_more",
            "order",
            "pagination",
            "completeness",
            "execution_authority",
        ],
        &["next_offset"],
    ) && selected_scope(p, d)
        && d["window"] == json!({"start":p["start"],"end":p["end"]})
        && d["offset"] == p["offset"]
        && d["limit"] == p["limit"]
        && rows.len() as u64 <= limit
        && total <= MAX_SAFE
        && d["total_is_exact"].is_boolean()
        && d["has_more"] == more
        && (if more {
            !rows.is_empty() && d["next_offset"] == next
        } else {
            next <= total.max(offset) && d.get("next_offset").is_none()
        })
        && d["order"] == "timestamp_desc"
        && d["pagination"] == "unstable_snapshot"
        && d["completeness"] == "unverified"
        && rows.iter().all(|r| {
            let Some(at) = r["timestamp"].as_u64() else {
                return false;
            };
            let ordered = p["start"].as_u64().is_some_and(|start| at >= start) && at <= previous;
            previous = at;
            ordered
                && fields(
                    r,
                    &["timestamp", "tenantid"],
                    &[
                        "alert",
                        "name",
                        "event_name",
                        "status",
                        "event_score",
                        "score",
                        "severity",
                        "fidelity",
                        "hidden_by_verdict",
                    ],
                )
                && r.get("hidden_by_verdict").is_none_or(|v| v == true)
                && r["tenantid"] == p["selected_tenant_id"]
                && ["name", "event_name", "status"]
                    .iter()
                    .all(|key| r.get(*key).is_none_or(text))
                && ["event_score", "score", "severity", "fidelity"]
                    .iter()
                    .all(|key| r.get(*key).is_none_or(num))
                && p["min_score"]
                    .as_f64()
                    .is_none_or(|n| r["event_score"].as_f64().is_some_and(|v| v >= n))
                && r.get("alert").is_none_or(|a| {
                    fields(a, &["id", "index"], &[])
                        && ser_reference(&a["id"], &a["index"])
                        && seen.insert(a.to_string())
                })
        })
}
fn case_bounds(p: &Value) -> bool {
    let (Some(from), Some(to)) = (p["from_created_at"].as_u64(), p["to_created_at"].as_u64())
    else {
        return false;
    };
    from <= to && to - from <= 31 * 86400000 && to <= MAX_SAFE && to <= crate::now() + 60000
}
fn case_page(p: &Value, d: &Value) -> bool {
    let w = &d["window"];
    let (Some(rows), Some(offset), Some(total)) = (
        d["items"].as_array(),
        d["offset"].as_u64(),
        d["total"].as_u64(),
    ) else {
        return false;
    };
    if offset != p["offset"].as_u64().unwrap_or(0)
        || total > MAX_SAFE
        || rows.is_empty() && total != 0
        || !fields(w, &["from_created_at", "to_created_at", "defaulted"], &[])
        || !case_bounds(w)
    {
        return false;
    }
    let defaulted = p.get("from_created_at").is_none();
    let next = offset + rows.len() as u64;
    let more = next < total;
    (!defaulted || offset == 0)
        && w["defaulted"] == defaulted
        && (if defaulted {
            w["to_created_at"].as_u64().unwrap() - w["from_created_at"].as_u64().unwrap()
                == 86400000
        } else {
            w["from_created_at"] == p["from_created_at"] && w["to_created_at"] == p["to_created_at"]
        })
        && total >= next
        && d["completeness"] == "unverified"
        && d["pagination"] == "unstable_snapshot"
        && d["snapshot"] == "non_atomic"
        && d["has_more"] == more
        && (if more {
            d["next_offset"] == next
        } else {
            d.get("next_offset").is_none()
        })
}
fn input_ok(op: &str, p: &Value) -> bool {
    match op {
        "internal.soc.selected_cases" => {
            fields(
                p,
                &["selected_tenant_id"],
                &["from_created_at", "to_created_at", "offset"],
            ) && p
                .get("offset")
                .is_none_or(|n| n.as_u64().is_some_and(|v| v <= 100000))
                && ((p.get("from_created_at").is_none()
                    && p.get("to_created_at").is_none()
                    && p["offset"].as_u64().unwrap_or(0) == 0)
                    || case_bounds(p))
                && p["selected_tenant_id"]
                    .as_str()
                    .is_some_and(valid_selected_tenant)
        }
        "internal.soc.selected_case_inventory" => {
            fields(p, &["selected_tenant_id", "id"], &[])
                && p["selected_tenant_id"]
                    .as_str()
                    .is_some_and(valid_selected_tenant)
                && id(&p["id"])
        }
        "internal.soc.selected_case_alerts" => {
            fields(
                p,
                &["selected_tenant_id", "id"],
                &["offset", "expected_revision", "include_source"],
            ) && p.get("include_source").is_none_or(|v| v == true)
                && match (p.get("offset"), p.get("expected_revision")) {
                    (None, None) => p.get("include_source").is_none(),
                    (Some(offset), Some(revision)) => {
                        offset
                            .as_u64()
                            .is_some_and(|n| n <= 999 && (n > 0 || p["include_source"] == true))
                            && revision.as_str().is_some_and(|s| {
                                s.len() == 64
                                    && s.bytes()
                                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                            })
                    }
                    _ => false,
                }
                && p["selected_tenant_id"]
                    .as_str()
                    .is_some_and(valid_selected_tenant)
                && id(&p["id"])
        }
        "internal.soc.selected_case" => {
            fields(p, &["selected_tenant_id", "id"], &["alert"])
                && p["selected_tenant_id"]
                    .as_str()
                    .is_some_and(valid_selected_tenant)
                && id(&p["id"])
                && p.get("alert").is_none_or(reference)
        }
        "internal.soc.selected_investigation" => {
            fields(
                p,
                &["selected_tenant_id", "case_id", "alert", "start", "end"],
                &["min_score", "include_source"],
            ) && p.get("include_source").is_none_or(|v| v == true)
                && p["selected_tenant_id"]
                    .as_str()
                    .is_some_and(valid_selected_tenant)
                && id(&p["case_id"])
                && reference(&p["alert"])
                && window(p)
        }
        "internal.soc.selected_alerts" => {
            fields(
                p,
                &["selected_tenant_id", "start", "end", "limit", "offset"],
                &["min_score"],
            ) && p["selected_tenant_id"]
                .as_str()
                .is_some_and(valid_selected_tenant)
                && p["start"]
                    .as_u64()
                    .zip(p["end"].as_u64())
                    .is_some_and(|(s, e)| {
                        e > s && e - s <= 31 * 86_400_000 && e <= crate::now() + 60_000
                    })
                && p["limit"]
                    .as_u64()
                    .zip(p["offset"].as_u64())
                    .is_some_and(|(l, o)| (1..=50).contains(&l) && o + l <= 10_000)
                && p.get("min_score")
                    .is_none_or(|v| v.as_f64().is_some_and(|n| (0.0..=100.0).contains(&n)))
        }
        "internal.soc.selected_events" => {
            fields(
                p,
                &["selected_tenant_id", "start", "end", "limit", "offset"],
                &["min_score"],
            ) && p["selected_tenant_id"]
                .as_str()
                .is_some_and(valid_selected_tenant)
                && window(p)
                && page(p)
        }
        "internal.soc.selected_asset_context" => {
            fields(p, &["id", "selected_tenant_id"], &[])
                && asset_id(&p["id"])
                && p["selected_tenant_id"]
                    .as_str()
                    .is_some_and(valid_selected_tenant)
        }
        "internal.soc.selected_alert" => {
            fields(
                p,
                &["selected_tenant_id", "id", "index"],
                &["include_source"],
            ) && p.get("include_source").is_none_or(|v| v == true)
                && p["selected_tenant_id"]
                    .as_str()
                    .is_some_and(valid_selected_tenant)
                && ser_reference(&p["id"], &p["index"])
        }
        "internal.soc.selected_alert_sources" => {
            let mut seen = std::collections::HashSet::new();
            fields(p, &["selected_tenant_id", "alerts"], &[])
                && p["selected_tenant_id"]
                    .as_str()
                    .is_some_and(valid_selected_tenant)
                && p["alerts"].as_array().is_some_and(|rows| {
                    (1..=SOURCES_AT_ONCE).contains(&rows.len())
                        && rows
                            .iter()
                            .all(|r| reference(r) && seen.insert(r.to_string()))
                })
        }
        "case.list" => fields(p, &[], &[]),
        "case.detail" => {
            fields(p, &["id"], &["alert"]) && id(&p["id"]) && p.get("alert").is_none_or(reference)
        }
        "alert.detail" => reference(p),
        "event.search" => {
            fields(p, &["start", "end", "limit", "offset"], &["min_score"]) && window(p) && page(p)
        }
        "internal.soc.selected_collection" => {
            fields(p, &["selected_tenant_id", "start", "end"], &["min_score"])
                && p["selected_tenant_id"]
                    .as_str()
                    .is_some_and(valid_selected_tenant)
                && window(p)
        }
        "internal.soc.selected_report" => {
            if !p["selected_tenant_id"]
                .as_str()
                .is_some_and(valid_selected_tenant)
            {
                return false;
            }
            let mut base = p.clone();
            base.as_object_mut().unwrap().remove("selected_tenant_id");
            report_input(&base)
        }
        "internal.soc.event_report" => report_input(p),
        "event.count_by_minute" | "internal.soc.event_collection" => {
            fields(p, &["start", "end"], &["min_score"]) && window(p)
        }
        "internal.soc.investigation" => {
            fields(
                p,
                &["case_id", "alert", "start", "end", "limit"],
                &["min_score"],
            ) && id(&p["case_id"])
                && reference(&p["alert"])
                && window(p)
                && p["limit"].as_u64().is_some_and(|n| (1..=50).contains(&n))
        }
        _ => false,
    }
}
pub(super) fn operation(op: &str) -> bool {
    matches!(
        op,
        "case.list"
            | "internal.soc.selected_cases"
            | "internal.soc.selected_case"
            | "internal.soc.selected_case_alerts"
            | "internal.soc.selected_case_inventory"
            | "internal.soc.selected_events"
            | "internal.soc.selected_alerts"
            | "internal.soc.selected_alert"
            | "internal.soc.selected_alert_sources"
            | "internal.soc.selected_asset_context"
            | "internal.soc.selected_collection"
            | "internal.soc.selected_report"
            | "internal.soc.selected_investigation"
            | "case.detail"
            | "alert.detail"
            | "event.search"
            | "event.count_by_minute"
            | "internal.soc.event_collection"
            | "internal.soc.event_report"
            | "internal.soc.investigation"
    )
}
impl SocRead<'_> {
    #[allow(dead_code)]
    pub(crate) fn input(self) -> Option<Value> {
        let (op, mut p, score) = match self {
            Self::Cases => ("case.list", json!({}), None),
            Self::SelectedInvestigation {
                tenant,
                case_id,
                alert: (id, index),
                start,
                end,
                min_score,
                include_source,
            } => {
                let mut p = json!({"selected_tenant_id":tenant,"case_id":case_id,"alert":{"id":id,"index":index},"start":start,"end":end});
                if include_source {
                    p["include_source"] = json!(true);
                }
                ("internal.soc.selected_investigation", p, min_score)
            }
            Self::SelectedCollection {
                tenant,
                start,
                end,
                min_score,
            } => (
                "internal.soc.selected_collection",
                json!({"selected_tenant_id":tenant,"start":start,"end":end}),
                min_score,
            ),
            Self::SelectedReport {
                tenant,
                start,
                end_exclusive,
                min_score,
            } => (
                "internal.soc.selected_report",
                json!({"selected_tenant_id":tenant,"start":start,"end_exclusive":end_exclusive}),
                min_score,
            ),
            Self::SelectedEvents {
                tenant,
                start,
                end,
                limit,
                offset,
                min_score,
            } => (
                "internal.soc.selected_events",
                json!({"selected_tenant_id":tenant,"start":start,"end":end,"limit":limit,"offset":offset}),
                min_score,
            ),
            Self::SelectedAssetContext { tenant, id } => (
                "internal.soc.selected_asset_context",
                json!({"id":id,"selected_tenant_id":tenant}),
                None,
            ),
            Self::SelectedAlert { tenant, id, index } => (
                "internal.soc.selected_alert",
                json!({"selected_tenant_id":tenant,"id":id,"index":index}),
                None,
            ),
            Self::SelectedAlertSource { tenant, id, index } => (
                "internal.soc.selected_alert",
                json!({"selected_tenant_id":tenant,"id":id,"index":index,"include_source":true}),
                None,
            ),
            Self::SelectedCases(tenant) => (
                "internal.soc.selected_cases",
                json!({"selected_tenant_id":tenant}),
                None,
            ),
            Self::SelectedCaseSourcePage {
                tenant,
                id,
                offset,
                revision,
            } => (
                "internal.soc.selected_case_alerts",
                json!({"selected_tenant_id":tenant,"id":id,"offset":offset,"expected_revision":revision,"include_source":true}),
                None,
            ),
            Self::SelectedCaseAlertsPage {
                tenant,
                id,
                offset,
                revision,
            } => (
                "internal.soc.selected_case_alerts",
                json!({"selected_tenant_id":tenant,"id":id,"offset":offset,"expected_revision":revision}),
                None,
            ),
            Self::SelectedCaseInventory { tenant, id } => (
                "internal.soc.selected_case_inventory",
                json!({"selected_tenant_id":tenant,"id":id}),
                None,
            ),
            Self::SelectedCaseAlerts { tenant, id } => (
                "internal.soc.selected_case_alerts",
                json!({"selected_tenant_id":tenant,"id":id}),
                None,
            ),
            Self::SelectedCase { tenant, id } => (
                "internal.soc.selected_case",
                json!({"selected_tenant_id":tenant,"id":id}),
                None,
            ),
            Self::Case { id, alert } => {
                let mut p = json!({"id":id});
                if let Some((id, index)) = alert {
                    p["alert"] = json!({"id":id,"index":index});
                }
                ("case.detail", p, None)
            }
            Self::Alert { id, index } => ("alert.detail", json!({"id":id,"index":index}), None),
            Self::Events {
                start,
                end,
                limit,
                offset,
                min_score,
            } => (
                "event.search",
                json!({"start":start,"end":end,"limit":limit,"offset":offset}),
                min_score,
            ),
            Self::Report {
                start,
                end_exclusive,
                min_score,
            } => (
                "internal.soc.event_report",
                json!({"start":start,"end_exclusive":end_exclusive}),
                min_score,
            ),
            Self::Collection {
                start,
                end,
                min_score,
            } => (
                "internal.soc.event_collection",
                json!({"start":start,"end":end}),
                min_score,
            ),
            Self::Timeline {
                start,
                end,
                min_score,
            } => (
                "event.count_by_minute",
                json!({"start":start,"end":end}),
                min_score,
            ),
            Self::Investigation {
                case_id,
                alert: (id, index),
                start,
                end,
                limit,
                min_score,
            } => (
                "internal.soc.investigation",
                json!({"case_id":case_id,"alert":{"id":id,"index":index},"start":start,"end":end,"limit":limit}),
                min_score,
            ),
        };
        if let Some(n) = score {
            if !n.is_finite() {
                return None;
            }
            p["min_score"] = json!(n);
        }
        input_ok(op, &p).then(|| json!({"operation":op,"parameters":p}))
    }
}
fn detail(p: &Value, d: &Value) -> bool {
    fields(
        d,
        &["id", "cust_id", "status", "severity", "alert_count"],
        &["related_alert"],
    ) && d["id"] == p["id"]
        && id(&d["cust_id"])
        && d["cust_id"] != "all-tenants"
        && state(&d["status"])
        && severity(&d["severity"])
        && time(&d["alert_count"])
        && match p.get("alert") {
            Some(r) => d["related_alert"] == *r && d["alert_count"].as_u64().is_some_and(|n| n > 0),
            None => d.get("related_alert").is_none(),
        }
}
fn alert(p: &Value, d: &Value) -> bool {
    fields(
        d,
        &["id", "index", "timestamp"],
        &["score", "severity", "facts"],
    ) && d.get("facts").is_none_or(alert_facts)
        && d["id"] == p["id"]
        && d["index"] == p["index"]
        && ser_reference(&d["id"], &d["index"])
        && time(&d["timestamp"])
        && ["score", "severity"]
            .iter()
            .all(|k| d.get(*k).is_none_or(num))
}
/// What a person sees of an Alert at one look. The score of the product's screens is `event_score`; `score` is the one of the
/// raw detection. Each keeps its own name.
fn alert_facts(f: &Value) -> bool {
    let party = |v: &Value| {
        fields(v, &[], &["ip", "host", "port"])
            && ["ip", "host"].iter().all(|k| v.get(*k).is_none_or(text))
            && v.get("port").is_none_or(num)
    };
    fields(
        f,
        &[],
        &[
            "name",
            "event_name",
            "status",
            "verdict",
            "event_score",
            "score",
            "severity",
            "fidelity",
            "source",
            "destination",
            "host",
        ],
    ) && ["name", "event_name", "status", "verdict"]
        .iter()
        .all(|k| f.get(*k).is_none_or(text))
        && ["event_score", "score", "severity", "fidelity"]
            .iter()
            .all(|k| f.get(*k).is_none_or(num))
        && ["source", "destination", "host"]
            .iter()
            .all(|k| f.get(*k).is_none_or(party))
}
/// What keeps an Alert a Case names from being read. Such an Alert is told beside those that were read and never counts as one.
const UNREAD_REASONS: [&str; 3] = [
    "place_in_an_unknown_form",
    "place_names_another_tenant",
    "the_product_no_longer_has_the_record",
];
/// The Alerts of a page of a Case that were not read, in the order of the page, or nothing when they are not told as they have to.
fn unread_alerts(d: &Value) -> Option<&[Value]> {
    let Some(rows) = d.get("unread_alerts") else {
        return Some(&[]);
    };
    let rows = rows.as_array().filter(|rows| !rows.is_empty())?;
    let place = |v: &Value| {
        v.as_str()
            .is_some_and(|s| (1..=256).contains(&s.len()) && !s.chars().any(char::is_control))
    };
    let key = |r: &Value| {
        format!(
            "{}/{}",
            r["index"].as_str().unwrap_or_default(),
            r["id"].as_str().unwrap_or_default()
        )
    };
    let told = rows.iter().all(|r| {
        fields(r, &["id", "index", "reason"], &[])
            && place(&r["id"])
            && place(&r["index"])
            && r["reason"]
                .as_str()
                .is_some_and(|reason| UNREAD_REASONS.contains(&reason))
            && !d["associated_alerts"].as_array().is_some_and(|read| {
                read.iter()
                    .any(|a| a["id"] == r["id"] && a["index"] == r["index"])
            })
    });
    (told && rows.windows(2).all(|two| key(&two[0]) < key(&two[1]))).then_some(rows.as_slice())
}
/// What can keep the event an Alert was made from from being read, in the words the page tells it with.
pub(super) const ORIGINAL_REASONS: [&str; 13] = [
    "alert_names_no_original",
    "alert_joins_several_events",
    "alert_names_half_of_the_place",
    "place_in_an_unknown_form",
    "index_family_not_supported",
    "place_names_another_tenant",
    "the_product_refused_the_record",
    "the_product_no_longer_has_the_record",
    "the_product_did_not_answer_in_time",
    "the_product_answered_in_another_form",
    "the_product_answered_from_another_place",
    "record_belongs_to_another_tenant",
    "larger_than_one_record_may_be",
];

/// The original event beside an Alert's own source. Its place is the one the Alert names, and a body is of the tenant that
/// was asked for; where the index names no tenant, the record itself has to name the dated index of that tenant.
fn valid_original_event(p: &Value, d: &Value) -> bool {
    let Some(event) = d.get("original_event") else {
        return true;
    };
    let (source, tenant) = (&d["source"], &p["selected_tenant_id"]);
    let named = event.get("index").is_some() || event.get("id").is_some();
    if p["include_source"] != true
        || named && (event["index"] != source["orig_index"] || event["id"] != source["orig_id"])
    {
        return false;
    }
    if event["state"] == "not_read" {
        return fields(event, &["state", "reason"], &["index", "id"])
            && event["reason"]
                .as_str()
                .is_some_and(|reason| ORIGINAL_REASONS.contains(&reason));
    }
    let body = &event["source"];
    let Some((family, dated)) = event["index"].as_str().and_then(original_family) else {
        return false;
    };
    let own = |index: &Value| {
        index
            .as_str()
            .and_then(|s| s.strip_prefix(&format!("aella-{family}-")))
            .and_then(|s| s.split_at_checked(11))
            .is_some_and(|(date, scope)| {
                *tenant == *scope
                    && date.bytes().enumerate().all(|(i, b)| match i {
                        4 | 7 => b == b'.',
                        10 => b == b'-',
                        _ => b.is_ascii_digit(),
                    })
            })
    };
    fields(
        event,
        &[
            "state",
            "index",
            "id",
            "record_family",
            "tenantid",
            "source",
        ],
        &["read_from", "former_index"],
    ) && event["state"] == "read"
        && valid_former_place(event, family, dated)
        && event["record_family"] == record_family(family)
        && event["tenantid"] == *tenant
        && body["tenantid"] == *tenant
        && own(if dated {
            &event["index"]
        } else {
            &body["stellar_index_id"]
        })
        && bounded_record(body)
}

/// A record that was copied or moved has an old name for its place. It is handed on only with that name beside it and with the index
/// the product read it from, which is the one that was asked for or one of the product behind the same family. A record that names
/// the place it was asked for at says neither.
fn valid_former_place(event: &Value, family: &str, dated: bool) -> bool {
    let own = &event["source"]["stellar_index_id"];
    if !dated || *own == event["index"] {
        return event.get("former_index").is_none() && event.get("read_from").is_none();
    }
    let name = |v: &Value| {
        v.as_str().is_some_and(|s| {
            (1..=256).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
    };
    name(own)
        && event["former_index"] == *own
        && (event["read_from"] == event["index"]
            || event["read_from"]
                .as_str()
                .is_some_and(|from| backing_of(from, family)))
}
/// The family of the index an original event lies in, and whether it is a dated name or a backing index of the product.
pub(super) fn original_family(index: &str) -> Option<(&'static str, bool)> {
    let of = |rest: &str| {
        ["syslog", "adr", "maltrace", "wineventlog", "ade"]
            .into_iter()
            .find(|family| {
                rest.strip_prefix(family)
                    .is_some_and(|tail| tail.starts_with('-'))
            })
    };
    match index.strip_prefix("aella-") {
        Some(rest) => of(rest).map(|family| (family, true)),
        None => of(index.strip_prefix("stellar-index-v1-")?).map(|family| (family, false)),
    }
}
pub(super) fn record_family(family: &str) -> &'static str {
    match family {
        "adr" => "traffic",
        "maltrace" => "idps",
        "wineventlog" => "windows_event",
        "ade" => "sensor",
        _ => "syslog",
    }
}

// Only case source pages may carry a verified original. Keep the native
// source byte-for-byte separate from the browser's verification projection.
fn valid_original_record(row: &Value, tenant: &str) -> bool {
    let proof = &row["original_record"];
    let source = &row["source"];
    let path_id = |id: &Value| id.as_str().is_some_and(path_id);
    let alias = |v: &Value, prefix: &str| {
        v.as_str()
            .and_then(|s| s.strip_prefix(prefix))
            .and_then(|s| s.split_once('-'))
            .is_some_and(|(date, scope)| {
                scope == tenant
                    && date.len() == 10
                    && date.bytes().enumerate().all(|(i, b)| {
                        if matches!(i, 4 | 7) {
                            b == b'.'
                        } else {
                            b.is_ascii_digit()
                        }
                    })
            })
    };
    fields(proof, &["orig_id", "orig_index", "found", "tenantid"], &[])
        && proof["found"] == true
        && proof["tenantid"] == tenant
        && source["tenantid"] == tenant
        && proof["orig_id"] == source["orig_id"]
        && proof["orig_index"] == source["orig_index"]
        && path_id(&proof["orig_id"])
        && path_id(&row["id"])
        && (alias(&row["index"], "aella-ser-")
            || row["index"].as_str().is_some_and(backing_ser) && source["tenantid"] == tenant)
        && ["aella-syslog-", "aella-adr-", "aella-maltrace-"]
            .iter()
            .any(|prefix| alias(&proof["orig_index"], prefix))
}

fn selected_alert_source(p: &Value, d: &Value) -> bool {
    if p["include_source"] != true {
        return d.get("source").is_none() && d.get("source_fidelity").is_none();
    }
    let s = &d["source"];
    if !s.is_object()
        || d["source_fidelity"] != "native_json"
        || s["tenantid"] != d["tenantid"]
        || s["timestamp"] != d["timestamp"]
        || ["score", "severity"].iter().any(|k| s.get(k) != d.get(k))
        || d.get("facts").is_some()
    {
        return false;
    }
    bounded_record(s)
}
fn bounded_record(s: &Value) -> bool {
    fn bounded(v: &Value, depth: usize, nodes: &mut usize) -> bool {
        *nodes += 1;
        if depth > 32 || *nodes > 16384 {
            return false;
        }
        match v {
            Value::Number(n) => n
                .as_f64()
                .is_some_and(|x| x.is_finite() && x.abs() <= MAX_SAFE as f64),
            Value::Array(a) => a.iter().all(|x| bounded(x, depth + 1, nodes)),
            Value::Object(o) => o.values().all(|x| bounded(x, depth + 1, nodes)),
            _ => true,
        }
    }
    s.is_object() && bounded(s, 0, &mut 0) && serde_json::to_vec(s).is_ok_and(|b| b.len() <= 131072)
}
fn event_rows(p: &Value, rows: &[Value]) -> bool {
    let (Some(start), Some(mut prev)) = (p["start"].as_u64(), p["end"].as_u64()) else {
        return false;
    };
    let mut refs = HashSet::new();
    let tenant = p.get("selected_tenant_id");
    rows.iter().all(|r| {
        let Some(t) = r["timestamp"].as_u64() else {
            return false;
        };
        let valid = fields(
            r,
            if tenant.is_some() {
                &["timestamp", "tenantid"]
            } else {
                &["timestamp"]
            },
            &["event_name", "event_type", "score", "severity", "alert"],
        ) && tenant.is_none_or(|id| r["tenantid"] == *id)
            && (start..=prev).contains(&t)
            && ["event_name", "event_type"]
                .iter()
                .all(|k| r.get(*k).is_none_or(text))
            && ["score", "severity"]
                .iter()
                .all(|k| r.get(*k).is_none_or(num))
            && p["min_score"]
                .as_f64()
                .is_none_or(|n| r["score"].as_f64().is_some_and(|v| v >= n))
            && r.get("alert").is_none_or(|a| {
                reference(a)
                    && refs.insert((a["index"].as_str().unwrap(), a["id"].as_str().unwrap()))
            });
        prev = t;
        valid
    })
}
fn selected_scope(p: &Value, d: &Value) -> bool {
    p.get("selected_tenant_id")
        .is_none_or(|id| d["selected_tenant_id"] == *id && d["execution_authority"] == "unverified")
}
fn events(p: &Value, d: &Value) -> bool {
    let selected = p.get("selected_tenant_id").is_some();
    fields(
        d,
        &[
            "items",
            "window_start",
            "window_end",
            "completeness",
            "offset",
            "limit",
            "pagination",
        ],
        if selected {
            &["selected_tenant_id", "execution_authority"]
        } else {
            &[]
        },
    ) && selected_scope(p, d)
        && d["window_start"] == p["start"]
        && d["window_end"] == p["end"]
        && d["offset"] == p["offset"]
        && d["limit"] == p["limit"]
        && d["completeness"] == "unverified"
        && d["pagination"] == "unstable_snapshot"
        && d["items"].as_array().is_some_and(|rows| {
            rows.len() <= p["limit"].as_u64().unwrap_or(0) as usize && event_rows(p, rows)
        })
}
fn collection(p: &Value, d: &Value) -> bool {
    let selected = p.get("selected_tenant_id").is_some();
    let (Some(rows), Some(collected), Some(pages), Some(duplicates), Some(unkeyed)) = (
        d["items"].as_array(),
        d["collected"].as_u64(),
        d["pages"].as_u64(),
        d["duplicates"].as_u64(),
        d["unkeyed"].as_u64(),
    ) else {
        return false;
    };
    if !fields(
        d,
        &[
            "items",
            "window_start",
            "window_end",
            "completeness",
            "collected",
            "pages",
            "duplicates",
            "unkeyed",
            "coverage",
            "reason",
            "pagination",
            "timeline",
        ],
        if selected {
            &[
                "selected_tenant_id",
                "execution_authority",
                "timeline_basis",
            ]
        } else {
            &[]
        },
    ) || !selected_scope(p, d)
        || (selected && d["timeline_basis"] != "retained_rows")
        || d["window_start"] != p["start"]
        || d["window_end"] != p["end"]
        || d["completeness"] != "unverified"
        || d["pagination"] != "unstable_snapshot"
        || !(1..=10).contains(&pages)
        || collected > 500
        || duplicates > 499
        || collected != rows.len() as u64
        || unkeyed != rows.iter().filter(|r| r.get("alert").is_none()).count() as u64
        || (duplicates > 0 && collected <= unkeyed)
        || !event_rows(p, rows)
        || !timeline(p, &d["timeline"])
        || (selected && !retained_timeline(rows, &d["timeline"]))
    {
        return false;
    }
    let received = collected + duplicates;
    match d["coverage"].as_str() {
        Some("partial") => d["reason"] == "page_limit" && pages == 10 && received == 500,
        Some("unverified") => {
            d["reason"] == "coverage_unproven" && ((pages - 1) * 50..pages * 50).contains(&received)
        }
        _ => false,
    }
}
fn retained_timeline(rows: &[Value], d: &Value) -> bool {
    let mut buckets = std::collections::BTreeMap::<u64, u64>::new();
    for row in rows {
        let Some(timestamp) = row["timestamp"].as_u64() else {
            return false;
        };
        *buckets.entry(timestamp / 60000 * 60000).or_default() += 1;
    }
    d["items"]
        == json!(buckets
            .into_iter()
            .map(|(minute, count)| json!({"minute_start":minute,"event_count":count}))
            .collect::<Vec<_>>())
}
fn timeline(p: &Value, d: &Value) -> bool {
    let (Some(start), Some(end)) = (p["start"].as_u64(), p["end"].as_u64()) else {
        return false;
    };
    let mut prev = None;
    fields(
        d,
        &["items", "window_start", "window_end", "completeness"],
        &[],
    ) && d["window_start"] == p["start"]
        && d["window_end"] == p["end"]
        && d["completeness"] == "unverified"
        && d["items"].as_array().is_some_and(|rows| {
            rows.len() <= 61
                && rows.iter().all(|r| {
                    let Some(t) = r["minute_start"].as_u64() else {
                        return false;
                    };
                    let valid = fields(r, &["minute_start", "event_count"], &[])
                        && t % 60000 == 0
                        && (start / 60000 * 60000..=end / 60000 * 60000).contains(&t)
                        && prev.is_none_or(|n| t > n)
                        && r["event_count"]
                            .as_u64()
                            .is_some_and(|n| (1..=MAX_SAFE).contains(&n));
                    prev = Some(t);
                    valid
                })
        })
}
fn report(p: &Value, d: &Value) -> bool {
    let selected = p.get("selected_tenant_id").is_some();
    if !fields(
        d,
        &[
            "start",
            "end_exclusive",
            "windows",
            "summary",
            "coverage",
            "snapshot",
            "completeness",
        ],
        if selected {
            &[
                "min_score",
                "selected_tenant_id",
                "execution_authority",
                "timeline_basis",
            ]
        } else {
            &["min_score"]
        },
    ) || !selected_scope(p, d)
        || (selected && d["timeline_basis"] != "retained_rows")
        || d["start"] != p["start"]
        || d["end_exclusive"] != p["end_exclusive"]
        || !match (p.get("min_score"), d.get("min_score")) {
            (None, None) => true,
            (Some(expected), Some(actual)) => actual
                .as_f64()
                .is_some_and(|n| Some(n) == expected.as_f64()),
            _ => false,
        }
        || d["snapshot"] != "non_atomic"
        || d["completeness"] != "unverified"
    {
        return false;
    }
    let (Some(mut start), Some(end), Some(windows)) = (
        p["start"].as_u64(),
        p["end_exclusive"].as_u64(),
        d["windows"].as_array(),
    ) else {
        return false;
    };
    if windows.is_empty() || windows.len() > 4 {
        return false;
    }
    // Independently reconstruct the exact binary partition within each
    // original hour. No arbitrary gaps, overlaps, or widened time scope.
    fn partition(windows: &[Value], i: &mut usize, start: u64, last: u64, selected: bool) -> bool {
        let Some(w) = windows.get(*i) else {
            return false;
        };
        if w["window_start"].as_u64() != Some(start) {
            return false;
        }
        let Some(end) = w["window_end"].as_u64() else {
            return false;
        };
        if end == last {
            *i += 1;
            return true;
        }
        if !selected || end > last || last - start + 1 < 4 {
            return false;
        }
        let mid = start + (last - start).div_ceil(2);
        partition(windows, i, start, mid - 1, selected)
            && partition(windows, i, mid, last, selected)
    }
    let mut i = 0;
    let mut base = start;
    while base < end {
        let last = (base + 3600000).min(end) - 1;
        if !partition(windows, &mut i, base, last, selected) {
            return false;
        }
        base = last + 1;
    }
    if i != windows.len() {
        return false;
    }
    let (
        mut received,
        mut retained,
        mut duplicates,
        mut unkeyed,
        mut pages,
        mut limited,
        mut scored,
        mut untyped,
        mut histogram,
    ) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0u128);
    let mut seen = HashSet::new();
    let mut types = HashMap::<&str, u64>::new();
    for w in windows {
        let last = w["window_end"].as_u64().unwrap();
        let mut leaf = json!({"start":start,"end":last});
        if let Some(v) = p.get("selected_tenant_id") {
            leaf["selected_tenant_id"] = v.clone();
        }
        if let Some(v) = p.get("min_score") {
            leaf["min_score"] = v.clone();
        }
        if !collection(&leaf, w) {
            return false;
        }
        // Collection validated the shape and all numeric/row bounds.
        let count = w["collected"].as_u64().unwrap();
        let dup = w["duplicates"].as_u64().unwrap();
        received += count + dup;
        retained += count;
        duplicates += dup;
        unkeyed += w["unkeyed"].as_u64().unwrap();
        pages += w["pages"].as_u64().unwrap();
        limited += u64::from(w["coverage"] == "partial");
        for r in w["items"].as_array().unwrap() {
            if let Some(a) = r.get("alert") {
                if !seen.insert((a["index"].as_str().unwrap(), a["id"].as_str().unwrap())) {
                    return false;
                }
            }
            scored += u64::from(r.get("score").is_some());
            if let Some(t) = r["event_type"].as_str() {
                *types.entry(t).or_default() += 1;
            } else {
                untyped += 1;
            }
        }
        for b in w["timeline"]["items"].as_array().unwrap() {
            histogram += u128::from(b["event_count"].as_u64().unwrap());
        }
        start = last + 1;
    }
    let mut sorted = types.into_iter().collect::<Vec<_>>();
    sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let event_types = sorted
        .iter()
        .take(10)
        .map(|(t, c)| json!({"event_type":t,"count":c}))
        .collect::<Vec<_>>();
    let other_typed = sorted.iter().skip(10).map(|(_, c)| *c).sum::<u64>();
    d["coverage"] == (if limited > 0 { "partial" } else { "unverified" })
        && d["summary"]
            == json!({"rows_received":received,"rows_retained":retained,"duplicates":duplicates,
            "unkeyed":unkeyed,"pages":pages,"limited_windows":limited,"scored":scored,"untyped":untyped,
            "other_typed":other_typed,"event_types":event_types,"observed_histogram_sum":histogram.to_string()})
}

pub(super) fn valid_result(op: &str, p: &Value, body: &Value) -> bool {
    if !input_ok(op, p) || !fields(body, &["status", "data"], &[]) || body["status"] != "OK" {
        return false;
    }
    let d = &body["data"];
    match op {
        "internal.soc.selected_cases" => {
            let mut ids = HashSet::new();
            fields(
                d,
                &[
                    "selected_tenant_id",
                    "items",
                    "observed_count",
                    "coverage",
                    "completeness",
                    "execution_authority",
                    "total",
                    "offset",
                    "window",
                    "has_more",
                    "pagination",
                    "snapshot",
                ],
                &["next_offset"],
            ) && d["selected_tenant_id"] == p["selected_tenant_id"]
                && d["coverage"] == "tenant_filtered_window"
                && case_page(p, d)
                && d["items"].as_array().is_some_and(|rows| {
                    rows.windows(2).all(|pair| {
                        pair[0]["created_at"].as_u64() >= pair[1]["created_at"].as_u64()
                    })
                })
                && d["execution_authority"] == "unverified"
                && d["items"].as_array().is_some_and(|rows| {
                    rows.len() <= 50
                        && d["observed_count"] == json!(rows.len())
                        && rows.iter().all(|r| {
                            fields(
                                r,
                                &[
                                    "_id",
                                    "name",
                                    "status",
                                    "severity",
                                    "score",
                                    "created_at",
                                    "cust_id",
                                    "organization_evidence",
                                ],
                                &["case_number"],
                            ) && id(&r["_id"])
                                && r.get("case_number")
                                    .is_none_or(|n| n.is_null() || n.as_u64().is_some())
                                && ids.insert(r["_id"].as_str().unwrap())
                                && text(&r["name"])
                                && state(&r["status"])
                                && severity(&r["severity"])
                                && num(&r["score"])
                                && time(&r["created_at"])
                                && r["created_at"].as_u64()
                                    >= d["window"]["from_created_at"].as_u64()
                                && r["created_at"].as_u64() <= d["window"]["to_created_at"].as_u64()
                                && r["cust_id"] == p["selected_tenant_id"]
                                && matches!(
                                    r["organization_evidence"].as_str(),
                                    Some("matched" | "not_returned")
                                )
                        })
                })
        }
        "internal.soc.selected_case_inventory" => {
            let Some(pages) = d["pages"].as_array() else {
                return false;
            };
            if pages.is_empty() || pages.len() > 50 {
                return false;
            }
            let first = &pages[0];
            let mut offset = 0u64;
            let (mut count, mut unread) = (0u64, 0u64);
            let mut prior = String::new();
            for (i, page) in pages.iter().enumerate() {
                let args = if i == 0 {
                    p.clone()
                } else {
                    json!({"id":p["id"],"selected_tenant_id":p["selected_tenant_id"],"offset":offset,"expected_revision":first["relation_revision"]})
                };
                if !valid_result(
                    "internal.soc.selected_case_alerts",
                    &args,
                    &json!({"status":"OK","data":page}),
                ) || [
                    "id",
                    "cust_id",
                    "selected_tenant_id",
                    "organization_evidence",
                    "status",
                    "severity",
                    "alert_count",
                    "observed_association_count",
                    "relation_revision",
                ]
                .iter()
                .any(|k| page[*k] != first[*k])
                {
                    return false;
                }
                for row in page["associated_alerts"].as_array().unwrap() {
                    let key = format!(
                        "{}/{}",
                        row["index"].as_str().unwrap(),
                        row["id"].as_str().unwrap()
                    );
                    if key <= prior {
                        return false;
                    }
                    prior = key;
                    count += 1;
                }
                unread += unread_alerts(page).map_or(0, |rows| rows.len() as u64);
                if i + 1 == pages.len() {
                    if !page["next_offset"].is_null()
                        || first["observed_association_count"] != json!(count + unread)
                    {
                        return false;
                    }
                } else if let Some(next) = page["next_offset"].as_u64() {
                    offset = next;
                } else {
                    return false;
                }
            }
            let mut whole = json!({"id":p["id"],"selected_tenant_id":p["selected_tenant_id"],"relation_revision":first["relation_revision"],
                "pages":pages,"verified_alert_count":count,"reported_alert_count":first["alert_count"],"observed_association_count":first["observed_association_count"],
                "association_coverage":if first["alert_count"]==json!(count){"count_matched"}else{"partial"},
                "snapshot":"non_atomic","completeness":"unverified","execution_authority":"unverified"});
            if unread > 0 {
                whole["unread_alert_count"] = json!(unread);
            }
            *d == whole
        }
        "internal.soc.selected_case_alerts" => {
            let mut base = d.clone();
            let Some(obj) = base.as_object_mut() else {
                return false;
            };
            for key in [
                "associated_alerts",
                "observed_association_count",
                "association_coverage",
                "offset",
                "relation_revision",
                "next_offset",
                "snapshot",
                "completeness",
            ] {
                if obj.remove(key).is_none() {
                    return false;
                }
            }
            // Evidence is whole or none.
            if obj.remove("unread_alerts").is_some() && p["include_source"] == true {
                return false;
            }
            let Some(unread) = unread_alerts(d) else {
                return false;
            };
            if !valid_result(
                "internal.soc.selected_case",
                &json!({"id":p["id"],"selected_tenant_id":p["selected_tenant_id"]}),
                &json!({"status":"OK","data":base}),
            ) || d["snapshot"] != "non_atomic"
                || d["completeness"] != "unverified"
            {
                return false;
            }
            let (Some(count), Some(observed), Some(rows)) = (
                d["alert_count"].as_u64(),
                d["observed_association_count"].as_u64(),
                d["associated_alerts"].as_array(),
            ) else {
                return false;
            };
            let named = (rows.len() + unread.len()) as u64;
            let offset = p["offset"].as_u64().unwrap_or(0);
            let revision = d["relation_revision"].as_str().unwrap_or("");
            if observed > 1000
                || observed > count
                || d["offset"] != json!(offset)
                || (offset > 0 && offset >= observed)
                || revision.len() != 64
                || !revision
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || p.get("expected_revision")
                    .is_some_and(|r| r != &d["relation_revision"])
                || named
                    != observed
                        .saturating_sub(offset)
                        .min(if p["include_source"] == true { 4 } else { 20 })
                || d["next_offset"]
                    != if offset + named < observed {
                        json!(offset + named)
                    } else {
                        Value::Null
                    }
                || d["association_coverage"]
                    != if rows.len() as u64 == count {
                        "count_matched"
                    } else {
                        "partial"
                    }
            {
                return false;
            }
            let mut previous = String::new();
            rows.iter().all(|row| {
                let mut input = json!({"id":row["id"],"index":row["index"],"selected_tenant_id":p["selected_tenant_id"]});
                if p["include_source"]==true{input["include_source"]=json!(true);}
                let mut alert = row.clone();
                if row.get("original_record").is_some() {
                    if p["include_source"] != true || !valid_original_record(row, p["selected_tenant_id"].as_str().unwrap_or_default()) {
                        return false;
                    }
                    alert.as_object_mut().unwrap().remove("original_record");
                }
                if !valid_result("internal.soc.selected_alert", &input, &json!({"status":"OK","data":alert})) { return false; }
                let key = format!("{}/{}",row["index"].as_str().unwrap(),row["id"].as_str().unwrap());
                if key <= previous { return false; }
                previous = key;
                true
            })
        }
        "internal.soc.selected_case" => {
            fields(
                d,
                &[
                    "id",
                    "cust_id",
                    "status",
                    "severity",
                    "alert_count",
                    "selected_tenant_id",
                    "organization_evidence",
                    "execution_authority",
                ],
                &["related_alert"],
            ) && d["selected_tenant_id"] == p["selected_tenant_id"]
                && d["cust_id"] == p["selected_tenant_id"]
                && d["id"] == p["id"]
                && match p.get("alert") {
                    Some(r) => {
                        d["related_alert"] == *r && d["alert_count"].as_u64().is_some_and(|n| n > 0)
                    }
                    None => d.get("related_alert").is_none(),
                }
                && state(&d["status"])
                && severity(&d["severity"])
                && time(&d["alert_count"])
                && matches!(
                    d["organization_evidence"].as_str(),
                    Some("matched" | "not_returned")
                )
                && d["execution_authority"] == "unverified"
        }
        "case.list" => {
            let mut ids = HashSet::new();
            fields(d, &["items", "observed_count", "completeness"], &[])
                && d["completeness"] == "unverified"
                && d["items"].as_array().is_some_and(|rows| {
                    rows.len() <= 50
                        && d["observed_count"] == json!(rows.len())
                        && rows.iter().all(|r| {
                            fields(
                                r,
                                &["_id", "name", "status", "severity", "score", "created_at"],
                                &[],
                            ) && id(&r["_id"])
                                && ids.insert(r["_id"].as_str().unwrap())
                                && text(&r["name"])
                                && state(&r["status"])
                                && severity(&r["severity"])
                                && num(&r["score"])
                                && time(&r["created_at"])
                        })
                })
        }
        "internal.soc.selected_events" => events(p, d),
        "internal.soc.selected_alerts" => alert_list(p, d),
        "internal.soc.selected_asset_context" => {
            let mut seen = HashSet::new();
            fields(
                d,
                &[
                    "id",
                    "tags",
                    "selected_tenant_id",
                    "tenantid",
                    "execution_authority",
                    "completeness",
                ],
                &[],
            ) && d["id"] == p["id"]
                && d["selected_tenant_id"] == p["selected_tenant_id"]
                && d["tenantid"] == p["selected_tenant_id"]
                && d["execution_authority"] == "unverified"
                && d["completeness"] == "unverified"
                && d["tags"].as_array().is_some_and(|tags| {
                    tags.len() <= 100
                        && tags.iter().all(|v| {
                            text(v)
                                && v.as_str()
                                    .is_some_and(|s| !s.trim().is_empty() && seen.insert(s))
                        })
                })
        }
        "internal.soc.selected_alert" => {
            if d["selected_tenant_id"] != p["selected_tenant_id"]
                || d["tenantid"] != p["selected_tenant_id"]
                || d["execution_authority"] != "unverified"
            {
                return false;
            }
            let mut projected = d.clone();
            let Some(object) = projected.as_object_mut() else {
                return false;
            };
            for k in [
                "selected_tenant_id",
                "tenantid",
                "execution_authority",
                "source",
                "source_fidelity",
                "original_event",
            ] {
                object.remove(k);
            }
            alert(p, &projected) && selected_alert_source(p, d) && valid_original_event(p, d)
        }
        "internal.soc.selected_alert_sources" => {
            let (Some(asked), Some(rows)) = (p["alerts"].as_array(), d["items"].as_array()) else {
                return false;
            };
            fields(d, &["selected_tenant_id", "items"], &[])
                && d["selected_tenant_id"] == p["selected_tenant_id"]
                && asked.len() == rows.len()
                && asked.iter().zip(rows).all(|(r, row)| {
                    valid_result(
                        "internal.soc.selected_alert",
                        &json!({"selected_tenant_id":p["selected_tenant_id"],"id":r["id"],"index":r["index"],
                            "include_source":true}),
                        &json!({"status":"OK","data":row}),
                    )
                })
        }
        "case.detail" => detail(p, d),
        "alert.detail" => alert(p, d),
        "event.search" => events(p, d),
        "event.count_by_minute" => timeline(p, d),
        "internal.soc.event_collection" | "internal.soc.selected_collection" => collection(p, d),
        "internal.soc.event_report" | "internal.soc.selected_report" => report(p, d),
        "internal.soc.selected_investigation" => {
            // Validate each leaf independently, including its exact selected
            // scope, relation, and retained rows; no trusted summary alone.
            let case = json!({"id":p["case_id"],"alert":p["alert"],"selected_tenant_id":p["selected_tenant_id"]});
            let mut alert = json!({"id":p["alert"]["id"],"index":p["alert"]["index"],"selected_tenant_id":p["selected_tenant_id"]});
            if p["include_source"] == true {
                alert["include_source"] = json!(true);
            }
            let mut window = json!({"start":p["start"],"end":p["end"],"selected_tenant_id":p["selected_tenant_id"]});
            if let Some(score) = p.get("min_score") {
                window["min_score"] = score.clone();
            }
            fields(
                d,
                &[
                    "selected_tenant_id",
                    "case",
                    "alert",
                    "collection",
                    "relationship",
                    "snapshot",
                    "completeness",
                    "execution_authority",
                ],
                &[],
            ) && selected_scope(p, d)
                && d["relationship"] == "observed"
                && d["snapshot"] == "non_atomic"
                && d["completeness"] == "unverified"
                && valid_result(
                    "internal.soc.selected_case",
                    &case,
                    &json!({"status":"OK","data":d["case"]}),
                )
                && valid_result(
                    "internal.soc.selected_alert",
                    &alert,
                    &json!({"status":"OK","data":d["alert"]}),
                )
                && d["alert"]["timestamp"].as_u64().is_some_and(|t| {
                    (p["start"].as_u64().unwrap()..=p["end"].as_u64().unwrap()).contains(&t)
                })
                && collection(&window, &d["collection"])
        }
        "internal.soc.investigation" => {
            let mut event = p.clone();
            event["offset"] = json!(0);
            fields(
                d,
                &[
                    "case",
                    "alert",
                    "events",
                    "timeline",
                    "relationship",
                    "snapshot",
                    "completeness",
                ],
                &[],
            ) && d["relationship"] == "observed"
                && d["snapshot"] == "non_atomic"
                && d["completeness"] == "unverified"
                && detail(&json!({"id":p["case_id"],"alert":p["alert"]}), &d["case"])
                && alert(&p["alert"], &d["alert"])
                && d["alert"]["timestamp"].as_u64().is_some_and(|t| {
                    (p["start"].as_u64().unwrap()..=p["end"].as_u64().unwrap()).contains(&t)
                })
                && events(&event, &d["events"])
                && timeline(p, &d["timeline"])
        }
        _ => false,
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn the_receipt_of_a_long_inventory_says_how_many_alerts_were_not_read_and_why() {
        let gone = |reason: &str| json!({"id":"a","index":"b","reason":reason});
        let inventory = json!({"reported_alert_count":5,"verified_alert_count":1,"unread_alert_count":4,
            "association_coverage":"partial","pages":[
                {"unread_alerts":[gone("place_names_another_tenant"),gone("place_names_another_tenant")]},
                {"unread_alerts":[gone("place_names_another_tenant"),gone("the_product_no_longer_has_the_record")]}]});
        let mut receipt = json!({"id":"artifact"});
        inventory_counts(&inventory, &mut receipt);
        assert_eq!(
            receipt,
            json!({"id":"artifact","reported_alert_count":5,"observed_alert_count":1,"association_coverage":"partial",
                "unread_alert_count":4,"unread_reasons":{"place_names_another_tenant":3,"the_product_no_longer_has_the_record":1}})
        );
        assert_eq!(inventory_reason(&receipt), inventory_reason(&inventory));
        assert!(inventory_reason(&receipt).starts_with("some_alerts_of_the_case_could_not_be_read"));
        let refused = evidence_refusal(&receipt).unwrap();
        assert_eq!(refused["status"], "FORBIDDEN");
        assert_eq!(
            refused["data"]["reason"],
            "alerts_of_the_case_cannot_be_read"
        );
        assert_eq!(refused["data"]["unread_reasons"], receipt["unread_reasons"]);
        // With every Alert read, nothing is said of others.
        let whole = json!({"reported_alert_count":2,"verified_alert_count":2,"association_coverage":"count_matched","pages":[{}]});
        let mut receipt = json!({});
        inventory_counts(&whole, &mut receipt);
        assert!(
            receipt.get("unread_alert_count").is_none() && receipt.get("unread_reasons").is_none()
        );
        assert!(inventory_reason(&receipt).starts_with("every_alert"));
        assert!(evidence_refusal(&receipt).is_none());
    }
    #[test]
    fn selected_collection_and_report_recompute_retained_timeline() {
        let input = SocRead::SelectedCollection {
            tenant: "tenant-a",
            start: 0,
            end: 3599999,
            min_score: None,
        }
        .input()
        .unwrap();
        let p = &input["parameters"];
        let data = json!({"selected_tenant_id":"tenant-a","execution_authority":"unverified","timeline_basis":"retained_rows",
          "items":[{"timestamp":120000,"tenantid":"tenant-a","event_type":"sample","score":80}],
          "collected":1,"pages":1,"duplicates":0,"unkeyed":1,"coverage":"unverified","reason":"coverage_unproven",
          "window_start":0,"window_end":3599999,"pagination":"unstable_snapshot","completeness":"unverified",
          "timeline":{"items":[{"minute_start":120000,"event_count":1}],"window_start":0,"window_end":3599999,"completeness":"unverified"}});
        let mut body = json!({"status":"OK","data":data.clone()});
        assert!(valid_result("internal.soc.selected_collection", p, &body));
        body["data"]["timeline"]["items"][0]["event_count"] = json!(2);
        assert!(!valid_result("internal.soc.selected_collection", p, &body));
        body["data"] = data.clone();
        body["data"]["items"][0]["tenantid"] = json!("tenant-b");
        assert!(!valid_result("internal.soc.selected_collection", p, &body));
        let input = SocRead::SelectedReport {
            tenant: "tenant-a",
            start: 0,
            end_exclusive: 3600000,
            min_score: None,
        }
        .input()
        .unwrap();
        let p = &input["parameters"];
        let mut body = json!({"status":"OK","data":{"selected_tenant_id":"tenant-a","execution_authority":"unverified","timeline_basis":"retained_rows",
          "start":0,"end_exclusive":3600000,"windows":[data],"summary":{"rows_received":1,"rows_retained":1,"duplicates":0,"unkeyed":1,
          "pages":1,"limited_windows":0,"scored":1,"untyped":0,"other_typed":0,"event_types":[{"event_type":"sample","count":1}],
          "observed_histogram_sum":"1"},"coverage":"unverified","snapshot":"non_atomic","completeness":"unverified"}});
        assert!(valid_result("internal.soc.selected_report", p, &body));
        body["data"]["summary"]["observed_histogram_sum"] = json!("2");
        assert!(!valid_result("internal.soc.selected_report", p, &body));
        body["data"]["summary"]["observed_histogram_sum"] = json!("1");
        body["data"]["windows"][0]["selected_tenant_id"] = json!("tenant-b");
        assert!(!valid_result("internal.soc.selected_report", p, &body));
    }

    #[test]
    fn selected_report_validates_exact_partition_and_retained_counts() {
        let p = json!({"selected_tenant_id":"tenant-a","start":0,"end_exclusive":300000});
        let leaf = |start: u64, end: u64, timestamp: u64, id: &str| {
            json!({
            "selected_tenant_id":"tenant-a","execution_authority":"unverified","timeline_basis":"retained_rows",
            "window_start":start,"window_end":end,
            "items":[{"timestamp":timestamp,"tenantid":"tenant-a","alert":{"id":id,"index":"aella-ser-fixture"}}],
            "collected":1,"duplicates":0,"unkeyed":0,"pages":1,"coverage":"unverified","reason":"coverage_unproven",
            "completeness":"unverified","pagination":"unstable_snapshot",
            "timeline":{"window_start":start,"window_end":end,"completeness":"unverified",
                "items":[{"minute_start":timestamp/60000*60000,"event_count":1}]}})
        };
        let good = json!({"status":"OK","data":{
            "selected_tenant_id":"tenant-a","execution_authority":"unverified","timeline_basis":"retained_rows",
            "start":0,"end_exclusive":300000,"windows":[leaf(0,149999,100000,"a"),leaf(150000,299999,200000,"b")],
            "coverage":"unverified","snapshot":"non_atomic","completeness":"unverified",
            "summary":{"rows_received":2,"rows_retained":2,"duplicates":0,"unkeyed":0,"pages":2,"limited_windows":0,
                "scored":0,"untyped":2,"other_typed":0,"event_types":[],"observed_histogram_sum":"2"}}});
        let op = "internal.soc.selected_report";
        assert!(valid_result(op, &p, &good));
        for (start, end) in [(150001, 299999), (149999, 299999), (150000, 300000)] {
            let mut bad = good.clone();
            bad["data"]["windows"][1] = leaf(start, end, 200000, "b");
            assert!(!valid_result(op, &p, &bad));
        }
        let mut bad = good.clone();
        bad["data"]["windows"][0] = leaf(0, 139999, 100000, "a");
        bad["data"]["windows"][1] = leaf(140000, 299999, 200000, "b");
        assert!(!valid_result(op, &p, &bad));
        let mut bad = good.clone();
        bad["data"]["windows"][1] = leaf(150000, 299999, 200000, "a");
        assert!(!valid_result(op, &p, &bad));
        let mut bad = good.clone();
        bad["data"]["summary"]["rows_retained"] = json!(3);
        assert!(!valid_result(op, &p, &bad));
    }

    #[test]
    fn a_group_of_sources_is_checked_row_by_row_against_what_was_asked() {
        let op = "internal.soc.selected_alert_sources";
        let ask = |ids: &[&str]| {
            let alerts: Vec<Value> = ids
                .iter()
                .map(|id| json!({"id":id,"index":"aella-ser-fixture"}))
                .collect();
            json!({"selected_tenant_id":"tenant-a","alerts":alerts})
        };
        let row = |id: &str| {
            json!({"id":id,"index":"aella-ser-fixture","timestamp":1000,"selected_tenant_id":"tenant-a",
                "tenantid":"tenant-a","execution_authority":"unverified","source_fidelity":"native_json",
                "source":{"tenantid":"tenant-a","timestamp":1000}})
        };
        let answer = |rows: Vec<Value>| json!({"status":"OK","data":{"selected_tenant_id":"tenant-a","items":rows}});
        let p = ask(&["a", "b"]);
        assert!(input_ok(op, &p));
        assert!(valid_result(op, &p, &answer(vec![row("a"), row("b")])));
        // Swapped, missing, foreign or without the source it was asked for.
        let mut foreign = row("b");
        foreign["tenantid"] = json!("tenant-b");
        let mut bare = row("b");
        bare.as_object_mut().unwrap().remove("source");
        for rows in [
            vec![row("b"), row("a")],
            vec![row("a")],
            vec![row("a"), foreign],
            vec![row("a"), bare],
        ] {
            assert!(!valid_result(op, &p, &answer(rows)));
        }
        for bad in [
            ask(&[]),
            ask(&["a", "a"]),
            ask(&["a", "b", "c", "d", "e", "f", "g"]),
        ] {
            assert!(!input_ok(op, &bad), "{bad}");
        }
    }

    #[test]
    fn the_index_behind_an_alert_is_known_by_its_whole_name() {
        let good = "stellar-index-v1-ser-58f769ef14574c80b6190ba9315327e9-6483248fc6c606c10cc6706f-2026.12.31-000105";
        assert!(backing_ser(good));
        for bad in [
            "stellar-index-v1-ser-000103",
            "stellar-index-v1-ser-7",
            "stellar-index-v1-adr-a-2026.12.31-000105",
            "stellar-index-v1-ser-a-2026.12.31-",
            "stellar-index-v1-ser-a-2026.12.3-000105",
            "stellar-index-v1-ser--2026.12.31-000105",
            "stellar-index-v1-ser-a/b-2026.12.31-000105",
            "stellar-index-v1-ser-*-2026.12.31-000105",
            "aella-ser-2026.12.31-tenant-a",
        ] {
            assert!(!backing_ser(bad), "{bad}");
        }
    }

    #[test]
    fn a_copied_original_is_taken_only_from_a_proven_place_with_its_old_name_beside_it() {
        let tenant = "1".repeat(32);
        let asked = format!("aella-maltrace-2027.01.02-{tenant}");
        let behind = "stellar-index-v1-maltrace-58f769ef14574c80b6190ba9315327e9-6483248fc6c606c10cc6706f-2026.12.21-000157";
        let old = "aella-maltrace-1604880116927-";
        let p = json!({"selected_tenant_id":tenant,"include_source":true});
        let good = json!({"source":{"orig_index":asked,"orig_id":"raw="},"original_event":{"state":"read","index":asked,"id":"raw=",
            "record_family":"idps","tenantid":tenant,"read_from":behind,"former_index":old,
            "source":{"tenantid":tenant,"stellar_index_id":old}}});
        assert!(valid_original_event(&p, &good));
        let with = |path: &str, value: Value| {
            let mut v = good.clone();
            *v.pointer_mut(path).unwrap() = value;
            v
        };
        assert!(valid_original_event(
            &p,
            &with("/original_event/read_from", json!(asked))
        ));
        let other = "2".repeat(32);
        for (path, value) in [
            // Another tenant, in the record, in the answer or in the place that was asked for.
            ("/original_event/source/tenantid", json!(other)),
            ("/original_event/tenantid", json!(other)),
            (
                "/original_event/index",
                json!(format!("aella-maltrace-2027.01.02-{other}")),
            ),
            // Another record.
            ("/original_event/id", json!("other=")),
            // A place that is not the one asked for.
            (
                "/original_event/read_from",
                json!(behind.replace("maltrace", "adr")),
            ),
            (
                "/original_event/read_from",
                json!(format!("aella-maltrace-2027.01.02-{other}")),
            ),
            (
                "/original_event/read_from",
                json!("stellar-index-v1-maltrace-*"),
            ),
            ("/original_event/read_from", Value::Null),
            // An old name that the record does not have, or none.
            (
                "/original_event/former_index",
                json!("aella-maltrace-2022.07.06-"),
            ),
            (
                "/original_event/source/stellar_index_id",
                json!("aella-maltrace-2022.07.06-"),
            ),
            ("/original_event/source/stellar_index_id", Value::Null),
        ] {
            assert!(
                !valid_original_event(&p, &with(path, value.clone())),
                "{path} {value}"
            );
        }
        for key in ["read_from", "former_index"] {
            let mut v = good.clone();
            v["original_event"].as_object_mut().unwrap().remove(key);
            assert!(!valid_original_event(&p, &v), "{key}");
        }
        // One that names the place it was asked for at says nothing of an old one.
        let mut v = with("/original_event/source/stellar_index_id", json!(asked));
        assert!(!valid_original_event(&p, &v));
        let event = v["original_event"].as_object_mut().unwrap();
        event.remove("read_from");
        event.remove("former_index");
        assert!(valid_original_event(&p, &v));
    }

    #[test]
    fn observed_ser_composite_is_bound_to_exact_index() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let index = "aella-ser-fixture";
        let id = format!(
            "12345678-1234-4123-8123-123456789abc1797468000000-{}",
            STANDARD.encode(index)
        );
        let p = json!({"selected_tenant_id":"tenant-a","id":id,"index":index});
        let good = json!({"status":"OK","data":{"id":id,"index":index,"timestamp":1000,
            "selected_tenant_id":"tenant-a","tenantid":"tenant-a","execution_authority":"unverified"}});
        assert!(valid_result("internal.soc.selected_alert", &p, &good));
        let mut bad = p.clone();
        bad["index"] = json!("aella-ser-other");
        assert!(!input_ok("internal.soc.selected_alert", &bad));
        bad = p.clone();
        bad["id"] = json!("a=b");
        assert!(!input_ok("internal.soc.selected_alert", &bad));
        assert!(!input_ok(
            "internal.soc.selected_case",
            &json!({"selected_tenant_id":"tenant-a","id":id})
        ));
    }

    #[test]
    fn selected_source_is_bound_to_exact_reference_and_requested_shape() {
        let p = SocRead::SelectedAlertSource {
            tenant: "tenant-a",
            id: "a",
            index: "aella-ser-fixture",
        }
        .input()
        .unwrap()["parameters"]
            .clone();
        let good = json!({"status":"OK","data":{"id":"a","index":"aella-ser-fixture","timestamp":1000,"score":80,
            "selected_tenant_id":"tenant-a","tenantid":"tenant-a","execution_authority":"unverified",
            "source_fidelity":"native_json","source":{"tenantid":"tenant-a","timestamp":1000,"score":80,"nested":{"items":[1,2]}}}});
        assert!(valid_result("internal.soc.selected_alert", &p, &good));
        for (path, v) in [
            ("/data/source/tenantid", json!("foreign")),
            ("/data/source/timestamp", json!(1001)),
            ("/data/source/score", json!(81)),
            ("/data/source/nested", json!("x".repeat(131072))),
        ] {
            let mut bad = good.clone();
            *bad.pointer_mut(path).unwrap() = v;
            assert!(!valid_result("internal.soc.selected_alert", &p, &bad));
        }
        let mut minimal = p.clone();
        minimal.as_object_mut().unwrap().remove("include_source");
        assert!(!valid_result(
            "internal.soc.selected_alert",
            &minimal,
            &good
        ));
        // Without the record, what a person asks first comes along, and nothing beside it.
        let mut plain = good.clone();
        let data = plain["data"].as_object_mut().unwrap();
        data.remove("source");
        data.remove("source_fidelity");
        assert!(valid_result(
            "internal.soc.selected_alert",
            &minimal,
            &plain
        ));
        plain["data"]["facts"] = json!({"name":"Port Scan","status":"New","event_score":54,"score":60,
            "source":{"ip":"192.0.2.1","host":"lab","port":51000}});
        assert!(valid_result(
            "internal.soc.selected_alert",
            &minimal,
            &plain
        ));
        for (path, v) in [
            ("/data/facts/event_score", json!("54")),
            ("/data/facts/name", json!("")),
            ("/data/facts/source", json!({"other":"x"})),
            ("/data/facts", json!({"unknown":1})),
        ] {
            let mut bad = plain.clone();
            *bad.pointer_mut(path).unwrap() = v;
            assert!(
                !valid_result("internal.soc.selected_alert", &minimal, &bad),
                "{path}"
            );
        }
        // Beside the whole record there is no second telling of it.
        let mut twice = good.clone();
        twice["data"]["facts"] = json!({"score":80});
        assert!(!valid_result("internal.soc.selected_alert", &p, &twice));
    }

    #[test]
    fn selected_event_and_alert_scope_is_independently_checked() {
        let input = SocRead::SelectedEvents {
            tenant: "tenant-a",
            start: 1000,
            end: 2000,
            limit: 5,
            offset: 0,
            min_score: Some(70.0),
        }
        .input()
        .unwrap();
        let p = &input["parameters"];
        let mut body = json!({"status":"OK","data":{"selected_tenant_id":"tenant-a","execution_authority":"unverified",
          "items":[{"timestamp":1500,"tenantid":"tenant-a","score":80}],"window_start":1000,"window_end":2000,
          "offset":0,"limit":5,"pagination":"unstable_snapshot","completeness":"unverified"}});
        assert!(valid_result("internal.soc.selected_events", p, &body));
        body["data"]["items"][0]["tenantid"] = json!("tenant-b");
        assert!(!valid_result("internal.soc.selected_events", p, &body));
        let input = SocRead::SelectedAlert {
            tenant: "tenant-a",
            id: "event-1",
            index: "aella-ser-fixture",
        }
        .input()
        .unwrap();
        let p = &input["parameters"];
        let mut body = json!({"status":"OK","data":{"selected_tenant_id":"tenant-a","tenantid":"tenant-a",
          "execution_authority":"unverified","id":"event-1","index":"aella-ser-fixture","timestamp":1500}});
        assert!(valid_result("internal.soc.selected_alert", p, &body));
        body["data"]["tenantid"] = json!("tenant-b");
        assert!(!valid_result("internal.soc.selected_alert", p, &body));
    }

    #[test]
    fn selected_investigation_revalidates_every_nested_evidence_boundary() {
        let input = SocRead::SelectedInvestigation {
            tenant: "tenant-a",
            case_id: "case-1",
            alert: ("alert-1", "aella-ser-fixture"),
            start: 1000,
            end: 2000,
            min_score: Some(70.0),
            include_source: false,
        }
        .input()
        .unwrap();
        let p = &input["parameters"];
        let body = json!({"status":"OK","data":{"selected_tenant_id":"tenant-a","relationship":"observed",
            "snapshot":"non_atomic","completeness":"unverified","execution_authority":"unverified",
            "case":{"id":"case-1","cust_id":"tenant-a","status":"New","severity":"Low","alert_count":1,
                "selected_tenant_id":"tenant-a","organization_evidence":"not_returned","execution_authority":"unverified",
                "related_alert":{"id":"alert-1","index":"aella-ser-fixture"}},
            "alert":{"id":"alert-1","index":"aella-ser-fixture","timestamp":1500,"score":80,
                "tenantid":"tenant-a","selected_tenant_id":"tenant-a","execution_authority":"unverified"},
            "collection":{"selected_tenant_id":"tenant-a","execution_authority":"unverified","timeline_basis":"retained_rows",
                "items":[{"timestamp":1500,"tenantid":"tenant-a","score":80,"alert":{"id":"alert-1","index":"aella-ser-fixture"}}],
                "window_start":1000,"window_end":2000,"completeness":"unverified","collected":1,"pages":1,"duplicates":0,"unkeyed":0,
                "coverage":"unverified","reason":"coverage_unproven","pagination":"unstable_snapshot",
                "timeline":{"items":[{"minute_start":0,"event_count":1}],"window_start":1000,"window_end":2000,"completeness":"unverified"}}}});
        let verify = |v: &Value| valid_result("internal.soc.selected_investigation", p, v);
        assert!(verify(&body));
        let mut source_p = p.clone();
        source_p["include_source"] = json!(true);
        let mut source_body = body.clone();
        source_body["data"]["alert"]["source"] =
            json!({"timestamp":1500,"tenantid":"tenant-a","score":80,"event_name":"fixture"});
        source_body["data"]["alert"]["source_fidelity"] = json!("native_json");
        let source_verify =
            |v: &Value| valid_result("internal.soc.selected_investigation", &source_p, v);
        assert!(source_verify(&source_body));
        assert!(!source_verify(&body));
        assert!(!verify(&source_body));
        source_body["data"]["alert"]["source"]["tenantid"] = json!("tenant-b");
        assert!(!source_verify(&source_body));
        let mut invalid_p = source_p.clone();
        invalid_p["include_source"] = json!(false);
        assert!(!input_ok("internal.soc.selected_investigation", &invalid_p));
        for (pointer, replacement) in [
            ("/data/selected_tenant_id", json!("tenant-b")),
            ("/data/case/cust_id", json!("tenant-b")),
            ("/data/case/related_alert/id", json!("other")),
            ("/data/case/alert_count", json!(0)),
            ("/data/alert/tenantid", json!("tenant-b")),
            ("/data/alert/timestamp", json!(2001)),
            ("/data/collection/items/0/tenantid", json!("tenant-b")),
            ("/data/collection/items/0/score", json!(69)),
            ("/data/collection/timeline/items/0/event_count", json!(2)),
            ("/data/collection/collected", json!(2)),
            ("/data/relationship", json!("inferred")),
            ("/data/snapshot", json!("atomic")),
            ("/data/completeness", json!("complete")),
            ("/data/execution_authority", json!("granted")),
        ] {
            let mut bad = body.clone();
            *bad.pointer_mut(pointer).unwrap() = replacement;
            assert!(!verify(&bad), "{pointer}");
        }
        let mut missing = body.clone();
        missing["data"]["case"]
            .as_object_mut()
            .unwrap()
            .remove("related_alert");
        assert!(!verify(&missing));
    }

    #[test]
    fn selected_case_alerts_checks_scope_counts_order_and_coverage() {
        let input = SocRead::SelectedCaseAlerts {
            tenant: "tenant-a",
            id: "case-1",
        }
        .input()
        .unwrap();
        let p = &input["parameters"];
        let item = |id: &str| json!({"id":id,"index":"aella-ser-fixture","timestamp":1000,"selected_tenant_id":"tenant-a","tenantid":"tenant-a","execution_authority":"unverified"});
        let body = json!({"status":"OK","data":{"id":"case-1","cust_id":"tenant-a","status":"New","severity":"Low","alert_count":2,
            "selected_tenant_id":"tenant-a","organization_evidence":"matched","execution_authority":"unverified",
            "associated_alerts":[item("a"),item("b")],"observed_association_count":2,"association_coverage":"count_matched",
            "offset":0,"relation_revision":"a".repeat(64),"next_offset":null,"snapshot":"non_atomic","completeness":"unverified"}});
        let verify = |value: &Value| valid_result("internal.soc.selected_case_alerts", p, value);
        assert!(verify(&body));
        for (path, replacement) in [
            ("/data/associated_alerts/1/tenantid", json!("tenant-b")),
            ("/data/associated_alerts/1/id", json!("a")),
            ("/data/associated_alerts/0/id", json!("z")),
            ("/data/associated_alerts/1/index", json!("other")),
            (
                "/data/associated_alerts/1/execution_authority",
                json!("granted"),
            ),
            ("/data/observed_association_count", json!(1)),
            ("/data/alert_count", json!(1)),
            ("/data/completeness", json!("complete")),
            ("/data/association_coverage", json!("partial")),
        ] {
            let mut bad = body.clone();
            *bad.pointer_mut(path).unwrap() = replacement;
            assert!(!verify(&bad), "{path}");
        }
        let mut partial = body.clone();
        partial["data"]["alert_count"] = json!(21);
        partial["data"]["association_coverage"] = json!("partial");
        assert!(verify(&partial));
        // PoC APAC, salesdemo: one Alert lies in the index behind the dated one, another could not be read and is told so.
        let backing = "stellar-index-v1-ser-58f769ef14574c80b6190ba9315327e9-6483248fc6c606c10cc6706f-2026.12.31-000105";
        let mut told = body.clone();
        told["data"]["associated_alerts"] = json!([item("a")]);
        told["data"]["associated_alerts"][0]["index"] = json!(backing);
        told["data"]["associated_alerts"][0]["id"] =
            json!("1c7fd84d-b0a9-4f99-9af9-df59b93005391753884617446-YWVs==1798855202eb6f0b");
        told["data"]["association_coverage"] = json!("partial");
        assert!(!verify(&told), "an Alert that is not told is missed");
        told["data"]["unread_alerts"] = json!([{"id":"b","index":"aella-ser-2024.09.16-59125044","reason":"place_names_another_tenant"}]);
        assert!(verify(&told));
        for (path, replacement) in [
            ("/data/unread_alerts", json!([])),
            ("/data/unread_alerts/0/reason", json!("some other reason")),
            ("/data/unread_alerts/0/id", json!("a\nb")),
            ("/data/association_coverage", json!("count_matched")),
            ("/data/associated_alerts/0/id", json!("a/b")),
            ("/data/associated_alerts/0/tenantid", json!("tenant-b")),
            (
                "/data/associated_alerts/0/index",
                json!("stellar-index-v1-adr-a-2026.12.31-000105"),
            ),
        ] {
            let mut bad = told.clone();
            *bad.pointer_mut(path).unwrap() = replacement;
            assert!(!verify(&bad), "{path}");
        }
        let with_source = json!({"selected_tenant_id":"tenant-a","id":"case-1","include_source":true,"offset":0,"expected_revision":"a".repeat(64)});
        assert!(
            !valid_result("internal.soc.selected_case_alerts", &with_source, &told),
            "evidence is whole or none"
        );
        let whole = |count: u64, unread: Value| {
            let mut data = json!({"id":"case-1","selected_tenant_id":"tenant-a","relation_revision":"a".repeat(64),"pages":[told["data"]],
                "verified_alert_count":count,"reported_alert_count":2,"observed_association_count":2,"association_coverage":"partial",
                "snapshot":"non_atomic","completeness":"unverified","execution_authority":"unverified"});
            if !unread.is_null() {
                data["unread_alert_count"] = unread;
            }
            valid_result(
                "internal.soc.selected_case_inventory",
                p,
                &json!({"status":"OK","data":data}),
            )
        };
        assert!(whole(1, json!(1)));
        assert!(!whole(2, Value::Null) && !whole(1, Value::Null) && !whole(2, json!(1)));
        let revision = "a".repeat(64);
        let page = SocRead::SelectedCaseAlertsPage {
            tenant: "tenant-a",
            id: "case-1",
            offset: 20,
            revision: &revision,
        }
        .input()
        .unwrap();
        let mut last = body.clone();
        last["data"]["alert_count"] = json!(21);
        last["data"]["observed_association_count"] = json!(21);
        last["data"]["offset"] = json!(20);
        last["data"]["associated_alerts"] = json!([item("last")]);
        last["data"]["association_coverage"] = json!("partial");
        assert!(valid_result(
            "internal.soc.selected_case_alerts",
            &page["parameters"],
            &last
        ));
        last["data"]["relation_revision"] = json!("b".repeat(64));
        assert!(!valid_result(
            "internal.soc.selected_case_alerts",
            &page["parameters"],
            &last
        ));
        assert!(SocRead::SelectedCaseAlerts {
            tenant: "all-tenants",
            id: "case-1"
        }
        .input()
        .is_none());
    }

    #[test]
    fn selected_case_inventory_recomputes_every_page_and_rejects_cross_page_drift() {
        let p = json!({"selected_tenant_id":"tenant-a","id":"case-1"});
        let row = |n: u64| {
            json!({"id":format!("alert-{n:03}"),"index":"aella-ser-fixture","timestamp":1000,
            "selected_tenant_id":"tenant-a","tenantid":"tenant-a","execution_authority":"unverified"})
        };
        let page = |offset: u64, rows: Vec<Value>, next: Value| {
            json!({"id":"case-1","cust_id":"tenant-a","status":"New","severity":"High",
            "alert_count":21,"selected_tenant_id":"tenant-a","organization_evidence":"matched","execution_authority":"unverified",
            "associated_alerts":rows,"observed_association_count":21,"association_coverage":"partial",
            "offset":offset,"relation_revision":"a".repeat(64),"next_offset":next,"snapshot":"non_atomic","completeness":"unverified"})
        };
        let first = page(0, (0..20).map(row).collect(), json!(20));
        let last = page(20, vec![row(20)], Value::Null);
        let body = json!({"status":"OK","data":{"id":"case-1","selected_tenant_id":"tenant-a","relation_revision":"a".repeat(64),
            "pages":[first,last],"verified_alert_count":21,"reported_alert_count":21,"observed_association_count":21,
            "association_coverage":"count_matched","snapshot":"non_atomic","completeness":"unverified","execution_authority":"unverified"}});
        let verify = |v: &Value| valid_result("internal.soc.selected_case_inventory", &p, v);
        assert!(verify(&body));
        for (path, value) in [
            ("/data/pages/1/associated_alerts/0/id", json!("alert-019")),
            (
                "/data/pages/1/associated_alerts/0/tenantid",
                json!("tenant-b"),
            ),
            ("/data/pages/1/status", json!("Resolved")),
            ("/data/pages/1/offset", json!(19)),
            ("/data/pages/1/relation_revision", json!("b".repeat(64))),
            ("/data/verified_alert_count", json!(20)),
            ("/data/completeness", json!("complete")),
        ] {
            let mut bad = body.clone();
            *bad.pointer_mut(path).unwrap() = value;
            assert!(!verify(&bad), "{path}");
        }
        let mut truncated = body.clone();
        truncated["data"]["pages"].as_array_mut().unwrap().pop();
        assert!(!verify(&truncated));
        let mut partial = body.clone();
        partial["data"]["reported_alert_count"] = json!(22);
        partial["data"]["association_coverage"] = json!("partial");
        for page in partial["data"]["pages"].as_array_mut().unwrap() {
            page["alert_count"] = json!(22);
        }
        assert!(verify(&partial));
    }

    #[test]
    fn selected_case_scope_is_independently_checked() {
        let input = SocRead::SelectedCase {
            tenant: "tenant-a",
            id: "case-1",
        }
        .input()
        .unwrap();
        let p = &input["parameters"];
        let mut body = json!({"status":"OK","data":{"id":"case-1","cust_id":"tenant-a","status":"New","severity":"Low","alert_count":1,
            "selected_tenant_id":"tenant-a","organization_evidence":"not_returned","execution_authority":"unverified"}});
        assert!(valid_result("internal.soc.selected_case", p, &body));
        body["data"]["cust_id"] = json!("tenant-b");
        assert!(!valid_result("internal.soc.selected_case", p, &body));
        body["data"]["cust_id"] = json!("tenant-a");
        body["data"]["organization_evidence"] = json!("inferred");
        assert!(!valid_result("internal.soc.selected_case", p, &body));
        let input = SocRead::SelectedCases("tenant-a").input().unwrap();
        let p = &input["parameters"];
        let mut body = json!({"status":"OK","data":{"selected_tenant_id":"tenant-a","items":[{"_id":"case-1","name":"Case","status":"New","severity":"Low",
            "score":30,"created_at":1000,"cust_id":"tenant-a","organization_evidence":"not_returned"}],"observed_count":1,
            "total":1,"offset":0,"has_more":false,"window":{"from_created_at":0,"to_created_at":86400000,"defaulted":true},
            "coverage":"tenant_filtered_window","completeness":"unverified","pagination":"unstable_snapshot","snapshot":"non_atomic","execution_authority":"unverified"}});
        assert!(valid_result("internal.soc.selected_cases", p, &body));
        let op = "internal.soc.selected_cases";
        let mut outside = body.clone();
        outside["data"]["items"][0]["created_at"] = json!(86400001);
        assert!(!valid_result(op, p, &outside));
        let mut reversed = body.clone();
        let mut later = body["data"]["items"][0].clone();
        later["_id"] = json!("case-2");
        later["created_at"] = json!(1001);
        reversed["data"]["items"]
            .as_array_mut()
            .unwrap()
            .push(later);
        reversed["data"]["observed_count"] = json!(2);
        reversed["data"]["total"] = json!(2);
        assert!(!valid_result(op, p, &reversed));
        for (more, legacy) in [(false, "complete_for_window"), (true, "partial")] {
            let mut result = body.clone();
            if more {
                result["data"]["total"] = json!(2);
                result["data"]["has_more"] = json!(true);
                result["data"]["next_offset"] = json!(1);
            }
            assert!(valid_result(op, p, &result));
            result["data"]["completeness"] = json!(legacy);
            assert!(!valid_result(op, p, &result));
        }
        let mut page = json!({"selected_tenant_id":"tenant-a","offset":0});
        assert!(input_ok(op, &page));
        assert!(case_page(&page, &body["data"]));
        page["offset"] = json!(1);
        assert!(!input_ok(op, &page));
        let mut later = body["data"].clone();
        later["total"] = json!(2);
        later["offset"] = json!(1);
        assert!(!case_page(&page, &later));
        for key in ["from_created_at", "to_created_at"] {
            let mut partial = page.clone();
            partial[key] = json!(1000);
            assert!(!input_ok(op, &partial));
        }
        body["data"]["reported_total"] = json!(500);
        assert!(!valid_result("internal.soc.selected_cases", p, &body));
        body["data"]
            .as_object_mut()
            .unwrap()
            .remove("reported_total");
        body["data"]["items"][0]["cust_id"] = json!("tenant-b");
        assert!(!valid_result("internal.soc.selected_cases", p, &body));
        assert!(SocRead::SelectedCases("ALL-TENANTS").input().is_none());
    }

    use super::*;
    #[test]
    fn report_recomputes_disjoint_evidence_and_exact_statistics() {
        let input = SocRead::Report {
            start: 0,
            end_exclusive: 3660000,
            min_score: Some(70.0),
        }
        .input()
        .unwrap();
        let p = &input["parameters"];
        let op = input["operation"].as_str().unwrap();
        let leaf = |start: u64, end: u64, id: &str| {
            json!({"window_start":start,"window_end":end,
            "items":[{"timestamp":end,"score":80,"event_type":"dns","alert":{"id":id,"index":"aella-ser-fixture"}}],
            "collected":1,"duplicates":0,"unkeyed":0,"pages":1,"coverage":"unverified","reason":"coverage_unproven",
            "completeness":"unverified","pagination":"unstable_snapshot","timeline":{"window_start":start,"window_end":end,
                "completeness":"unverified","items":[{"minute_start":start,"event_count":MAX_SAFE}]}})
        };
        let data = json!({"status":"OK","data":{"start":0,"end_exclusive":3660000,"min_score":70,
            "windows":[leaf(0,3599999,"e-1"),leaf(3600000,3659999,"e-2")],"coverage":"unverified",
            "snapshot":"non_atomic","completeness":"unverified","summary":{"rows_received":2,"rows_retained":2,
            "duplicates":0,"unkeyed":0,"pages":2,"limited_windows":0,"scored":2,"untyped":0,"other_typed":0,
            "event_types":[{"event_type":"dns","count":2}],"observed_histogram_sum":"18014398509481982"}}});
        assert!(valid_result(op, p, &data));
        for (key, bad) in [
            ("rows_retained", json!(3)),
            ("limited_windows", json!(1)),
            ("observed_histogram_sum", json!("18014398509481983")),
            ("event_types", json!([])),
        ] {
            let mut t = data.clone();
            t["data"]["summary"][key] = bad;
            assert!(!valid_result(op, p, &t), "{key}");
        }
        let mut t = data.clone();
        t["data"]["windows"][1]["items"][0]["alert"]["id"] = json!("e-1");
        assert!(!valid_result(op, p, &t));
        let mut t = data.clone();
        t["data"]["windows"][1]["window_start"] = json!(3599999);
        assert!(!valid_result(op, p, &t));
        let mut t = data.clone();
        t["data"]["min_score"] = json!(null);
        assert!(!valid_result(op, p, &t));
        assert!(SocRead::Report {
            start: 1,
            end_exclusive: 60000,
            min_score: None
        }
        .input()
        .is_none());
        assert!(SocRead::Report {
            start: 0,
            end_exclusive: 14460000,
            min_score: None
        }
        .input()
        .is_none());
    }

    #[test]
    fn collection_count_and_coverage_independent_validation() {
        let input = SocRead::Collection {
            start: 1000,
            end: 2000,
            min_score: Some(70.0),
        }
        .input()
        .unwrap();
        let p = &input["parameters"];
        let op = input["operation"].as_str().unwrap();
        let mut rows=(0..50).map(|i|json!({"timestamp":1800,"score":80,"alert":{"id":format!("e{i}"),"index":"aella-ser-fixture"}})).collect::<Vec<_>>();
        rows.push(json!({"timestamp":1700,"score":80}));
        let data = json!({"status":"OK","data":{"items":rows,"collected":51,"pages":2,"duplicates":1,"unkeyed":1,"coverage":"unverified","reason":"coverage_unproven","window_start":1000,"window_end":2000,"completeness":"unverified","pagination":"unstable_snapshot","timeline":{"items":[{"minute_start":0,"event_count":1000}],"window_start":1000,"window_end":2000,"completeness":"unverified"}}});
        assert!(valid_result(op, p, &data));
        for (key, bad) in [
            ("collected", json!(50)),
            ("pages", json!(3)),
            ("duplicates", json!(50)),
            ("unkeyed", json!(0)),
            ("coverage", json!("complete")),
            ("reason", json!("page_limit")),
        ] {
            let mut tampered = data.clone();
            tampered["data"][key] = bad;
            assert!(!valid_result(op, p, &tampered), "{key}");
        }
        let mut tampered = data.clone();
        tampered["data"]["items"][50]["timestamp"] = json!(1900);
        assert!(!valid_result(op, p, &tampered));
        let mut tampered = data.clone();
        tampered["data"]["items"][49] = tampered["data"]["items"][0].clone();
        assert!(!valid_result(op, p, &tampered));
        let mut full = data.clone();
        full["data"]["items"]=json!((0..500).map(|i|json!({"timestamp":1800,"score":80,"alert":{"id":format!("e{i}"),"index":"aella-ser-fixture"}})).collect::<Vec<_>>());
        full["data"]["collected"] = json!(500);
        full["data"]["duplicates"] = json!(0);
        full["data"]["unkeyed"] = json!(0);
        full["data"]["pages"] = json!(10);
        full["data"]["coverage"] = json!("partial");
        full["data"]["reason"] = json!("page_limit");
        assert!(valid_result(op, p, &full));
        full["data"]["coverage"] = json!("unverified");
        full["data"]["reason"] = json!("coverage_unproven");
        assert!(!valid_result(op, p, &full));
    }

    #[test]
    fn typed_requests_and_semantic_result_denials() {
        let input = SocRead::Investigation {
            case_id: "case-1",
            alert: ("alert-1", "aella-ser-fixture"),
            start: 1000,
            end: 2000,
            limit: 10,
            min_score: Some(70.0),
        }
        .input()
        .unwrap();
        let p = &input["parameters"];
        let mut data = json!({"status":"OK","data":{"case":{"id":"case-1","cust_id":"tenant-1","status":"New","severity":"High","alert_count":1,"related_alert":p["alert"]},
      "alert":{"id":"alert-1","index":"aella-ser-fixture","timestamp":1500},"events":{"items":[{"timestamp":1600,"score":80},{"timestamp":1400,"score":72}],"window_start":1000,"window_end":2000,"offset":0,"limit":10,"pagination":"unstable_snapshot","completeness":"unverified"},
      "timeline":{"items":[{"minute_start":0,"event_count":2}],"window_start":1000,"window_end":2000,"completeness":"unverified"},"relationship":"observed","snapshot":"non_atomic","completeness":"unverified"}});
        let op = input["operation"].as_str().unwrap();
        assert!(valid_result(op, p, &data));
        for (field, bad) in [
            ("relationship", json!("inferred")),
            ("snapshot", json!("atomic")),
            ("completeness", json!("complete")),
        ] {
            let mut invalid = data.clone();
            invalid["data"][field] = bad;
            assert!(!valid_result(op, p, &invalid));
        }
        data["data"]["events"]["items"][1]["score"] = json!(69);
        assert!(!valid_result(op, p, &data));
        assert!(SocRead::Events {
            start: 1,
            end: 2,
            limit: 50,
            offset: 499,
            min_score: None
        }
        .input()
        .is_none());
        assert!(SocRead::Alert {
            id: "alert",
            index: "aella-ser-*"
        }
        .input()
        .is_none());
        assert!(SocRead::Timeline {
            start: 1,
            end: 2,
            min_score: Some(f64::NAN)
        }
        .input()
        .is_none());
    }
}
