//! Member-scoped routing for the first reviewed Native DP read slice.
//! The browser worker remains the sole holder of the native sign-in.
mod ath_observation;
mod config_review;
mod intent;
#[allow(unused_imports)]
pub(crate) use config_review::{ConfigKind, ConfigReview, ConfigTarget};
mod soc;
pub(crate) use ath_observation::{
    ath_threshold_study, compare_historical_previews, load_ath_continuity,
    valid_hypothetical_thresholds, AthObservation, AthReadiness, HistoricalPreview,
    PreviewRevision,
};
pub(crate) use intent::{validate_inspection, NativeScheduleTransport, ScheduleExecution};
pub(crate) use soc::{
    case_comment_room, load_alert_comment_observation, load_alert_comment_observation_page,
    load_alert_comment_observations, load_alert_comment_plans, load_analysis_review,
    load_case_comment_plan, load_case_evidence_prefix, load_original_reference_projection,
    load_period_source_followup, load_selected_report_period, load_soc_handoff,
    load_source_followup, package_from_receipts, read_admitted_analysis, valid_ser_source_batch,
    valid_source_bundle, verify_soc_handoff, writeback_capabilities, AlertCommentObservation,
    AnalysisSource, NativeSourceWitness, SocRead, SourceFollowup, DURABLE_ANALYSIS_REVIEW_LIMIT,
    INLINE_ANALYSIS_REVIEW_LIMIT, MAX_SER_SOURCE_BATCH, SOURCES_AT_ONCE,
};

use crate::{
    pages::{self, Bounds},
    tools::{self, PageCall, PageOutcome, Plane},
};
use reach_gateway::{
    mcp::BindingReply,
    sites::{Kind, Site},
};
use serde_json::{json, Value};
use std::time::Instant;
use uuid::Uuid;

pub(crate) fn eligible(site: &Site) -> bool {
    site.kind == Kind::Dp
        && site
            .account
            .as_ref()
            .is_some_and(|account| !account.is_empty())
}

fn status(code: &str) -> BindingReply {
    BindingReply::Status(tools::status(code))
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub(crate) use intent::object_change::{creates as change_creates, preview as change_preview};
/// Every object change this build can plan. Each one is opened by its own name.
pub(crate) const CHANGE_ACTIONS: [&str; 15] = [
    "ath.edit",
    "ath.enable",
    "ath.disable",
    "ath.clone",
    "ath.delete",
    "ath.run",
    "query.create",
    "query.edit",
    "query.clone",
    "query.delete",
    "case.tags",
    "alert.status",
    "alert.tag",
    "alert_type.create",
    "alert_type.delete",
];
pub(super) fn valid_selected_tenant(id: &str) -> bool {
    valid_id(id)
        && !["all", "all-tenants", "all_tenants", "root", "root_tenant"]
            .contains(&id.to_ascii_lowercase().as_str())
}
fn valid_watcher_handle(id: &str) -> bool {
    id.len() == 24
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn valid_revision(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn valid_preview_window(start: u64, end: u64) -> bool {
    end > start && end - start <= 3600000 && end <= crate::now() && end <= 9_007_199_254_740_991
}

/// Private typed inventory route, not the public MCP operation catalog.
#[allow(dead_code)]
pub(crate) enum AthRead<'a> {
    SavedQueries,
    SelectedQueries(&'a str),
    SelectedWatchers(&'a str),
    SelectedLifecycle {
        tenant: &'a str,
        id: &'a str,
        desired_active: bool,
        expected_revision: Option<&'a str>,
    },
    SelectedWatcher {
        tenant: &'a str,
        id: &'a str,
    },
    SelectedQuery {
        tenant: &'a str,
        id: &'a str,
    },
    SelectedQueryDefinition {
        tenant: &'a str,
        id: &'a str,
    },
    SelectedWatcherReferences {
        tenant: &'a str,
        id: &'a str,
    },
    SelectedQueryReview {
        tenant: &'a str,
        id: &'a str,
        profile_revision: Option<&'a str>,
    },
    PlanSavedQuery {
        name: &'a str,
        event_type: &'a str,
    },
    PlanInactiveWatcher {
        name: &'a str,
        query_id: &'a str,
        interval_minutes: u64,
        minimum_hits: u64,
    },
    PlanManualRun {
        id: &'a str,
        expected_name: &'a str,
        definition_revision: &'a str,
    },
    PinnedPreview {
        id: &'a str,
        start: u64,
        end: u64,
        query_revision: &'a str,
        definition_revision: Option<&'a str>,
        profile_revision: Option<&'a str>,
    },
    QueryDependencies {
        id: &'a str,
        query_revision: &'a str,
    },
    Lifecycle {
        id: &'a str,
        definition_revision: &'a str,
        query_revision: &'a str,
        expected_active: bool,
    },
    SavedQuery(&'a str),
    SavedDefinition(&'a str),
    Watchers,
    Watcher(&'a str),
    WatcherDefinition(&'a str),
    RunHistory {
        id: &'a str,
        manual: bool,
    },
}
impl AthRead<'_> {
    #[allow(dead_code)]
    pub(crate) fn input(self) -> Option<Value> {
        let (operation, parameters) = match self {
            Self::SavedQueries => ("query.saved.list", json!({})),
            Self::SelectedQueries(id) if valid_selected_tenant(id) => (
                "internal.query.selected_inventory",
                json!({"selected_tenant_id":id}),
            ),
            Self::PlanSavedQuery { name, event_type } => {
                let p = json!({"name":name,"event_type":event_type});
                if !intent::valid_creation_input("internal.query.create.plan", &p) {
                    return None;
                }
                ("internal.query.create.plan", p)
            }
            Self::PlanInactiveWatcher {
                name,
                query_id,
                interval_minutes,
                minimum_hits,
            } => {
                let p = json!({"name":name,"query_id":query_id,"interval_minutes":interval_minutes,"minimum_hits":minimum_hits});
                if !intent::valid_creation_input("internal.ath.create.plan", &p) {
                    return None;
                }
                ("internal.ath.create.plan", p)
            }
            Self::PlanManualRun {
                id,
                expected_name,
                definition_revision,
            } if valid_id(id)
                && !expected_name.is_empty()
                && expected_name.trim() == expected_name
                && expected_name.len() <= 256
                && !expected_name.chars().any(char::is_control)
                && definition_revision.len() == 64
                && definition_revision
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
            {
                (
                    "internal.ath.manual.plan",
                    json!({"id":id,"expected_name":expected_name,"definition_revision":definition_revision}),
                )
            }
            Self::PinnedPreview {
                id,
                start,
                end,
                query_revision,
                definition_revision,
                profile_revision,
            } if valid_id(id)
                && valid_preview_window(start, end)
                && valid_revision(query_revision)
                && definition_revision.is_none_or(valid_revision)
                && profile_revision.is_none_or(valid_revision) =>
            {
                let mut p =
                    json!({"id":id,"start":start,"end":end,"query_revision":query_revision});
                if let Some(revision) = profile_revision {
                    p["profile_revision"] = json!(revision);
                }
                if let Some(revision) = definition_revision {
                    p["definition_revision"] = json!(revision);
                }
                (
                    if definition_revision.is_some() {
                        "internal.ath.query.preview"
                    } else {
                        "internal.query.saved.test"
                    },
                    p,
                )
            }
            Self::Lifecycle {
                id,
                definition_revision,
                query_revision,
                expected_active,
            } if valid_id(id)
                && valid_revision(definition_revision)
                && valid_revision(query_revision) =>
            {
                (
                    "internal.ath.lifecycle",
                    json!({"id":id,"definition_revision":definition_revision,
                    "query_revision":query_revision,"expected_active":expected_active}),
                )
            }
            Self::QueryDependencies { id, query_revision }
                if valid_id(id) && valid_revision(query_revision) =>
            {
                (
                    "internal.query.dependencies",
                    json!({"id":id,"query_revision":query_revision}),
                )
            }
            Self::SelectedLifecycle {
                tenant,
                id,
                desired_active,
                expected_revision,
            } if valid_selected_tenant(tenant)
                && valid_watcher_handle(id)
                && expected_revision.is_none_or(valid_revision) =>
            {
                let mut p =
                    json!({"selected_tenant_id":tenant,"id":id,"desired_active":desired_active});
                if let Some(revision) = expected_revision {
                    p["expected_revision"] = json!(revision);
                }
                ("internal.ath.selected_lifecycle", p)
            }
            Self::SelectedWatchers(tenant) if valid_selected_tenant(tenant) => (
                "internal.ath.selected_inventory",
                json!({"selected_tenant_id":tenant}),
            ),
            Self::SelectedWatcher { tenant, id }
                if valid_selected_tenant(tenant) && valid_watcher_handle(id) =>
            {
                (
                    "internal.ath.selected_detail",
                    json!({"selected_tenant_id":tenant,"id":id}),
                )
            }
            Self::SelectedQuery { tenant, id } if valid_selected_tenant(tenant) && valid_id(id) => {
                (
                    "internal.query.selected_detail",
                    json!({"selected_tenant_id":tenant,"id":id}),
                )
            }
            Self::SelectedQueryDefinition { tenant, id }
                if valid_selected_tenant(tenant) && valid_id(id) =>
            {
                (
                    "internal.query.selected_definition",
                    json!({"selected_tenant_id":tenant,"id":id}),
                )
            }
            Self::SelectedWatcherReferences { tenant, id }
                if valid_selected_tenant(tenant) && valid_watcher_handle(id) =>
            {
                (
                    "internal.ath.selected_references",
                    json!({"selected_tenant_id":tenant,"id":id}),
                )
            }
            Self::SelectedQueryReview {
                tenant,
                id,
                profile_revision,
            } if valid_selected_tenant(tenant)
                && valid_id(id)
                && profile_revision.is_none_or(valid_revision) =>
            {
                let mut p = json!({"selected_tenant_id":tenant,"id":id});
                if let Some(rev) = profile_revision {
                    p["profile_revision"] = json!(rev);
                }
                ("internal.query.selected_review", p)
            }
            Self::SavedQuery(id) if valid_id(id) => ("query.saved.detail", json!({"id":id})),
            Self::SavedDefinition(id) if valid_id(id) => {
                ("query.saved.definition", json!({"id":id}))
            }
            Self::WatcherDefinition(id) if valid_id(id) => {
                ("ath.definition.read", json!({"id":id}))
            }
            Self::Watchers => ("alert.watcher.list", json!({})),
            Self::Watcher(id) if valid_id(id) => ("alert.watcher.detail", json!({"id":id})),
            Self::RunHistory { id, manual } if valid_id(id) => (
                "ath.run.history",
                json!({"id":id,"kind":if manual {"manual"} else {"scheduled"}}),
            ),
            _ => return None,
        };
        Some(json!({"operation":operation,"parameters":parameters}))
    }
}

/// Independent Core validation of the public fixed-account preview projection.
fn public_preview_result(body: &Value, ath: bool, id: &str, start: u64, end: u64) -> bool {
    let d = &body["data"];
    body.as_object().is_some_and(|o| o.len() == 2)
        && d.as_object()
            .is_some_and(|o| o.len() == if ath { 8 } else { 6 })
        && d["id"] == id
        && d["window_start"] == start
        && d["window_end"] == end
        && d["completeness"] == "unverified"
        && d["reported_total"].as_u64().is_some_and(|n| {
            n <= 9_007_199_254_740_991
                && d["match_observed"] == json!(n > 0)
                && (!ath
                    || d["minimum_hits"].as_u64().is_some_and(|h| {
                        h > 0 && h <= 9_007_199_254_740_991 && d["threshold_met"] == json!(n >= h)
                    }))
        })
}

pub(crate) fn source(v: &Value) -> Option<AnalysisSource<'_>> {
    Some(AnalysisSource {
        id: v["id"].as_str().filter(|id| valid_id(id))?,
        sha256: v["sha256"].as_str().filter(|s| valid_revision(s))?,
    })
}
/// The ID a plan answered with, in its one canonical spelling.
pub(crate) fn request_id(v: &Value) -> Option<Uuid> {
    let text = v.as_str()?;
    Uuid::parse_str(text)
        .ok()
        .filter(|id| !id.is_nil() && id.to_string() == text)
}
fn receipt(v: &Value) -> bool {
    v.as_object().is_some_and(|o| o.len() == 2) && source(v).is_some()
}
fn operation_input(args: &Value) -> Option<Value> {
    if args.as_object()?.len() != 4 || !valid_id(args["page_id"].as_str()?) {
        return None;
    }
    let p = &args["parameters"];
    let tenant = p["selected_tenant_id"]
        .as_str()
        .filter(|t| valid_selected_tenant(t))?;
    match (args["operation_id"].as_str()?, p.as_object()?.len()) {
        ("work.tenant.verify", 1) => {
            Some(json!({"operation":"internal.work.tenant.verify","parameters":p}))
        }
        ("ath.lifecycle", n) if n == 3 + usize::from(p.get("expected_revision").is_some()) => {
            AthRead::SelectedLifecycle {
                tenant,
                id: p["id"].as_str()?,
                desired_active: p["desired_active"].as_bool()?,
                expected_revision: match p.get("expected_revision") {
                    Some(v) => Some(v.as_str()?),
                    None => None,
                },
            }
            .input()
        }
        ("soc.case.list", _) => soc::selected_cases_input(p),
        ("soc.alert.list", _) => soc::selected_alerts_input(p),
        ("soc.case.inventory", 2) => SocRead::SelectedCaseInventory {
            tenant,
            id: p["id"].as_str()?,
        }
        .input(),
        ("soc.alert.detail", n) if n == 3 + usize::from(p.get("include_source").is_some()) => {
            let id = p["id"].as_str()?;
            let index = p["index"].as_str()?;
            // Dated logical SER indexes carry a tenant. Opaque indexes still require
            // an independently validated selected Alert and result tenant.
            if index
                .strip_prefix("aella-ser-")?
                .starts_with(|c: char| c.is_ascii_digit())
            {
                soc::original_input(tenant, id, index)?;
            }
            match p.get("include_source") {
                None | Some(Value::Bool(false)) => {
                    SocRead::SelectedAlert { tenant, id, index }.input()
                }
                Some(Value::Bool(true)) => {
                    SocRead::SelectedAlertSource { tenant, id, index }.input()
                }
                _ => None,
            }
        }
        ("soc.case.evidence", 2) if valid_id(p["id"].as_str()?) => Some(p.clone()),
        ("soc.case.evidence", 4)
            if receipt(&p["target"])
                && p["resume"].is_boolean()
                && p["sources"]
                    .as_array()
                    .is_some_and(|a| (1..=128).contains(&a.len()) && a.iter().all(receipt)) =>
        {
            Some(p.clone())
        }
        ("soc.analysis.admit", 4)
            if receipt(&p["target"])
                && p["sources"]
                    .as_array()
                    .is_some_and(|a| a.len() <= 256 && a.iter().all(receipt))
                && soc::valid_public_analysis(&p["analysis"], tenant) =>
        {
            Some(p.clone())
        }
        ("soc.case.comment.plan", 2) if receipt(&p["analysis"]) => Some(p.clone()),
        ("soc.case.comment.write", n)
            if n == 2 + usize::from(p.get("recover_only").is_some())
                && p.get("recover_only").is_none_or(Value::is_boolean)
                && receipt(&p["plan"])
                || n == 3
                    && p["recover_only"] == true
                    && request_id(&p["request_id"]).is_some() =>
        {
            Some(p.clone())
        }
        ("soc.original_reference", 3) => {
            soc::original_input(tenant, p["id"].as_str()?, p["index"].as_str()?)
        }
        ("ath.create.plan", 6) if intent::valid_selected_ath(p) => Some(p.clone()),
        ("change.plan", _) if intent::object_change::valid_input(p) => Some(p.clone()),
        ("ath.create" | "change.apply", n)
            if n == 2 + usize::from(p.get("recover_only").is_some())
                && p.get("recover_only").is_none_or(Value::is_boolean)
                && receipt(&p["plan"])
                || n == 3
                    && p["recover_only"] == true
                    && request_id(&p["request_id"]).is_some() =>
        {
            Some(p.clone())
        }
        ("ath.inventory", 1) => AthRead::SelectedWatchers(tenant).input(),
        ("ath.detail", 2) => AthRead::SelectedWatcher {
            tenant,
            id: p["id"].as_str()?,
        }
        .input(),
        _ => None,
    }
}

/// The parameters an operation takes besides `selected_tenant_id`: the ones it needs and the ones it may have. An
/// operation with two forms lists each. `None` in the second place means any further field is the operation's own
/// business (`change.plan` names them by object and action).
type Form = (&'static [&'static str], Option<&'static [&'static str]>);
fn operation_forms(operation: &str) -> Option<&'static [Form]> {
    const PLANNED: &[Form] = &[
        (&["plan"], Some(&["recover_only"])),
        (&["request_id", "recover_only"], Some(&[])),
    ];
    Some(match operation {
        "work.tenant.verify" | "ath.inventory" => &[(&[], Some(&[]))],
        "ath.detail" | "soc.case.inventory" => &[(&["id"], Some(&[]))],
        "ath.lifecycle" => &[(&["id", "desired_active"], Some(&["expected_revision"]))],
        "soc.case.list" => &[(&[], Some(&["from_created_at", "to_created_at", "offset"]))],
        "soc.alert.list" => &[(&[], Some(&["start", "end", "limit", "offset", "min_score"]))],
        "soc.alert.detail" => &[(&["id", "index"], Some(&["include_source"]))],
        "soc.original_reference" => &[(&["id", "index"], Some(&[]))],
        "soc.case.evidence" => &[
            (&["id"], Some(&[])),
            (&["target", "sources", "resume"], Some(&[])),
        ],
        "soc.analysis.admit" => &[(&["target", "sources", "analysis"], Some(&[]))],
        "soc.case.comment.plan" => &[(&["analysis"], Some(&[]))],
        "ath.create.plan" => &[(
            &[
                "name",
                "query_id",
                "interval_minutes",
                "minimum_hits",
                "alert",
            ],
            Some(&[]),
        )],
        "change.plan" => &[(&["object", "action"], None)],
        "ath.create" | "change.apply" | "soc.case.comment.write" => PLANNED,
        _ => return None,
    })
}

/// Why `operation_input` refused the arguments, for the caller to correct them: the first thing that is wrong, by name.
/// Nothing was read, sent or changed. It explains a refusal and decides none: what is accepted is `operation_input`'s.
fn operation_fault(args: &Value) -> Value {
    let fault = |reason: String, accepted: Option<Value>| {
        let mut data = json!({"effect": "none", "reason": reason});
        if let Some(accepted) = accepted {
            data["accepted_parameters"] = accepted;
        }
        json!({"status": "INVALID_INPUT", "data": data})
    };
    let Some(object) = args.as_object() else {
        return fault("arguments_not_an_object".into(), None);
    };
    for key in ["site_id", "page_id", "operation_id", "parameters"] {
        if !object.contains_key(key) {
            return fault(format!("missing:{key}"), None);
        }
    }
    if let Some(extra) = object
        .keys()
        .find(|key| !["site_id", "page_id", "operation_id", "parameters"].contains(&key.as_str()))
    {
        return fault(format!("unexpected:{extra}"), None);
    }
    if !args["page_id"].as_str().is_some_and(valid_id) {
        return fault("invalid:page_id".into(), None);
    }
    let Some(operation) = args["operation_id"].as_str() else {
        return fault("invalid:operation_id".into(), None);
    };
    let Some(forms) = operation_forms(operation) else {
        return fault("unknown_operation".into(), None);
    };
    let accepted = Value::Array(
        forms
            .iter()
            .map(|(needed, optional)| {
                json!({
                    "required": std::iter::once("selected_tenant_id").chain(needed.iter().copied()).collect::<Vec<_>>(),
                    "optional": optional.map(|optional| optional.to_vec()),
                })
            })
            .collect(),
    );
    let Some(parameters) = args["parameters"].as_object() else {
        return fault("invalid:parameters".into(), Some(accepted));
    };
    match parameters.get("selected_tenant_id") {
        None => {
            return fault(
                "missing:parameters.selected_tenant_id".into(),
                Some(accepted),
            )
        }
        Some(tenant) if !tenant.as_str().is_some_and(valid_selected_tenant) => {
            return fault(
                "invalid:parameters.selected_tenant_id".into(),
                Some(accepted),
            )
        }
        Some(_) => {}
    }
    // The form the caller most nearly wrote: the one with the fewest of its needed fields missing.
    let missing = |form: &Form| {
        form.0
            .iter()
            .filter(|name| !parameters.contains_key(**name))
            .count()
    };
    let form = forms
        .iter()
        .min_by_key(|form| {
            (
                missing(form),
                std::cmp::Reverse(form.0.len() - missing(form)),
            )
        })
        .expect("an operation has a form");
    if let Some(name) = form.0.iter().find(|name| !parameters.contains_key(**name)) {
        return fault(format!("missing:parameters.{name}"), Some(accepted));
    }
    if let Some(optional) = form.1 {
        if let Some(extra) = parameters.keys().find(|key| {
            key.as_str() != "selected_tenant_id"
                && !form.0.contains(&key.as_str())
                && !optional.contains(&key.as_str())
        }) {
            return fault(format!("unexpected:parameters.{extra}"), Some(accepted));
        }
    }
    if operation == "soc.analysis.admit" {
        let tenant = args["parameters"]["selected_tenant_id"]
            .as_str()
            .unwrap_or("");
        if let Some(reason) = soc::public_analysis_fault(&args["parameters"]["analysis"], tenant) {
            return fault(format!("invalid:parameters.{reason}"), Some(accepted));
        }
    }
    // Every name is in place: a value has the wrong type, form or range. The tool description says what each takes.
    fault("invalid_value".into(), Some(accepted))
}

#[cfg(test)]
#[test]
fn a_refused_operation_names_what_is_wrong_with_its_arguments() {
    let call = |operation: &str, parameters: Value| json!({"site_id":"s","page_id":"p","operation_id":operation,"parameters":parameters});
    let reason = |args: &Value| {
        assert!(operation_input(args).is_none(), "{args}");
        let fault = operation_fault(args);
        assert_eq!(fault["status"], "INVALID_INPUT");
        assert_eq!(fault["data"]["effect"], "none");
        fault["data"]["reason"].as_str().unwrap().to_owned()
    };
    assert_eq!(
        reason(&call(
            "soc.case.inventory",
            json!({"selected_tenant_id":"t"})
        )),
        "missing:parameters.id"
    );
    assert_eq!(
        reason(&call(
            "ath.inventory",
            json!({"selected_tenant_id":"t","role":"root"})
        )),
        "unexpected:parameters.role"
    );
    assert_eq!(
        reason(&call("ath.inventory", json!({"selected_tenant_id":"all"}))),
        "invalid:parameters.selected_tenant_id"
    );
    assert_eq!(
        reason(&call("ath.inventory", json!({}))),
        "missing:parameters.selected_tenant_id"
    );
    assert_eq!(
        reason(&call(
            "internal.ath.selected_inventory",
            json!({"selected_tenant_id":"t"})
        )),
        "unknown_operation"
    );
    assert_eq!(
        reason(&call(
            "ath.detail",
            json!({"selected_tenant_id":"t","id":"not-24-hex"})
        )),
        "invalid_value"
    );
    // The form the caller began is the one explained.
    assert_eq!(
        reason(&call(
            "change.apply",
            json!({"selected_tenant_id":"t","request_id":"x"})
        )),
        "missing:parameters.recover_only"
    );
    assert_eq!(
        reason(&call(
            "soc.case.evidence",
            json!({"selected_tenant_id":"t","target":{},"sources":[]})
        )),
        "missing:parameters.resume"
    );
    let mut extra = call("ath.inventory", json!({"selected_tenant_id":"t"}));
    extra["work"] = json!("w");
    assert_eq!(reason(&extra), "unexpected:work");
    // Every operation explains every shape of wrong arguments without failing itself: nothing, everything missing,
    // every field of every form at once, far too many fields, and arguments that are not objects.
    let operations = [
        "work.tenant.verify",
        "ath.inventory",
        "ath.detail",
        "ath.lifecycle",
        "ath.create.plan",
        "ath.create",
        "change.plan",
        "change.apply",
        "soc.original_reference",
        "soc.case.list",
        "soc.case.inventory",
        "soc.alert.list",
        "soc.alert.detail",
        "soc.case.evidence",
        "soc.analysis.admit",
        "soc.case.comment.plan",
        "soc.case.comment.write",
    ];
    for operation in operations {
        let forms = operation_forms(operation).unwrap();
        assert!(!forms.is_empty(), "{operation}");
        let mut every = serde_json::Map::new();
        for (needed, optional) in forms {
            for name in needed.iter().chain(optional.unwrap_or(&[]).iter()) {
                every.insert((*name).to_owned(), Value::Null);
            }
        }
        let mut many = every.clone();
        for extra in 0..300 {
            many.insert(format!("extra_{extra}"), Value::Null);
        }
        for parameters in [
            json!({}),
            json!([]),
            Value::Null,
            Value::Object(every),
            Value::Object(many),
        ] {
            for tenant in [None, Some("t"), Some("root")] {
                let mut parameters = parameters.clone();
                if let (Some(tenant), Some(object)) = (tenant, parameters.as_object_mut()) {
                    object.insert("selected_tenant_id".into(), json!(tenant));
                }
                let args = call(operation, parameters);
                if operation_input(&args).is_none() {
                    let fault = operation_fault(&args);
                    assert_eq!(fault["status"], "INVALID_INPUT", "{operation}");
                    assert!(fault["data"]["reason"]
                        .as_str()
                        .is_some_and(|r| !r.is_empty()));
                }
            }
        }
    }
    for odd in [
        Value::Null,
        json!([]),
        json!("x"),
        json!({}),
        json!({"site_id":1,"page_id":2,"operation_id":3,"parameters":4}),
    ] {
        assert_eq!(operation_fault(&odd)["status"], "INVALID_INPUT");
    }
    let fault = operation_fault(&call("soc.alert.detail", json!({"selected_tenant_id":"t"})));
    assert_eq!(
        fault["data"]["accepted_parameters"][0],
        json!({"required":["selected_tenant_id","id","index"],"optional":["include_source"]})
    );
}

#[cfg(test)]
#[test]
fn public_operation_rejects_extra_authority_and_private_ids() {
    let mut a = json!({"site_id":"s","page_id":"p","operation_id":"ath.inventory","parameters":{"selected_tenant_id":"t"}});
    assert!(operation_input(&a).is_some());
    a["parameters"]["role"] = json!("root");
    assert!(operation_input(&a).is_none());
    a["parameters"] = json!({"selected_tenant_id":"all"});
    assert!(operation_input(&a).is_none());
    a["parameters"]["selected_tenant_id"] = json!("t");
    a["operation_id"] = json!("internal.ath.selected_inventory");
    assert!(operation_input(&a).is_none());
}

pub(crate) async fn public_read(
    name: &str,
    plane: &dyn Plane,
    scope: &reach_lease::work::Scope,
    args: Value,
    bounds: Bounds,
) -> BindingReply {
    let site = args["site_id"].as_str().unwrap_or_default().to_owned();
    let mut answer = Box::pin(public_answer(name, plane, scope, args, bounds)).await;
    // Whoever is refused for the build of the product learns which build it is: its digest is what an operator approves.
    if let BindingReply::Status(body) = &mut answer {
        if body["status"] == "UNSUPPORTED_BUILD" {
            if let Some(build) = plane.native_build(scope, &site).await {
                body["data"] = json!({"build_sha256": build});
            }
        }
    }
    answer
}

async fn public_answer(
    name: &str,
    plane: &dyn Plane,
    scope: &reach_lease::work::Scope,
    args: Value,
    bounds: Bounds,
) -> BindingReply {
    let member = &scope.member;
    let mut args = args;
    let Some(object) = args.as_object_mut() else {
        return status("INVALID_INPUT");
    };
    // The page is the one the site has, where nobody says which: a Work that starts with a read has none to name.
    let unnamed = name == "execute_operation" && !object.contains_key("page_id");
    if unnamed {
        object.insert("page_id".into(), json!("page"));
    }
    let Some(site_id) = args["site_id"]
        .as_str()
        .filter(|id| Uuid::parse_str(id).is_ok_and(|value| value.to_string() == *id))
        .map(str::to_owned)
    else {
        return status("INVALID_INPUT");
    };
    let site_id = site_id.as_str();
    let (input, preview) = if name == "execute_operation" {
        let Some(input) = operation_input(&args) else {
            return BindingReply::Status(operation_fault(&args));
        };
        (input, None)
    } else {
        if args
            .as_object()
            .into_iter()
            .flat_map(|o| o.keys())
            .any(|key| {
                !matches!(
                    key.as_str(),
                    "site_id" | "page_id" | "kind" | "id" | "start" | "end"
                )
            })
        {
            return status("INVALID_INPUT");
        }
        let operation = match args["kind"].as_str() {
            Some("saved_query") => "query.saved.test",
            Some("ath") => "ath.query.preview",
            _ => return status("INVALID_INPUT"),
        };
        let Some(id) = args["id"].as_str().filter(|id| valid_id(id)) else {
            return status("INVALID_INPUT");
        };
        let (Some(start), Some(end)) = (args["start"].as_u64(), args["end"].as_u64()) else {
            return status("INVALID_INPUT");
        };
        if end <= start
            || end - start > 3_600_000
            || end > crate::now()
            || end > 9_007_199_254_740_991
        {
            return status("INVALID_INPUT");
        }
        (
            json!({"operation":operation,"parameters":{"id":id,"start":start,"end":end}}),
            Some((operation, id.to_owned(), start, end)),
        )
    };
    let mut requested_page = match args.get("page_id") {
        None => None,
        Some(value) => match value.as_str().filter(|page| valid_id(page)) {
            Some(page) => Some(page.to_owned()),
            None => return status("INVALID_INPUT"),
        },
    };
    if bounds.cancellation.is_cancelled() || bounds.deadline <= Instant::now() {
        return status("DEADLINE_REACHED");
    }
    let sites = match plane.sites(member) {
        Ok(sites) => sites,
        Err(code) => return status(code),
    };
    let Some(site) = sites
        .iter()
        .find(|site| site.site_id.to_string() == site_id && eligible(site))
    else {
        return status("ROUTE_UNAVAILABLE");
    };
    if unnamed {
        if let Err(answer) = pages::ready_site(plane, member, site).await {
            return answer;
        }
        let known = plane.pages(member, site_id).await.unwrap_or_default();
        let [page] = known.as_slice() else {
            return BindingReply::Status(json!({"status":"INVALID_INPUT",
                "data":{"effect":"none","reason":"name_page_id","pages":known}}));
        };
        requested_page = Some(page.clone());
        args["page_id"] = json!(page);
    }
    if name == "execute_operation"
        && args["operation_id"].as_str().is_some_and(|op| {
            op.starts_with("soc.") && op != "soc.original_reference"
                || matches!(
                    op,
                    "ath.create.plan" | "ath.create" | "change.plan" | "change.apply"
                )
        })
    {
        // A new Work starts without a browser: the saved sign-in opens it, or the person is asked, as for a page. What only
        // looks up an earlier request needs neither.
        if args["parameters"]["recover_only"] != true {
            if let Err(answer) = pages::ready_site(plane, member, site).await {
                return answer;
            }
        }
        return BindingReply::Status(plane.public_soc(scope, &args, input, bounds).await);
    }
    if let Err(answer) = pages::ready_site(plane, member, site).await {
        return answer;
    }
    let Some(pages) = plane.pages(member, site_id).await else {
        return status("ROUTE_UNAVAILABLE");
    };
    let page = match requested_page {
        Some(page) if pages.contains(&page) => page,
        None if pages.len() == 1 => pages[0].clone(),
        _ => return status("ROUTE_UNAVAILABLE"),
    };
    let remaining = bounds
        .deadline
        .saturating_duration_since(Instant::now())
        .as_millis() as u64;
    if remaining <= 1100 || bounds.cancellation.is_cancelled() {
        return status("DEADLINE_REACHED");
    }
    let outcome = plane
        .native_page_call(
            scope,
            site_id,
            PageCall {
                operation: "native_read".into(),
                page: page.clone(),
                input: input.clone(),
                deadline_ms: remaining - 1100,
                cancellation: bounds.cancellation.clone(),
            },
        )
        .await;
    if bounds.cancellation.is_cancelled() || bounds.deadline <= Instant::now() {
        return status("DEADLINE_REACHED");
    }
    let outcome = if preview.is_none() {
        validate_inspection(site, &page, &input, outcome)
    } else {
        outcome
    };
    match outcome {
        PageOutcome::Done { mut body, pages } if pages.contains(&page) => {
            if body["status"] == "OK" {
                if preview.is_none()
                    && body["data"]["selected_tenant_id"]
                        != input["parameters"]["selected_tenant_id"]
                {
                    return status("FORBIDDEN");
                }
                if input["operation"] == "internal.work.tenant.verify" {
                    body["data"] = verified_tenant(&body["data"]);
                }
                if input["operation"] == "internal.soc.selected_alert" {
                    body["data"] = match soc::original_evidence(&input["parameters"], &body) {
                        Ok(data) => data,
                        Err(code) => return status(code),
                    };
                }
                if input["operation"] == "internal.ath.selected_lifecycle" {
                    body["data"]["assessment"] = ath_observation::assessment(&body["data"]);
                }
                if preview.as_ref().is_some_and(|(operation, id, start, end)| {
                    !public_preview_result(
                        &body,
                        *operation == "ath.query.preview",
                        id,
                        *start,
                        *end,
                    )
                }) {
                    return status("UPSTREAM_ERROR");
                }
            } else if !matches!(
                body["status"].as_str(),
                Some(
                    "AUTH_REQUIRED"
                        | "UNSUPPORTED_BUILD"
                        | "DEFINITION_UNSUPPORTED"
                        | "OPERATION_UNAVAILABLE_ON_BUILD"
                        | "FORBIDDEN"
                        | "CONFLICT"
                        | "NOT_OBSERVED"
                        | "REVISION_CHANGED"
                        | "INVALID_INPUT"
                        | "UPSTREAM_ERROR"
                        | "BROWSER_BUSY"
                        | "DEADLINE_REACHED"
                        | "UNVERIFIED_OPERATION"
                        | "LIMIT_EXCEEDED"
                )
            ) {
                return status("UPSTREAM_ERROR");
            } else {
                // No unverified data may accompany a failed projection.
                return status(body["status"].as_str().unwrap());
            }
            BindingReply::Status(pages::annotate(body, site_id, Some(&page)))
        }
        PageOutcome::Bare(body) if body["status"] != "OK" => {
            status(body["status"].as_str().unwrap_or("UPSTREAM_ERROR"))
        }
        PageOutcome::Timeout | PageOutcome::Cancelled => status("DEADLINE_REACHED"),
        PageOutcome::Busy => status("BROWSER_BUSY"),
        _ => status("ROUTE_UNAVAILABLE"),
    }
}

/// What a verified tenant means, in words that are not taken for more than they are. The role is the one the DP gives the signed-in
/// account (`root` is the account over all tenants there, not an operating system's), and what that account may read or write in
/// the tenant is decided by the DP with each request.
fn verified_tenant(data: &Value) -> Value {
    json!({"selected_tenant_id":data["selected_tenant_id"],"tenant_found":true,"dp_account_role":data["role"],
        "source":data["source"],"access":"decided_by_the_dp_on_each_request"})
}

/// Scoped target of the private Traffic configuration revision read.
#[allow(dead_code)]
pub(crate) struct TrafficConfigTarget<'a> {
    pub(crate) id: &'a str,
    pub(crate) kind: &'a str,
    pub(crate) cust_id: &'a str,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::tests::{site, Fake, PUBLIC};
    use std::time::Duration;
    use tokio_util::sync::CancellationToken;

    fn test_scope() -> reach_lease::work::Scope {
        reach_lease::work::Scope {
            member: "member".into(),
            work: "ws_11111111111111111111111111111111".into(),
            generation: 1,
        }
    }
    fn bounds() -> Bounds {
        Bounds {
            deadline: Instant::now() + Duration::from_secs(30),
            cancellation: CancellationToken::new(),
        }
    }

    fn result(reply: BindingReply) -> Value {
        match reply {
            BindingReply::Status(value) => value,
            _ => panic!("expected status"),
        }
    }

    #[tokio::test]
    async fn public_operation_checks_exact_roster_projection() {
        for (tenant, expected) in [("t", "OK"), ("foreign", "FORBIDDEN")] {
            let dp = site("DP", "https://dp.example", Kind::Dp, Some("fixture"));
            let fake=Fake::new(vec![dp.clone()]).with_live(true,false,&dp).with_pages(&["p1"])
                .then(PageOutcome::Done{pages:vec!["p1".into()],body:json!({"status":"OK","data":{
                    "selected_tenant_id":tenant,"role":"tenant","source":"native_roster","authorization":"unverified"}})});
            let reply = result(
                public_read(
                    "execute_operation",
                    &fake,
                    &test_scope(),
                    json!({
                "site_id":dp.site_id.to_string(),"page_id":"p1","operation_id":"work.tenant.verify",
                "parameters":{"selected_tenant_id":"t"}}),
                    bounds(),
                )
                .await,
            );
            assert_eq!(reply["status"], expected);
            assert_eq!(
                fake.world.lock().unwrap().page_calls[0].2["operation"],
                "internal.work.tenant.verify"
            );
            assert!(!reply.to_string().contains("foreign"));
        }
    }

    #[tokio::test]
    async fn reviewed_preview_routes_to_exact_registered_page() {
        let dp = site("DP", "https://dp.example", Kind::Dp, Some("fixture"));
        let id = dp.site_id.to_string();
        let fake = Fake::new(vec![dp.clone()])
            .with_live(true, false, &dp)
            .with_pages(&["p1"])
            .then(PageOutcome::Done {
                pages: vec!["p1".into()],
                body: json!({"status":"OK","data":{"id":"watcher","window_start":1000,"window_end":2000,"reported_total":3,"match_observed":true,"completeness":"unverified","minimum_hits":2,"threshold_met":true}}),
            });
        let answer = result(
            public_read(
                "native_preview_query",
                &fake,
                &test_scope(),
                json!({"site_id":id,"kind":"ath","id":"watcher","start":1000,"end":2000}),
                bounds(),
            )
            .await,
        );
        assert_eq!(answer["status"], "OK");
        assert_eq!(answer["site_id"], id);
        assert_eq!(answer["page_id"], "p1");
        let world = fake.world.lock().unwrap();
        assert_eq!(world.page_calls.len(), 1);
        assert_eq!(world.page_calls[0].0, "native_read");
        assert_eq!(world.page_calls[0].1, "p1");
        assert_eq!(
            world.page_calls[0].2,
            json!({"operation":"ath.query.preview","parameters":{"id":"watcher","start":1000,"end":2000}})
        );
    }

    #[tokio::test]
    async fn public_preview_rejects_substituted_projection_and_strips_failed_data() {
        let dp = site("DP", "https://dp.example", Kind::Dp, Some("fixture"));
        let args =
            json!({"site_id":dp.site_id,"kind":"ath","id":"watcher","start":1000,"end":2000});
        let valid = json!({"status":"OK","data":{"id":"watcher","window_start":1000,"window_end":2000,"reported_total":3,"match_observed":true,"completeness":"unverified","minimum_hits":2,"threshold_met":true}});
        let mut variants = Vec::new();
        for (key, value) in [
            ("id", json!("other")),
            ("window_end", json!(2001)),
            ("match_observed", json!(false)),
            ("threshold_met", json!(false)),
            ("minimum_hits", json!(0)),
            ("reported_total", json!(9007199254740992u64)),
            ("tenant_id", json!("foreign")),
        ] {
            let mut invalid = valid.clone();
            invalid["data"][key] = value;
            variants.push((invalid, "UPSTREAM_ERROR"));
        }
        variants.push((
            json!({"status":"FORBIDDEN","data":{"tenant_id":"foreign"}}),
            "FORBIDDEN",
        ));
        for (body, expected) in variants {
            let fake = Fake::new(vec![dp.clone()])
                .with_live(true, false, &dp)
                .with_pages(&["p1"])
                .then(PageOutcome::Done {
                    pages: vec!["p1".into()],
                    body,
                });
            let result = result(
                public_read(
                    "native_preview_query",
                    &fake,
                    &test_scope(),
                    args.clone(),
                    bounds(),
                )
                .await,
            );
            assert_eq!(result, json!({"status":expected}));
        }
    }

    #[tokio::test]
    async fn public_operation_refusals_precede_page_and_soc_dispatch() {
        let dp = site("DP", "https://dp.example", Kind::Dp, Some("fixture"));
        let fake = Fake::new(vec![dp.clone()])
            .with_live(true, false, &dp)
            .with_pages(&["p1"]);
        let tenant = "a".repeat(32);
        let watcher = "b".repeat(24);
        let receipt = json!({"id":"artifact","sha256":"c".repeat(64)});
        let mut rejected = Vec::new();
        let args = |op: &str, mut p: Value| {
            p["selected_tenant_id"] = json!(tenant);
            json!({"site_id":dp.site_id,"page_id":"p1","operation_id":op,"parameters":p})
        };
        for (op, p) in [
            ("work.tenant.verify", json!({})),
            ("ath.inventory", json!({})),
            ("ath.detail", json!({"id":watcher})),
            ("ath.lifecycle", json!({"id":watcher,"desired_active":true})),
            (
                "soc.original_reference",
                json!({"id":"a","index":format!("aella-ser-2026.12.17-{tenant}")}),
            ),
            ("soc.case.list", json!({})),
            ("soc.case.inventory", json!({"id":"case"})),
            (
                "soc.alert.detail",
                json!({"id":"a","index":"aella-ser-fixture"}),
            ),
            ("soc.case.evidence", json!({"id":"case"})),
            (
                "soc.case.evidence",
                json!({"target":receipt,"sources":[receipt],"resume":true}),
            ),
            ("soc.case.comment.plan", json!({"analysis":receipt})),
            ("soc.case.comment.write", json!({"plan":receipt})),
            (
                "ath.create.plan",
                json!({"name":"Reach lab 1","query_id":"q","interval_minutes":60,"minimum_hits":2,
                    "alert":{"type":"custom_lab","fidelity":1,"severity":1}}),
            ),
            ("ath.create", json!({"plan":receipt})),
        ] {
            let mut valid = args(op, p);
            assert!(operation_input(&valid).is_some(), "{op}");
            for key in valid["parameters"].as_object().unwrap().keys() {
                let mut missing = valid.clone();
                missing["parameters"].as_object_mut().unwrap().remove(key);
                rejected.push(missing);
            }
            valid["parameters"]["extra"] = json!(true);
            rejected.push(valid);
        }
        rejected.extend([
            args("unknown", json!({})),
            args("internal.work.tenant.verify", json!({})),
            args("ath.detail", json!({"id":"a".repeat(23)})),
            args("ath.detail", json!({"id":"A".repeat(24)})),
            args(
                "ath.lifecycle",
                json!({"id":watcher,"desired_active":true,"expected_revision":"g".repeat(64)}),
            ),
            args("soc.case.inventory", json!({"id":"bad/id"})),
            args(
                "soc.case.comment.write",
                json!({"plan":receipt,"recover_only":1}),
            ),
            args(
                "soc.case.comment.plan",
                json!({"analysis":{"id":"a","sha256":"f".repeat(63)}}),
            ),
            args("soc.analysis.admit", json!({"target":receipt,"sources":[]})),
            args("ath.create", json!({"plan":receipt,"recover_only":1})),
            args("ath.definition.create", json!({"plan":receipt})),
        ]);
        // Every bound of the only creation input, one field at a time.
        for (field, bad) in [
            ("name", json!("")),
            ("name", json!(" lead")),
            ("name", json!("trail ")),
            ("name", json!("a/b")),
            ("name", json!("a".repeat(129))),
            ("query_id", json!("a/b")),
            ("interval_minutes", json!(0)),
            ("interval_minutes", json!(10_081)),
            ("interval_minutes", json!("60")),
            ("minimum_hits", json!(0)),
            ("alert", Value::Null),
            ("alert", json!({"type":"custom_lab","fidelity":1})),
            (
                "alert",
                json!({"type":"custom-lab","fidelity":1,"severity":1}),
            ),
            (
                "alert",
                json!({"type":"custom_lab","fidelity":0,"severity":1}),
            ),
            (
                "alert",
                json!({"type":"custom_lab","fidelity":1,"severity":101}),
            ),
            (
                "alert",
                json!({"type":"custom_lab","fidelity":1,"severity":1,"active":true}),
            ),
        ] {
            let mut p = json!({"name":"Reach lab 1","query_id":"q","interval_minutes":60,"minimum_hits":2,
                "alert":{"type":"custom_lab","fidelity":1,"severity":1}});
            p[field] = bad;
            rejected.push(args("ath.create.plan", p));
        }
        for bad in ["".into(), "bad/id".into(), "a".repeat(129), "root".into()] {
            let mut a = args("work.tenant.verify", json!({}));
            a["parameters"]["selected_tenant_id"] = json!(bad);
            rejected.push(a);
        }
        for a in rejected {
            assert!(operation_input(&a).is_none(), "{a}");
            let reply = public_read("execute_operation", &fake, &test_scope(), a, bounds()).await;
            // Fake's SOC entry returns ROUTE_UNAVAILABLE if reached.
            assert_eq!(result(reply)["status"], "INVALID_INPUT");
        }
        assert!(fake.world.lock().unwrap().page_calls.is_empty());
    }

    #[tokio::test]
    async fn generic_public_unknown_page_and_unreviewed_input_never_dispatch() {
        let dp = site("DP", "https://dp.example", Kind::Dp, Some("fixture"));
        let web = site("Web", "https://web.example", Kind::Generic, None);
        let fake = Fake::new(vec![dp.clone(), web.clone()])
            .with_live(true, false, &dp)
            .with_pages(&["p1"])
            .with_public(&["w1"]);
        let args =
            json!({"site_id":dp.site_id,"kind":"saved_query","id":"query","start":1000,"end":2000});
        for patch in [
            json!({"site_id":web.site_id}),
            json!({"site_id":PUBLIC}),
            json!({"page_id":"w1"}),
            json!({"kind":"run_now"}),
            json!({"account":"different"}),
            json!({"end":3_602_000}),
        ] {
            let mut input = args.clone();
            for (key, value) in patch.as_object().unwrap() {
                input[key] = value.clone();
            }
            let answer = result(
                public_read(
                    "native_preview_query",
                    &fake,
                    &test_scope(),
                    input,
                    bounds(),
                )
                .await,
            );
            assert_ne!(answer["status"], "OK");
        }
        assert!(fake.world.lock().unwrap().page_calls.is_empty());
    }
}

#[test]
fn public_soc_allowlist() {
    let mut list = json!({"site_id":"s","page_id":"p","operation_id":"soc.case.list",
        "parameters":{"selected_tenant_id":"tenant-a","from_created_at":0,"to_created_at":1000,"offset":50}});
    assert_eq!(
        operation_input(&list).unwrap()["parameters"],
        list["parameters"]
    );
    for (key, bad) in [
        ("offset", json!(100001)),
        ("offset", json!(-1)),
        ("from_created_at", json!(1001)),
        ("to_created_at", json!(31_u64 * 86400000 + 1)),
        ("offset", json!(0.5)),
        ("to_created_at", json!(crate::now() + 120000)),
    ] {
        let mut invalid = list.clone();
        invalid["parameters"][key] = bad;
        assert!(operation_input(&invalid).is_none());
    }
    list["parameters"]
        .as_object_mut()
        .unwrap()
        .remove("to_created_at");
    assert!(operation_input(&list).is_none());
    list["parameters"] = json!({"selected_tenant_id":"tenant-a","offset":50});
    assert!(operation_input(&list).is_none());
    list["parameters"]["offset"] = json!(0);
    assert!(operation_input(&list).is_some());
    let foreign = json!({"site_id":"s","page_id":"p","operation_id":"soc.alert.detail","parameters":{
        "selected_tenant_id":"1".repeat(32),"id":"a","index":format!("aella-ser-2026.12.17-{}","2".repeat(32))}});
    assert!(operation_input(&foreign).is_none());
    for (op, p) in [
        ("soc.case.list", json!({})),
        ("soc.case.inventory", json!({"id":"case-a"})),
        ("soc.case.evidence", json!({"id":"case-a"})),
        (
            "soc.alert.detail",
            json!({"id":"a","index":"aella-ser-fixture"}),
        ),
        (
            "soc.case.comment.plan",
            json!({"analysis":{"id":"a","sha256":"a".repeat(64)}}),
        ),
        (
            "soc.case.comment.write",
            json!({"plan":{"id":"a","sha256":"a".repeat(64)}}),
        ),
    ] {
        let mut a = json!({"site_id":"s","page_id":"p","operation_id":op,"parameters":p});
        a["parameters"]["selected_tenant_id"] = json!("tenant-a");
        assert!(operation_input(&a).is_some(), "{op}");
        a["parameters"]["extra"] = json!(true);
        assert!(operation_input(&a).is_none());
        a["parameters"].as_object_mut().unwrap().remove("extra");
        a["operation_id"] = json!(format!("internal.{op}"));
        assert!(operation_input(&a).is_none());
    }
}
