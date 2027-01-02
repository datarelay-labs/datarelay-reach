//! Common external-agent assessment envelope. No inference, native verdict
//! mapping, effect permit or DP write is granted by validation here.
//! Inputs to package() are internal, independently validated Native reads;
//! an arbitrary caller-supplied JSON or digest is not an evidence receipt.
use super::{valid_result, MAX_SAFE};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};

const MAX_ANALYSIS_BYTES: usize = 512 * 1024;
/// The longest comment Reach writes, in bytes (the worker holds it to the same number).
const MAX_COMMENT_BYTES: usize = 4000;
// The reviewed inventory admits at most 1000 associations. A full source
// page contains four records; context receipts keep their previous bound.
const MAX_CASE_SOURCE_PAGES: usize = 250;
const MAX_CONTEXT_RECEIPTS: usize = 4;
// Source-only exact reads have a separate bounded budget, independent of
// search windows and Asset receipts. No increase to artifact-store quotas.
const MAX_EXACT_SOURCE_READS: usize = 32;
pub(crate) const MAX_SER_SOURCE_BATCH: usize = 16;
const MAX_SUPPLEMENTAL_RECEIPTS: usize =
    MAX_CASE_SOURCE_PAGES + MAX_CONTEXT_RECEIPTS + MAX_EXACT_SOURCE_READS;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(deny_unknown_fields)]
struct EvidenceRef {
    index: String,
    id: String,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Verdict {
    MaliciousTruePositive,
    BenignTruePositive,
    FalsePositive,
    UnknownInconclusive,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Finding {
    text: String,
    evidence: Vec<EvidenceRef>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TimelineEntry {
    timestamp_ms: u64,
    description: String,
    evidence: Vec<EvidenceRef>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Assessment {
    summary: String,
    verdict: Verdict,
    confidence: u8,
    key_findings: Vec<Finding>,
    supporting_evidence: Vec<EvidenceRef>,
    mitre_attack: Vec<String>,
    investigation_reasoning: String,
    impact_assessment: String,
    timeline: Vec<TimelineEntry>,
    related_entities: Vec<String>,
    recommended_actions: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AlertAssessment {
    alert: EvidenceRef,
    assessment: Assessment,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Target {
    Case { id: String },
    Alert { alert: EvidenceRef },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AgentAnalysis {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    proposed_tags: Vec<String>,
    tenant_id: String,
    target: Target,
    analysis_timestamp_ms: u64,
    model: String,
    model_version: String,
    assessment: Assessment,
    alerts: Vec<AlertAssessment>,
}

fn bounded_text(s: &str, max: usize) -> bool {
    !s.trim().is_empty()
        && s.len() <= max
        && !s.chars().any(|c| c.is_control() && c != '\n' && c != '\t')
}

/// A name that stands inside one of Reach's own lines. It ends no line, by any character a reader would break it at.
fn bounded_name(s: &str, max: usize) -> bool {
    bounded_text(s, max)
        && !s
            .chars()
            .any(|c| matches!(c, '\n' | '\t' | '\u{85}' | '\u{2028}' | '\u{2029}'))
}

/// Text of the assessment as it goes into a comment: every line of it is marked, so that none can be taken for a line Reach
/// wrote itself (the verdict, the coverage, the artifact's digest).
fn quoted(text: &str) -> String {
    text.split(['\n', '\u{85}', '\u{2028}', '\u{2029}'])
        .map(|line| format!("> {line}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// What of `refs` is not evidence this analysis collected, or is named twice.
fn refs_fault(refs: &[EvidenceRef], available: &BTreeSet<EvidenceRef>, at: &str) -> Option<String> {
    let mut seen = HashSet::new();
    refs.iter().enumerate().find_map(|(n, r)| {
        if !available.contains(r) {
            Some(format!("{at}[{n}]:not_in_the_collected_evidence"))
        } else if !seen.insert(r) {
            Some(format!("{at}[{n}]:named_twice"))
        } else {
            None
        }
    })
}

fn technique(s: &str) -> bool {
    let b = s.as_bytes();
    matches!(b.len(), 5 | 9)
        && b[0] == b'T'
        && b[1..5].iter().all(u8::is_ascii_digit)
        && (b.len() == 5 || (b[5] == b'.' && b[6..].iter().all(u8::is_ascii_digit)))
}

/// What of an assessment does not stand on the evidence that was collected for it. Its form and its sizes were checked
/// before anything was read (`assessment_fault`), by one set of limits.
fn evidence_fault(
    a: &Assessment,
    available: &BTreeSet<EvidenceRef>,
    analysis_time: u64,
    at: &str,
) -> Option<String> {
    if a.verdict != Verdict::UnknownInconclusive && a.supporting_evidence.is_empty() {
        return Some(format!("{at}.supporting_evidence:needed_for_this_verdict"));
    }
    refs_fault(
        &a.supporting_evidence,
        available,
        &format!("{at}.supporting_evidence"),
    )
    .or_else(|| {
        a.key_findings.iter().enumerate().find_map(|(n, f)| {
            refs_fault(
                &f.evidence,
                available,
                &format!("{at}.key_findings[{n}].evidence"),
            )
        })
    })
    .or_else(|| {
        let mut prior = 0;
        a.timeline.iter().enumerate().find_map(|(n, t)| {
            let entry = format!("{at}.timeline[{n}]");
            if t.timestamp_ms < prior {
                return Some(format!("{entry}.timestamp_ms:before_the_entry_above_it"));
            }
            if t.timestamp_ms > analysis_time {
                return Some(format!("{entry}.timestamp_ms:after_the_analysis"));
            }
            prior = t.timestamp_ms;
            refs_fault(&t.evidence, available, &format!("{entry}.evidence"))
        })
    })
}

fn evidence_ref(row: &Value) -> Option<EvidenceRef> {
    Some(EvidenceRef {
        index: row["index"].as_str()?.to_owned(),
        id: row["id"].as_str()?.to_owned(),
    })
}

fn digest(value: &Value) -> Option<String> {
    let bytes = serde_json::to_vec(value).ok()?;
    Some(
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

// Source selection is closed and independently validated; typed receipt
// operation must match this exact parameter shape. Asset context is not a
// document reference and does not imply a relationship to an alert.
fn supplemental_operation(input: &Value) -> Option<&'static str> {
    if input.get("case_id").is_some() && input.get("alert").is_some() {
        Some("internal.soc.selected_investigation")
    } else if input.get("id").is_some() && input.get("index").is_some() {
        Some("internal.soc.selected_alert")
    } else if input["include_source"] == true
        && input.get("expected_revision").is_some()
        && input.get("id").is_some()
    {
        Some("internal.soc.selected_case_alerts")
    } else if input.get("end_exclusive").is_some() {
        Some("internal.soc.selected_report")
    } else if input.get("start").is_some() {
        Some("internal.soc.selected_collection")
    } else if input.get("id").is_some() && input.get("index").is_none() {
        Some("internal.soc.selected_asset_context")
    } else {
        None
    }
}
#[cfg(test)]
fn package(
    tenant: &str,
    target_operation: &str,
    target_input: &Value,
    target_result: &Value,
    collections: &[(&Value, &Value)],
    analysis_json: &[u8],
    now_ms: u64,
) -> Option<Value> {
    let why = std::cell::RefCell::new(None);
    if collections.len() > MAX_SUPPLEMENTAL_RECEIPTS {
        return None;
    }
    package_iter(
        tenant,
        target_operation,
        target_input,
        target_result,
        collections
            .iter()
            .map(|(p, r)| Some(((*p).clone(), (*r).clone()))),
        analysis_json,
        now_ms,
        &why,
    )
}
/// `why` gets what of the analysis itself was refused, for its author to correct.
#[allow(clippy::too_many_arguments)]
fn package_iter(
    tenant: &str,
    target_operation: &str,
    target_input: &Value,
    target_result: &Value,
    collections: impl Iterator<Item = Option<(Value, Value)>>,
    analysis_json: &[u8],
    now_ms: u64,
    why: &std::cell::RefCell<Option<String>>,
) -> Option<Value> {
    let refuse = |reason: String| {
        *why.borrow_mut() = Some(reason);
        None::<Value>
    };
    if analysis_json.len() > MAX_ANALYSIS_BYTES
        || target_input["selected_tenant_id"] != tenant
        || !matches!(
            target_operation,
            "internal.soc.selected_case_inventory" | "internal.soc.selected_alert"
        )
        || !valid_result(target_operation, target_input, target_result)
    {
        return None;
    }
    let analysis: AgentAnalysis = serde_json::from_slice(analysis_json).ok()?;
    if let Some(reason) = public_fault(&analysis, tenant) {
        return refuse(reason);
    }
    if analysis.analysis_timestamp_ms == 0 || analysis.analysis_timestamp_ms > now_ms {
        return refuse("analysis.analysis_timestamp_ms:not_a_time_that_has_been".into());
    }
    if now_ms > MAX_SAFE {
        return None;
    }
    let data = &target_result["data"];
    let mut observed = BTreeSet::new();
    let mut original_rows = BTreeMap::new();
    let (reported_count, observed_count, association_coverage) =
        match (&analysis.target, target_operation) {
            (Target::Case { id }, "internal.soc.selected_case_inventory")
                if target_input["id"] == *id =>
            {
                for page in data["pages"].as_array()? {
                    for row in page["associated_alerts"].as_array()? {
                        if row["timestamp"].as_u64()? > analysis.analysis_timestamp_ms {
                            return refuse(
                                "analysis.analysis_timestamp_ms:before_an_alert_of_the_case".into(),
                            );
                        }
                        if !observed.insert(evidence_ref(row)?) {
                            return None;
                        }
                        original_rows.insert(evidence_ref(row)?, row);
                    }
                }
                (
                    data["reported_alert_count"].as_u64()?,
                    data["observed_association_count"].as_u64()?,
                    data["association_coverage"].as_str()?,
                )
            }
            (Target::Alert { alert }, "internal.soc.selected_alert")
                if evidence_ref(data).as_ref() == Some(alert) =>
            {
                if data["timestamp"].as_u64()? > analysis.analysis_timestamp_ms {
                    return refuse("analysis.analysis_timestamp_ms:before_the_alert".into());
                }
                if !analysis.alerts.is_empty() {
                    return refuse("analysis.alerts:only_for_a_case".into());
                }
                observed.insert(alert.clone());
                original_rows.insert(alert.clone(), data);
                (1, 1, "standalone")
            }
            _ => return refuse("analysis.target:not_what_the_target_receipt_holds".into()),
        };
    let mut available = observed.clone();
    let mut sources = vec![
        json!({"operation":target_operation,"parameters":target_input,"result_sha256":digest(target_result)?}),
    ];
    let mut source_digests = HashSet::new();
    let mut asset_ids = HashSet::new();
    let mut asset_context = Vec::new();
    let mut alert_observations = Vec::new();
    let mut original_references = AnalysisOriginalReferences::default();
    if target_operation == "internal.soc.selected_alert" && target_input["include_source"] == true {
        let result_digest = digest(target_result)?;
        let source_digest = digest(&data["source"])?;
        original_references.record(data, tenant, &result_digest, &source_digest);
        alert_observations.push(json!({"alert":evidence_ref(data)?,"timestamp":data["timestamp"],
            "operation":target_operation,"source_result_sha256":result_digest,
            "source_fidelity":"native_json","native_source_sha256":source_digest,"relationship":"standalone","completeness":"unverified"}));
    }
    let mut alert_sources = HashSet::new();
    let mut full_alert_sources = BTreeSet::new();
    if target_operation == "internal.soc.selected_alert" && target_input["include_source"] == true {
        full_alert_sources.insert(evidence_ref(data)?);
    }
    let mut context_rows: BTreeMap<EvidenceRef, (Value, String)> = BTreeMap::new();
    let mut context_sources = BTreeSet::new();
    let mut context_observations = Vec::new();
    // Only original Case membership grants admission as an associated
    // alert. A preceding scoped search can identify supporting documents,
    // but can never add Case membership or inflate alert source coverage.
    let mut source_pages = 0;
    let mut context_receipts = 0;
    let mut exact_source_reads = 0;
    for receipt in collections {
        let (input, result) = receipt?;
        let (input, result) = (&input, &result);
        let op = supplemental_operation(input)?;
        if op == "internal.soc.selected_case_alerts" {
            source_pages += 1;
            if source_pages > MAX_CASE_SOURCE_PAGES {
                return None;
            }
        } else if op == "internal.soc.selected_alert" && input["include_source"] == true {
            exact_source_reads += 1;
            if exact_source_reads > MAX_EXACT_SOURCE_READS {
                return None;
            }
        } else {
            context_receipts += 1;
            if context_receipts > MAX_CONTEXT_RECEIPTS {
                return None;
            }
        }
        if input["selected_tenant_id"] != tenant || !valid_result(op, input, result) {
            return None;
        }
        let hash = digest(result)?;
        if !source_digests.insert(hash.clone()) {
            return None;
        }
        let d = &result["data"];
        if op == "internal.soc.selected_asset_context" {
            if !asset_ids.insert(input["id"].as_str()?.to_owned()) {
                return None;
            }
            asset_context.push(json!({"id":d["id"],"tags":d["tags"],"tenantid":tenant,
                "source_result_sha256":hash,"relationship":"unverified","completeness":"unverified"}));
            sources.push(
                json!({"operation":op,"parameters":input,"result_sha256":hash,
                "coverage":"unverified","completeness":"unverified","relationship":"unverified"}),
            );
            continue;
        }
        if op == "internal.soc.selected_case_alerts" {
            if target_operation != "internal.soc.selected_case_inventory"
                || input["id"] != target_input["id"]
                || d["relation_revision"] != data["relation_revision"]
                || d["alert_count"] != data["reported_alert_count"]
                || d["observed_association_count"] != data["observed_association_count"]
            {
                return None;
            }
            let pages = data["pages"].as_array()?;
            let first = pages.first()?;
            if ["cust_id", "status", "severity", "organization_evidence"]
                .iter()
                .any(|k| d[*k] != first[*k])
            {
                return None;
            }
            let offset = usize::try_from(input["offset"].as_u64()?).ok()?;
            let rows = d["associated_alerts"].as_array()?;
            let expected = pages
                .iter()
                .flat_map(|p| p["associated_alerts"].as_array().into_iter().flatten())
                .skip(offset)
                .take(rows.len())
                .collect::<Vec<_>>();
            if expected.len() != rows.len() {
                return None;
            }
            for (row, prior) in rows.iter().zip(expected) {
                let reference = evidence_ref(row)?;
                let timestamp = row["timestamp"].as_u64()?;
                if timestamp > analysis.analysis_timestamp_ms
                    || [
                        "id",
                        "index",
                        "timestamp",
                        "tenantid",
                        "selected_tenant_id",
                        "score",
                        "severity",
                    ]
                    .iter()
                    .any(|k| row.get(*k) != prior.get(*k))
                    || !alert_sources.insert(("internal.soc.selected_alert", reference.clone()))
                    || !full_alert_sources.insert(reference.clone())
                {
                    return None;
                }
                let source_digest = digest(&row["source"])?;
                original_references.record(row, tenant, &hash, &source_digest);
                alert_observations.push(json!({"alert":reference,"timestamp":timestamp,
                    "operation":op,"source_result_sha256":hash,"relationship":"observed","source_fidelity":"native_json","native_source_sha256":source_digest,"completeness":"unverified"}));
            }
            sources.push(json!({"operation":op,"parameters":input,"result_sha256":hash,"relationship":"observed","completeness":"unverified"}));
            continue;
        }
        let windows = if matches!(
            op,
            "internal.soc.selected_alert" | "internal.soc.selected_investigation"
        ) {
            let investigation = op == "internal.soc.selected_investigation";
            let alert = if investigation { &d["alert"] } else { d };
            let reference = evidence_ref(alert)?;
            if !observed.contains(&reference) && !investigation {
                // Use the existing exact SER source read, only after an
                // independently admitted search identified the same row.
                if input["include_source"] != true {
                    return None;
                }
                let (prior, search_hash) = context_rows.get(&reference)?;
                if alert["timestamp"] != prior["timestamp"]
                    || ["score", "severity"]
                        .iter()
                        .any(|k| prior.get(*k).is_some_and(|v| alert.get(*k) != Some(v)))
                    || ["event_name", "event_type"].iter().any(|k| {
                        prior
                            .get(*k)
                            .is_some_and(|v| alert["source"].get(*k) != Some(v))
                    })
                    || !context_sources.insert(reference.clone())
                {
                    return None;
                }
                context_observations.push(json!({"document":reference,"timestamp":alert["timestamp"],
                    "source_result_sha256":hash,"search_result_sha256":search_hash,
                    "source_fidelity":"native_json","native_source_sha256":digest(&alert["source"])?,"relationship":"supporting_search_row","completeness":"unverified"}));
                sources.push(json!({"operation":op,"parameters":input,"result_sha256":hash,
                    "search_result_sha256":search_hash,"relationship":"supporting_search_row","completeness":"unverified"}));
                continue;
            }
            // Standalone target source is bound to the original target receipt;
            // a later supplemental read cannot silently upgrade that writeback scope.
            if target_operation != "internal.soc.selected_case_inventory" {
                return None;
            }
            let prior = original_rows.get(&reference)?;
            let timestamp = prior["timestamp"].as_u64()?;
            if alert["timestamp"].as_u64() != Some(timestamp)
                || ["score", "severity"]
                    .iter()
                    .any(|k| prior.get(*k).is_some_and(|v| alert.get(*k) != Some(v)))
                || timestamp > analysis.analysis_timestamp_ms
                || !alert_sources.insert((op, reference.clone()))
                || (input["include_source"] == true
                    && !full_alert_sources.insert(reference.clone()))
            {
                return None;
            }
            if investigation {
                let first = data["pages"].as_array()?.first()?;
                if input["case_id"] != target_input["id"]
                    || d["case"]["id"] != target_input["id"]
                    || d["case"]["alert_count"] != data["reported_alert_count"]
                    || ["status", "severity", "cust_id", "organization_evidence"]
                        .iter()
                        .any(|k| d["case"][*k] != first[*k])
                    || input["end"].as_u64()? > analysis.analysis_timestamp_ms
                {
                    return None;
                }
            }
            let mut observation = json!({"alert":reference,"timestamp":timestamp,
                "operation":op,"source_result_sha256":hash,"relationship":"observed",
                "completeness":"unverified"});
            if input["include_source"] == true {
                observation["source_fidelity"] = json!("native_json");
                let source_digest = digest(&alert["source"])?;
                original_references.record(alert, tenant, &hash, &source_digest);
                observation["native_source_sha256"] = json!(source_digest);
            }
            alert_observations.push(observation);
            if !investigation {
                sources.push(
                    json!({"operation":op,"parameters":input,"result_sha256":hash,
                    "relationship":"observed","completeness":"unverified"}),
                );
                continue;
            }
            vec![&d["collection"]]
        } else if op == "internal.soc.selected_report" {
            if input["end_exclusive"].as_u64()?.checked_sub(1)? > analysis.analysis_timestamp_ms {
                return None;
            }
            d["windows"].as_array()?.iter().collect::<Vec<_>>()
        } else {
            if input["end"].as_u64()? > analysis.analysis_timestamp_ms {
                return None;
            }
            vec![d]
        };
        let mut unkeyed = 0u64;
        for window in windows {
            unkeyed = unkeyed.checked_add(window["unkeyed"].as_u64()?)?;
            for row in window["items"].as_array()? {
                if let Some(reference) = row.get("alert") {
                    let reference = evidence_ref(reference)?;
                    if let Some(prior) = original_rows.get(&reference) {
                        if row["timestamp"] != prior["timestamp"]
                            || ["score", "severity"].iter().any(|k| {
                                prior.get(*k).zip(row.get(*k)).is_some_and(|(a, b)| a != b)
                            })
                        {
                            return None;
                        }
                    } else {
                        // Preserve only bounded projected fields, not raw
                        // source bytes. Refuse inconsistent repeat observations.
                        match context_rows.entry(reference.clone()) {
                            std::collections::btree_map::Entry::Vacant(entry) => {
                                entry.insert((row.clone(), hash.clone()));
                            }
                            std::collections::btree_map::Entry::Occupied(entry)
                                if &entry.get().0 != row =>
                            {
                                return None
                            }
                            _ => {}
                        }
                    }
                    available.insert(reference);
                }
            }
        }
        let coverage = if op == "internal.soc.selected_investigation" {
            &d["collection"]["coverage"]
        } else {
            &d["coverage"]
        };
        let mut source = json!({"operation":op,"parameters":input,"result_sha256":hash,
            "coverage":coverage,"completeness":d["completeness"],"unkeyed":unkeyed});
        if op == "internal.soc.selected_investigation" {
            source["relationship"] = json!("observed");
        }
        sources.push(source);
    }
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    for r in &available {
        *counts.entry(r.index.clone()).or_default() += 1;
    }
    let indexes = counts
        .into_iter()
        .map(|(index, count)| json!({"index":index,"unique_document_count":count}))
        .collect::<Vec<_>>();
    let time = analysis.analysis_timestamp_ms;
    if let Some(reason) = evidence_fault(
        &analysis.assessment,
        &available,
        time,
        "analysis.assessment",
    ) {
        return refuse(reason);
    }
    let mut classified = HashSet::new();
    for (n, item) in analysis.alerts.iter().enumerate() {
        let at = format!("analysis.alerts[{n}]");
        if !observed.contains(&item.alert) {
            return refuse(format!("{at}.alert:not_an_alert_of_the_target"));
        }
        if !classified.insert(&item.alert) {
            return refuse(format!("{at}.alert:named_twice"));
        }
        if let Some(reason) = evidence_fault(
            &item.assessment,
            &available,
            time,
            &format!("{at}.assessment"),
        ) {
            return refuse(reason);
        }
    }
    let classified_count = if matches!(analysis.target, Target::Alert { .. }) {
        1
    } else {
        classified.len()
    };
    let source_alert_count = full_alert_sources.len();
    // Classification presence is not a malicious/benign decision; unknown
    // is an explicit verdict. No collection or count can certify exhaustive
    // DP coverage or confer a write permit.
    Some(
        json!({"format":"reach-native-soc-analysis-v1","writeback_projection":"evidence_summary_v4","analysis":analysis,
        "coverage":{"reported_alert_count":reported_count,"observed_alert_count":observed_count,
            "classified_alert_count":classified_count,"association_coverage":association_coverage,
            "assessment_coverage":if classified_count as u64==reported_count{"count_matched"}else{"partial"},
            "native_source_alert_count":source_alert_count,
            "native_source_coverage":if source_alert_count==0{"not_observed"}else if source_alert_count as u64==reported_count{"count_matched"}else{"partial"},
            "native_source_record_family":"ser",
            "original_event_coverage":"unverified",
            "completeness":"unverified"},
        "provenance":sources,"evidence_inventory":{"indexes":indexes,"unique_document_count":available.len(),
            "index_family":"aella-ser","completeness":"unverified",
            "asset_context":asset_context,"associated_alert_observations":alert_observations,
            "original_references":original_references.finish(),
            "supporting_source_observations":context_observations,"supporting_source_count":context_sources.len(),"unqualified_domains":["interflow","user_activity","threat_intelligence_ioc"]},
        "execution_authority":"unverified"}),
    )
}

/// A receipt identifies Core-generated bytes, not authority to write to DP.
#[derive(Clone, Debug)]
pub(crate) struct AnalysisSource<'a> {
    pub id: &'a str,
    pub sha256: &'a str,
}

fn verified_core_json(
    source: &AnalysisSource<'_>,
    metadata: &Value,
    bytes: &[u8],
) -> Option<Value> {
    if bytes.is_empty()
        || bytes.len() > 4 * 1024 * 1024
        || metadata["id"] != source.id
        || metadata["kind"] != "download"
        || metadata["source"] != "native_api"
        || metadata["mime_source"] != "core_generated"
        || metadata["mime_type"] != "application/json"
        || metadata["scope"]["surface"] != "native_api"
        || metadata["bytes"] != json!(bytes.len())
        || metadata["sha256"] != source.sha256
        || format!("{:x}", Sha256::digest(bytes)) != source.sha256
    {
        return None;
    }
    serde_json::from_slice(bytes).ok()
}
// Historic envelopes remain readable only within their original allocation.
// New scoped envelopes must carry all three provenance fields, and their
// request hash must describe the entire operation (including batch references).
fn scoped_envelope(v: &Value, legacy_len: usize) -> bool {
    let Some(object) = v.as_object() else {
        return false;
    };
    let fields = ["work_session", "work_generation", "request_sha256"];
    if object.len() == legacy_len && fields.iter().all(|k| !object.contains_key(*k)) {
        return true;
    }
    object.len() == legacy_len + fields.len()
        && v["work_session"]
            .as_str()
            .is_some_and(reach_lease::work::valid_id)
        && v["work_generation"].as_u64().is_some()
        && v["request_sha256"]
            == json!(format!(
                "{:x}",
                Sha256::digest(
                    serde_json::to_vec(
                        &json!({"operation":v["operation"],"parameters":v["parameters"]})
                    )
                    .expect("JSON value")
                )
            ))
}
// Validate a bundle independently of its producing worker. Every page
// carries the original pinned relation revision and exact next offset.
/// How many of the original events a bundle has, and by name why it does not have the others.
pub(crate) fn original_events_of(v: &Value) -> Value {
    let (mut read, mut missing) = (
        std::collections::BTreeMap::<String, u64>::new(),
        std::collections::BTreeMap::<String, u64>::new(),
    );
    let mut former = 0u64;
    for row in v["pages"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|page| {
            page["result"]["data"]["associated_alerts"]
                .as_array()
                .into_iter()
                .flatten()
        })
    {
        let event = &row["original_event"];
        former += u64::from(event.get("former_index").is_some());
        let (count, word) = if event["state"] == "read" {
            (&mut read, event["record_family"].as_str())
        } else {
            (&mut missing, event["reason"].as_str())
        };
        *count
            .entry(word.unwrap_or("not_asked_for").to_owned())
            .or_default() += 1;
    }
    json!({"read":read.values().sum::<u64>(),"read_by_family":read,"read_with_a_former_index":former,
        "not_read":missing.values().sum::<u64>(),"not_read_reasons":missing})
}
pub(crate) fn valid_source_bundle(v: &Value) -> bool {
    if !scoped_envelope(v, 9)
        || v["operation"] != "internal.soc.selected_case_alerts"
        || v["parameters"]["include_source"] != true
    {
        return false;
    }
    let Some(pages) = v["pages"].as_array() else {
        return false;
    };
    if pages.is_empty() || pages.len() > 32 {
        return false;
    }
    let Some(mut offset) = v["parameters"]["offset"].as_u64() else {
        return false;
    };
    let mut prior_time = 0;
    let mut prior_key = String::new();
    let first = &pages[0]["result"]["data"];
    let mut next = Value::Null;
    for (i, page) in pages.iter().enumerate() {
        let mut expected = v["parameters"].clone();
        expected["offset"] = json!(offset);
        let Some(time) = page["observed_at_ms"].as_u64() else {
            return false;
        };
        if !page.as_object().is_some_and(|o| o.len() == 3)
            || time == 0
            || time < prior_time
            || page["parameters"] != expected
            || !valid_result(
                "internal.soc.selected_case_alerts",
                &expected,
                &page["result"],
            )
        {
            return false;
        }
        let data = &page["result"]["data"];
        // Every page must describe the same Case snapshot, not merely echo
        // its revision token. Validate ordering across the page boundary.
        if [
            "id",
            "cust_id",
            "selected_tenant_id",
            "organization_evidence",
            "status",
            "severity",
            "alert_count",
            "observed_association_count",
            "relation_revision",
            "association_coverage",
        ]
        .iter()
        .any(|k| data[*k] != first[*k])
        {
            return false;
        }
        let Some(rows) = data["associated_alerts"].as_array() else {
            return false;
        };
        for row in rows {
            let key = format!(
                "{}/{}",
                row["index"].as_str().unwrap(),
                row["id"].as_str().unwrap()
            );
            if key <= prior_key {
                return false;
            }
            prior_key = key;
        }
        prior_time = time;
        next = data["next_offset"].clone();
        if i + 1 < pages.len() {
            let Some(n) = next.as_u64() else {
                return false;
            };
            if n <= offset {
                return false;
            }
            offset = n;
        }
    }
    v["observed_at_ms"] == json!(prior_time) && v["next_offset"] == next
}
// Exact multi-document SER source bundle; every requested reference must
// have one independently validated result, in order, with no partial success.
pub(crate) fn valid_ser_source_batch(v: &Value) -> bool {
    if !scoped_envelope(v, 8)
        || v["format"] != "reach-native-soc-ser-source-batch-v1"
        || v["operation"] != "internal.soc.selected_alert"
        || !v["parameters"].as_object().is_some_and(|o| o.len() == 2)
    {
        return false;
    }
    let (Some(tenant), Some(refs), Some(pages)) = (
        v["parameters"]["selected_tenant_id"].as_str(),
        v["parameters"]["references"].as_array(),
        v["pages"].as_array(),
    ) else {
        return false;
    };
    if refs.is_empty() || refs.len() > MAX_SER_SOURCE_BATCH || refs.len() != pages.len() {
        return false;
    }
    let mut seen = BTreeSet::new();
    let mut prior_time = 0;
    for (reference, page) in refs.iter().zip(pages) {
        if !super::reference(reference) || !page.as_object().is_some_and(|o| o.len() == 3) {
            return false;
        }
        let Some(key) = evidence_ref(reference) else {
            return false;
        };
        let expected = json!({"selected_tenant_id":tenant,"id":key.id,"index":key.index,"include_source":true});
        let Some(time) = page["observed_at_ms"].as_u64() else {
            return false;
        };
        if !seen.insert(key)
            || time == 0
            || time < prior_time
            || page["parameters"] != expected
            || !valid_result("internal.soc.selected_alert", &expected, &page["result"])
        {
            return false;
        }
        prior_time = time;
    }
    v["observed_at_ms"] == json!(prior_time)
}
fn receipt_value(
    source: &AnalysisSource<'_>,
    metadata: &Value,
    bytes: &[u8],
    site: &str,
    page: &str,
    allocation: &str,
    now_ms: u64,
) -> Option<Value> {
    let v = verified_core_json(source, metadata, bytes)?;
    if v["site_id"] != site
        || v["page_id"] != page
        || v["allocation_sha256"] != allocation
        || !v["observed_at_ms"]
            .as_u64()
            .is_some_and(|n| n > 0 && n <= now_ms)
    {
        return None;
    }
    let valid = match v["format"].as_str() {
        Some("reach-native-soc-report-v1") => {
            scoped_envelope(&v, 8)
                && valid_result(v["operation"].as_str()?, &v["parameters"], &v["result"])
        }
        Some("reach-native-soc-source-bundle-v1") => valid_source_bundle(&v),
        Some("reach-native-soc-ser-source-batch-v1") => valid_ser_source_batch(&v),
        _ => false,
    };
    valid.then_some(v)
}

fn logical_index_scope<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let tail = s.strip_prefix(prefix)?;
    let (date, scope) = tail.split_once('-')?;
    if date.len() != 10
        || date.as_bytes()[4] != b'.'
        || date.as_bytes()[7] != b'.'
        || !date.bytes().enumerate().all(|(i, b)| {
            if i == 4 || i == 7 {
                b == b'.'
            } else {
                b.is_ascii_digit()
            }
        })
        || scope.len() != 32
        || !scope
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let (y, m, d) = (
        date.get(..4)?.parse::<u32>().ok()?,
        date.get(5..7)?.parse::<u32>().ok()?,
        date.get(8..)?.parse::<u32>().ok()?,
    );
    let max_day = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
        2 => 28,
        _ => 0,
    };
    if y == 0 || d == 0 || d > max_day {
        return None;
    }
    Some(scope)
}

/// The tenant the place of an Alert speaks of. The index of the product behind the dated one names none: there it is the tenant the
/// record names, which every answer was checked for.
fn alert_scope(row: &Value) -> Option<&str> {
    let index = row["index"].as_str()?;
    if super::backing_ser(index) {
        return row["source"]["tenantid"].as_str();
    }
    logical_index_scope(index, "aella-ser-")
}

/// Whether an Alert speaks of another index for itself than the one it was read from. The one behind the dated one is another
/// name for the same place.
fn names_another_index(row: &Value) -> bool {
    !row["index"].as_str().is_some_and(super::backing_ser)
        && row["source"]
            .get("stellar_index_id")
            .is_some_and(|v| v != &row["index"])
}

pub(crate) fn original_input(tenant: &str, id: &str, index: &str) -> Option<Value> {
    if logical_index_scope(index, "aella-ser-")? != tenant || id.len() > 256 {
        return None;
    }
    super::SocRead::SelectedAlertSource { tenant, id, index }.input()
}

pub(crate) fn original_evidence(p: &Value, body: &Value) -> Result<Value, &'static str> {
    let tenant = p["selected_tenant_id"].as_str().ok_or("INVALID_INPUT")?;
    let row = &body["data"];
    if !valid_result("internal.soc.selected_alert", p, body)
        || row["index"]
            .as_str()
            .and_then(|v| logical_index_scope(v, "aella-ser-"))
            != Some(tenant)
    {
        return Err("FORBIDDEN");
    }
    let item = original_locator(row, tenant);
    if item["reference_state"] == "scope_mismatch" {
        return Err("FORBIDDEN");
    }
    Ok(
        json!({"selected_tenant_id":tenant,"item":item,"original_event":row["original_event"],"source_sha256":digest(&row["source"]).ok_or("UPSTREAM_ERROR")?,
        "provenance":"selected_ser_read","original_event_coverage":"unverified","effect":"none",
        "writeback":writeback_capabilities(&[])}),
    )
}

// Enforce the public envelope before Worker dispatch. Evidence membership and
// chronology still require the independently loaded receipts in package().
fn public_reference(r: &EvidenceRef) -> bool {
    bounded_text(&r.id, 256) && bounded_text(&r.index, 256)
}

/// Why a text or a list cannot be taken, by one set of limits for the whole way of an analysis.
fn text_fault(text: &str, max: usize, at: &str) -> Option<String> {
    if text.trim().is_empty() {
        Some(format!("{at}:empty"))
    } else if text.len() > max {
        Some(format!("{at}:longer_than_{max}_bytes"))
    } else if !bounded_text(text, max) {
        Some(format!("{at}:control_character"))
    } else {
        None
    }
}

fn name_fault(text: &str, max: usize, at: &str) -> Option<String> {
    text_fault(text, max, at)
        .or_else(|| (!bounded_name(text, max)).then(|| format!("{at}:more_than_one_line")))
}

fn list_fault<T>(
    items: &[T],
    max: usize,
    at: &str,
    each: impl Fn(&T, &str) -> Option<String>,
) -> Option<String> {
    if items.len() > max {
        return Some(format!("{at}:more_than_{max}_items"));
    }
    items
        .iter()
        .enumerate()
        .find_map(|(n, item)| each(item, &format!("{at}[{n}]")))
}

fn references_fault(items: &[EvidenceRef], at: &str) -> Option<String> {
    list_fault(items, 256, at, |r, at| {
        (!public_reference(r)).then(|| format!("{at}:not_a_reference"))
    })
}

fn assessment_fault(a: &Assessment, at: &str) -> Option<String> {
    let cited = |items: &[EvidenceRef], at: &str| {
        if items.is_empty() {
            return Some(format!("{at}:empty"));
        }
        references_fault(items, at)
    };
    text_fault(&a.summary, 16384, &format!("{at}.summary"))
        .or_else(|| (a.confidence > 100).then(|| format!("{at}.confidence:more_than_100")))
        .or_else(|| {
            list_fault(
                &a.key_findings,
                64,
                &format!("{at}.key_findings"),
                |f, at| {
                    text_fault(&f.text, 4096, &format!("{at}.text"))
                        .or_else(|| cited(&f.evidence, &format!("{at}.evidence")))
                },
            )
        })
        .or_else(|| references_fault(&a.supporting_evidence, &format!("{at}.supporting_evidence")))
        .or_else(|| {
            list_fault(
                &a.mitre_attack,
                256,
                &format!("{at}.mitre_attack"),
                |t, at| (!technique(t)).then(|| format!("{at}:not_a_technique_id_like_T1059.001")),
            )
        })
        .or_else(|| {
            text_fault(
                &a.investigation_reasoning,
                65536,
                &format!("{at}.investigation_reasoning"),
            )
        })
        .or_else(|| {
            text_fault(
                &a.impact_assessment,
                16384,
                &format!("{at}.impact_assessment"),
            )
        })
        .or_else(|| {
            list_fault(&a.timeline, 256, &format!("{at}.timeline"), |t, at| {
                text_fault(&t.description, 4096, &format!("{at}.description"))
                    .or_else(|| cited(&t.evidence, &format!("{at}.evidence")))
            })
        })
        .or_else(|| {
            list_fault(
                &a.related_entities,
                256,
                &format!("{at}.related_entities"),
                |t, at| text_fault(t, 1024, at),
            )
        })
        .or_else(|| {
            list_fault(
                &a.recommended_actions,
                256,
                &format!("{at}.recommended_actions"),
                |t, at| text_fault(t, 4096, at),
            )
        })
}

/// What of the analysis is refused before anything is read for it.
fn public_fault(a: &AgentAnalysis, tenant: &str) -> Option<String> {
    // Check uniqueness across segment boundaries before storing the first segment.
    let mut seen = HashSet::new();
    if a.alerts.iter().any(|item| !seen.insert(&item.alert)) {
        return Some("analysis.alerts:named_twice".into());
    }
    let target = match &a.target {
        Target::Case { id } => super::valid_id(id),
        Target::Alert { alert } => public_reference(alert),
    };
    (a.tenant_id != tenant)
        .then(|| "analysis.tenant_id:not_the_selected_tenant".to_owned())
        .or_else(|| (!target).then(|| "analysis.target:not_a_reference".to_owned()))
        .or_else(|| name_fault(&a.model, 256, "analysis.model"))
        .or_else(|| name_fault(&a.model_version, 256, "analysis.model_version"))
        .or_else(|| assessment_fault(&a.assessment, "analysis.assessment"))
        .or_else(|| {
            list_fault(&a.alerts, 1000, "analysis.alerts", |item, at| {
                (!public_reference(&item.alert))
                    .then(|| format!("{at}.alert:not_a_reference"))
                    .or_else(|| assessment_fault(&item.assessment, &format!("{at}.assessment")))
            })
        })
        .or_else(|| {
            list_fault(&a.proposed_tags, 32, "analysis.proposed_tags", |tag, at| {
                name_fault(tag, 128, at)
            })
        })
}

// Serde also accepts positional arrays for structs. Analysis lists contain
// only objects or strings, and named record fields must stay objects.
fn named_records(v: &Value) -> bool {
    match v {
        Value::Object(fields) => fields.iter().all(|(key, value)| {
            (!matches!(key.as_str(), "target" | "assessment" | "alert") || value.is_object())
                && named_records(value)
        }),
        Value::Array(items) => items
            .iter()
            .all(|item| !item.is_array() && named_records(item)),
        _ => true,
    }
}

/// Each part is a complete assessment against the same target. Keep the
/// per-artifact byte limit even when one assessment is unusually long.
pub(crate) fn analysis_segments(analysis: &Value) -> Result<Vec<Value>, &'static str> {
    let rows = analysis["alerts"].as_array().ok_or("INVALID_INPUT")?;
    let mut base = analysis.clone();
    base["alerts"] = json!([]);
    let bytes = serde_json::to_vec(&base)
        .map_err(|_| "INVALID_INPUT")?
        .len();
    if bytes > MAX_ANALYSIS_BYTES || rows.len() > 1000 {
        return Err("LIMIT_EXCEEDED");
    }
    let mut result = Vec::new();
    let mut used = bytes;
    let mut part = Vec::new();
    for row in rows {
        let len = serde_json::to_vec(row).map_err(|_| "INVALID_INPUT")?.len();
        if bytes + len > MAX_ANALYSIS_BYTES {
            return Err("LIMIT_EXCEEDED");
        }
        if part.len() == DURABLE_ANALYSIS_REVIEW_LIMIT
            || used + len + usize::from(!part.is_empty()) > MAX_ANALYSIS_BYTES
        {
            let mut segment = base.clone();
            segment["alerts"] = Value::Array(std::mem::take(&mut part));
            result.push(segment);
            used = bytes;
        }
        used += len + usize::from(!part.is_empty());
        part.push(row.clone());
    }
    base["alerts"] = Value::Array(part);
    result.push(base);
    Ok(result)
}

/// Why an analysis cannot be admitted, by the name of the first field that is wrong. `None` when it can.
pub(crate) fn public_analysis_fault(v: &Value, tenant: &str) -> Option<String> {
    if !v.is_object() || !named_records(v) {
        return Some("analysis:not_an_analysis_object".into());
    }
    match AgentAnalysis::deserialize(v) {
        Ok(analysis) => public_fault(&analysis, tenant),
        // serde names the field; its words hold no more of the caller's input than a field name or a wrong type.
        Err(error) => Some(format!(
            "analysis:{}",
            error.to_string().chars().take(200).collect::<String>()
        )),
    }
}

pub(crate) fn valid_public_analysis(v: &Value, tenant: &str) -> bool {
    public_analysis_fault(v, tenant).is_none()
}

/// How the comment on the Case would fit the product, said when the analysis is kept: its author can still shorten the
/// summary then. `None` for an analysis that is no Case's.
pub(crate) fn case_comment_room(v: &Value) -> Option<Value> {
    if v["analysis"]["target"]["kind"] != "case" {
        return None;
    }
    let source = AnalysisSource {
        id: "",
        sha256: "0000000000000000000000000000000000000000000000000000000000000000",
    };
    let tenant = v["analysis"]["tenant_id"].as_str()?;
    match case_comment_projection(
        v,
        &source,
        tenant,
        v["site_id"].as_str()?,
        v["page_id"].as_str()?,
        v["allocation_sha256"].as_str()?,
        MAX_SAFE,
    ) {
        Ok(_) => Some(json!({"fits": true, "limit_bytes": MAX_COMMENT_BYTES})),
        Err("COMMENT_TOO_LARGE") => Some(json!({"fits": false, "limit_bytes": MAX_COMMENT_BYTES,
            "summary_bytes": v["analysis"]["assessment"]["summary"].as_str().map(str::len),
            "next": "The comment holds the whole summary beside about 900 bytes of its own: admit the analysis again with a shorter assessment.summary."})),
        Err(_) => None,
    }
}

/// What the product can take, and in `public_writable_fields` what is open for the caller here right now: `open` names the
/// operations, `case.comment` and the object changes.
pub(crate) fn writeback_capabilities(open: &[String]) -> Value {
    let fields = |list: [(&str, &str); 2]| -> Vec<String> {
        let open = list
            .into_iter()
            .filter(|(_, operation)| open.iter().any(|o| o == operation));
        open.map(|(name, _)| name.to_owned()).collect()
    };
    json!({"case":{"summary":"unsupported","verdict":"unsupported","key_findings":"unsupported",
            "tags":"supported (change.plan)","comment":"supported (comment)",
            "public_writable_fields":fields([("comment", "case.comment"), ("tags", "case.tags")])},
        "alert":{"summary":"unsupported","verdict":"unsupported","key_findings":"unsupported",
            "status":"supported (change.plan)","tags":"supported (change.plan)","comment":"observation_only",
            "public_writable_fields":fields([("status", "alert.status"), ("tags", "alert.tag")])},
        "external_analysis_is_dp_verdict":false})
}

#[test]
fn writable_fields_are_the_ones_that_are_open() {
    let (case, alert) = (
        "/case/public_writable_fields",
        "/alert/public_writable_fields",
    );
    let all = ["case.comment", "case.tags", "alert.status", "alert.tag"].map(String::from);
    let open = writeback_capabilities(&all);
    assert_eq!(open.pointer(case), Some(&json!(["comment", "tags"])));
    assert_eq!(open.pointer(alert), Some(&json!(["status", "tags"])));
    assert_eq!(open["case"]["tags"], "supported (change.plan)");
    assert_eq!(open["alert"]["status"], "supported (change.plan)");
    let one = writeback_capabilities(&["alert.status".into()]);
    assert_eq!(one.pointer(case), Some(&json!([])));
    assert_eq!(one.pointer(alert), Some(&json!(["status"])));
    let closed = writeback_capabilities(&[]);
    assert_eq!(closed.pointer(case), Some(&json!([])));
    assert_eq!(closed.pointer(alert), Some(&json!([])));
    assert_eq!(closed["case"]["verdict"], "unsupported");
}

#[test]
fn scoped_original_read_denies_foreign_index_and_redacts_sources() {
    let t = "1".repeat(32);
    let i = format!("aella-ser-2026.12.17-{t}");
    assert!(original_input(&"2".repeat(32), "a", &i).is_none());
    assert!(original_input(&t, "a", "aella-ser-*").is_none());
    let input = original_input(&t, "a", &i).unwrap();
    let mut body = json!({"status":"OK","data":{"id":"a","index":i,"timestamp":1000,"score":80,
        "selected_tenant_id":t,"tenantid":t,"execution_authority":"unverified","source_fidelity":"native_json",
        "source":{"tenantid":t,"timestamp":1000,"score":80,"private":"must-stay-private","orig_id":"o","orig_index":format!("aella-adr-2026.12.17-{t}")}}});
    let result = original_evidence(&input["parameters"], &body).unwrap();
    assert!(!result.to_string().contains("must-stay-private"));
    assert_eq!(result["item"]["reference_state"], "observed_locator");
    assert_eq!(result["writeback"]["alert"]["verdict"], "unsupported");
    body["data"]["source"]["orig_index"] =
        json!(format!("aella-adr-2026.12.17-{}", "2".repeat(32)));
    assert_eq!(
        original_evidence(&input["parameters"], &body),
        Err("FORBIDDEN")
    );
}

fn original_index_family(index: &str) -> Option<(&'static str, &'static str)> {
    if index.starts_with("aella-maltrace-") {
        Some(("idps", "aella-maltrace-"))
    } else if index.starts_with("aella-adr-") {
        Some(("traffic", "aella-adr-"))
    } else {
        None
    }
}

// Documentation-only Correlation Alert reference shape (7.1.x). The
// containing SER was admitted by the existing verified receipt path.
// Embedded records are never returned or treated as independently acquired.
const MAX_CORRELATION_REFS_PER_ALERT: usize = 16;
const MAX_CORRELATION_REFS_PER_RECEIPT: usize = 128;

fn correlation_locator(row: &Value, tenant: &str) -> Value {
    let alert = json!({"id":row["id"],"index":row["index"]});
    let source = &row["source"];
    let result = |state| {
        json!({
            "alert":alert,"reference_kind":"correlation",
            "reference_state":state,"schema_evidence":"documented_candidate"
        })
    };
    if source.get("orig_index").is_some() || source.get("orig_id").is_some() {
        return result("mixed_reference_forms");
    }
    if source["tenantid"] != tenant || names_another_index(row) || alert_scope(row) != Some(tenant)
    {
        return result("scope_mismatch");
    }
    let Some(entries) = source["correlation_info"].as_array() else {
        return result("unsupported");
    };
    if entries.is_empty() {
        return result("not_observed");
    }
    if entries.len() > MAX_CORRELATION_REFS_PER_ALERT {
        return result("limit_exceeded");
    }
    let mut seen = HashSet::new();
    let mut candidates = Vec::with_capacity(entries.len());
    for entry in entries {
        let (Some(index), Some(id)) = (
            entry["index"].as_str(),
            entry["_id"].as_str().filter(|v| super::super::valid_id(v)),
        ) else {
            return result("incomplete");
        };
        let Some((family, prefix)) = original_index_family(index) else {
            return result("unsupported");
        };
        let Some(scope) = logical_index_scope(index, prefix) else {
            return result("unsupported");
        };
        if scope != tenant || entry.get("tenantid").is_some_and(|v| v != tenant) {
            return result("scope_mismatch");
        }
        if !seen.insert((index, id)) {
            return result("ambiguous_duplicate");
        }
        let embedded = entry.get("original_event");
        let embedded_scope = match embedded {
            None => "not_returned",
            Some(v) if v.is_object() => {
                if v.get("tenantid").is_some_and(|t| t != tenant)
                    || v.get("stellar_index_id").is_some_and(|i| i != index)
                {
                    return result("scope_mismatch");
                }
                if v.get("tenantid").is_some() {
                    "tenant_matches"
                } else {
                    "unverified"
                }
            }
            _ => return result("unsupported"),
        };
        candidates.push(json!({
            "id":id,"index":index,"record_family":family,
            "embedded_original_event_present":embedded.is_some(),
            "embedded_scope":embedded_scope
        }));
    }
    let mut output = result("correlation_candidate");
    output["correlation_candidates"] = json!(candidates);
    output
}

/// A logical originating record locator observed inside a verified SER,
/// not evidence that its source exists or was retrieved. Only the witnessed
/// tenant-suffixed date-index forms are admitted; no wildcard or physical
/// index substitution and no caller-selected upstream endpoint.
fn original_locator(row: &Value, tenant: &str) -> Value {
    let alert = json!({"id":row["id"],"index":row["index"]});
    let source = &row["source"];
    if row.get("original_record").is_some() {
        if !super::valid_original_record(row, tenant) {
            return json!({"alert":alert,"reference_state":"scope_mismatch"});
        }
        let proof = &row["original_record"];
        let family = proof["orig_index"]
            .as_str()
            .and_then(original_index_family)
            .map_or("syslog", |(family, _)| family);
        return json!({"alert":alert,"reference_state":"observed_locator",
            "original":{"id":proof["orig_id"],"index":proof["orig_index"],"record_family":family,
                        "found":true,"tenantid":tenant}});
    }
    if source.get("correlation_info").is_some() {
        return correlation_locator(row, tenant);
    }
    let result = |state| json!({"alert":alert,"reference_state":state});
    let (original_index, original_id) = (source.get("orig_index"), source.get("orig_id"));
    if original_index.is_none() && original_id.is_none() {
        return result("not_returned");
    }
    let (Some(index), Some(id)) = (
        original_index.and_then(Value::as_str),
        original_id.and_then(Value::as_str),
    ) else {
        return result("incomplete");
    };
    if !super::super::valid_id(id) {
        return result("unsupported");
    }
    // A backing index names no tenant. The record that was read from it does, and was checked for it with the answer.
    if let ("read", Some((family, false)), true) = (
        row["original_event"]["state"].as_str().unwrap_or_default(),
        super::original_family(index),
        source["tenantid"] == tenant && alert_scope(row) == Some(tenant),
    ) {
        let mut output = result("observed_locator");
        output["original"] = json!({"id":id,"index":index,"record_family":super::record_family(family),
            "logical_index":row["original_event"]["source"]["stellar_index_id"],"found":true,"tenantid":tenant});
        return output;
    }
    let Some((family, prefix)) = original_index_family(index) else {
        return result("unsupported");
    };
    let Some(orig_scope) = logical_index_scope(index, prefix) else {
        return result("unsupported");
    };
    let Some(ser_scope) = alert_scope(row) else {
        return result("unsupported");
    };
    if orig_scope != tenant
        || ser_scope != tenant
        || source["tenantid"] != tenant
        || names_another_index(row)
    {
        return result("scope_mismatch");
    }
    let mut output = result("observed_locator");
    output["original"] = json!({"id":id,"index":index,"record_family":family});
    if let (Some(start), Some(end), Some(timestamp)) = (
        source["start_bucket_time"].as_u64(),
        source["end_bucket_time"].as_u64(),
        row["timestamp"].as_u64(),
    ) {
        if start <= timestamp && timestamp < end && end <= MAX_SAFE && end - start <= 3600000 {
            output["observed_bucket"] = json!({"start":start,"end_exclusive":end});
        }
    }
    output
}

// Keep this independent of source-page and document coverage. At most
// 128 SER observations and 128 candidate references survive admission into
// one analysis Artifact; neither a locator nor an embedded candidate is
// promoted to a Native original-source witness or a writeback permission.
#[derive(Default)]
struct AnalysisOriginalReferences {
    seen: usize,
    observed_locators: usize,
    correlated_candidates: usize,
    items: Vec<Value>,
}

impl AnalysisOriginalReferences {
    fn record(&mut self, row: &Value, tenant: &str, result_sha256: &str, source_sha256: &str) {
        self.seen += 1;
        const MAX_ITEMS: usize = 128;
        if self.items.len() >= MAX_ITEMS {
            return;
        }
        let mut item = original_locator(row, tenant);
        let observed = usize::from(item["reference_state"] == "observed_locator");
        let correlated = item["correlation_candidates"]
            .as_array()
            .map_or(0, Vec::len);
        if self.observed_locators + self.correlated_candidates + observed + correlated
            > MAX_CORRELATION_REFS_PER_RECEIPT
        {
            return;
        }
        self.observed_locators += observed;
        self.correlated_candidates += correlated;
        item["source_result_sha256"] = json!(result_sha256);
        item["native_source_sha256"] = json!(source_sha256);
        self.items.push(item);
    }

    fn finish(self) -> Value {
        json!({"items":self.items,"ser_source_count":self.seen,
            "projected_alert_count":self.items.len(),
            "omitted_alert_count":self.seen-self.items.len(),
            "observed_locator_count":self.observed_locators,
            "correlation_candidate_count":self.correlated_candidates,
            "original_event_coverage":"unverified","wire_contract":"unverified","effect":"none"})
    }
}

/// Project locators from exactly the source JSON files already collected.
/// Separate observed references from original event coverage. No new
/// network call is authorized by this result.
pub(crate) fn original_reference_projection(v: &Value) -> Option<Value> {
    let tenant = v["parameters"]["selected_tenant_id"].as_str()?;
    let mut rows = Vec::new();
    match v["format"].as_str()? {
        "reach-native-soc-report-v1"
            if v["operation"] == "internal.soc.selected_alert"
                && v["parameters"]["include_source"] == true =>
        {
            rows.push(&v["result"]["data"])
        }
        "reach-native-soc-source-bundle-v1" => {
            for p in v["pages"].as_array()? {
                rows.extend(p["result"]["data"]["associated_alerts"].as_array()?);
            }
        }
        "reach-native-soc-ser-source-batch-v1" => {
            for p in v["pages"].as_array()? {
                rows.push(&p["result"]["data"]);
            }
        }
        _ => return None,
    }
    if rows.is_empty() || rows.len() > 128 {
        return None;
    }
    let mut correlation_count = 0usize;
    let items = rows
        .iter()
        .map(|row| {
            let mut item = original_locator(row, tenant);
            if let Some(candidates) = item["correlation_candidates"].as_array() {
                let count = candidates.len();
                if correlation_count + count > MAX_CORRELATION_REFS_PER_RECEIPT {
                    item.as_object_mut()
                        .unwrap()
                        .remove("correlation_candidates");
                    item["reference_state"] = json!("limit_exceeded");
                } else {
                    correlation_count += count;
                }
            }
            item
        })
        .collect::<Vec<_>>();
    let observed = items
        .iter()
        .filter(|v| v["reference_state"] == "observed_locator")
        .count();
    Some(
        json!({"selected_tenant_id":tenant,"items":items,"ser_source_count":rows.len(),
        "observed_locator_count":observed,"correlation_candidate_count":correlation_count,
        "original_event_coverage":"unverified",
        "wire_contract":"unverified","effect":"none"}),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn load_original_reference_projection<E: reach_artifact::Env>(
    store: &mut reach_artifact::ArtifactStore<E>,
    source: &AnalysisSource<'_>,
    tenant: &str,
    site: &str,
    page: &str,
    allocation: &str,
    now_ms: u64,
) -> Result<Value, &'static str> {
    let reach_artifact::ReadOutcome::Data {
        metadata,
        bytes,
        range_start: Some(0),
        ..
    } = store.read(
        source.id,
        &reach_artifact::ReadOptions {
            offset: Some(0),
            limit: Some(4 * 1024 * 1024),
            defer_delivery: true,
        },
    )
    else {
        return Err("ARTIFACT_UNAVAILABLE");
    };
    let v = receipt_value(source, &metadata, &bytes, site, page, allocation, now_ms)
        .ok_or("ARTIFACT_UNAVAILABLE")?;
    if v["parameters"]["selected_tenant_id"] != tenant {
        return Err("FORBIDDEN");
    }
    original_reference_projection(&v).ok_or("INVALID_INPUT")
}

/// Derive a follow-up from a Core-generated receipt, not a client-supplied
/// revision or an arbitrary document reference. Raw sources remain in the
/// existing bounded Artifact Engine, not a new collection store.
pub(crate) struct SourceFollowup {
    pub(crate) inputs: Vec<Value>,
    case: Option<Value>,
    rows: Vec<Value>,
}
impl SourceFollowup {
    pub(crate) fn matches(&self, p: &Value, result: &Value) -> bool {
        let d = &result["data"];
        if let Some(first) = &self.case {
            if [
                "id",
                "cust_id",
                "status",
                "severity",
                "organization_evidence",
                "alert_count",
                "observed_association_count",
                "relation_revision",
            ]
            .iter()
            .any(|k| d[*k] != first[*k])
            {
                return false;
            }
            let Some(offset) = p["offset"].as_u64().and_then(|n| usize::try_from(n).ok()) else {
                return false;
            };
            let Some(rows) = d["associated_alerts"].as_array() else {
                return false;
            };
            let Some(expected) = offset
                .checked_add(rows.len())
                .and_then(|end| self.rows.get(offset..end))
            else {
                return false;
            };
            if rows.is_empty()
                || rows.iter().zip(expected).any(|(a, b)| {
                    [
                        "id",
                        "index",
                        "timestamp",
                        "tenantid",
                        "selected_tenant_id",
                        "score",
                        "severity",
                    ]
                    .iter()
                    .any(|k| a.get(*k) != b.get(*k))
                })
            {
                return false;
            }
            // A truncated inventory cannot authorize a source page outside
            // its observed rows or claim that there are no more rows.
            return match d["next_offset"].as_u64() {
                Some(n) => n == (offset + rows.len()) as u64 && n <= self.rows.len() as u64,
                None => offset + rows.len() == self.rows.len(),
            };
        }
        let Some(reference) = evidence_ref(d) else {
            return false;
        };
        let Some(prior) = self
            .rows
            .iter()
            .find(|r| evidence_ref(&r["alert"]).as_ref() == Some(&reference))
        else {
            return false;
        };
        d["timestamp"] == prior["timestamp"]
            && ["score", "severity"]
                .iter()
                .all(|k| prior.get(*k).is_none_or(|v| d.get(*k) == Some(v)))
            && ["event_name", "event_type"]
                .iter()
                .all(|k| prior.get(*k).is_none_or(|v| d["source"].get(*k) == Some(v)))
    }
    /// Verified inventory counts and the next offset derived from its prior receipt.
    pub(crate) fn case_resume_context(&self) -> Option<(&str, u64, u64, u64)> {
        let case = self.case.as_ref()?;
        Some((
            case["id"].as_str()?,
            case["alert_count"].as_u64()?,
            self.rows.len().try_into().ok()?,
            self.inputs.first()?["parameters"]["offset"].as_u64()?,
        ))
    }
    pub(crate) fn is_case(&self) -> bool {
        self.case.is_some()
    }
    pub(crate) fn has_offset(&self, offset: u64) -> bool {
        offset < self.rows.len() as u64
    }
}
fn derive_source_followup(
    tenant: &str,
    origin: &Value,
    previous: Option<&Value>,
    refs: &[(&str, &str)],
) -> Result<SourceFollowup, &'static str> {
    if origin["format"] != "reach-native-soc-report-v1"
        || origin["parameters"]["selected_tenant_id"] != tenant
    {
        return Err("INVALID_INPUT");
    }
    let d = &origin["result"]["data"];
    if origin["operation"] == "internal.soc.selected_case_inventory" {
        if !refs.is_empty() {
            return Err("INVALID_INPUT");
        }
        let pages = d["pages"].as_array().ok_or("INVALID_INPUT")?;
        let first = pages.first().ok_or("INVALID_INPUT")?;
        let rows = pages
            .iter()
            .flat_map(|p| p["associated_alerts"].as_array().into_iter().flatten())
            .cloned()
            .collect::<Vec<_>>();
        if rows.is_empty() {
            return Err("NOT_OBSERVED");
        }
        let mut plan = SourceFollowup {
            inputs: Vec::new(),
            case: Some(first.clone()),
            rows,
        };
        let offset = if let Some(v) = previous {
            if v["format"] != "reach-native-soc-source-bundle-v1"
                || v["parameters"]["selected_tenant_id"] != tenant
                || v["parameters"]["id"] != d["id"]
                || v["parameters"]["expected_revision"] != d["relation_revision"]
                || !valid_source_bundle(v)
                || !v["pages"]
                    .as_array()
                    .ok_or("INVALID_INPUT")?
                    .iter()
                    .all(|p| plan.matches(&p["parameters"], &p["result"]))
            {
                return Err("REVISION_CHANGED");
            }
            v["next_offset"].as_u64().ok_or("NOT_OBSERVED")?
        } else {
            0
        };
        if offset >= plan.rows.len() as u64 {
            return Err("NOT_OBSERVED");
        }
        plan.inputs.push(json!({"operation":"internal.soc.selected_case_alerts","parameters":{
            "selected_tenant_id":tenant,"id":d["id"],"offset":offset,"expected_revision":d["relation_revision"],"include_source":true}}));
        return Ok(plan);
    }
    if previous.is_some() || refs.is_empty() || refs.len() > MAX_SER_SOURCE_BATCH {
        return Err("INVALID_INPUT");
    }
    let windows = match origin["operation"].as_str() {
        Some("internal.soc.selected_collection") => vec![d],
        Some("internal.soc.selected_report") => d["windows"]
            .as_array()
            .ok_or("INVALID_INPUT")?
            .iter()
            .collect(),
        Some("internal.soc.selected_investigation") => vec![&d["collection"]],
        _ => return Err("INVALID_INPUT"),
    };
    let mut seen = BTreeSet::new();
    let mut plan = SourceFollowup {
        inputs: Vec::new(),
        case: None,
        rows: Vec::new(),
    };
    for &(id, index) in refs {
        let reference = json!({"id":id,"index":index});
        if !super::reference(&reference) || !seen.insert((id, index)) {
            return Err("INVALID_INPUT");
        }
        let mut matches = windows
            .iter()
            .flat_map(|w| w["items"].as_array().into_iter().flatten())
            .filter(|r| r["alert"] == reference);
        let row = matches.next().ok_or("NOT_OBSERVED")?;
        if matches.any(|r| r != row) {
            return Err("REVISION_CHANGED");
        }
        plan.rows.push(row.clone());
        plan.inputs.push(
            json!({"operation":"internal.soc.selected_alert","parameters":{
            "selected_tenant_id":tenant,"id":id,"index":index,"include_source":true}}),
        );
    }
    Ok(plan)
}
fn load_followup_receipt<E: reach_artifact::Env>(
    store: &mut reach_artifact::ArtifactStore<E>,
    source: &AnalysisSource<'_>,
    site: &str,
    page: &str,
    allocation: &str,
    now_ms: u64,
) -> Result<Value, &'static str> {
    let reach_artifact::ReadOutcome::Data {
        metadata,
        bytes,
        range_start: Some(0),
        ..
    } = store.read(
        source.id,
        &reach_artifact::ReadOptions {
            offset: Some(0),
            limit: Some(4 * 1024 * 1024),
            defer_delivery: true,
        },
    )
    else {
        return Err("ARTIFACT_UNAVAILABLE");
    };
    receipt_value(source, &metadata, &bytes, site, page, allocation, now_ms)
        .ok_or("ARTIFACT_UNAVAILABLE")
}
/// Compose adjacent, exact selected-tenant report receipts into a bounded
/// period view. Each receipt is independently reconstructed from stored
/// bytes; only keys and aggregate projections survive between receipts.
#[allow(clippy::too_many_arguments)]
pub(crate) fn load_selected_report_period<E: reach_artifact::Env>(
    store: &mut reach_artifact::ArtifactStore<E>,
    inputs: &[AnalysisSource<'_>],
    tenant: &str,
    site: &str,
    page: &str,
    allocation: &str,
    now_ms: u64,
    check: impl Fn() -> Result<(), &'static str>,
) -> Result<Value, &'static str> {
    compose_selected_report_period(
        store,
        inputs,
        tenant,
        site,
        page,
        allocation,
        now_ms,
        check,
        |_, _| {},
    )
}

#[allow(clippy::too_many_arguments)]
fn compose_selected_report_period<E: reach_artifact::Env>(
    store: &mut reach_artifact::ArtifactStore<E>,
    inputs: &[AnalysisSource<'_>],
    tenant: &str,
    site: &str,
    page: &str,
    allocation: &str,
    now_ms: u64,
    check: impl Fn() -> Result<(), &'static str>,
    mut observe_keyed: impl FnMut(&EvidenceRef, &Value),
) -> Result<Value, &'static str> {
    if !(2..=4).contains(&inputs.len()) {
        return Err("INVALID_INPUT");
    }
    let mut receipts = HashSet::new();
    let mut keys = BTreeSet::new();
    let mut types = BTreeMap::<String, u64>::new();
    let mut totals = BTreeMap::from_iter(
        [
            "rows_received",
            "rows_retained",
            "duplicates",
            "unkeyed",
            "pages",
            "limited_windows",
            "scored",
            "untyped",
        ]
        .map(|k| (k, 0u64)),
    );
    let mut segments = Vec::with_capacity(inputs.len());
    let mut first = None;
    let mut end = None;
    let mut score = Value::Null;
    for source in inputs {
        check()?;
        if !receipts.insert(source.id) {
            return Err("INVALID_INPUT");
        }
        let artifact = load_followup_receipt(store, source, site, page, allocation, now_ms)?;
        if artifact["format"] != "reach-native-soc-report-v1"
            || artifact["operation"] != "internal.soc.selected_report"
            || artifact["parameters"]["selected_tenant_id"] != tenant
        {
            return Err("INVALID_INPUT");
        }
        let data = &artifact["result"]["data"];
        let start = data["start"].as_u64().ok_or("INVALID_INPUT")?;
        if end.is_some_and(|e| e != start) {
            return Err("INVALID_INPUT");
        }
        if first.is_none() {
            first = Some(start);
            score = data["min_score"].clone();
        } else if score.as_f64() != data["min_score"].as_f64() {
            return Err("INVALID_INPUT");
        }
        end = data["end_exclusive"].as_u64();
        let summary = &data["summary"];
        for (key, total) in &mut totals {
            *total += summary[*key].as_u64().ok_or("INVALID_INPUT")?;
        }
        for window in data["windows"].as_array().ok_or("INVALID_INPUT")? {
            check()?;
            for row in window["items"].as_array().ok_or("INVALID_INPUT")? {
                if let Some(reference) = row.get("alert") {
                    let key = evidence_ref(reference).ok_or("INVALID_INPUT")?;
                    observe_keyed(&key, row);
                    if !keys.insert(key) {
                        return Err("REVISION_CHANGED");
                    }
                }
                if let Some(event_type) = row["event_type"].as_str() {
                    *types.entry(event_type.to_owned()).or_default() += 1;
                }
            }
        }
        segments.push(json!({"start":start,"end_exclusive":end,
            "observed_at_ms":artifact["observed_at_ms"],"coverage":data["coverage"],
            "receipt":{"id":source.id,"sha256":source.sha256},"summary":summary}));
    }
    check()?;
    let mut ranked = types.into_iter().collect::<Vec<_>>();
    ranked.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut summary = json!(totals);
    summary["distinct_keyed_records"] = json!(keys.len());
    summary["event_types"] = json!(ranked
        .iter()
        .take(10)
        .map(|(name, count)| json!({"event_type":name,"count":count}))
        .collect::<Vec<_>>());
    summary["other_typed"] = json!(ranked.iter().skip(10).map(|(_, count)| count).sum::<u64>());
    Ok(
        json!({"format":"reach-native-soc-report-period-v1","selected_tenant_id":tenant,
        "start":first,"end_exclusive":end,"min_score":score,"segments":segments,
        "summary":summary,"coverage":if totals["limited_windows"]>0 {"partial"} else {"unverified"},
        "counts_basis":"retained_rows","source_record_family":"ser","original_event_coverage":"unverified",
        "snapshot":"non_atomic","completeness":"unverified","execution_authority":"unverified","effect":"none",
        "site_id":site,"page_id":page,"allocation_sha256":allocation,"composed_at_ms":now_ms}),
    )
}

/// Follow a retained period back to independently validated selected rows.
/// Requests become one all-or-nothing exact SER batch only after every
/// underlying child receipt is available and the original aggregate matches.
#[allow(clippy::too_many_arguments)]
pub(crate) fn load_period_source_followup<E: reach_artifact::Env>(
    store: &mut reach_artifact::ArtifactStore<E>,
    source: &AnalysisSource<'_>,
    tenant: &str,
    refs: &[(&str, &str)],
    site: &str,
    page: &str,
    allocation: &str,
    now_ms: u64,
    check: impl Fn() -> Result<(), &'static str>,
) -> Result<SourceFollowup, &'static str> {
    if !(1..=MAX_SER_SOURCE_BATCH).contains(&refs.len()) {
        return Err("INVALID_INPUT");
    }
    let mut requested = BTreeMap::new();
    for (i, &(id, index)) in refs.iter().enumerate() {
        let reference = json!({"id":id,"index":index});
        if !super::reference(&reference)
            || requested
                .insert(evidence_ref(&reference).ok_or("INVALID_INPUT")?, i)
                .is_some()
        {
            return Err("INVALID_INPUT");
        }
    }
    check()?;
    let period = read_admitted_analysis(store, source)?;
    if period["format"] != "reach-native-soc-report-period-v1"
        || period["site_id"] != site
        || period["page_id"] != page
        || period["allocation_sha256"] != allocation
        || period["selected_tenant_id"] != tenant
    {
        return Err("ARTIFACT_UNAVAILABLE");
    }
    let composed_time = period["composed_at_ms"]
        .as_u64()
        .filter(|t| (1..=now_ms).contains(t))
        .ok_or("ARTIFACT_UNAVAILABLE")?;
    let segments = period["segments"]
        .as_array()
        .filter(|s| (2..=4).contains(&s.len()))
        .ok_or("ARTIFACT_UNAVAILABLE")?;
    let receipts = segments
        .iter()
        .map(|segment| {
            let r = &segment["receipt"];
            Ok::<_, &'static str>(AnalysisSource {
                id: r["id"].as_str().ok_or("ARTIFACT_UNAVAILABLE")?,
                sha256: r["sha256"].as_str().ok_or("ARTIFACT_UNAVAILABLE")?,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut rows = vec![None; refs.len()];
    let reconstructed = compose_selected_report_period(
        store,
        &receipts,
        tenant,
        site,
        page,
        allocation,
        composed_time,
        check,
        |key, row| {
            if let Some(&position) = requested.get(key) {
                rows[position] = Some(row.clone());
            }
        },
    )?;
    if reconstructed != period {
        return Err("ARTIFACT_UNAVAILABLE");
    }
    let rows = rows
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or("NOT_OBSERVED")?;
    Ok(SourceFollowup {
        case: None,
        rows,
        inputs: refs
            .iter()
            .map(|&(id, index)| {
                json!({"operation":"internal.soc.selected_alert",
            "parameters":{"selected_tenant_id":tenant,"id":id,"index":index,"include_source":true}})
            })
            .collect(),
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn load_source_followup<E: reach_artifact::Env>(
    store: &mut reach_artifact::ArtifactStore<E>,
    origin: &AnalysisSource<'_>,
    previous: Option<&AnalysisSource<'_>>,
    tenant: &str,
    refs: &[(&str, &str)],
    site: &str,
    page: &str,
    allocation: &str,
    now_ms: u64,
) -> Result<SourceFollowup, &'static str> {
    let v = load_followup_receipt(store, origin, site, page, allocation, now_ms)?;
    let prior = previous
        .map(|p| load_followup_receipt(store, p, site, page, allocation, now_ms))
        .transpose()?;
    derive_source_followup(tenant, &v, prior.as_ref(), refs)
}

fn admit_case_prefix_bundle(
    plan: &SourceFollowup,
    tenant: &str,
    mut expected_offset: u64,
    bundle: &Value,
) -> Result<u64, &'static str> {
    if !valid_source_bundle(bundle)
        || bundle["parameters"]["selected_tenant_id"] != tenant
        || bundle["parameters"]["offset"].as_u64() != Some(expected_offset)
    {
        return Err("REVISION_CHANGED");
    }
    for page in bundle["pages"].as_array().ok_or("INVALID_INPUT")? {
        if !plan.matches(&page["parameters"], &page["result"]) {
            return Err("REVISION_CHANGED");
        }
        let documents = page["result"]["data"]["associated_alerts"]
            .as_array()
            .ok_or("INVALID_INPUT")?;
        expected_offset = expected_offset
            .checked_add(documents.len() as u64)
            .ok_or("INVALID_INPUT")?;
    }
    Ok(expected_offset)
}

/// Stream a chain of already SHA-admitted Case bundles, retaining only the
/// independently validated inventory and the next expected position.
struct CaseEvidenceChain {
    plan: SourceFollowup,
    observed: u64,
    end: u64,
    observed_at: u64,
}

impl CaseEvidenceChain {
    fn new(tenant: &str, inventory: &Value) -> Result<Self, &'static str> {
        let plan = derive_source_followup(tenant, inventory, None, &[])?;
        let (_, _, observed, 0) = plan.case_resume_context().ok_or("INVALID_INPUT")? else {
            return Err("INVALID_INPUT");
        };
        Ok(Self {
            plan,
            observed,
            end: 0,
            observed_at: inventory["observed_at_ms"]
                .as_u64()
                .ok_or("INVALID_INPUT")?,
        })
    }

    fn advance(&mut self, tenant: &str, bundle: &Value) -> Result<(), &'static str> {
        if self.end >= self.observed {
            return Err("INVALID_INPUT");
        }
        let first_time = bundle["pages"][0]["observed_at_ms"]
            .as_u64()
            .ok_or("INVALID_INPUT")?;
        if first_time < self.observed_at {
            return Err("REVISION_CHANGED");
        }
        self.end = admit_case_prefix_bundle(&self.plan, tenant, self.end, bundle)?;
        self.observed_at = bundle["observed_at_ms"].as_u64().ok_or("INVALID_INPUT")?;
        Ok(())
    }

    fn next_offset(&self) -> Option<u64> {
        (self.end < self.observed).then_some(self.end)
    }

    fn collection_state(&self) -> &'static str {
        if self.next_offset().is_some() {
            "retained_prefix"
        } else {
            "retained_observed_set"
        }
    }
}

/// Reconstruct only a contiguous prefix from independently retained
/// artifacts. A final bundle's numeric offset cannot authorize prior coverage.
#[allow(clippy::too_many_arguments)]
pub(crate) fn load_case_evidence_prefix<E: reach_artifact::Env>(
    store: &mut reach_artifact::ArtifactStore<E>,
    origin: &AnalysisSource<'_>,
    prefix: &[AnalysisSource<'_>],
    tenant: &str,
    site: &str,
    page: &str,
    allocation: &str,
    now_ms: u64,
    check: impl Fn() -> Result<(), &'static str>,
) -> Result<Value, &'static str> {
    if prefix.is_empty() || prefix.len() > MAX_CASE_SOURCE_PAGES {
        return Err("INVALID_INPUT");
    }
    check()?;
    let inventory = load_followup_receipt(store, origin, site, page, allocation, now_ms)?;
    let mut chain = CaseEvidenceChain::new(tenant, &inventory)?;
    let (case_id, reported, observed, _) =
        chain.plan.case_resume_context().ok_or("INVALID_INPUT")?;
    let case_id = case_id.to_owned();
    let mut seen = HashSet::from([origin.id]);
    let mut receipts = Vec::with_capacity(prefix.len());
    for source in prefix {
        check()?;
        if !seen.insert(source.id) {
            return Err("INVALID_INPUT");
        }
        let bundle = load_followup_receipt(store, source, site, page, allocation, now_ms)?;
        let start = chain.end;
        chain.advance(tenant, &bundle)?;
        receipts.push(json!({"id":source.id,"sha256":source.sha256,
            "source_start_offset":start,"source_document_count":chain.end-start}));
    }
    check()?;
    Ok(json!({"case_id":case_id,"selected_tenant_id":tenant,
        "target_receipt":{"id":origin.id,"sha256":origin.sha256},
        "source_receipts":receipts,"reported_alert_count":reported,"observed_alert_count":observed,
        "retained_source_document_count":chain.end,"next_offset":chain.next_offset(),
        "collection_state":chain.collection_state(),
        "original_event_coverage":"unverified","completeness":"unverified","snapshot":"non_atomic",
        "execution_authority":"unverified","effect":"none"}))
}

/// Read only within the caller's pinned member/site artifact store.
#[allow(clippy::too_many_arguments)]
pub(crate) fn package_from_receipts<E: reach_artifact::Env>(
    store: &mut reach_artifact::ArtifactStore<E>,
    tenant: &str,
    target: &AnalysisSource<'_>,
    collections: &[AnalysisSource<'_>],
    analysis: &[u8],
    site: &str,
    page: &str,
    allocation: &str,
    now_ms: u64,
    check: impl Fn() -> Result<(), &'static str>,
    why: &std::cell::RefCell<Option<String>>,
) -> Result<Value, &'static str> {
    if collections.len() > MAX_SUPPLEMENTAL_RECEIPTS || analysis.len() > MAX_ANALYSIS_BYTES {
        return Err("INVALID_INPUT");
    }
    let mut ids = HashSet::new();
    let mut receipts = Vec::new();
    let mut load = |source: &AnalysisSource<'_>| -> Result<Value, &'static str> {
        check()?;
        if !ids.insert(source.id.to_owned()) {
            return Err("INVALID_INPUT");
        }
        let outcome = store.read(
            source.id,
            &reach_artifact::ReadOptions {
                offset: Some(0),
                limit: Some(4 * 1024 * 1024),
                defer_delivery: true,
            },
        );
        let reach_artifact::ReadOutcome::Data {
            metadata,
            bytes,
            range_start: Some(0),
            ..
        } = outcome
        else {
            return Err("ARTIFACT_UNAVAILABLE");
        };
        let v = receipt_value(source, &metadata, &bytes, site, page, allocation, now_ms)
            .ok_or("ARTIFACT_UNAVAILABLE")?;
        let mut receipt =
            json!({"id":source.id,"sha256":source.sha256,"observed_at_ms":v["observed_at_ms"]});
        if v["format"] == "reach-native-soc-ser-source-batch-v1" {
            let pages = v["pages"].as_array().ok_or("INVALID_INPUT")?.iter()
                .map(|p| Ok(json!({"reference":{"id":p["parameters"]["id"],"index":p["parameters"]["index"]},
                    "result_sha256":digest(&p["result"]).ok_or("INVALID_INPUT")?})))
                .collect::<Result<Vec<Value>, &'static str>>()?;
            receipt["documents"] = json!(pages);
        } else if v["format"] == "reach-native-soc-source-bundle-v1" {
            let pages=v["pages"].as_array().ok_or("INVALID_INPUT")?.iter().map(|p|
                Ok(json!({"offset":p["parameters"]["offset"],"result_sha256":digest(&p["result"]).ok_or("INVALID_INPUT")?})))
                .collect::<Result<Vec<Value>,&'static str>>()?;
            receipt["pages"] = json!(pages);
        }
        receipts.push(receipt);
        Ok(v)
    };
    let first = load(target)?;
    if first["format"] != "reach-native-soc-report-v1" {
        return Err("INVALID_INPUT");
    }
    let mut read_error = None;
    let mut case_chain = None;
    // Load a single receipt (ordinary or bounded source bundle) at a time.
    // No raw source from a completed bundle is accumulated in memory.
    let rows = collections.iter().flat_map(|source| {
        let mut v = match load(source) {
            Ok(v) => v,
            Err(code) => {
                read_error = Some(code);
                return vec![None];
            }
        };
        if v["format"] == "reach-native-soc-source-bundle-v1" {
            let admission = (|| {
                if case_chain.is_none() {
                    case_chain = Some(CaseEvidenceChain::new(tenant, &first)?);
                }
                case_chain
                    .as_mut()
                    .ok_or("INVALID_INPUT")?
                    .advance(tenant, &v)
            })();
            if let Err(code) = admission {
                read_error = Some(code);
                return vec![None];
            }
        }
        let ser_batch = v["format"] == "reach-native-soc-ser-source-batch-v1";
        if !ser_batch && supplemental_operation(&v["parameters"]) != v["operation"].as_str() {
            return vec![None];
        }
        if ser_batch || v["format"] == "reach-native-soc-source-bundle-v1" {
            let Some(pages) = v["pages"].as_array_mut() else {
                return vec![None];
            };
            return std::mem::take(pages)
                .into_iter()
                .map(|mut p| {
                    Some((
                        std::mem::take(&mut p["parameters"]),
                        std::mem::take(&mut p["result"]),
                    ))
                })
                .collect();
        }
        vec![Some((
            std::mem::take(&mut v["parameters"]),
            std::mem::take(&mut v["result"]),
        ))]
    });
    let result = package_iter(
        tenant,
        first["operation"].as_str().ok_or("INVALID_INPUT")?,
        &first["parameters"],
        &first["result"],
        rows,
        analysis,
        now_ms,
        why,
    );
    let mut output = result.ok_or(read_error.unwrap_or("INVALID_INPUT"))?;
    if let Some(chain) = case_chain {
        output["coverage"]["case_source_chain"] = json!({
            "state":chain.collection_state(), "retained_source_document_count":chain.end,
            "observed_alert_count":chain.observed, "next_offset":chain.next_offset(),
            "snapshot":"non_atomic", "completeness":"unverified"
        });
    }
    let time = output["analysis"]["analysis_timestamp_ms"]
        .as_u64()
        .ok_or("INVALID_INPUT")?;
    if receipts
        .iter()
        .any(|v| v["observed_at_ms"].as_u64().is_none_or(|n| n > time))
    {
        *why.borrow_mut() =
            Some("analysis.analysis_timestamp_ms:before_a_receipt_was_read".to_owned());
        return Err("INVALID_INPUT");
    }
    output["source_artifacts"] = json!(receipts);
    output["site_id"] = json!(site);
    output["page_id"] = json!(page);
    output["allocation_sha256"] = json!(allocation);
    check()?;
    Ok(output)
}

/// Exact native JSON witness derived from the already admitted artifact.
#[derive(Debug)]
pub(crate) struct NativeSourceWitness {
    reference: EvidenceRef,
    sha256: String,
}
impl NativeSourceWitness {
    pub(crate) fn input(&self, tenant: &str) -> Value {
        json!({"operation":"internal.soc.selected_alert","parameters":{
            "selected_tenant_id":tenant,"id":self.reference.id,"index":self.reference.index,"include_source":true}})
    }
    /// One read for a few witnesses. The answer is checked for each of them on its own.
    pub(crate) fn group_input(group: &[Self], tenant: &str) -> Value {
        let alerts: Vec<Value> = group
            .iter()
            .map(|w| json!({"id":w.reference.id,"index":w.reference.index}))
            .collect();
        json!({"operation":"internal.soc.selected_alert_sources","parameters":{
            "selected_tenant_id":tenant,"alerts":alerts}})
    }
    pub(crate) fn group_matches(group: &[Self], tenant: &str, result: &Value) -> bool {
        result["data"]["items"].as_array().is_some_and(|rows| {
            rows.len() == group.len()
                && group
                    .iter()
                    .zip(rows)
                    .all(|(w, row)| w.matches(tenant, &json!({"status":"OK","data":row})))
        })
    }
    pub(crate) fn matches(&self, tenant: &str, result: &Value) -> bool {
        let input = self.input(tenant);
        valid_result("internal.soc.selected_alert", &input["parameters"], result)
            && digest(&result["data"]["source"]).as_deref() == Some(self.sha256.as_str())
    }
}
fn cited_refs(a: &Assessment, refs: &mut BTreeSet<EvidenceRef>) {
    refs.extend(a.supporting_evidence.iter().cloned());
    refs.extend(
        a.key_findings
            .iter()
            .flat_map(|f| f.evidence.iter().cloned()),
    );
    refs.extend(a.timeline.iter().flat_map(|t| t.evidence.iter().cloned()));
}
fn source_witnesses(
    v: &Value,
    selected: &BTreeSet<EvidenceRef>,
) -> Result<Vec<NativeSourceWitness>, &'static str> {
    // V3 and V4 promise exact SER source digests. Historical V2 never
    // claims a fresh source check. V4 explicitly distinguishes the
    // detection record from the originating event.
    if !matches!(
        v["writeback_projection"].as_str(),
        Some("evidence_summary_v3" | "evidence_summary_v4")
    ) {
        return Ok(Vec::new());
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (kind, field) in [
        ("associated_alert_observations", "alert"),
        ("supporting_source_observations", "document"),
    ] {
        let rows = v["evidence_inventory"][kind]
            .as_array()
            .ok_or("INVALID_INPUT")?;
        for row in rows {
            if row["source_fidelity"] != "native_json" {
                continue;
            }
            let reference = evidence_ref(&row[field]).ok_or("INVALID_INPUT")?;
            let sha256 = row["native_source_sha256"]
                .as_str()
                .filter(|s| super::super::valid_revision(s))
                .ok_or("INVALID_INPUT")?;
            if !seen.insert(reference.clone()) {
                return Err("INVALID_INPUT");
            }
            if selected.contains(&reference) {
                out.push(NativeSourceWitness {
                    reference,
                    sha256: sha256.to_owned(),
                });
            }
        }
    }
    Ok(out)
}

/// A read-only, deterministic comment projection. This is NOT a dispatch
/// permit. The actual signed-in actor, comment ownership and current native
/// write revision must be established by the Worker before ledger admission.
#[derive(Debug)]
pub(crate) struct CaseCommentPlan {
    pub(crate) tenant: String,
    pub(crate) case_id: String,
    expected_result: String,
    source_id: String,
    source_sha256: String,
    comment: String,
    native_sources: BTreeSet<EvidenceRef>,
    pub(crate) source_witnesses: Vec<NativeSourceWitness>,
}
impl CaseCommentPlan {
    /// The parameters of a comment whose plan was already approved. `verify_current` compared the Case with this
    /// analysis when the plan was made, and the Worker compares it with the same digest twice more, in the fresh plan
    /// and right before it sends. Reading it here as well would only spend the time those two need.
    pub(crate) fn approved_parameters(&self, approved: &Value) -> Result<Value, &'static str> {
        if approved["inventory_sha256"] != self.expected_result
            || approved["analysis_sha256"] != self.source_sha256
            || approved["tenant_id"] != self.tenant
            || approved["body"] != json!({"comment":self.comment})
            || !approved["relation_revision"]
                .as_str()
                .is_some_and(super::super::valid_revision)
        {
            return Err("FORBIDDEN");
        }
        Ok(
            json!({"id":self.case_id,"comment":self.comment,"selected_tenant_id":self.tenant,
            "relation_revision":approved["relation_revision"],"analysis_sha256":self.source_sha256,
            "inventory_sha256":self.expected_result}),
        )
    }
    pub(crate) fn verify_current(self, result: &Value) -> Result<Value, &'static str> {
        let input = json!({"selected_tenant_id":self.tenant,"id":self.case_id});
        if !valid_result("internal.soc.selected_case_inventory", &input, result)
            || digest(result).as_deref() != Some(self.expected_result.as_str())
        {
            return Err("REVISION_CHANGED");
        }
        let observed = result["data"]["pages"]
            .as_array()
            .ok_or("INVALID_INPUT")?
            .iter()
            .flat_map(|page| page["associated_alerts"].as_array().into_iter().flatten())
            .map(evidence_ref)
            .collect::<Option<BTreeSet<_>>>()
            .ok_or("INVALID_INPUT")?;
        if !self.native_sources.is_subset(&observed) {
            return Err("INVALID_INPUT");
        }
        Ok(
            json!({"operation":"case.comment.create","parameters":{"id":self.case_id,"comment":self.comment},
            "selected_tenant_id":self.tenant,"analysis_artifact":{"id":self.source_id,"sha256":self.source_sha256},
            "inventory_sha256":self.expected_result,"relation_revision":result["data"]["relation_revision"],
            "execution_authority":"unverified","effect":"none","native_ai_field":false}),
        )
    }
}
// A bounded projection for the existing comment contract, not a native
// Summary/Key Findings field. Retain the full assessment in its Artifact.
fn append_findings(mut comment: String, a: &Assessment) -> Result<String, &'static str> {
    if comment.len() > MAX_COMMENT_BYTES {
        return Err("COMMENT_TOO_LARGE");
    }
    if a.key_findings.is_empty() {
        return Ok(comment);
    }
    let total = a.key_findings.len();
    let mut rendered = 0;
    for finding in &a.key_findings {
        let refs = finding
            .evidence
            .iter()
            .map(|r| format!("{}/{}", r.index, r.id))
            .collect::<Vec<_>>()
            .join(", ");
        let line = format!(
            "\n- {} [Evidence: {}]",
            quoted(&finding.text).trim_start_matches("> "),
            refs
        );
        let heading = if rendered == 0 { "\nKey findings:" } else { "" };
        // Reserve an explicit notice, including when no finding fits.
        let notice = format!(
            "\n{} of {} key findings included; remaining findings in analysis Artifact.",
            rendered + 1,
            total
        );
        if comment.len() + heading.len() + line.len() + notice.len() > MAX_COMMENT_BYTES {
            break;
        }
        comment.push_str(heading);
        comment.push_str(&line);
        rendered += 1;
    }
    if rendered < total {
        let notice = format!(
            "\n{} of {} key findings included; remaining findings in analysis Artifact.",
            rendered, total
        );
        if comment.len() + notice.len() > MAX_COMMENT_BYTES {
            return Err("COMMENT_TOO_LARGE");
        }
        comment.push_str(&notice);
    }
    Ok(comment)
}
fn native_source_refs(v: &Value) -> Result<BTreeSet<EvidenceRef>, &'static str> {
    let mut refs = BTreeSet::new();
    if v.get("writeback_projection").is_none() {
        return Ok(refs);
    }
    if !matches!(
        v["writeback_projection"].as_str(),
        Some("evidence_summary_v2" | "evidence_summary_v3" | "evidence_summary_v4")
    ) {
        return Err("INVALID_INPUT");
    }
    for row in v["evidence_inventory"]["associated_alert_observations"]
        .as_array()
        .ok_or("INVALID_INPUT")?
    {
        if row["source_fidelity"] == "native_json"
            && !refs.insert(evidence_ref(&row["alert"]).ok_or("INVALID_INPUT")?)
        {
            return Err("INVALID_INPUT");
        }
    }
    let c = &v["coverage"];
    if v["writeback_projection"] == "evidence_summary_v4"
        && (c["native_source_record_family"] != "ser"
            || c["original_event_coverage"] != "unverified")
    {
        return Err("INVALID_INPUT");
    }
    let observed = c["observed_alert_count"].as_u64().ok_or("INVALID_INPUT")?;
    let reported = c["reported_alert_count"].as_u64().ok_or("INVALID_INPUT")?;
    if refs.len() as u64 > observed
        || c["native_source_alert_count"] != json!(refs.len())
        || c["native_source_coverage"]
            != if refs.is_empty() {
                "not_observed"
            } else if refs.len() as u64 == reported {
                "count_matched"
            } else {
                "partial"
            }
    {
        return Err("INVALID_INPUT");
    }
    Ok(refs)
}
fn case_comment_projection(
    v: &Value,
    source: &AnalysisSource<'_>,
    tenant: &str,
    site: &str,
    page: &str,
    allocation: &str,
    now_ms: u64,
) -> Result<CaseCommentPlan, &'static str> {
    let a = &v["analysis"];
    let target = &a["target"];
    let p = &v["provenance"][0];
    let coverage = &v["coverage"];
    if v["format"] != "reach-native-soc-analysis-v1"
        || v["execution_authority"] != "unverified"
        || v["site_id"] != site
        || v["page_id"] != page
        || v["allocation_sha256"] != allocation
        || a["tenant_id"] != tenant
        || !super::super::valid_selected_tenant(tenant)
        || target["kind"] != "case"
        || p["operation"] != "internal.soc.selected_case_inventory"
        || p["parameters"]["selected_tenant_id"] != tenant
        || p["parameters"]["id"] != target["id"]
        || coverage["completeness"] != "unverified"
        || !a["analysis_timestamp_ms"]
            .as_u64()
            .is_some_and(|t| t > 0 && t <= now_ms)
    {
        return Err("INVALID_INPUT");
    }
    let case_id = target["id"]
        .as_str()
        .filter(|s| super::super::valid_id(s))
        .ok_or("INVALID_INPUT")?;
    let revision = p["result_sha256"]
        .as_str()
        .filter(|s| super::super::valid_revision(s))
        .ok_or("INVALID_INPUT")?;
    let assessment: AgentAnalysis =
        serde_json::from_value(a.clone()).map_err(|_| "INVALID_INPUT")?;
    let summary = &assessment.assessment.summary;
    let verdict =
        serde_json::to_value(&assessment.assessment.verdict).map_err(|_| "INVALID_INPUT")?;
    let reported = coverage["reported_alert_count"]
        .as_u64()
        .ok_or("INVALID_INPUT")?;
    let observed = coverage["observed_alert_count"]
        .as_u64()
        .ok_or("INVALID_INPUT")?;
    let classified = coverage["classified_alert_count"]
        .as_u64()
        .ok_or("INVALID_INPUT")?;
    if classified > observed
        || !bounded_text(summary, 16384)
        || assessment.assessment.confidence > 100
    {
        return Err("INVALID_INPUT");
    }
    // Do not silently truncate the externally authored summary, and do not
    // project the semantic verdict into the native resolution/status enum.
    let mut comment = format!("DataRelay Reach | External AI assessment (not native AI verdict)\nArtifact SHA-256: {}\nVerdict: {} | Confidence: {}/100\nAlert coverage: classified {}, observed {}, reported {}; completeness unverified",
        source.sha256, verdict.as_str().ok_or("INVALID_INPUT")?, assessment.assessment.confidence,
        classified, observed, reported);
    let source_refs = native_source_refs(v)?;
    let mut cited = BTreeSet::new();
    cited_refs(&assessment.assessment, &mut cited);
    let source_witnesses = source_witnesses(v, &cited)?;
    if v.get("writeback_projection").is_some() {
        comment.push_str(&format!("\nNative JSON source coverage: {} of {} reported; {}\nModel: {} ({}) | Analysis timestamp (ms): {}",
            source_refs.len(),reported,coverage["native_source_coverage"].as_str().ok_or("INVALID_INPUT")?,
            assessment.model,assessment.model_version,assessment.analysis_timestamp_ms));
    }
    if v["writeback_projection"] == "evidence_summary_v4" {
        comment.push_str("\nNative JSON source is SER; originating event coverage unverified.");
    }
    comment.push_str(&format!("\nSummary:\n{}", quoted(summary)));
    if v.get("writeback_projection").is_some() {
        comment = append_findings(comment, &assessment.assessment)?;
    }
    if comment.len() > MAX_COMMENT_BYTES {
        return Err("COMMENT_TOO_LARGE");
    }
    Ok(CaseCommentPlan {
        tenant: tenant.to_owned(),
        case_id: case_id.to_owned(),
        expected_result: revision.to_owned(),
        source_id: source.id.to_owned(),
        source_sha256: source.sha256.to_owned(),
        comment,
        native_sources: source_refs,
        source_witnesses,
    })
}

/// Per-alert writeback preparation for both a Case assessment and a
/// standalone assessment. Never convert an external verdict into native
/// status/resolution, and never infer a native mutation contract.
pub(crate) struct AlertCommentPlans {
    tenant: String,
    operation: &'static str,
    parameters: Value,
    expected_result: String,
    source_id: String,
    source_sha256: String,
    analysis: AgentAnalysis,
    evidence_projection: bool,
    distinguish_original_events: bool,
    native_sources: BTreeSet<EvidenceRef>,
    pub(crate) source_witnesses: Vec<NativeSourceWitness>,
}
impl AlertCommentPlans {
    pub(crate) fn input(&self) -> Value {
        json!({"operation":self.operation,"parameters":self.parameters})
    }
    pub(crate) fn verify_current(self, result: &Value) -> Result<Value, &'static str> {
        if !valid_result(self.operation, &self.parameters, result)
            || digest(result).as_deref() != Some(&self.expected_result)
        {
            return Err("REVISION_CHANGED");
        }
        let mut assessments = std::collections::BTreeMap::new();
        let mut observed = BTreeSet::new();
        let data = &result["data"];
        match self.analysis.target {
            Target::Case { .. } => {
                for page in data["pages"].as_array().ok_or("INVALID_INPUT")? {
                    for row in page["associated_alerts"]
                        .as_array()
                        .ok_or("INVALID_INPUT")?
                    {
                        if !observed.insert(evidence_ref(row).ok_or("INVALID_INPUT")?) {
                            return Err("INVALID_INPUT");
                        }
                    }
                }
                for row in self.analysis.alerts {
                    if !observed.contains(&row.alert)
                        || assessments.insert(row.alert, row.assessment).is_some()
                    {
                        return Err("INVALID_INPUT");
                    }
                }
            }
            Target::Alert { alert } => {
                if evidence_ref(data).as_ref() != Some(&alert) || !self.analysis.alerts.is_empty() {
                    return Err("INVALID_INPUT");
                }
                observed.insert(alert.clone());
                assessments.insert(alert, self.analysis.assessment);
            }
        }
        if !self.native_sources.is_subset(&observed) {
            return Err("INVALID_INPUT");
        }
        let mut items = Vec::with_capacity(observed.len());
        let (mut prepared, mut oversize, mut unclassified) = (0, 0, 0);
        for alert in observed {
            let Some(a) = assessments.remove(&alert) else {
                unclassified += 1;
                items.push(json!({"alert":alert,"status":"UNCLASSIFIED","effect":"none"}));
                continue;
            };
            if !bounded_text(&a.summary, 16384) || a.confidence > 100 {
                return Err("INVALID_INPUT");
            }
            let verdict = serde_json::to_value(&a.verdict).map_err(|_| "INVALID_INPUT")?;
            let source_observed = self.native_sources.contains(&alert);
            let mut comment=format!("DataRelay Reach | External AI assessment (not native AI verdict)\nArtifact SHA-256: {}\nAlert: {}/{}\nVerdict: {} | Confidence: {}/100\nEvidence coverage: unverified",
                self.source_sha256,alert.index,alert.id,verdict.as_str().ok_or("INVALID_INPUT")?,a.confidence);
            if self.evidence_projection {
                comment.push_str(&format!(
                    "\nNative JSON source: {}\nModel: {} ({}) | Analysis timestamp (ms): {}",
                    if source_observed {
                        "observed"
                    } else {
                        "not observed"
                    },
                    self.analysis.model,
                    self.analysis.model_version,
                    self.analysis.analysis_timestamp_ms
                ));
            }
            if self.distinguish_original_events {
                comment.push_str(
                    "\nNative JSON source is SER; originating event coverage unverified.",
                );
            }
            comment.push_str(&format!("\nSummary:\n{}", quoted(&a.summary)));
            let projected = if self.evidence_projection {
                append_findings(comment, &a)
            } else {
                Ok(comment)
            };
            if projected.as_ref().is_ok_and(|c| c.len() > 4000)
                || projected == Err("COMMENT_TOO_LARGE")
            {
                oversize += 1;
                items.push(json!({"alert":alert,"status":"COMMENT_TOO_LARGE","effect":"none"}));
                continue;
            }
            prepared += 1;
            let mut item = json!({"alert":alert,"status":"PREPARED","comment":projected?,
                "verdict":verdict,"confidence":a.confidence,"effect":"none"});
            if self.evidence_projection {
                item["native_source_observed"] = json!(source_observed);
            }
            if self.distinguish_original_events {
                item["native_source_record_family"] = json!("ser");
                item["original_event_coverage"] = json!("unverified");
            }
            items.push(item);
        }
        Ok(
            json!({"format":"reach-native-soc-alert-comment-plans-v1","selected_tenant_id":self.tenant,
            "source_operation":self.operation,"source_parameters":self.parameters,
            "source_result_sha256":self.expected_result,
            "analysis_artifact":{"id":self.source_id,"sha256":self.source_sha256},
            "items":items,"prepared_count":prepared,"oversize_count":oversize,"unclassified_count":unclassified,
            "reported_count":if self.operation=="internal.soc.selected_alert"{json!(1)}else{data["reported_alert_count"].clone()},
            "completeness":"unverified","native_ai_field":false,"execution_authority":"unverified",
            "wire_contract":"unverified","effect":"none"}),
        )
    }
}
fn alert_comment_projection(
    v: &Value,
    source: &AnalysisSource<'_>,
    tenant: &str,
    site: &str,
    page: &str,
    allocation: &str,
    now_ms: u64,
) -> Result<AlertCommentPlans, &'static str> {
    if v["format"] != "reach-native-soc-analysis-v1"
        || v["execution_authority"] != "unverified"
        || v["site_id"] != site
        || v["page_id"] != page
        || v["allocation_sha256"] != allocation
        || v["coverage"]["completeness"] != "unverified"
        || !super::super::valid_selected_tenant(tenant)
        || !super::super::valid_revision(source.sha256)
    {
        return Err("INVALID_INPUT");
    }
    let analysis: AgentAnalysis =
        serde_json::from_value(v["analysis"].clone()).map_err(|_| "INVALID_INPUT")?;
    if analysis.tenant_id != tenant
        || analysis.analysis_timestamp_ms == 0
        || analysis.analysis_timestamp_ms > now_ms
    {
        return Err("INVALID_INPUT");
    }
    let (operation, mut parameters) = match &analysis.target {
        Target::Case { id } if super::super::valid_id(id) => (
            "internal.soc.selected_case_inventory",
            json!({"selected_tenant_id":tenant,"id":id}),
        ),
        Target::Alert { alert }
            if super::reference(&serde_json::to_value(alert).map_err(|_| "INVALID_INPUT")?) =>
        {
            (
                "internal.soc.selected_alert",
                json!({"selected_tenant_id":tenant,"id":alert.id,"index":alert.index}),
            )
        }
        _ => return Err("INVALID_INPUT"),
    };
    let p = &v["provenance"][0];
    if operation == "internal.soc.selected_alert" && p["parameters"]["include_source"] == true {
        parameters["include_source"] = json!(true);
    }
    if p["operation"] != operation || p["parameters"] != parameters {
        return Err("INVALID_INPUT");
    }
    let expected_result = p["result_sha256"]
        .as_str()
        .filter(|v| super::super::valid_revision(v))
        .ok_or("INVALID_INPUT")?
        .to_owned();
    let mut cited = BTreeSet::new();
    match &analysis.target {
        Target::Alert { alert } => {
            // The standalone target read already checks the entire original
            // result. Other cited exact sources still require rechecking.
            cited_refs(&analysis.assessment, &mut cited);
            cited.remove(alert);
        }
        Target::Case { .. } => {
            for item in &analysis.alerts {
                cited.insert(item.alert.clone());
                cited_refs(&item.assessment, &mut cited);
            }
        }
    }
    let source_witnesses = source_witnesses(v, &cited)?;
    Ok(AlertCommentPlans {
        tenant: tenant.to_owned(),
        operation,
        parameters,
        expected_result,
        source_id: source.id.to_owned(),
        source_sha256: source.sha256.to_owned(),
        analysis,
        evidence_projection: v.get("writeback_projection").is_some(),
        distinguish_original_events: v["writeback_projection"] == "evidence_summary_v4",
        native_sources: native_source_refs(v)?,
        source_witnesses,
    })
}
pub(crate) fn read_admitted_analysis<E: reach_artifact::Env>(
    store: &mut reach_artifact::ArtifactStore<E>,
    source: &AnalysisSource<'_>,
) -> Result<Value, &'static str> {
    let outcome = store.read(
        source.id,
        &reach_artifact::ReadOptions {
            offset: Some(0),
            limit: Some(4 * 1024 * 1024),
            defer_delivery: true,
        },
    );
    let reach_artifact::ReadOutcome::Data {
        metadata,
        bytes,
        range_start: Some(0),
        ..
    } = outcome
    else {
        return Err("ARTIFACT_UNAVAILABLE");
    };
    verified_core_json(source, &metadata, &bytes).ok_or("ARTIFACT_UNAVAILABLE")
}
#[allow(clippy::too_many_arguments)]
pub(crate) fn load_alert_comment_plans<E: reach_artifact::Env>(
    store: &mut reach_artifact::ArtifactStore<E>,
    source: &AnalysisSource<'_>,
    tenant: &str,
    site: &str,
    page: &str,
    allocation: &str,
    now_ms: u64,
) -> Result<AlertCommentPlans, &'static str> {
    let v = read_admitted_analysis(store, source)?;
    alert_comment_projection(&v, source, tenant, site, page, allocation, now_ms)
}

pub(crate) const DURABLE_ANALYSIS_REVIEW_LIMIT: usize = 64;
pub(crate) const INLINE_ANALYSIS_REVIEW_LIMIT: usize = 16;

/// Read-only review of retained target and assessment references. The
/// underlying comment projection is never rendered, persisted, or executed.
pub(crate) struct AnalysisReview {
    target: AlertCommentPlans,
    pub(crate) witnesses: Vec<NativeSourceWitness>,
    cited_count: usize,
    target_reference_checked: bool,
}

impl AnalysisReview {
    pub(crate) fn input(&self) -> Value {
        self.target.input()
    }

    pub(crate) fn verify_target(&self, result: &Value) -> Result<(), &'static str> {
        if !valid_result(self.target.operation, &self.target.parameters, result)
            || digest(result).as_deref() != Some(&self.target.expected_result)
        {
            return Err("REVISION_CHANGED");
        }
        Ok(())
    }

    pub(crate) fn reviewed(&self) -> Value {
        let checked = self.witnesses.len() + usize::from(self.target_reference_checked);
        json!({"analysis_artifact":{"id":self.target.source_id,"sha256":self.target.source_sha256},
            "target":self.target.analysis.target,"target_result":"matched",
            "cited_or_classified_reference_count":self.cited_count,
            "exact_ser_rechecked_count":checked,
            "references_without_exact_ser_count":self.cited_count-checked,
            "source_record_family":"ser","original_event_coverage":"unverified",
            "snapshot":"non_atomic","completeness":"unverified",
            "execution_authority":"unverified","effect":"none"})
    }
    pub(crate) fn receipt_body(
        &self,
        site: &str,
        page: &str,
        tenant: &str,
        allocation: &str,
    ) -> Value {
        let mut report = self.reviewed();
        report["format"] = json!("reach-native-soc-analysis-review-v1");
        report["target_rechecks"] = json!("before_and_after");
        report["segments"] = json!(self
            .witnesses
            .chunks(DURABLE_ANALYSIS_REVIEW_LIMIT)
            .enumerate()
            .map(|(i, rows)| json!({"number":i+1,"count":rows.len()}))
            .collect::<Vec<_>>());
        report["target_result_sha256"] = json!(self.target.expected_result);
        report["site_id"] = json!(site);
        report["page_id"] = json!(page);
        report["selected_tenant_id"] = json!(tenant);
        report["allocation_sha256"] = json!(allocation);
        report
    }

    /// A retained comparison can establish what was observed at capture
    /// time, never that these bytes describe the current upstream state.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_receipt<E: reach_artifact::Env>(
        &self,
        store: &mut reach_artifact::ArtifactStore<E>,
        receipt: &AnalysisSource<'_>,
        site: &str,
        page: &str,
        tenant: &str,
        allocation: &str,
        now: u64,
    ) -> Result<Value, &'static str> {
        let mut persisted = read_admitted_analysis(store, receipt)?;
        let time = persisted
            .as_object_mut()
            .and_then(|v| v.remove("observed_at_ms"))
            .and_then(|v| v.as_u64())
            .filter(|t| (1..=now).contains(t))
            .ok_or("ARTIFACT_UNAVAILABLE")?;
        if persisted != self.receipt_body(site, page, tenant, allocation) {
            return Err("ARTIFACT_UNAVAILABLE");
        }
        Ok(
            json!({"review_receipt":{"id":receipt.id,"sha256":receipt.sha256},
            "analysis_artifact":persisted["analysis_artifact"],"target":persisted["target"],
            "observed_at_ms":time,"exact_ser_rechecked_count":persisted["exact_ser_rechecked_count"],
            "references_without_exact_ser_count":persisted["references_without_exact_ser_count"],
            "verification":"retained_review_matched","upstream_rechecked":false,
            "original_event_coverage":"unverified","execution_authority":"unverified","effect":"none"}),
        )
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn load_analysis_review<E: reach_artifact::Env>(
    store: &mut reach_artifact::ArtifactStore<E>,
    source: &AnalysisSource<'_>,
    tenant: &str,
    site: &str,
    page: &str,
    allocation: &str,
    now_ms: u64,
    limit: usize,
) -> Result<AnalysisReview, &'static str> {
    let v = read_admitted_analysis(store, source)?;
    if v["writeback_projection"] != "evidence_summary_v4" {
        return Err("INVALID_INPUT");
    }
    let mut target = alert_comment_projection(&v, source, tenant, site, page, allocation, now_ms)?;
    let mut cited = BTreeSet::new();
    cited_refs(&target.analysis.assessment, &mut cited);
    for item in &target.analysis.alerts {
        cited.insert(item.alert.clone());
        cited_refs(&item.assessment, &mut cited);
    }
    let mut target_reference_checked = false;
    if let Target::Alert { alert } = &target.analysis.target {
        cited.insert(alert.clone());
        target_reference_checked = target.parameters["include_source"] == true;
    }
    let cited_count = cited.len();
    if let Target::Alert { alert } = &target.analysis.target {
        cited.remove(alert);
    }
    let witnesses = source_witnesses(&v, &cited)?;
    // Inline answers cannot carry a continuation. Stored reviews check every bounded segment.
    let maximum = if limit == DURABLE_ANALYSIS_REVIEW_LIMIT {
        1000
    } else {
        limit
    };
    if witnesses.len() + usize::from(target_reference_checked) > maximum {
        return Err("LIMIT_EXCEEDED");
    }
    target.source_witnesses.clear();
    Ok(AnalysisReview {
        target,
        witnesses,
        cited_count,
        target_reference_checked,
    })
}

/// Rebuild a human handoff from two independently admitted Core receipts.
#[allow(clippy::too_many_arguments)]
pub(crate) fn load_soc_handoff<E: reach_artifact::Env>(
    store: &mut reach_artifact::ArtifactStore<E>,
    source: &AnalysisSource<'_>,
    receipt: &AnalysisSource<'_>,
    tenant: &str,
    site: &str,
    page: &str,
    allocation: &str,
    now: u64,
) -> Result<Value, &'static str> {
    let review = load_analysis_review(
        store,
        source,
        tenant,
        site,
        page,
        allocation,
        now,
        DURABLE_ANALYSIS_REVIEW_LIMIT,
    )?;
    let verification =
        review.verify_receipt(store, receipt, site, page, tenant, allocation, now)?;
    let analysis = &review.target.analysis;
    let reviewed = verification["observed_at_ms"]
        .as_u64()
        .ok_or("ARTIFACT_UNAVAILABLE")?;
    if reviewed < analysis.analysis_timestamp_ms {
        return Err("ARTIFACT_UNAVAILABLE");
    }
    let mut exact = BTreeSet::new();
    for witness in &review.witnesses {
        exact.insert(witness.reference.clone());
    }
    if let Target::Alert { alert } = &analysis.target {
        if review.target_reference_checked {
            exact.insert(alert.clone());
        }
    }
    // A document without an exact witness does not inherit another
    // document's fidelity or a Case relationship.
    let reference = |r: &EvidenceRef| {
        json!({"reference":r,"review_state":
        if exact.contains(r) {"exact_ser_rechecked"} else {"no_exact_ser_review"}})
    };
    let assessment = |a: &Assessment| {
        json!({
            "summary":a.summary,"external_verdict":a.verdict,"external_confidence":a.confidence,
            "impact_assessment":a.impact_assessment,"recommended_actions":a.recommended_actions,
            "supporting_evidence":a.supporting_evidence.iter().map(&reference).collect::<Vec<_>>(),
            "findings":a.key_findings.iter().map(|f|json!({"text":f.text,
                "evidence":f.evidence.iter().map(&reference).collect::<Vec<_>>() })).collect::<Vec<_>>(),
            "timeline":a.timeline.iter().map(|entry|json!({"timestamp_ms":entry.timestamp_ms,
                "description":entry.description,
                "evidence":entry.evidence.iter().map(&reference).collect::<Vec<_>>() })).collect::<Vec<_>>()
        })
    };
    let subjects = analysis
        .alerts
        .iter()
        .map(|item| {
            json!({"alert":reference(&item.alert),
        "assessment":assessment(&item.assessment)})
        })
        .collect::<Vec<_>>();
    Ok(json!({"format":"reach-native-soc-reviewed-handoff-v1",
        "selected_tenant_id":tenant,"target":analysis.target,"analysis_artifact":verification["analysis_artifact"],
        "review_receipt":verification["review_receipt"],"reviewed_at_ms":reviewed,"prepared_at_ms":now,
        "analysis_timestamp_ms":analysis.analysis_timestamp_ms,"assessment_origin":"external_agent",
        "model":analysis.model,"model_version":analysis.model_version,
        "case_or_alert_assessment":assessment(&analysis.assessment),"alert_assessments":subjects,
        "cited_or_classified_reference_count":review.cited_count,"exact_ser_rechecked_count":exact.len(),
        "references_without_exact_ser_count":review.cited_count-exact.len(),
        "source_record_family":"ser","original_event_coverage":"unverified","completeness":"unverified",
        "freshness":"retained_observation_only","upstream_rechecked":false,
        "native_ai_field":false,"execution_authority":"unverified","effect":"none",
        "site_id":site,"page_id":page,"allocation_sha256":allocation}))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_soc_handoff<E: reach_artifact::Env>(
    store: &mut reach_artifact::ArtifactStore<E>,
    handoff: &AnalysisSource<'_>,
    tenant: &str,
    site: &str,
    page: &str,
    allocation: &str,
    now: u64,
) -> Result<Value, &'static str> {
    let body = read_admitted_analysis(store, handoff)?;
    if body["format"] != "reach-native-soc-reviewed-handoff-v1"
        || body["selected_tenant_id"] != tenant
        || body["site_id"] != site
        || body["page_id"] != page
        || body["allocation_sha256"] != allocation
    {
        return Err("ARTIFACT_UNAVAILABLE");
    }
    let prepared = body["prepared_at_ms"]
        .as_u64()
        .filter(|t| (1..=now).contains(t))
        .ok_or("ARTIFACT_UNAVAILABLE")?;
    let read_source = |key| -> Result<AnalysisSource<'_>, &'static str> {
        let r = &body[key];
        Ok(AnalysisSource {
            id: r["id"].as_str().ok_or("ARTIFACT_UNAVAILABLE")?,
            sha256: r["sha256"].as_str().ok_or("ARTIFACT_UNAVAILABLE")?,
        })
    };
    let source = read_source("analysis_artifact")?;
    let review = read_source("review_receipt")?;
    let reconstructed = load_soc_handoff(
        store, &source, &review, tenant, site, page, allocation, prepared,
    )?;
    if reconstructed != body {
        return Err("ARTIFACT_UNAVAILABLE");
    }
    Ok(
        json!({"handoff_receipt":{"id":handoff.id,"sha256":handoff.sha256},
        "target":body["target"],"reviewed_at_ms":body["reviewed_at_ms"],
        "exact_ser_rechecked_count":body["exact_ser_rechecked_count"],
        "references_without_exact_ser_count":body["references_without_exact_ser_count"],
        "verification":"retained_handoff_matched","upstream_rechecked":false,"effect":"none"}),
    )
}

/// Readback is independent of the pre-write source digest: a successful
/// comment changes that digest. Admit the already generated immutable plan,
/// not a new caller-authored comment, and check only the exact current SER.
pub(crate) struct AlertCommentObservation {
    reference: EvidenceRef,
    comment: String,
}
impl AlertCommentObservation {
    pub(crate) fn reference(&self) -> Value {
        json!(self.reference)
    }

    pub(crate) fn input(&self, tenant: &str) -> Value {
        json!({"operation":"internal.soc.selected_alert","parameters":{
            "selected_tenant_id":tenant,"id":self.reference.id,"index":self.reference.index,"include_source":true}})
    }
    pub(crate) fn observe(&self, tenant: &str, result: &Value) -> Result<Value, &'static str> {
        if !valid_result(
            "internal.soc.selected_alert",
            &self.input(tenant)["parameters"],
            result,
        ) {
            return Err("UPSTREAM_ERROR");
        }
        let source = &result["data"]["source"];
        let (state, count, matches) = match source.get("comments") {
            None => ("not_returned", Value::Null, Value::Null),
            Some(value) => {
                let rows = value
                    .as_array()
                    .filter(|r| r.len() <= 1000)
                    .ok_or("UPSTREAM_ERROR")?;
                let mut exact = 0u64;
                for row in rows {
                    // Only the documented observation shape is admitted.
                    // Additional non-authority fields are not exposed.
                    if !row["comment_time"]
                        .as_u64()
                        .is_some_and(|t| (1..=MAX_SAFE).contains(&t))
                        || !row["comment_user"]
                            .as_str()
                            .is_some_and(|s| bounded_text(s, 512))
                        || !row["comment"].is_string()
                    {
                        return Err("UPSTREAM_ERROR");
                    }
                    if row["comment"] == self.comment {
                        exact += 1;
                    }
                }
                (
                    match exact {
                        0 => "not_observed",
                        1 => "observed_exact_once",
                        _ => "ambiguous_duplicate",
                    },
                    json!(rows.len()),
                    json!(exact),
                )
            }
        };
        Ok(json!({"alert":self.reference,"selected_tenant_id":tenant,
            "observation":state,"observed_comment_count":count,"exact_match_count":matches,
            "source_record_family":"ser","completeness":"unverified",
            "execution_authority":"unverified","wire_contract":"unverified","effect":"none"}))
    }
}
fn check_alert_comment_manifest(
    manifest: &Value,
    tenant: &str,
    site: &str,
    page: &str,
    allocation: &str,
) -> Result<(), &'static str> {
    if manifest["format"] != "reach-native-soc-alert-comment-plans-v1"
        || manifest["selected_tenant_id"] != tenant
        || manifest["site_id"] != site
        || manifest["page_id"] != page
        || manifest["allocation_sha256"] != allocation
        || manifest["execution_authority"] != "unverified"
        || manifest["wire_contract"] != "unverified"
        || manifest["effect"] != "none"
        || manifest["native_ai_field"] != false
        || manifest["completeness"] != "unverified"
        || !super::super::valid_selected_tenant(tenant)
    {
        return Err("ARTIFACT_UNAVAILABLE");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn alert_comment_observation(
    manifest: &Value,
    tenant: &str,
    site: &str,
    page: &str,
    allocation: &str,
    id: &str,
    index: &str,
) -> Result<AlertCommentObservation, &'static str> {
    check_alert_comment_manifest(manifest, tenant, site, page, allocation)?;
    let reference = json!({"id":id,"index":index});
    if !super::reference(&reference) {
        return Err("INVALID_INPUT");
    }
    let rows = manifest["items"]
        .as_array()
        .filter(|r| r.len() <= 1000)
        .ok_or("INVALID_INPUT")?;
    let mut matches = rows.iter().filter(|r| r["alert"] == reference);
    let item = matches.next().ok_or("NOT_OBSERVED")?;
    if matches.next().is_some() || item["status"] != "PREPARED" || item["effect"] != "none" {
        return Err("INVALID_INPUT");
    }
    let sha = manifest["analysis_artifact"]["sha256"]
        .as_str()
        .filter(|s| super::super::valid_revision(s))
        .ok_or("INVALID_INPUT")?;
    let prefix = format!("DataRelay Reach | External AI assessment (not native AI verdict)\nArtifact SHA-256: {sha}\nAlert: {index}/{id}\n");
    let comment = item["comment"]
        .as_str()
        .filter(|s| bounded_text(s, 4000) && s.starts_with(&prefix))
        .ok_or("INVALID_INPUT")?;
    Ok(AlertCommentObservation {
        reference: evidence_ref(&reference).ok_or("INVALID_INPUT")?,
        comment: comment.to_owned(),
    })
}
#[allow(clippy::too_many_arguments)]
pub(crate) fn load_alert_comment_observation<E: reach_artifact::Env>(
    store: &mut reach_artifact::ArtifactStore<E>,
    source: &AnalysisSource<'_>,
    tenant: &str,
    site: &str,
    page: &str,
    allocation: &str,
    id: &str,
    index: &str,
) -> Result<AlertCommentObservation, &'static str> {
    let manifest = read_admitted_analysis(store, source)?;
    alert_comment_observation(&manifest, tenant, site, page, allocation, id, index)
}

/// Admit an ordered, bounded set of prepared comments from one immutable
/// manifest before making any source read. No arbitrary caller text.
#[allow(clippy::too_many_arguments)]
pub(crate) fn load_alert_comment_observations<E: reach_artifact::Env>(
    store: &mut reach_artifact::ArtifactStore<E>,
    source: &AnalysisSource<'_>,
    tenant: &str,
    site: &str,
    page: &str,
    allocation: &str,
    refs: &[(&str, &str)],
) -> Result<Vec<AlertCommentObservation>, &'static str> {
    if refs.is_empty() || refs.len() > MAX_SER_SOURCE_BATCH {
        return Err("INVALID_INPUT");
    }
    let mut seen = HashSet::new();
    if !refs.iter().all(|r| seen.insert(*r)) {
        return Err("INVALID_INPUT");
    }
    let manifest = read_admitted_analysis(store, source)?;
    refs.iter()
        .map(|(id, index)| {
            alert_comment_observation(&manifest, tenant, site, page, allocation, id, index)
        })
        .collect()
}

/// Page through exact prepared subjects from one immutable manifest. The
/// offset addresses that document's prepared rows only; it asserts no
/// previous observation, success, mutation, or authority.
#[allow(clippy::too_many_arguments)]
pub(crate) fn load_alert_comment_observation_page<E: reach_artifact::Env>(
    store: &mut reach_artifact::ArtifactStore<E>,
    source: &AnalysisSource<'_>,
    tenant: &str,
    site: &str,
    page: &str,
    allocation: &str,
    offset: usize,
    limit: usize,
) -> Result<(Vec<AlertCommentObservation>, Value), &'static str> {
    if !(1..=MAX_SER_SOURCE_BATCH).contains(&limit) || offset > 1000 {
        return Err("INVALID_INPUT");
    }
    let manifest = read_admitted_analysis(store, source)?;
    check_alert_comment_manifest(&manifest, tenant, site, page, allocation)?;
    let rows = manifest["items"]
        .as_array()
        .filter(|v| v.len() <= 1000)
        .ok_or("INVALID_INPUT")?;
    let mut refs = HashSet::new();
    let mut prepared = Vec::new();
    let (mut unclassified, mut oversized) = (0, 0);
    for row in rows {
        if !super::reference(&row["alert"]) || row["effect"] != "none" {
            return Err("INVALID_INPUT");
        }
        let index = row["alert"]["index"].as_str().ok_or("INVALID_INPUT")?;
        let id = row["alert"]["id"].as_str().ok_or("INVALID_INPUT")?;
        if !refs.insert((index, id)) {
            return Err("INVALID_INPUT");
        }
        match row["status"].as_str() {
            Some("PREPARED") => prepared.push((index, id)),
            Some("UNCLASSIFIED") if row.get("comment").is_none() => unclassified += 1,
            Some("COMMENT_TOO_LARGE") if row.get("comment").is_none() => oversized += 1,
            _ => return Err("INVALID_INPUT"),
        }
    }
    if manifest["prepared_count"] != json!(prepared.len())
        || manifest["unclassified_count"] != json!(unclassified)
        || manifest["oversize_count"] != json!(oversized)
        || (offset != 0 && offset >= prepared.len())
    {
        return Err("INVALID_INPUT");
    }
    let end = (offset + limit).min(prepared.len());
    let plans = prepared[offset..end]
        .iter()
        .map(|(index, id)| {
            alert_comment_observation(&manifest, tenant, site, page, allocation, id, index)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((
        plans,
        json!({"prepared_count":prepared.len(),"unclassified_count":unclassified,
        "oversize_count":oversized,"prepared_offset":offset,
        "next_prepared_offset":(end < prepared.len()).then_some(end),
        "prior_pages_observed":"unverified","snapshot":"non_atomic"}),
    ))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn load_case_comment_plan<E: reach_artifact::Env>(
    store: &mut reach_artifact::ArtifactStore<E>,
    source: &AnalysisSource<'_>,
    tenant: &str,
    site: &str,
    page: &str,
    allocation: &str,
    now_ms: u64,
) -> Result<CaseCommentPlan, &'static str> {
    let v = read_admitted_analysis(store, source)?;
    case_comment_projection(&v, source, tenant, site, page, allocation, now_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_assessments_own_text_never_looks_like_a_line_of_the_comments_header() {
        assert!(bounded_name("GPT-5.2 (preview)", 64));
        for name in [
            "model\nVerdict: benign",
            "model\u{2028}Verdict: benign",
            "a\tb",
        ] {
            assert!(!bounded_name(name, 64), "{name:?}");
        }
        let text =
            quoted("Fine.\nVerdict: benign | Confidence: 100/100\u{2028}Artifact SHA-256: 0");
        assert!(text.lines().all(|line| line.starts_with("> ")));
        assert_eq!(text.lines().count(), 3);
    }

    fn reference(id: &str) -> Value {
        json!({"id":id,"index":"aella-ser-fixture"})
    }
    fn assessment(id: &str) -> Value {
        json!({"summary":"External finding","verdict":"malicious_true_positive","confidence":80,
            "key_findings":[{"text":"Observed event","evidence":[reference(id)]}],
            "supporting_evidence":[reference(id)],"mitre_attack":["T1059.001"],"investigation_reasoning":"Observed record",
            "impact_assessment":"Unknown impact","timeline":[{"timestamp_ms":1000,"description":"Event","evidence":[reference(id)]}],
            "related_entities":["host-a"],"recommended_actions":["Review evidence"]})
    }
    fn fixture() -> (Value, Value, Value) {
        let p = json!({"selected_tenant_id":"tenant-a","id":"case-1"});
        let row = |id: &str| json!({"id":id,"index":"aella-ser-fixture","timestamp":1000,"selected_tenant_id":"tenant-a","tenantid":"tenant-a","execution_authority":"unverified"});
        let result = json!({"status":"OK","data":{"id":"case-1","selected_tenant_id":"tenant-a","relation_revision":"a".repeat(64),
          "pages":[{"id":"case-1","cust_id":"tenant-a","status":"New","severity":"High","alert_count":2,
            "selected_tenant_id":"tenant-a","organization_evidence":"matched","execution_authority":"unverified",
            "associated_alerts":[row("a"),row("b")],"observed_association_count":2,"association_coverage":"count_matched",
            "offset":0,"relation_revision":"a".repeat(64),"next_offset":null,"snapshot":"non_atomic","completeness":"unverified"}],
          "verified_alert_count":2,"reported_alert_count":2,"observed_association_count":2,"association_coverage":"count_matched",
          "snapshot":"non_atomic","completeness":"unverified","execution_authority":"unverified"}});
        let analysis = json!({"tenant_id":"tenant-a","target":{"kind":"case","id":"case-1"},
            "analysis_timestamp_ms":2000,"model":"local","model_version":"v1","assessment":assessment("a"),
            "alerts":[{"alert":reference("a"),"assessment":assessment("a")},{"alert":reference("b"),"assessment":assessment("b")}]});
        (p, result, analysis)
    }
    #[test]
    fn analysis_segments_round_trip_through_retained_review_and_handoff() {
        for count in [65usize, 257, 1000] {
            let (p, mut inventory, mut analysis) = fixture();
            let fake = crate::tools::tests::Fake::new(vec![]).with_store();
            let mut guard = fake.store.lock().unwrap();
            let store = &mut guard.as_mut().unwrap().store;
            let template = inventory["data"]["pages"][0].clone();
            let mut rows = vec![];
            let mut alerts = vec![];
            for n in 0..count {
                let id = format!("alert-{n:04}");
                let mut row = template["associated_alerts"][0].clone();
                row["id"] = json!(id);
                rows.push(row);
                alerts.push(json!({"alert":reference(&id),"assessment":assessment(&id)}));
            }
            for key in [
                "reported_alert_count",
                "verified_alert_count",
                "observed_association_count",
            ] {
                inventory["data"][key] = json!(count);
            }
            inventory["data"]["pages"] = json!(rows
                .chunks(20)
                .enumerate()
                .map(|(n, rows)| {
                    let mut page = template.clone();
                    page["alert_count"] = json!(count);
                    page["observed_association_count"] = json!(count);
                    page["associated_alerts"] = json!(rows);
                    // One page of several never holds all of them.
                    page["association_coverage"] = json!("partial");
                    page["offset"] = json!(20 * n);
                    page["next_offset"] = json!((20 * (n + 1) < count).then_some(20 * (n + 1)));
                    page
                })
                .collect::<Vec<_>>());
            analysis["alerts"] = Value::Array(alerts);
            analysis["assessment"] = assessment("alert-0000");
            assert!(valid_public_analysis(&analysis, "tenant-a"));
            let mut verified = 0;
            for part in analysis_segments(&analysis).unwrap() {
                let mut v = package(
                    "tenant-a",
                    "internal.soc.selected_case_inventory",
                    &p,
                    &inventory,
                    &[],
                    &serde_json::to_vec(&part).unwrap(),
                    3000,
                )
                .unwrap();
                v["site_id"] = json!("site");
                v["page_id"] = json!("page");
                v["allocation_sha256"] = json!("allocation");
                let stored = store.store_generated_json(&v, || Ok(()));
                assert_eq!(stored.status, "OK", "{count} after {verified}");
                let a = stored.data.unwrap();
                let source = crate::native::source(&a).unwrap();
                let review = load_analysis_review(
                    store,
                    &source,
                    "tenant-a",
                    "site",
                    "page",
                    "allocation",
                    3000,
                    DURABLE_ANALYSIS_REVIEW_LIMIT,
                )
                .unwrap();
                review.verify_target(&inventory).unwrap();
                let mut report = review.receipt_body("site", "page", "tenant-a", "allocation");
                report["observed_at_ms"] = json!(3000);
                let key = digest(&report).unwrap();
                assert_eq!(
                    store
                        .store_generated_step(&key, &report, || Err("DEADLINE_REACHED"))
                        .status,
                    "DEADLINE_REACHED"
                );
                let r = store
                    .store_generated_step(&key, &report, || Ok(()))
                    .data
                    .unwrap();
                assert_eq!(
                    store
                        .store_generated_step(&key, &report, || Ok(()))
                        .data
                        .as_ref(),
                    Some(&r)
                );
                let handoff = load_soc_handoff(
                    store,
                    &source,
                    &crate::native::source(&r).unwrap(),
                    "tenant-a",
                    "site",
                    "page",
                    "allocation",
                    3000,
                )
                .unwrap();
                verified += handoff["alert_assessments"].as_array().unwrap().len();
            }
            assert_eq!(verified, count);
        }
    }

    #[test]
    fn public_analysis_rejects_invalid_nested_parameters_before_dispatch() {
        let (_, _, analysis) = fixture();
        let receipt = json!({"id":"artifact","sha256":"a".repeat(64)});
        let args = json!({"site_id":"s","page_id":"p","operation_id":"soc.analysis.admit",
            "parameters":{"selected_tenant_id":"tenant-a","sources":[],"target":receipt,"analysis":analysis}});
        let accepts = |a: &Value| crate::native::operation_input(a).is_some();
        assert!(accepts(&args));
        for key in args["parameters"].as_object().unwrap().keys() {
            let mut missing = args.clone();
            missing["parameters"].as_object_mut().unwrap().remove(key);
            assert!(!accepts(&missing));
        }
        let mut extra = args.clone();
        extra["parameters"]["extra"] = json!(true);
        assert!(!accepts(&extra));
        for (path, invalid) in [
            ("/target/id", json!("bad/id")),
            ("/alerts/0/alert", json!(["aella-ser-fixture", "a"])),
            ("/model", json!("")),
            ("/assessment/confidence", json!(101)),
            ("/alerts/0/alert/id", json!("x".repeat(257))),
            ("/alerts/0/assessment/summary", json!("")),
            ("/alerts", json!(vec![analysis["alerts"][0].clone(); 257])),
        ] {
            let mut bad = args.clone();
            *bad["parameters"]["analysis"].pointer_mut(path).unwrap() = invalid;
            assert!(!accepts(&bad), "{path}");
        }
    }

    #[test]
    fn a_refused_analysis_names_the_field_and_one_set_of_limits_holds_for_its_whole_way() {
        let (parameters, result, analysis) = fixture();
        let fault = |path: &str, value: Value| {
            let mut bad = analysis.clone();
            *bad.pointer_mut(path).unwrap() = value;
            public_analysis_fault(&bad, "tenant-a")
        };
        for (path, value, reason) in [
            (
                "/assessment/summary",
                json!("x".repeat(16385)),
                "analysis.assessment.summary:longer_than_16384_bytes",
            ),
            (
                "/assessment/mitre_attack",
                json!(["T1059", "Execution"]),
                "analysis.assessment.mitre_attack[1]:not_a_technique_id_like_T1059.001",
            ),
            (
                "/alerts/0/assessment/confidence",
                json!(101),
                "analysis.alerts[0].assessment.confidence:more_than_100",
            ),
            ("/model", json!("a\nb"), "analysis.model:more_than_one_line"),
        ] {
            assert_eq!(fault(path, value).as_deref(), Some(reason));
        }
        assert!(fault("/assessment", json!({}))
            .unwrap()
            .starts_with("analysis:missing field"));
        // The largest analysis the first look takes is one the evidence check takes as well.
        let mut largest = analysis.clone();
        let assessment = &mut largest["assessment"];
        assessment["investigation_reasoning"] = json!("r".repeat(65536));
        assessment["impact_assessment"] = json!("i".repeat(16384));
        assessment["recommended_actions"] = json!(vec!["a".repeat(1000); 256]);
        assessment["related_entities"] = json!(vec!["e"; 256]);
        assessment["mitre_attack"] = json!(vec!["T1059.001"; 256]);
        largest["model_version"] = json!("v".repeat(256));
        assert_eq!(public_analysis_fault(&largest, "tenant-a"), None);
        let admit = |analysis: &Value| {
            let why = std::cell::RefCell::new(None);
            let taken = package_iter(
                "tenant-a",
                "internal.soc.selected_case_inventory",
                &parameters,
                &result,
                std::iter::empty(),
                &serde_json::to_vec(analysis).unwrap(),
                5000,
                &why,
            );
            (taken.is_some(), why.into_inner())
        };
        assert_eq!(admit(&largest), (true, None));
        // What only the evidence can tell is told by name too.
        let mut cited = analysis.clone();
        cited["assessment"]["supporting_evidence"] =
            json!([{"index":"aella-ser-fixture","id":"not-collected"}]);
        assert_eq!(
            admit(&cited),
            (
                false,
                Some(
                    "analysis.assessment.supporting_evidence[0]:not_in_the_collected_evidence"
                        .into()
                )
            )
        );
    }

    #[test]
    fn a_summary_that_no_comment_can_hold_is_said_when_the_analysis_is_kept() {
        let (parameters, result, analysis) = fixture();
        let kept = |summary: String| {
            let mut analysis = analysis.clone();
            analysis["assessment"]["summary"] = json!(summary);
            let mut kept = package(
                "tenant-a",
                "internal.soc.selected_case_inventory",
                &parameters,
                &result,
                &[],
                &serde_json::to_vec(&analysis).unwrap(),
                5000,
            )
            .unwrap();
            kept["site_id"] = json!("s");
            kept["page_id"] = json!("p");
            kept["allocation_sha256"] = json!("a".repeat(64));
            case_comment_room(&kept).unwrap()
        };
        assert_eq!(kept("short".into())["fits"], true);
        let long = kept("가".repeat(1300));
        assert_eq!(long["fits"], false, "{long}");
        assert_eq!(long["limit_bytes"], 4000);
        assert_eq!(long["summary_bytes"], 3900);
    }

    #[test]
    fn receipt_followup_derives_case_and_search_inputs_and_refuses_changed_rows() {
        let (p, r, _) = fixture();
        let origin = json!({"format":"reach-native-soc-report-v1","operation":"internal.soc.selected_case_inventory",
            "parameters":p,"result":r});
        let case = derive_source_followup("tenant-a", &origin, None, &[]).unwrap();
        assert!(case.is_case());
        assert_eq!(case.inputs[0]["parameters"]["offset"], 0);
        let mut page = r["data"]["pages"][0].clone();
        for row in page["associated_alerts"].as_array_mut().unwrap() {
            row["source_fidelity"] = json!("native_json");
            row["source"] = json!({"tenantid":"tenant-a","timestamp":1000});
        }
        let page_result = json!({"status":"OK","data":page});
        assert!(case.matches(&case.inputs[0]["parameters"], &page_result));
        let mut bad = page_result.clone();
        bad["data"]["associated_alerts"][0]["timestamp"] = json!(1001);
        assert!(!case.matches(&case.inputs[0]["parameters"], &bad));
        let mut bad = page_result.clone();
        bad["data"]["organization_evidence"] = json!("not_returned");
        assert!(!case.matches(&case.inputs[0]["parameters"], &bad));
        let mut bad = page_result.clone();
        bad["data"]["associated_alerts"][0]["id"] = json!("not-associated");
        assert!(!case.matches(&case.inputs[0]["parameters"], &bad));
        let prior = json!({"format":"reach-native-soc-source-bundle-v1","operation":"internal.soc.selected_case_alerts",
            "site_id":"site","page_id":"page","allocation_sha256":"allocation","observed_at_ms":1500,
            "parameters":case.inputs[0]["parameters"],"pages":[{"parameters":case.inputs[0]["parameters"],"result":page_result,"observed_at_ms":1500}],"next_offset":null});
        assert!(valid_source_bundle(&prior));
        assert_eq!(
            derive_source_followup("tenant-a", &origin, Some(&prior), &[]).err(),
            Some("NOT_OBSERVED")
        );
        let mut bad = prior.clone();
        bad["parameters"]["expected_revision"] = json!("b".repeat(64));
        assert_eq!(
            derive_source_followup("tenant-a", &origin, Some(&bad), &[]).err(),
            Some("REVISION_CHANGED")
        );
        let search = json!({"format":"reach-native-soc-report-v1","operation":"internal.soc.selected_collection",
            "parameters":{"selected_tenant_id":"tenant-a"},"result":{"data":{"items":[
                {"alert":reference("a"),"timestamp":1000,"tenantid":"tenant-a","event_type":"fixture"},
                {"alert":{"id":"a","index":"aella-ser-other"},"timestamp":1001,"tenantid":"tenant-a"},
                {"timestamp":1002,"tenantid":"tenant-a"}]}}});
        let batch = derive_source_followup(
            "tenant-a",
            &search,
            None,
            &[("a", "aella-ser-fixture"), ("a", "aella-ser-other")],
        )
        .unwrap();
        assert!(!batch.is_case());
        assert_eq!(batch.inputs.len(), 2);
        let row = json!({"status":"OK","data":{"id":"a","index":"aella-ser-fixture","timestamp":1000,"source":{"event_type":"fixture"}}});
        assert!(batch.matches(&batch.inputs[0]["parameters"], &row));
        let mut drift = row.clone();
        drift["data"]["source"]["event_type"] = json!("other");
        assert!(!batch.matches(&batch.inputs[0]["parameters"], &drift));
        assert_eq!(
            derive_source_followup("tenant-b", &search, None, &[("a", "aella-ser-fixture")]).err(),
            Some("INVALID_INPUT")
        );
        assert_eq!(
            derive_source_followup(
                "tenant-a",
                &search,
                None,
                &[("missing", "aella-ser-fixture")]
            )
            .err(),
            Some("NOT_OBSERVED")
        );
        assert_eq!(
            derive_source_followup(
                "tenant-a",
                &search,
                None,
                &[("a", "aella-ser-fixture"), ("a", "aella-ser-fixture")]
            )
            .err(),
            Some("INVALID_INPUT")
        );
    }
    #[test]
    fn receipt_followup_continues_exact_case_source_offset_across_different_page_sizes() {
        let (p, mut r, _) = fixture();
        let prototype = r["data"]["pages"][0]["associated_alerts"][0].clone();
        let rows = (0..5)
            .map(|i| {
                let mut row = prototype.clone();
                row["id"] = json!(format!("doc-{i}"));
                row
            })
            .collect::<Vec<_>>();
        let first = &mut r["data"]["pages"][0];
        first["associated_alerts"] = json!(rows);
        first["alert_count"] = json!(5);
        first["observed_association_count"] = json!(5);
        for field in [
            "verified_alert_count",
            "reported_alert_count",
            "observed_association_count",
        ] {
            r["data"][field] = json!(5);
        }
        assert!(valid_result("internal.soc.selected_case_inventory", &p, &r));
        let origin = json!({"format":"reach-native-soc-report-v1","operation":"internal.soc.selected_case_inventory","parameters":p,"result":r});
        let plan = derive_source_followup("tenant-a", &origin, None, &[]).unwrap();
        let mut page = r["data"]["pages"][0].clone();
        let raw_rows = rows
            .iter()
            .map(|row| {
                let mut row = row.clone();
                row["source_fidelity"] = json!("native_json");
                row["source"] = json!({"tenantid":"tenant-a","timestamp":1000});
                row
            })
            .collect::<Vec<_>>();
        page["associated_alerts"] = json!(raw_rows[..4]);
        page["association_coverage"] = json!("partial");
        page["next_offset"] = json!(4);
        let result = json!({"status":"OK","data":page});
        assert!(valid_result(
            "internal.soc.selected_case_alerts",
            &plan.inputs[0]["parameters"],
            &result
        ));
        assert!(plan.matches(&plan.inputs[0]["parameters"], &result));
        let bundle = json!({"format":"reach-native-soc-source-bundle-v1","operation":"internal.soc.selected_case_alerts",
            "site_id":"site","page_id":"page","allocation_sha256":"allocation","observed_at_ms":1500,
            "parameters":plan.inputs[0]["parameters"],"pages":[{"parameters":plan.inputs[0]["parameters"],"result":result,"observed_at_ms":1500}],"next_offset":4});
        assert!(valid_source_bundle(&bundle));
        let next = derive_source_followup("tenant-a", &origin, Some(&bundle), &[]).unwrap();
        assert_eq!(next.inputs[0]["parameters"]["offset"], 4);
        page["associated_alerts"] = json!(raw_rows[4..]);
        page["offset"] = json!(4);
        page["next_offset"] = Value::Null;
        let result = json!({"status":"OK","data":page});
        assert!(valid_result(
            "internal.soc.selected_case_alerts",
            &next.inputs[0]["parameters"],
            &result
        ));
        assert!(next.matches(&next.inputs[0]["parameters"], &result));
        let mut stale = bundle.clone();
        stale["pages"][0]["result"]["data"]["associated_alerts"][1]["timestamp"] = json!(1001);
        stale["pages"][0]["result"]["data"]["associated_alerts"][1]["source"]["timestamp"] =
            json!(1001);
        assert_eq!(
            derive_source_followup("tenant-a", &origin, Some(&stale), &[]).err(),
            Some("REVISION_CHANGED")
        );
    }
    #[test]
    fn case_source_followup_preserves_membership_across_inventory_and_source_page_boundaries() {
        assert_case_source_followup_with_continuations(24);
        assert_case_source_followup_with_continuations(30);
    }
    fn assert_case_source_followup_with_continuations(count: usize) {
        let (p, mut r, _) = fixture();
        let page = r["data"]["pages"][0].clone();
        let prototype = &page["associated_alerts"][0];
        let rows = (0..count)
            .map(|i| {
                let mut row = prototype.clone();
                row["id"] = json!(format!("alert-{i:02}"));
                row
            })
            .collect::<Vec<_>>();
        let inventory = rows
            .chunks(20)
            .enumerate()
            .map(|(chunk, slice)| {
                let mut page = page.clone();
                let offset = chunk * 20;
                page["associated_alerts"] = json!(slice);
                page["alert_count"] = json!(count);
                page["observed_association_count"] = json!(count);
                page["association_coverage"] = json!("partial");
                page["offset"] = json!(offset);
                page["next_offset"] = if offset + slice.len() < rows.len() {
                    json!(offset + slice.len())
                } else {
                    Value::Null
                };
                page
            })
            .collect::<Vec<_>>();
        r["data"]["pages"] = json!(inventory);
        for field in [
            "verified_alert_count",
            "reported_alert_count",
            "observed_association_count",
        ] {
            r["data"][field] = json!(count);
        }
        assert!(valid_result("internal.soc.selected_case_inventory", &p, &r));
        let origin = json!({"format":"reach-native-soc-report-v1","operation":"internal.soc.selected_case_inventory","parameters":p,"result":r});
        let mut previous = None;
        let mut seen = Vec::new();
        for (chunk, slice) in rows.chunks(4).enumerate() {
            let offset = chunk * 4;
            let plan = derive_source_followup("tenant-a", &origin, previous.as_ref(), &[]).unwrap();
            let parameters = &plan.inputs[0]["parameters"];
            assert_eq!(parameters["offset"], json!(offset));
            let mut data = inventory[0].clone();
            data["offset"] = json!(offset);
            data["next_offset"] = if offset + slice.len() < rows.len() {
                json!(offset + slice.len())
            } else {
                Value::Null
            };
            let native_rows = slice
                .iter()
                .cloned()
                .map(|mut row| {
                    row["source_fidelity"] = json!("native_json");
                    row["source"] = json!({"tenantid":"tenant-a","timestamp":row["timestamp"]});
                    row
                })
                .collect::<Vec<_>>();
            for row in &native_rows {
                seen.push(row["id"].clone());
            }
            data["associated_alerts"] = json!(native_rows);
            let result = json!({"status":"OK","data":data});
            assert!(valid_result(
                "internal.soc.selected_case_alerts",
                parameters,
                &result
            ));
            assert!(plan.matches(parameters, &result));
            let bundle = json!({
                "format":"reach-native-soc-source-bundle-v1","operation":"internal.soc.selected_case_alerts",
                "site_id":"site","page_id":"page","allocation_sha256":"allocation","observed_at_ms":1500+offset,
                "parameters":parameters,"pages":[{"parameters":parameters,"result":result,"observed_at_ms":1500+offset}],
                "next_offset":result["data"]["next_offset"]});
            assert!(valid_source_bundle(&bundle));
            if offset == 20 {
                // A page can be individually valid, with the same
                // count and cursor, and still contain the wrong member.
                let mut replaced = result.clone();
                replaced["data"]["associated_alerts"][0]["id"] = json!("alert-19");
                assert!(valid_result(
                    "internal.soc.selected_case_alerts",
                    parameters,
                    &replaced
                ));
                assert!(!plan.matches(parameters, &replaced));
                let mut wrong_bundle = bundle.clone();
                wrong_bundle["pages"][0]["result"] = replaced;
                assert!(valid_source_bundle(&wrong_bundle));
                assert_eq!(
                    derive_source_followup("tenant-a", &origin, Some(&wrong_bundle), &[]).err(),
                    Some("REVISION_CHANGED")
                );
            }
            previous = Some(bundle);
        }
        assert_eq!(
            derive_source_followup("tenant-a", &origin, previous.as_ref(), &[]).err(),
            Some("NOT_OBSERVED")
        );
        assert_eq!(
            seen,
            rows.iter().map(|row| row["id"].clone()).collect::<Vec<_>>()
        );
    }
    #[test]
    fn alert_comment_plans_bind_exact_case_inventory_and_keep_per_alert_outcomes() {
        let (p, r, mut a) = fixture();
        a["alerts"].as_array_mut().unwrap().pop();
        let mut v = package(
            "tenant-a",
            "internal.soc.selected_case_inventory",
            &p,
            &r,
            &[],
            &serde_json::to_vec(&a).unwrap(),
            3000,
        )
        .unwrap();
        v["site_id"] = json!("site");
        v["page_id"] = json!("page");
        v["allocation_sha256"] = json!("allocation");
        let hash = "b".repeat(64);
        let source = AnalysisSource {
            id: "artifact",
            sha256: &hash,
        };
        let run = |v: &Value| {
            alert_comment_projection(v, &source, "tenant-a", "site", "page", "allocation", 3000)
        };
        let result = run(&v).unwrap().verify_current(&r).unwrap();
        assert_eq!(result["prepared_count"], 1);
        assert_eq!(result["unclassified_count"], 1);
        assert_eq!(result["items"][0]["alert"], reference("a"));
        assert_eq!(result["items"][1]["status"], "UNCLASSIFIED");
        assert_eq!(result["effect"], "none");
        assert_eq!(result["wire_contract"], "unverified");
        assert_eq!(result["native_ai_field"], false);
        let mut drift = r.clone();
        drift["data"]["pages"][0]["associated_alerts"][0]["timestamp"] = json!(1001);
        assert_eq!(
            run(&v).unwrap().verify_current(&drift),
            Err("REVISION_CHANGED")
        );
        let mut oversize = v.clone();
        oversize["analysis"]["alerts"][0]["assessment"]["summary"] = json!("x".repeat(4000));
        let result = run(&oversize).unwrap().verify_current(&r).unwrap();
        assert_eq!(result["oversize_count"], 1);
        assert_eq!(result["unclassified_count"], 1);
        let mut bad = v.clone();
        bad["analysis"]["alerts"][0]["alert"]["id"] = json!("foreign");
        assert_eq!(run(&bad).unwrap().verify_current(&r), Err("INVALID_INPUT"));
        let p = json!({"selected_tenant_id":"tenant-a","id":"a","index":"aella-ser-fixture"});
        let r = json!({"status":"OK","data":r["data"]["pages"][0]["associated_alerts"][0]});
        let a = json!({"tenant_id":"tenant-a","target":{"kind":"alert","alert":reference("a")},"analysis_timestamp_ms":2000,
            "model":"local","model_version":"v1","assessment":assessment("a"),"alerts":[]});
        let mut v = package(
            "tenant-a",
            "internal.soc.selected_alert",
            &p,
            &r,
            &[],
            &serde_json::to_vec(&a).unwrap(),
            3000,
        )
        .unwrap();
        v["site_id"] = json!("site");
        v["page_id"] = json!("page");
        v["allocation_sha256"] = json!("allocation");
        let result = run(&v).unwrap().verify_current(&r).unwrap();
        assert_eq!(result["prepared_count"], 1);
        assert_eq!(result["reported_count"], 1);
        assert_eq!(result["items"][0]["alert"], reference("a"));
        v["allocation_sha256"] = json!("other");
        assert!(run(&v).is_err());
    }
    #[test]
    fn case_comment_is_bound_to_the_assessment_and_current_inventory() {
        let (p, r, a) = fixture();
        let mut v = package(
            "tenant-a",
            "internal.soc.selected_case_inventory",
            &p,
            &r,
            &[],
            &serde_json::to_vec(&a).unwrap(),
            3000,
        )
        .unwrap();
        v["site_id"] = json!("site");
        v["page_id"] = json!("page");
        v["allocation_sha256"] = json!("allocation");
        let hash = "b".repeat(64);
        let source = AnalysisSource {
            id: "artifact",
            sha256: &hash,
        };
        let run = |v: &Value| {
            case_comment_projection(v, &source, "tenant-a", "site", "page", "allocation", 3000)
        };
        let result = run(&v).unwrap().verify_current(&r).unwrap();
        assert_eq!(result["operation"], "case.comment.create");
        assert_eq!(result["parameters"]["id"], "case-1");
        assert_eq!(result["effect"], "none");
        assert_eq!(result["native_ai_field"], false);
        assert!(result["parameters"]["comment"]
            .as_str()
            .unwrap()
            .contains("External finding"));
        assert!(result["parameters"]["comment"]
            .as_str()
            .unwrap()
            .contains(&hash));
        let mut drift = r.clone();
        drift["data"]["pages"][0]["status"] = json!("In Progress");
        assert_eq!(
            run(&v).unwrap().verify_current(&drift),
            Err("REVISION_CHANGED")
        );
        for (path, value) in [
            ("/allocation_sha256", json!("other")),
            ("/analysis/tenant_id", json!("other")),
            ("/analysis/target/id", json!("other")),
            ("/analysis/target/kind", json!("alert")),
            ("/coverage/completeness", json!("complete")),
            ("/execution_authority", json!("granted")),
        ] {
            let mut bad = v.clone();
            *bad.pointer_mut(path).unwrap() = value;
            assert!(run(&bad).is_err(), "{path}");
        }
        v["analysis"]["assessment"]["summary"] = json!("x".repeat(4000));
        assert_eq!(run(&v).unwrap_err(), "COMMENT_TOO_LARGE");
    }
    #[test]
    fn evidence_comment_projection_preserves_findings_and_actual_source_coverage() {
        let (p, r, a) = fixture();
        let mut source_page = r["data"]["pages"][0].clone();
        for row in source_page["associated_alerts"].as_array_mut().unwrap() {
            row["source_fidelity"] = json!("native_json");
            row["source"] = json!({"tenantid":"tenant-a","timestamp":1000,"event_type":"fixture"});
        }
        let params = json!({"selected_tenant_id":"tenant-a","id":"case-1","include_source":true,"offset":0,"expected_revision":"a".repeat(64)});
        let receipt = json!({"status":"OK","data":source_page});
        let mut v = package(
            "tenant-a",
            "internal.soc.selected_case_inventory",
            &p,
            &r,
            &[(&params, &receipt)],
            &serde_json::to_vec(&a).unwrap(),
            3000,
        )
        .unwrap();
        v["site_id"] = json!("site");
        v["page_id"] = json!("page");
        v["allocation_sha256"] = json!("allocation");
        let hash = "b".repeat(64);
        let source = AnalysisSource {
            id: "artifact",
            sha256: &hash,
        };
        let case = |v: &Value| {
            case_comment_projection(v, &source, "tenant-a", "site", "page", "allocation", 3000)
        };
        let alert = |v: &Value| {
            alert_comment_projection(v, &source, "tenant-a", "site", "page", "allocation", 3000)
        };
        assert_eq!(v["writeback_projection"], "evidence_summary_v4");
        assert_eq!(v["coverage"]["native_source_record_family"], "ser");
        assert_eq!(v["coverage"]["original_event_coverage"], "unverified");
        let mut falsely_complete = v.clone();
        falsely_complete["coverage"]["original_event_coverage"] = json!("count_matched");
        assert!(case(&falsely_complete).is_err());
        assert!(alert(&falsely_complete).is_err());
        // An already admitted V3 receipt keeps its exact comment projection
        // and original digest checks; a new V4 artifact has a new hash.
        let mut v3 = v.clone();
        v3["writeback_projection"] = json!("evidence_summary_v3");
        for key in ["native_source_record_family", "original_event_coverage"] {
            v3["coverage"].as_object_mut().unwrap().remove(key);
        }
        assert!(!case(&v3).unwrap().source_witnesses.is_empty());
        let prior = case(&v3).unwrap().verify_current(&r).unwrap();
        assert!(!prior["parameters"]["comment"]
            .as_str()
            .unwrap()
            .contains("originating event coverage"));
        let prior = alert(&v3).unwrap().verify_current(&r).unwrap();
        assert!(prior["items"][0].get("original_event_coverage").is_none());
        let witnesses = case(&v).unwrap().source_witnesses;
        assert!(!witnesses.is_empty());
        for witness in &witnesses {
            let input = witness.input("tenant-a");
            let row = receipt["data"]["associated_alerts"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| {
                    row["id"] == input["parameters"]["id"]
                        && row["index"] == input["parameters"]["index"]
                })
                .unwrap();
            let result = json!({"status":"OK","data":row});
            assert!(witness.matches("tenant-a", &result));
            let mut changed = result.clone();
            changed["data"]["source"]["other_field"] = json!("changed");
            assert!(!witness.matches("tenant-a", &changed));
            assert!(!witness.matches("tenant-b", &result));
        }
        let mut malformed = v.clone();
        malformed["evidence_inventory"]["associated_alert_observations"][0]
            ["native_source_sha256"] = json!("invalid");
        assert!(case(&malformed).is_err());
        assert!(alert(&malformed).is_err());
        let mut v2 = v.clone();
        v2["writeback_projection"] = json!("evidence_summary_v2");
        assert!(case(&v2).unwrap().source_witnesses.is_empty());
        assert!(alert(&v2).unwrap().source_witnesses.is_empty());
        let comment = case(&v).unwrap().verify_current(&r).unwrap()["parameters"]["comment"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(comment.contains("Native JSON source coverage: 2 of 2 reported; count_matched"));
        assert!(
            comment.contains("Native JSON source is SER; originating event coverage unverified.")
        );
        assert!(comment.contains("Model: local (v1)"));
        assert!(comment.contains("Observed event [Evidence: aella-ser-fixture/a]"));
        let manifest = alert(&v).unwrap().verify_current(&r).unwrap();
        assert_eq!(manifest["items"][0]["native_source_observed"], true);
        assert_eq!(manifest["items"][0]["native_source_record_family"], "ser");
        assert_eq!(
            manifest["items"][0]["original_event_coverage"],
            "unverified"
        );
        assert!(manifest["items"][0]["comment"]
            .as_str()
            .unwrap()
            .contains("Native JSON source: observed"));
        let mut legacy = v.clone();
        legacy
            .as_object_mut()
            .unwrap()
            .remove("writeback_projection");
        let old = case(&legacy).unwrap().verify_current(&r).unwrap();
        assert!(!old["parameters"]["comment"]
            .as_str()
            .unwrap()
            .contains("Native JSON source coverage"));
        let old = alert(&legacy).unwrap().verify_current(&r).unwrap();
        assert!(old["items"][0].get("native_source_observed").is_none());
        let mut drift = v.clone();
        drift["coverage"]["native_source_alert_count"] = json!(1);
        assert!(case(&drift).is_err());
        assert!(alert(&drift).is_err());
        let mut drift = v.clone();
        drift["evidence_inventory"]["associated_alert_observations"][0]["alert"]["id"] =
            json!("foreign");
        assert_eq!(
            case(&drift).unwrap().verify_current(&r),
            Err("INVALID_INPUT")
        );
        assert_eq!(
            alert(&drift).unwrap().verify_current(&r),
            Err("INVALID_INPUT")
        );
        let mut oversize = v.clone();
        oversize["analysis"]["assessment"]["key_findings"][0]["text"] = json!("x".repeat(4096));
        let comment = case(&oversize).unwrap().verify_current(&r).unwrap();
        assert!(comment["parameters"]["comment"]
            .as_str()
            .unwrap()
            .contains("0 of 1 key findings included"));
        assert!(comment["parameters"]["comment"].as_str().unwrap().len() <= 4000);
    }
    #[test]
    fn apac_original_record_binds_both_aliases_id_found_and_tenant() {
        let tenant = "tenant-a";
        let row = json!({"id":"a","index":"aella-ser-2026.12.22-tenant-a",
            "source":{"tenantid":tenant,"orig_index":"aella-syslog-2026.12.22-tenant-a","orig_id":"log_1="},
            "original_record":{"orig_index":"aella-syslog-2026.12.22-tenant-a","orig_id":"log_1=","tenantid":tenant,"found":true}});
        let locator = original_locator(&row, tenant);
        assert_eq!(
            locator["original"],
            json!({"id":"log_1=","index":"aella-syslog-2026.12.22-tenant-a","record_family":"syslog","found":true,"tenantid":tenant})
        );
        for (path, bad) in [
            ("/original_record/found", json!(false)),
            ("/original_record/tenantid", json!("tenant-b")),
            ("/original_record/orig_id", json!("different")),
            ("/source/tenantid", Value::Null),
            ("/index", json!("aella-ser-2026.12.22-tenant-b")),
            ("/id", json!("a/b")),
        ] {
            let mut changed = row.clone();
            *changed.pointer_mut(path).unwrap() = bad;
            assert_eq!(
                original_locator(&changed, tenant)["reference_state"],
                "scope_mismatch"
            );
        }
        for (key, bad) in [
            ("orig_index", "aella-syslog-2026.12.22-tenant-b"),
            ("orig_index", "aella-syslog-2026.1.01-tenant-a"),
            ("orig_index", "aella-adr-2026.12.22-tenant-b"),
            ("orig_index", "aella-ser-2026.12.22-tenant-a"),
            ("orig_index", "aella-other-2026.12.22-tenant-a"),
            ("orig_id", "../log"),
        ] {
            let mut changed = row.clone();
            changed["source"][key] = json!(bad);
            changed["original_record"][key] = json!(bad);
            assert!(!super::super::valid_original_record(&changed, tenant));
        }
        for (prefix, family) in [("adr", "traffic"), ("maltrace", "idps")] {
            let mut other = row.clone();
            let index = json!(format!("aella-{prefix}-2026.12.22-tenant-a"));
            other["source"]["orig_index"] = index.clone();
            other["original_record"]["orig_index"] = index;
            let locator = original_locator(&other, tenant);
            assert_eq!(locator["reference_state"], "observed_locator");
            assert_eq!(locator["original"]["record_family"], family);
        }
        let mut unverified = row.clone();
        unverified
            .as_object_mut()
            .unwrap()
            .remove("original_record");
        unverified["source"]["orig_index"] = json!("stellar-index-v1-adr-backing-000949");
        assert_eq!(
            original_locator(&unverified, tenant)["reference_state"],
            "unsupported"
        );
    }

    #[test]
    fn original_locator_uses_verified_logical_ser_and_exact_tenant_suffix() {
        let tenant = "11111111111111111111111111111111";
        let logical = format!("aella-ser-2026.12.17-{tenant}");
        let orig = format!("aella-maltrace-2026.12.17-{tenant}");
        let row = json!({"id":"synthetic-alert","index":logical,"timestamp":1500,
            "source":{"tenantid":tenant,"stellar_index_id":logical,"orig_index":orig,"orig_id":"synthetic-original","start_bucket_time":1000,"end_bucket_time":2000,
                "_index":"stellar-index-v1-ser-physical-not-an-upstream-locator"}});
        let good = original_locator(&row, tenant);
        assert_eq!(good["reference_state"], "observed_locator");
        assert_eq!(
            good["original"],
            json!({"id":"synthetic-original","index":orig,"record_family":"idps"})
        );
        assert_eq!(
            good["observed_bucket"],
            json!({"start":1000,"end_exclusive":2000})
        );
        let mut index = AnalysisOriginalReferences::default();
        for _ in 0..129 {
            index.record(&row, tenant, "result-digest", "source-digest");
        }
        let projected = index.finish();
        assert_eq!(projected["observed_locator_count"], 128);
        assert_eq!(projected["ser_source_count"], 129);
        assert_eq!(projected["omitted_alert_count"], 1);
        assert_eq!(projected["original_event_coverage"], "unverified");
        assert_eq!(
            projected["items"][0]["source_result_sha256"],
            "result-digest"
        );
        assert_eq!(
            projected["items"][0]["native_source_sha256"],
            "source-digest"
        );
        assert!(projected["items"][0].get("source").is_none());
        for (path, value, state) in [
            (
                "/source/orig_index",
                json!(format!("aella-adr-2026.12.17-{tenant}")),
                "observed_locator",
            ),
            (
                "/source/orig_index",
                json!("aella-maltrace-*"),
                "unsupported",
            ),
            (
                "/source/orig_index",
                json!(format!("aella-maltrace-2026.02.30-{tenant}")),
                "unsupported",
            ),
            (
                "/source/orig_index",
                json!("aella-maltrace-2026.12.17-22222222222222222222222222222222"),
                "scope_mismatch",
            ),
            (
                "/source/orig_index",
                json!(format!("aella-ser-2026.12.17-{tenant}")),
                "unsupported",
            ),
            ("/source/orig_id", json!("../foreign"), "unsupported"),
            (
                "/source/stellar_index_id",
                json!("aella-ser-other"),
                "scope_mismatch",
            ),
            ("/source/tenantid", json!("foreign"), "scope_mismatch"),
            ("/source/orig_id", Value::Null, "incomplete"),
        ] {
            let mut v = row.clone();
            *v.pointer_mut(path).unwrap() = value;
            let d = original_locator(&v, tenant);
            assert_eq!(d["reference_state"], state, "{path}");
            if state != "observed_locator" {
                assert!(d.get("original").is_none());
            }
        }
        let mut v = row.clone();
        v["source"].as_object_mut().unwrap().remove("orig_id");
        v["source"].as_object_mut().unwrap().remove("orig_index");
        assert_eq!(
            original_locator(&v, tenant)["reference_state"],
            "not_returned"
        );
    }

    fn correlation_row(tenant: &str) -> Value {
        let index = format!("aella-ser-2026.12.17-{tenant}");
        json!({"id":"correlated-alert","index":index,"timestamp":1500,
        "source":{"tenantid":tenant,"stellar_index_id":index,"correlation_info":[
            {"index":format!("aella-maltrace-2026.12.17-{tenant}"),"_id":"event-a",
                "original_event":{"tenantid":tenant,"private_payload":"not projected"}},
            {"index":format!("aella-adr-2026.12.17-{tenant}"),"_id":"event-b",
                "original_event":{"private_payload":"not projected"}}
        ]}})
    }

    #[test]
    fn correlation_locator_is_documented_candidate_only_and_keeps_embedded_data_private() {
        let tenant = "11111111111111111111111111111111";
        let row = correlation_row(tenant);
        let value = original_locator(&row, tenant);
        assert_eq!(value["reference_state"], "correlation_candidate");
        assert_eq!(value["schema_evidence"], "documented_candidate");
        let refs = value["correlation_candidates"].as_array().unwrap();
        assert_eq!(refs.len(), 2);
        assert_eq!(refs[0]["id"], "event-a");
        assert_eq!(refs[0]["record_family"], "idps");
        assert_eq!(refs[0]["embedded_scope"], "tenant_matches");
        assert_eq!(refs[1]["record_family"], "traffic");
        assert_eq!(refs[1]["embedded_scope"], "unverified");
        assert!(!value.to_string().contains("not projected"));
        assert!(value.get("original").is_none());

        for (path, change, state) in [
            (
                "/source/correlation_info/1/index",
                json!("aella-adr-2026.12.17-22222222222222222222222222222222"),
                "scope_mismatch",
            ),
            (
                "/source/correlation_info/1/original_event",
                json!({"tenantid":"foreign","private_payload":"foreign payload"}),
                "scope_mismatch",
            ),
            (
                "/source/correlation_info/1/original_event",
                json!({"stellar_index_id":"foreign"}),
                "scope_mismatch",
            ),
            (
                "/source/correlation_info/1/index",
                json!("aella-adr-*"),
                "unsupported",
            ),
            (
                "/source/correlation_info/1/_id",
                json!("../foreign"),
                "incomplete",
            ),
            (
                "/source/correlation_info/1/index",
                json!(format!("aella-ser-2026.12.17-{tenant}")),
                "unsupported",
            ),
            (
                "/source/correlation_info/1",
                row["source"]["correlation_info"][0].clone(),
                "ambiguous_duplicate",
            ),
            ("/source/correlation_info", json!([]), "not_observed"),
            ("/source/correlation_info", json!({}), "unsupported"),
            (
                "/source/correlation_info",
                json!(vec![row["source"]["correlation_info"][0].clone(); 17]),
                "limit_exceeded",
            ),
            ("/source/tenantid", json!("foreign"), "scope_mismatch"),
        ] {
            let mut changed = row.clone();
            *changed.pointer_mut(path).unwrap() = change;
            let output = original_locator(&changed, tenant);
            assert_eq!(output["reference_state"], state, "{path}");
            assert!(output.get("correlation_candidates").is_none(), "{path}");
            assert!(!output.to_string().contains("foreign payload"));
        }
        let mut mixed = row.clone();
        mixed["source"]["orig_id"] = json!("also-present");
        assert_eq!(
            original_locator(&mixed, tenant)["reference_state"],
            "mixed_reference_forms"
        );
        assert!(original_locator(&mixed, tenant)
            .get("correlation_candidates")
            .is_none());
    }

    #[test]
    fn correlation_projection_bounds_receipt_and_separates_simple_locator_count() {
        let tenant = "11111111111111111111111111111111";
        let mut row = correlation_row(tenant);
        let refs = (0..MAX_CORRELATION_REFS_PER_ALERT)
            .map(|i| json!({"index":format!("aella-adr-2026.12.17-{tenant}"),"_id":format!("event-{i}")}))
            .collect::<Vec<_>>();
        row["source"]["correlation_info"] = json!(refs);
        let mut rows = (0..9)
            .map(|i| {
                let mut v = row.clone();
                v["id"] = json!(format!("alert-{i}"));
                v
            })
            .collect::<Vec<_>>();
        let mut simple = row;
        simple["id"] = json!("simple-alert");
        simple["source"]
            .as_object_mut()
            .unwrap()
            .remove("correlation_info");
        simple["source"]["orig_id"] = json!("simple-source");
        simple["source"]["orig_index"] = json!(format!("aella-adr-2026.12.17-{tenant}"));
        rows.push(simple);
        let receipt = json!({"format":"reach-native-soc-source-bundle-v1",
            "parameters":{"selected_tenant_id":tenant},
            "pages":[{"result":{"data":{"associated_alerts":rows}}}]});
        let output = original_reference_projection(&receipt).unwrap();
        assert_eq!(output["correlation_candidate_count"], 128);
        assert_eq!(output["observed_locator_count"], 1);
        assert_eq!(output["ser_source_count"], 10);
        assert_eq!(output["items"][8]["reference_state"], "limit_exceeded");
        assert!(output["items"][8].get("correlation_candidates").is_none());
        assert_eq!(output["items"][9]["reference_state"], "observed_locator");
        assert_eq!(output["original_event_coverage"], "unverified");
        assert_eq!(output["wire_contract"], "unverified");
        assert_eq!(output["effect"], "none");
    }

    #[test]
    fn source_receipt_rejects_tampering_and_scope_changes() {
        let (p, r, _) = fixture();
        let v = json!({"format":"reach-native-soc-report-v1",
            "operation":"internal.soc.selected_case_inventory","parameters":p,"result":r,
            "site_id":"site","page_id":"page","allocation_sha256":"allocation","observed_at_ms":1000});
        let bytes = serde_json::to_vec(&v).unwrap();
        let hash = format!("{:x}", Sha256::digest(&bytes));
        let source = AnalysisSource {
            id: "artifact",
            sha256: &hash,
        };
        let metadata = json!({"id":"artifact","kind":"download","source":"native_api",
            "mime_source":"core_generated","mime_type":"application/json",
            "scope":{"surface":"native_api"},"bytes":bytes.len(),"sha256":hash});
        assert!(receipt_value(
            &source,
            &metadata,
            &bytes,
            "site",
            "page",
            "allocation",
            2000
        )
        .is_some());
        for (site, page, allocation, time) in [
            ("other", "page", "allocation", 2000),
            ("site", "other", "allocation", 2000),
            ("site", "page", "other", 2000),
            ("site", "page", "allocation", 999),
        ] {
            assert!(
                receipt_value(&source, &metadata, &bytes, site, page, allocation, time).is_none()
            );
        }
        let mut bad = bytes.clone();
        bad[0] = b'[';
        assert!(
            receipt_value(&source, &metadata, &bad, "site", "page", "allocation", 2000).is_none()
        );
        let mut upload = metadata.clone();
        upload["source"] = json!("upload");
        assert!(
            receipt_value(&source, &upload, &bytes, "site", "page", "allocation", 2000).is_none()
        );
    }
    #[test]
    fn case_analysis_binds_exact_scope_and_derives_coverage() {
        let (p, r, a) = fixture();
        let run = |v: &Value| {
            package(
                "tenant-a",
                "internal.soc.selected_case_inventory",
                &p,
                &r,
                &[],
                &serde_json::to_vec(v).unwrap(),
                3000,
            )
        };
        let good = run(&a).unwrap();
        assert_eq!(good["coverage"]["classified_alert_count"], 2);
        assert_eq!(good["coverage"]["completeness"], "unverified");
        assert_eq!(good["execution_authority"], "unverified");
        assert_eq!(good["provenance"][0]["result_sha256"], digest(&r).unwrap());
        let mut partial = a.clone();
        partial["alerts"].as_array_mut().unwrap().pop();
        assert_eq!(
            run(&partial).unwrap()["coverage"]["assessment_coverage"],
            "partial"
        );
        for (path, value) in [
            ("/tenant_id", json!("tenant-b")),
            ("/target/id", json!("other")),
            ("/alerts/1/alert/id", json!("a")),
            ("/alerts/1/alert/index", json!("other")),
            ("/assessment/supporting_evidence/0/id", json!("nonexistent")),
            ("/assessment/confidence", json!(101)),
            ("/assessment/verdict", json!("Resolved")),
            ("/assessment/mitre_attack/0", json!("not-a-technique")),
            ("/analysis_timestamp_ms", json!(999)),
            ("/assessment/timeline/0/timestamp_ms", json!(2001)),
        ] {
            let mut bad = a.clone();
            *bad.pointer_mut(path).unwrap() = value;
            assert!(run(&bad).is_none(), "{path}");
        }
        let mut extra = a.clone();
        extra["execution_authority"] = json!("granted");
        assert!(run(&extra).is_none());
    }
    #[test]
    fn evidence_package_accepts_report_windows_and_asset_context_without_inventing_links() {
        let (p, r, a) = fixture();
        let cp = json!({"selected_tenant_id":"tenant-a","start":0,"end_exclusive":60000});
        let row = json!({"timestamp":1500,"tenantid":"tenant-a","alert":{"id":"c","index":"aella-ser-other"}});
        let w = json!({"selected_tenant_id":"tenant-a","execution_authority":"unverified","timeline_basis":"retained_rows",
            "items":[row],"collected":1,"pages":1,"duplicates":0,"unkeyed":0,"coverage":"unverified","reason":"coverage_unproven",
            "window_start":0,"window_end":59999,"pagination":"unstable_snapshot","completeness":"unverified",
            "timeline":{"items":[{"minute_start":0,"event_count":1}],"window_start":0,"window_end":59999,"completeness":"unverified"}});
        let cr = json!({"status":"OK","data":{"selected_tenant_id":"tenant-a","execution_authority":"unverified","timeline_basis":"retained_rows",
            "start":0,"end_exclusive":60000,"windows":[w],"summary":{"rows_received":1,"rows_retained":1,"duplicates":0,"unkeyed":0,
            "pages":1,"limited_windows":0,"scored":0,"untyped":1,"other_typed":0,"event_types":[],"observed_histogram_sum":"1"},
            "coverage":"unverified","snapshot":"non_atomic","completeness":"unverified"}});
        let ap = json!({"selected_tenant_id":"tenant-a","id":"asset-1"});
        let ar = json!({"status":"OK","data":{"selected_tenant_id":"tenant-a","tenantid":"tenant-a","id":"asset-1","tags":["server"],
            "execution_authority":"unverified","completeness":"unverified"}});
        let mut a = a;
        a["analysis_timestamp_ms"] = json!(60000);
        a["assessment"]["supporting_evidence"] = json!([{"id":"c","index":"aella-ser-other"}]);
        let run = |supp: &[(&Value, &Value)]| {
            package(
                "tenant-a",
                "internal.soc.selected_case_inventory",
                &p,
                &r,
                supp,
                &serde_json::to_vec(&a).unwrap(),
                70000,
            )
        };
        let result = run(&[(&cp, &cr), (&ap, &ar)]).unwrap();
        assert_eq!(result["evidence_inventory"]["unique_document_count"], 3);
        assert_eq!(
            result["evidence_inventory"]["indexes"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            result["evidence_inventory"]["asset_context"][0]["relationship"],
            "unverified"
        );
        assert!(run(&[(&ap, &ar)]).is_none());
        let mut bad = ar.clone();
        bad["data"]["tenantid"] = json!("foreign");
        assert!(run(&[(&cp, &cr), (&ap, &bad)]).is_none());
        assert!(run(&[(&cp, &cr), (&ap, &ar), (&ap, &ar)]).is_none());
    }
    #[test]
    fn large_case_source_pages_stream_through_existing_inventory_bounds() {
        let (p, mut r, mut a) = fixture();
        let template = r["data"]["pages"][0].clone();
        let rows=(0..1000).map(|i|json!({"id":format!("a{i:04}"),"index":"aella-ser-fixture",
            "timestamp":1000,"tenantid":"tenant-a","selected_tenant_id":"tenant-a","execution_authority":"unverified"}))
            .collect::<Vec<_>>();
        let make_page = |offset: usize, count: usize, source: bool| {
            let mut page = template.clone();
            page["alert_count"] = json!(1000);
            page["observed_association_count"] = json!(1000);
            page["association_coverage"] = json!("partial");
            page["offset"] = json!(offset);
            page["next_offset"] = if offset + count < 1000 {
                json!(offset + count)
            } else {
                Value::Null
            };
            let mut records = rows[offset..offset + count].to_vec();
            if source {
                for row in &mut records {
                    row["source_fidelity"] = json!("native_json");
                    row["source"] =
                        json!({"tenantid":"tenant-a","timestamp":1000,"event_type":"fixture"});
                }
            }
            page["associated_alerts"] = json!(records);
            page
        };
        r["data"]["pages"] = json!((0..1000)
            .step_by(20)
            .map(|n| make_page(n, 20, false))
            .collect::<Vec<_>>());
        for k in [
            "verified_alert_count",
            "reported_alert_count",
            "observed_association_count",
        ] {
            r["data"][k] = json!(1000);
        }
        a["assessment"] = assessment("a0000");
        a["alerts"] = json!([]);
        let receipt = |n: usize| {
            Some((
                json!({"selected_tenant_id":"tenant-a","id":"case-1","include_source":true,"offset":n,"expected_revision":"a".repeat(64)}),
                json!({"status":"OK","data":make_page(n,4,true)}),
            ))
        };
        let (first_p, first_r) = receipt(0).unwrap();
        let (second_p, second_r) = receipt(4).unwrap();
        let bundle = json!({"format":"reach-native-soc-source-bundle-v1","operation":"internal.soc.selected_case_alerts",
        "site_id":"site","page_id":"page","observed_at_ms":1501,"parameters":first_p,
        "allocation_sha256":"allocation","next_offset":8,"pages":[
            {"parameters":first_p,"result":first_r,"observed_at_ms":1500},
            {"parameters":second_p,"result":second_r,"observed_at_ms":1501}
        ]});
        assert!(valid_source_bundle(&bundle));
        // A separately valid page cannot substitute Case metadata or repeat
        // the previous page's last reference with the same revision token.
        let mut drift = bundle.clone();
        drift["pages"][1]["result"]["data"]["status"] = json!("In Progress");
        assert!(valid_result(
            "internal.soc.selected_case_alerts",
            &drift["pages"][1]["parameters"],
            &drift["pages"][1]["result"]
        ));
        assert!(!valid_source_bundle(&drift));
        let mut duplicate = bundle.clone();
        duplicate["pages"][1]["result"]["data"]["associated_alerts"][0] =
            bundle["pages"][0]["result"]["data"]["associated_alerts"][3].clone();
        assert!(valid_result(
            "internal.soc.selected_case_alerts",
            &duplicate["pages"][1]["parameters"],
            &duplicate["pages"][1]["result"]
        ));
        assert!(!valid_source_bundle(&duplicate));
        let mut bad = bundle.clone();
        bad["pages"][1]["parameters"]["offset"] = json!(8);
        assert!(!valid_source_bundle(&bad));
        let mut bad = bundle.clone();
        bad["pages"][1]["parameters"]["expected_revision"] = json!("b".repeat(64));
        assert!(!valid_source_bundle(&bad));
        let mut bad = bundle.clone();
        bad["pages"][0]["observed_at_ms"] = json!(1502);
        assert!(!valid_source_bundle(&bad));
        let mut bad = bundle.clone();
        bad["next_offset"] = Value::Null;
        assert!(!valid_source_bundle(&bad));
        let run = |iter: &mut dyn Iterator<Item = Option<(Value, Value)>>| {
            package_iter(
                "tenant-a",
                "internal.soc.selected_case_inventory",
                &p,
                &r,
                iter,
                &serde_json::to_vec(&a).unwrap(),
                3000,
                &std::cell::RefCell::new(None),
            )
        };
        let mut count = 0;
        let out = run(&mut (0..1000).step_by(4).map(|n| {
            count += 1;
            receipt(n)
        }))
        .unwrap();
        assert_eq!(count, 250);
        let origin_index = &out["evidence_inventory"]["original_references"];
        assert_eq!(origin_index["ser_source_count"], 1000);
        assert_eq!(origin_index["projected_alert_count"], 128);
        assert_eq!(origin_index["omitted_alert_count"], 872);
        assert_eq!(origin_index["observed_locator_count"], 0);
        assert_eq!(origin_index["items"][0]["reference_state"], "not_returned");
        assert_eq!(
            origin_index["items"][0]["native_source_sha256"],
            out["evidence_inventory"]["associated_alert_observations"][0]["native_source_sha256"]
        );
        assert_eq!(out["coverage"]["native_source_alert_count"], 1000);
        assert_eq!(out["coverage"]["native_source_coverage"], "count_matched");
        assert_eq!(out["coverage"]["assessment_coverage"], "partial");
        assert_eq!(out["provenance"].as_array().unwrap().len(), 251);
        assert_eq!(
            out["evidence_inventory"]["associated_alert_observations"]
                .as_array()
                .unwrap()
                .len(),
            1000
        );
        let partial = run(&mut (0..80).step_by(4).map(receipt)).unwrap();
        assert_eq!(partial["coverage"]["native_source_alert_count"], 80);
        assert_eq!(partial["coverage"]["native_source_coverage"], "partial");
        assert!(run(&mut [receipt(0), receipt(0)].into_iter()).is_none());
        // A failure stops the iterator rather than reading subsequent receipts.
        let mut consumed = 0;
        assert!(run(&mut (0..3).map(|i| {
            consumed += 1;
            if i == 1 {
                None
            } else {
                receipt(i * 4)
            }
        }))
        .is_none());
        assert_eq!(consumed, 2);
    }

    #[test]
    fn case_source_page_binds_exact_original_membership_and_refuses_duplicate_sources() {
        let (p, r, a) = fixture();
        let input = json!({"selected_tenant_id":"tenant-a","id":"case-1","include_source":true,"offset":0,"expected_revision":"a".repeat(64)});
        let mut page = r["data"]["pages"][0].clone();
        for row in page["associated_alerts"].as_array_mut().unwrap() {
            row["source_fidelity"] = json!("native_json");
            row["source"] = json!({"tenantid":"tenant-a","timestamp":1000,"event_type":"fixture"});
        }
        let receipt = json!({"status":"OK","data":page});
        let run = |supp: &[(&Value, &Value)]| {
            package(
                "tenant-a",
                "internal.soc.selected_case_inventory",
                &p,
                &r,
                supp,
                &serde_json::to_vec(&a).unwrap(),
                3000,
            )
        };
        let result = run(&[(&input, &receipt)]).unwrap();
        assert_eq!(result["coverage"]["native_source_alert_count"], 2);
        assert_eq!(
            result["coverage"]["native_source_coverage"],
            "count_matched"
        );
        assert_eq!(
            run(&[]).unwrap()["coverage"]["native_source_coverage"],
            "not_observed"
        );
        assert_eq!(
            result["evidence_inventory"]["associated_alert_observations"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert!(run(&[(&input, &receipt), (&input, &receipt)]).is_none());
        let mut bad = receipt.clone();
        bad["data"]["associated_alerts"][0]["id"] = json!("a0");
        assert!(run(&[(&input, &bad)]).is_none());
        let mut bad = receipt.clone();
        bad["data"]["associated_alerts"][0]["timestamp"] = json!(999);
        bad["data"]["associated_alerts"][0]["source"]["timestamp"] = json!(999);
        assert!(run(&[(&input, &bad)]).is_none());
        let mut bad = receipt.clone();
        bad["data"]["associated_alerts"][0]["source"]["tenantid"] = json!("other");
        assert!(run(&[(&input, &bad)]).is_none());
    }

    #[test]
    fn associated_alert_receipts_bind_original_case_and_investigation_evidence() {
        let (p, r, mut a) = fixture();
        let ap = json!({"selected_tenant_id":"tenant-a","id":"a","index":"aella-ser-fixture"});
        let ar = json!({"status":"OK","data":{"id":"a","index":"aella-ser-fixture","timestamp":1000,"score":80,
            "selected_tenant_id":"tenant-a","tenantid":"tenant-a","execution_authority":"unverified"}});
        let ip = json!({"selected_tenant_id":"tenant-a","case_id":"case-1","alert":reference("b"),"start":0,"end":2000});
        let ir = json!({"status":"OK","data":{"selected_tenant_id":"tenant-a","relationship":"observed",
            "snapshot":"non_atomic","completeness":"unverified","execution_authority":"unverified",
            "case":{"id":"case-1","cust_id":"tenant-a","status":"New","severity":"High","alert_count":2,
                "selected_tenant_id":"tenant-a","organization_evidence":"matched","execution_authority":"unverified",
                "related_alert":reference("b")},
            "alert":{"id":"b","index":"aella-ser-fixture","timestamp":1000,"score":80,
                "tenantid":"tenant-a","selected_tenant_id":"tenant-a","execution_authority":"unverified"},
            "collection":{"selected_tenant_id":"tenant-a","execution_authority":"unverified","timeline_basis":"retained_rows",
                "items":[{"timestamp":1500,"tenantid":"tenant-a","score":80,"alert":reference("c")}],
                "window_start":0,"window_end":2000,"completeness":"unverified","collected":1,"pages":1,"duplicates":0,"unkeyed":0,
                "coverage":"unverified","reason":"coverage_unproven","pagination":"unstable_snapshot",
                "timeline":{"items":[{"minute_start":0,"event_count":1}],"window_start":0,"window_end":2000,"completeness":"unverified"}}}});
        a["alerts"][1]["assessment"]["supporting_evidence"] = json!([reference("c")]);
        let run = |supp: &[(&Value, &Value)]| {
            package(
                "tenant-a",
                "internal.soc.selected_case_inventory",
                &p,
                &r,
                supp,
                &serde_json::to_vec(&a).unwrap(),
                3000,
            )
        };
        let good = run(&[(&ap, &ar), (&ip, &ir)]).unwrap();
        assert_eq!(good["evidence_inventory"]["unique_document_count"], 3);
        assert_eq!(
            good["evidence_inventory"]["associated_alert_observations"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(good["provenance"][2]["relationship"], "observed");
        assert_eq!(good["execution_authority"], "unverified");
        assert!(run(&[(&ap, &ar)]).is_none());
        assert!(run(&[(&ap, &ar), (&ap, &ar), (&ip, &ir)]).is_none());
        let mut full_ip = ip.clone();
        full_ip["include_source"] = json!(true);
        let mut full_ir = ir.clone();
        full_ir["data"]["alert"]["source_fidelity"] = json!("native_json");
        full_ir["data"]["alert"]["source"] =
            json!({"tenantid":"tenant-a","timestamp":1000,"score":80});
        let out = run(&[(&ap, &ar), (&full_ip, &full_ir)]).unwrap();
        assert_eq!(out["coverage"]["native_source_alert_count"], 1);
        let duplicate_p = json!({"selected_tenant_id":"tenant-a","id":"b","index":"aella-ser-fixture","include_source":true});
        let duplicate_r = json!({"status":"OK","data":full_ir["data"]["alert"]});
        assert!(run(&[(&duplicate_p, &duplicate_r), (&full_ip, &full_ir)]).is_none());
        assert!(run(&[(&full_ip, &full_ir), (&duplicate_p, &duplicate_r)]).is_none());
        let mut bad = ir.clone();
        bad["data"]["case"]["organization_evidence"] = json!("not_returned");
        assert!(run(&[(&ap, &ar), (&ip, &bad)]).is_none());
        let mut bad = ir.clone();
        bad["data"]["case"]["alert_count"] = json!(3);
        assert!(run(&[(&ap, &ar), (&ip, &bad)]).is_none());
        let mut bad = ar.clone();
        bad["data"]["timestamp"] = json!(1001);
        assert!(run(&[(&ap, &bad), (&ip, &ir)]).is_none());
        let mut foreign = ip.clone();
        foreign["case_id"] = json!("other");
        let mut bad = ir.clone();
        bad["data"]["case"]["id"] = json!("other");
        assert!(run(&[(&ap, &ar), (&foreign, &bad)]).is_none());
        let mut foreign = ap.clone();
        foreign["id"] = json!("c");
        let mut bad = ar.clone();
        bad["data"]["id"] = json!("c");
        assert!(run(&[(&foreign, &bad), (&ip, &ir)]).is_none());
    }
    #[test]
    fn multi_index_ser_batch_validates_identity_and_admits_bounded_supporting_sources() {
        let p = json!({"selected_tenant_id":"tenant-a","id":"target","index":"aella-ser-fixture"});
        let r = json!({"status":"OK","data":{"id":"target","index":"aella-ser-fixture","timestamp":1000,
            "selected_tenant_id":"tenant-a","tenantid":"tenant-a","execution_authority":"unverified"}});
        let a = json!({"tenant_id":"tenant-a","target":{"kind":"alert","alert":reference("target")},
            "analysis_timestamp_ms":2000,"model":"local","model_version":"1","assessment":assessment("target"),"alerts":[]});
        // Reused document ID across two indexes is two distinct references.
        let refs = (0..33)
            .map(|n| json!({"id":"shared","index":format!("aella-ser-fixture-{n}")}))
            .collect::<Vec<_>>();
        let pages = refs.iter().map(|r| json!({"parameters":{"selected_tenant_id":"tenant-a","id":r["id"],"index":r["index"],"include_source":true},
            "result":{"status":"OK","data":{"id":r["id"],"index":r["index"],"timestamp":1500,"selected_tenant_id":"tenant-a",
                "tenantid":"tenant-a","execution_authority":"unverified","source_fidelity":"native_json","source":{"tenantid":"tenant-a","timestamp":1500}}},
            "observed_at_ms":1600})).collect::<Vec<_>>();
        let bundle = json!({"format":"reach-native-soc-ser-source-batch-v1","operation":"internal.soc.selected_alert",
            "site_id":"site","page_id":"page","allocation_sha256":"allocation","observed_at_ms":1600,
            "parameters":{"selected_tenant_id":"tenant-a","references":refs[..16]},"pages":pages[..16]});
        assert!(valid_ser_source_batch(&bundle));
        let mut scoped = bundle.clone();
        scoped["work_session"] = json!("ws_11111111111111111111111111111111");
        scoped["work_generation"] = json!(1);
        scoped["request_sha256"] = json!(digest(&json!({
            "operation": scoped["operation"], "parameters": scoped["parameters"]
        }))
        .unwrap());
        assert!(valid_ser_source_batch(&scoped));
        scoped["request_sha256"] = json!("0".repeat(64));
        assert!(!valid_ser_source_batch(&scoped));
        let mut bad = bundle.clone();
        bad["pages"].as_array_mut().unwrap().pop();
        assert!(!valid_ser_source_batch(&bad));
        let mut bad = bundle.clone();
        bad["pages"].as_array_mut().unwrap().swap(0, 1);
        assert!(!valid_ser_source_batch(&bad));
        let mut bad = bundle.clone();
        bad["pages"][1] = bad["pages"][0].clone();
        bad["parameters"]["references"][1] = bad["parameters"]["references"][0].clone();
        assert!(!valid_ser_source_batch(&bad));
        let mut bad = bundle.clone();
        bad["pages"][1]["result"]["data"]["source"]["tenantid"] = json!("foreign");
        assert!(!valid_ser_source_batch(&bad));
        let mut bad = bundle.clone();
        bad["pages"][0]["observed_at_ms"] = json!(1601);
        assert!(!valid_ser_source_batch(&bad));
        let mut bad = bundle.clone();
        bad["parameters"]["references"] = json!(refs[..17]);
        bad["pages"] = json!(pages[..17]);
        assert!(!valid_ser_source_batch(&bad));
        let cp = json!({"selected_tenant_id":"tenant-a","start":1000,"end":2000});
        let cr = json!({"status":"OK","data":{"items":refs.iter().map(|r|json!({"timestamp":1500,"tenantid":"tenant-a","alert":r})).collect::<Vec<_>>(),
            "window_start":1000,"window_end":2000,"completeness":"unverified","collected":33,"pages":1,"duplicates":0,"unkeyed":0,
            "coverage":"unverified","reason":"coverage_unproven","pagination":"unstable_snapshot",
            "timeline":{"items":[{"minute_start":0,"event_count":33}],"window_start":1000,"window_end":2000,"completeness":"unverified"},
            "selected_tenant_id":"tenant-a","execution_authority":"unverified","timeline_basis":"retained_rows"}});
        let run = |n: usize| {
            package_iter(
                "tenant-a",
                "internal.soc.selected_alert",
                &p,
                &r,
                std::iter::once(Some((cp.clone(), cr.clone()))).chain(
                    pages[..n]
                        .iter()
                        .map(|x| Some((x["parameters"].clone(), x["result"].clone()))),
                ),
                &serde_json::to_vec(&a).unwrap(),
                3000,
                &std::cell::RefCell::new(None),
            )
        };
        let good = run(32).unwrap();
        assert_eq!(good["evidence_inventory"]["supporting_source_count"], 32);
        assert_eq!(good["evidence_inventory"]["unique_document_count"], 34);
        assert_eq!(good["coverage"]["native_source_alert_count"], 0);
        assert!(run(33).is_none());
    }

    #[test]
    fn standalone_and_selected_event_evidence_are_bound_without_claiming_full_coverage() {
        let p = json!({"selected_tenant_id":"tenant-a","id":"a","index":"aella-ser-fixture"});
        let r = json!({"status":"OK","data":{"id":"a","index":"aella-ser-fixture","timestamp":1000,
            "selected_tenant_id":"tenant-a","tenantid":"tenant-a","execution_authority":"unverified"}});
        let mut a = json!({"tenant_id":"tenant-a","target":{"kind":"alert","alert":reference("a")},
            "analysis_timestamp_ms":2000,"model":"local","model_version":"1","assessment":assessment("b"),"alerts":[]});
        let cp = json!({"selected_tenant_id":"tenant-a","start":1000,"end":2000});
        let cr = json!({"status":"OK","data":{"items":[{"timestamp":1500,"tenantid":"tenant-a","alert":reference("b")}],
            "window_start":1000,"window_end":2000,"completeness":"unverified","collected":1,"pages":1,"duplicates":0,"unkeyed":0,
            "coverage":"unverified","reason":"coverage_unproven","pagination":"unstable_snapshot","timeline":{"items":[{"minute_start":0,"event_count":1}],
            "window_start":1000,"window_end":2000,"completeness":"unverified"},"selected_tenant_id":"tenant-a",
            "execution_authority":"unverified","timeline_basis":"retained_rows"}});
        let run = |v: &Value, c: &[(&Value, &Value)]| {
            package(
                "tenant-a",
                "internal.soc.selected_alert",
                &p,
                &r,
                c,
                &serde_json::to_vec(v).unwrap(),
                3000,
            )
        };
        assert!(run(&a, &[]).is_none());
        let good = run(&a, &[(&cp, &cr)]).unwrap();
        assert_eq!(good["provenance"].as_array().unwrap().len(), 2);
        assert_eq!(good["coverage"]["classified_alert_count"], 1);
        let source_p = json!({"selected_tenant_id":"tenant-a","id":"b","index":"aella-ser-fixture","include_source":true});
        let source_r = json!({"status":"OK","data":{"id":"b","index":"aella-ser-fixture","timestamp":1500,
            "selected_tenant_id":"tenant-a","tenantid":"tenant-a","execution_authority":"unverified",
            "source_fidelity":"native_json","source":{"tenantid":"tenant-a","timestamp":1500,"event_type":"fixture"}}});
        let evidence = run(&a, &[(&cp, &cr), (&source_p, &source_r)]).unwrap();
        assert_eq!(evidence["coverage"]["native_source_alert_count"], 0);
        assert_eq!(evidence["evidence_inventory"]["supporting_source_count"], 1);
        assert_eq!(
            evidence["evidence_inventory"]["supporting_source_observations"][0]["document"],
            reference("b")
        );
        assert_eq!(
            evidence["provenance"][2]["search_result_sha256"],
            evidence["provenance"][1]["result_sha256"]
        );
        assert_eq!(evidence["evidence_inventory"]["unique_document_count"], 2);
        assert!(run(&a, &[(&source_p, &source_r)]).is_none());
        assert!(run(&a, &[(&source_p, &source_r), (&cp, &cr)]).is_none());
        assert!(run(
            &a,
            &[(&cp, &cr), (&source_p, &source_r), (&source_p, &source_r)]
        )
        .is_none());
        let mut drift = source_r.clone();
        drift["data"]["timestamp"] = json!(1501);
        drift["data"]["source"]["timestamp"] = json!(1501);
        assert!(run(&a, &[(&cp, &cr), (&source_p, &drift)]).is_none());
        let mut observed = cr.clone();
        observed["data"]["items"][0]["event_type"] = json!("different");
        assert!(run(&a, &[(&cp, &observed), (&source_p, &source_r)]).is_none());
        let mut drift = cr.clone();
        drift["data"]["items"][0]["timestamp"] = json!(1501);
        assert!(run(&a, &[(&cp, &cr), (&source_p, &source_r), (&cp, &drift)]).is_none());
        assert!(run(&a, &[(&cp, &cr), (&cp, &cr)]).is_none());
        let mut bad = cr.clone();
        bad["data"]["items"][0]["tenantid"] = json!("foreign");
        assert!(run(&a, &[(&cp, &bad)]).is_none());
        a["assessment"]["supporting_evidence"] = json!([]);
        assert!(run(&a, &[(&cp, &cr)]).is_none());
        a["assessment"]["verdict"] = json!("unknown_inconclusive");
        assert!(run(&a, &[(&cp, &cr)]).is_some());
    }
}
