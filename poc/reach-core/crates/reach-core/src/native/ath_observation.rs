//! Compare native lifecycle observations, not claims of causal execution.
use super::{intent::valid_selected_lifecycle, soc::read_admitted_analysis, AnalysisSource};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub(crate) struct AthObservation {
    envelope: Value,
}

impl AthObservation {
    pub(crate) fn capture(
        input: &Value,
        result: Value,
        site: &str,
        page: &str,
        allocation: &str,
        time: u64,
    ) -> Result<Self, &'static str> {
        if input["operation"] != "internal.ath.selected_lifecycle"
            || result["status"] != "OK"
            || !valid_selected_lifecycle(&input["parameters"], &result)
            || time == 0
        {
            return Err("INVALID_INPUT");
        }
        Ok(Self {
            envelope: json!({
                "format":"reach-native-ath-observation-v1","site_id":site,"page_id":page,
                "allocation_sha256":allocation,"observed_at_ms":time,
                "input":input,"result":result
            }),
        })
    }

    pub(crate) fn into_envelope(self) -> Value {
        self.envelope
    }

    pub(crate) fn input(&self) -> &Value {
        &self.envelope["input"]
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn load<E: reach_artifact::Env>(
        store: &mut reach_artifact::ArtifactStore<E>,
        source: &AnalysisSource<'_>,
        tenant: &str,
        site: &str,
        page: &str,
        allocation: &str,
        now: u64,
    ) -> Result<Self, &'static str> {
        let v = read_admitted_analysis(store, source)?;
        if v["format"] != "reach-native-ath-observation-v1"
            || v["site_id"] != site
            || v["page_id"] != page
            || v["allocation_sha256"] != allocation
            || v["input"]["parameters"]["selected_tenant_id"] != tenant
            || !v["observed_at_ms"]
                .as_u64()
                .is_some_and(|t| (1..=now).contains(&t))
        {
            return Err("ARTIFACT_UNAVAILABLE");
        }
        Self::capture(
            &v["input"],
            v["result"].clone(),
            site,
            page,
            allocation,
            v["observed_at_ms"].as_u64().ok_or("INVALID_INPUT")?,
        )
    }

    fn observed_at(&self) -> u64 {
        self.envelope["observed_at_ms"]
            .as_u64()
            .expect("validated observation")
    }

    fn comparison_result(&self) -> &Value {
        &self.envelope["result"]
    }

    pub(crate) fn compare(&self, result: &Value, observed_at: u64) -> Result<Value, &'static str> {
        let p = &self.input()["parameters"];
        if result["status"] != "OK"
            || !valid_selected_lifecycle(p, result)
            || self.envelope["observed_at_ms"]
                .as_u64()
                .is_none_or(|t| observed_at < t)
        {
            return Err("INVALID_INPUT");
        }
        let old = &self.envelope["result"]["data"];
        let new = &result["data"];
        // A change between tenant-owned and shared visibility is not a valid
        // comparison of the same observed subject.
        if old["definition"]["scope"] != new["definition"]["scope"] {
            return Err("REVISION_CHANGED");
        }
        let (old_q, new_q) = (
            by_key(&old["queries"], "id")?,
            by_key(&new["queries"], "id")?,
        );
        let (old_r, new_r) = (
            by_key(&old["history"]["runs"], "run_id_sha256")?,
            by_key(&new["history"]["runs"], "run_id_sha256")?,
        );
        Ok(json!({
            "watcher_id":p["id"],"selected_tenant_id":p["selected_tenant_id"],
            "scope":new["definition"]["scope"],
            "definition_revision_changed":old["definition"]["definition_revision"] != new["definition"]["definition_revision"],
            "active_changed":old["definition"]["active"] != new["definition"]["active"],
            "currently_active":new["definition"]["active"],
            "query_observations":delta(&old_q,&new_q),
            "history_observations":delta(&old_r,&new_r),
            "history_baseline_state":old["history"]["state"],"history_current_state":new["history"]["state"],
            "baseline_observed_at_ms":self.envelope["observed_at_ms"],"comparison_observed_at_ms":observed_at,
            "snapshot":"non_atomic","completeness":"unverified","attribution":"unverified",
            "execution_authority":"unverified","effect":"none"
        }))
    }
}

/// Build a review handoff from separately observed lifecycle receipts. A
/// watcher is not implicitly authorized to run and vanished history is not
/// proof of deletion, failed execution, or missed scheduled work.
#[allow(clippy::too_many_arguments)]
pub(crate) fn load_ath_continuity<E: reach_artifact::Env>(
    store: &mut reach_artifact::ArtifactStore<E>,
    sources: &[AnalysisSource<'_>],
    tenant: &str,
    site: &str,
    page: &str,
    allocation: &str,
    now: u64,
    check: impl Fn() -> Result<(), &'static str>,
) -> Result<Value, &'static str> {
    if !(2..=4).contains(&sources.len()) {
        return Err("INVALID_INPUT");
    }
    let mut ids = std::collections::BTreeSet::new();
    let mut admitted = Vec::with_capacity(sources.len());
    let mut transitions = Vec::with_capacity(sources.len() - 1);
    let mut previous: Option<AthObservation> = None;
    let mut changed_definitions = 0usize;
    let mut incomplete_history = 0usize;
    let mut watcher = Value::Null;
    for source in sources {
        check()?;
        if !ids.insert(source.id) {
            return Err("INVALID_INPUT");
        }
        let current = AthObservation::load(store, source, tenant, site, page, allocation, now)?;
        if let Some(old) = previous.take() {
            if old.input() != current.input() || old.observed_at() >= current.observed_at() {
                return Err("INVALID_INPUT");
            }
            let mut change = old.compare(current.comparison_result(), current.observed_at())?;
            let before = &old.comparison_result()["data"]["history"];
            let after = &current.comparison_result()["data"]["history"];
            change["history_by_kind"] = json!({"manual":delta_kind(before,after,"manual")?,
                "scheduled":delta_kind(before,after,"scheduled")?});
            let observed = before["state"] == "observed" && after["state"] == "observed";
            incomplete_history += usize::from(!observed);
            changed_definitions += usize::from(change["definition_revision_changed"] == true);
            change["history_visibility"] = json!(if observed {
                "observed_at_both_boundaries"
            } else {
                "insufficient_observation"
            });
            transitions.push(change);
        } else {
            watcher = current.input()["parameters"]["id"].clone();
        }
        admitted.push(json!({"id":source.id,"sha256":source.sha256,
            "observed_at_ms":current.observed_at()}));
        previous = Some(current);
    }
    check()?;
    Ok(
        json!({"format":"reach-native-ath-continuity-v1","watcher_id":watcher,
        "selected_tenant_id":tenant,"observation_receipts":admitted,"transitions":transitions,
        "definition_change_boundary_count":changed_definitions,
        "history_insufficient_boundary_count":incomplete_history,
        "upstream_rechecked":false,"snapshot":"non_atomic","completeness":"unverified",
        "attribution":"unverified","execution_authority":"unverified","effect":"none",
        "site_id":site,"page_id":page,"allocation_sha256":allocation,"composed_at_ms":now}),
    )
}

fn delta_kind(before: &Value, after: &Value, kind: &str) -> Result<Value, &'static str> {
    fn collect<'a>(
        history: &'a Value,
        kind: &str,
    ) -> Result<BTreeMap<&'a str, &'a Value>, &'static str> {
        by_key(&history["runs"], "run_id_sha256").map(|rows| {
            rows.into_iter()
                .filter(|(_, r)| r["kind"] == kind)
                .collect()
        })
    }
    Ok(delta(&collect(before, kind)?, &collect(after, kind)?))
}

fn by_key<'a>(rows: &'a Value, key: &str) -> Result<BTreeMap<&'a str, &'a Value>, &'static str> {
    let mut entries = BTreeMap::new();
    for row in rows.as_array().ok_or("INVALID_INPUT")? {
        if entries
            .insert(row[key].as_str().ok_or("INVALID_INPUT")?, row)
            .is_some()
        {
            return Err("INVALID_INPUT");
        }
    }
    Ok(entries)
}

fn delta(before: &BTreeMap<&str, &Value>, after: &BTreeMap<&str, &Value>) -> Value {
    json!({"baseline_count":before.len(),"current_count":after.len(),
        "added_to_observation_count":after.keys().filter(|k| !before.contains_key(*k)).count(),
        "no_longer_in_observation_count":before.keys().filter(|k| !after.contains_key(*k)).count(),
        "changed_observation_count":after.iter().filter(|(k,v)| before.get(*k).is_some_and(|b| b!=*v)).count()})
}

/// One immutable revision set for a bounded exact historical review. Never
/// renders a query or points the Worker at a new endpoint.
pub(crate) struct PreviewRevision<'a> {
    pub id: &'a str,
    pub query: &'a str,
    pub definition: Option<&'a str>,
    pub profile: Option<&'a str>,
}

pub(crate) struct HistoricalPreview {
    pub inputs: Vec<Value>,
    context: Value,
    rows: Vec<Value>,
}

impl HistoricalPreview {
    pub(crate) fn new(revision: PreviewRevision<'_>, windows: &[(u64, u64)]) -> Option<Self> {
        if !(2..=4).contains(&windows.len()) || windows.windows(2).any(|w| w[0].1 >= w[1].0) {
            return None;
        }
        let inputs = windows
            .iter()
            .map(|&(start, end)| {
                super::AthRead::PinnedPreview {
                    id: revision.id,
                    start,
                    end,
                    query_revision: revision.query,
                    definition_revision: revision.definition,
                    profile_revision: revision.profile,
                }
                .input()
            })
            .collect::<Option<Vec<_>>>()?;
        let context = json!({"subject_id":revision.id,"query_revision":revision.query,
            "definition_revision":revision.definition,"profile_revision":revision.profile,
            "kind":if revision.definition.is_some() {"ath"} else {"saved_query"}});
        Some(Self {
            inputs,
            context,
            rows: Vec::new(),
        })
    }

    pub(crate) fn admit(&mut self, data: Value) -> Result<(), &'static str> {
        if let Some(first) = self.rows.first() {
            for key in ["query_id", "minimum_hits"] {
                if data.get(key) != first.get(key) {
                    return Err("REVISION_CHANGED");
                }
            }
        }
        self.rows.push(data);
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<Value, &'static str> {
        if self.rows.len() != self.inputs.len() {
            return Err("INVALID_INPUT");
        }
        let match_windows = self
            .rows
            .iter()
            .filter(|r| r["match_observed"] == true)
            .count();
        let threshold_windows = (!self.context["definition_revision"].is_null()).then(|| {
            self.rows
                .iter()
                .filter(|r| r["threshold_met"] == true)
                .count()
        });
        Ok(
            json!({"format":"reach-native-ath-historical-preview-v1","subject":self.context,
            "window_count":self.rows.len(),"match_observed_window_count":match_windows,
            "threshold_met_window_count":threshold_windows,"windows":self.rows,
            "snapshot":"non_atomic","completeness":"unverified","attribution":"unverified",
            "execution_authority":"unverified","effect":"none"}),
        )
    }
}

/// Compare reported counts for two immutable, already-admitted subjects
/// over exactly the same windows. Counts say nothing about event overlap.
pub(crate) fn compare_historical_previews(
    baseline: Value,
    candidate: Value,
) -> Result<Value, &'static str> {
    let before = baseline["windows"].as_array().ok_or("INVALID_INPUT")?;
    let after = candidate["windows"].as_array().ok_or("INVALID_INPUT")?;
    if before.len() != after.len() {
        return Err("INVALID_INPUT");
    }
    let rows = before.iter().zip(after).map(|(l,r)| {
        if l["window_start"] != r["window_start"] || l["window_end"] != r["window_end"] {
            return Err("INVALID_INPUT");
        }
        let before = l["reported_total"].as_i64().ok_or("INVALID_INPUT")?;
        let after = r["reported_total"].as_i64().ok_or("INVALID_INPUT")?;
        Ok(json!({
            "window_start":l["window_start"],"window_end":l["window_end"],
            "baseline_reported_count":before,"candidate_reported_count":after,
            "reported_count_delta":after-before,
            "baseline_match_observed":l["match_observed"],"candidate_match_observed":r["match_observed"],
            "baseline_threshold_met":l["threshold_met"],"candidate_threshold_met":r["threshold_met"]
        }))
    }).collect::<Result<Vec<_>,_>>()?;
    Ok(json!({"format":"reach-native-ath-historical-comparison-v1",
        "baseline":baseline["subject"],"candidate":candidate["subject"],
        "window_count":rows.len(),"windows":rows,
        "baseline_match_window_count":baseline["match_observed_window_count"],
        "candidate_match_window_count":candidate["match_observed_window_count"],
        "baseline_threshold_window_count":baseline["threshold_met_window_count"],
        "candidate_threshold_window_count":candidate["threshold_met_window_count"],
        "snapshot":"non_atomic","event_overlap":"unverified","completeness":"unverified",
        "attribution":"unverified","execution_authority":"unverified","effect":"none"}))
}

/// Review only named watcher subjects and their already-observed lifecycle
/// projections. This is visibility, not a permission or readiness decision.
pub(crate) struct AthReadiness {
    pub inputs: Vec<Value>,
    rows: Vec<Value>,
}

impl AthReadiness {
    pub(crate) fn new(tenant: &str, ids: &[&str]) -> Option<Self> {
        if !(1..=8).contains(&ids.len()) {
            return None;
        }
        let mut seen = std::collections::BTreeSet::new();
        let inputs = ids
            .iter()
            .map(|&id| {
                if !seen.insert(id) {
                    return None;
                }
                super::AthRead::SelectedLifecycle {
                    tenant,
                    id,
                    desired_active: false,
                    expected_revision: None,
                }
                .input()
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            inputs,
            rows: Vec::new(),
        })
    }

    pub(crate) fn admit(&mut self, observed: Option<&Value>) -> Result<(), &'static str> {
        let input = self.inputs.get(self.rows.len()).ok_or("INVALID_INPUT")?;
        let p = &input["parameters"];
        let Some(result) = observed else {
            self.rows
                .push(json!({"watcher_id":p["id"],"state":"not_observed"}));
            return Ok(());
        };
        if !valid_selected_lifecycle(p, result) {
            return Err("INVALID_INPUT");
        }
        let d = &result["data"];
        let w = &d["definition"];
        let deps=d["queries"].as_array().ok_or("INVALID_INPUT")?.iter().map(|dependency|{
            if dependency["state"]=="observed" {
                json!({"id":dependency["id"],"state":dependency["state"],
                    "scope":dependency["scope"],"definition_revision":dependency["definition_revision"]})
            } else {
                json!({"id":dependency["id"],"state":"not_observed"})
            }
        }).collect::<Vec<_>>();
        let missing = deps.iter().filter(|q| q["state"] == "not_observed").count();
        let h = &d["history"];
        let runs = h["runs"].as_array().ok_or("INVALID_INPUT")?;
        let visible = h["state"] == "observed";
        self.rows.push(json!({
            "watcher_id":p["id"],"state":"observed","scope":w["scope"],
            "definition_revision":w["definition_revision"],"definition_kind":w["definition_kind"],
            "active":w["active"],"dependencies":deps,"unobserved_dependency_count":missing,
            "history_state":h["state"],
            "visible_manual_rows":visible.then(||runs.iter().filter(|r|r["kind"]=="manual").count()),
            "visible_scheduled_rows":visible.then(||runs.iter().filter(|r|r["kind"]=="scheduled").count()),
            "attribution":"unverified"
        }));
        Ok(())
    }

    pub(crate) fn finish(self, tenant: &str) -> Result<Value, &'static str> {
        if self.rows.len() != self.inputs.len() {
            return Err("INVALID_INPUT");
        }
        let count = |key: &str, val: &str| self.rows.iter().filter(|r| r[key] == val).count();
        let missing = self
            .rows
            .iter()
            .filter_map(|r| r["unobserved_dependency_count"].as_u64())
            .sum::<u64>();
        Ok(
            json!({"format":"reach-native-ath-readiness-observations-v1",
            "selected_tenant_id":tenant,"watchers":self.rows,"requested_count":self.inputs.len(),
            "observed_count":count("state","observed"),"not_observed_count":count("state","not_observed"),
            "shared_count":count("scope","shared"),"selected_count":count("scope","selected"),
            "unobserved_dependency_references":missing,
            "snapshot":"non_atomic","completeness":"unverified","wire_contract":"unverified",
            "execution_authority":"unverified","effect":"none"}),
        )
    }
}

pub(crate) fn valid_hypothetical_thresholds(thresholds: &[u64]) -> bool {
    (1..=4).contains(&thresholds.len())
        && thresholds
            .iter()
            .all(|&n| (1..=9_007_199_254_740_991).contains(&n))
        && thresholds.windows(2).all(|n| n[0] < n[1])
}

/// Only arithmetic on previously checked per-window totals. This says
/// nothing about actual threshold changes, alert delivery or future matches.
pub(crate) fn ath_threshold_study(
    observed: Value,
    thresholds: &[u64],
) -> Result<Value, &'static str> {
    if observed["subject"]["kind"] != "ath" || !valid_hypothetical_thresholds(thresholds) {
        return Err("INVALID_INPUT");
    }
    let current = observed["windows"][0]["minimum_hits"]
        .as_u64()
        .ok_or("INVALID_INPUT")?;
    let windows = observed["windows"].as_array().ok_or("INVALID_INPUT")?;
    let mut scenarios = Vec::with_capacity(thresholds.len());
    for &threshold in thresholds {
        let (
            mut newly_matching,
            mut no_longer_matching,
            mut unchanged_matching,
            mut unchanged_below,
        ) = (0, 0, 0, 0);
        let mut findings = Vec::with_capacity(windows.len());
        for w in windows {
            if w["minimum_hits"].as_u64() != Some(current) {
                return Err("REVISION_CHANGED");
            }
            let reported = w["reported_total"].as_u64().ok_or("INVALID_INPUT")?;
            let before = reported >= current;
            let what_if = reported >= threshold;
            let change = match (before, what_if) {
                (false, true) => {
                    newly_matching += 1;
                    "would_meet_only_proposed"
                }
                (true, false) => {
                    no_longer_matching += 1;
                    "met_only_observed"
                }
                (true, true) => {
                    unchanged_matching += 1;
                    "would_meet_both"
                }
                (false, false) => {
                    unchanged_below += 1;
                    "would_meet_neither"
                }
            };
            findings.push(
                json!({"window_start":w["window_start"],"window_end":w["window_end"],
                "reported_total":reported,"observed_threshold_met":before,
                "hypothetical_threshold_met":what_if,"comparison":change}),
            );
        }
        scenarios.push(json!({"proposed_minimum_hits":threshold,"windows":findings,
            "additional_meeting_windows":newly_matching,"fewer_meeting_windows":no_longer_matching,
            "unchanged_meeting_windows":unchanged_matching,"unchanged_below_windows":unchanged_below}));
    }
    Ok(
        json!({"format":"reach-native-ath-threshold-study-v1","subject":observed["subject"],
        "observed_minimum_hits":current,"window_count":windows.len(),"scenarios":scenarios,
        "basis":"validated_historical_reported_totals","mode":"hypothetical_only",
        "snapshot":"non_atomic","completeness":"unverified","alert_emission":"unverified",
        "execution_authority":"unverified","effect":"none"}),
    )
}

/// Only validated selected lifecycle projections enter this classifier.
/// Stage success and emitted event counts cannot identify a published alert.
pub(super) fn assessment(d: &Value) -> Value {
    let w = &d["definition"];
    let state = if w["definition_kind"] != "single_query_threshold_actionless" {
        "unsupported_definition"
    } else if d["queries"]
        .as_array()
        .is_none_or(|rows| rows.len() != 1 || rows[0]["state"] != "observed")
    {
        "query_unresolved"
    } else if d["change_required"] == true {
        "change_required"
    } else if w["active"] == true {
        "active_observed"
    } else {
        "inactive_observed"
    };
    let runs: Vec<_> = d["history"]["runs"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|run| {
            let stages = run["stages"].as_object();
            let has = |v: &str| stages.is_some_and(|s| s.values().any(|x| x == v));
            let outcome = if has("failure") {
                "failed"
            } else if has("partial") {
                "partial"
            } else if has("skipped") {
                "skipped"
            } else {
                "stages_observed"
            };
            json!({"run_id_sha256":run["run_id_sha256"],"kind":run["kind"],"outcome":outcome})
        })
        .collect();
    json!({"state":state,"runs":runs,"effect":"none","execution_attribution":"unverified",
        "publication":"unverified","calculation_write":"unsupported","custom_alert_write":"unsupported",
        "run_now":"unsupported","selected_definition_write":"unsupported"})
}

#[test]
fn lifecycle_evidence_never_promotes_a_run_to_publication() {
    let mut d = json!({"definition":{"definition_kind":"single_query_threshold_actionless","active":false},
        "queries":[{"state":"observed"}],"change_required":false,
        "history":{"runs":[{"stages":{"action":"success"},"outcome_evidence":{"emitted_events":1}}]}});
    assert_eq!(assessment(&d)["state"], "inactive_observed");
    assert_eq!(assessment(&d)["publication"], "unverified");
    d["history"]["runs"][0]["stages"]["input"] = json!("failure");
    assert_eq!(assessment(&d)["runs"][0]["outcome"], "failed");
    d["queries"][0]["state"] = json!("not_observed");
    assert_eq!(assessment(&d)["state"], "query_unresolved");
}
