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
