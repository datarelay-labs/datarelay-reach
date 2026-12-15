//! Typed private ATH schedule evidence. No write admission or public tool
//! is enabled by this parser. The Worker must establish native authority.
use super::{eligible, valid_id};
use crate::tools::{self, PageOutcome};
use reach_gateway::sites::Site;
use reach_lease::{Lease, LeaseManager};
use reach_state::native_intent::{Admission, RecoveredIntent};
use reach_state::native_intent::{IntentMaterial, KeyedNativeIntent, NativeIntentKey};
use reach_state::{StateStore, Txn};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io;
use uuid::Uuid;

const PLAN: &str = "internal.ath.schedule.plan";
const RECONCILE: &str = "internal.ath.schedule.reconcile";
const SCHEDULE: &str = "ath.definition.schedule";
const MAX_SAFE: u64 = 9_007_199_254_740_991;

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid private native evidence",
    )
}
fn revision(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn bounded(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Schedule {
    id: String,
    name: String,
    query_id: String,
    interval_minutes: u64,
    minimum_hits: u64,
    expected_minutes: u64,
}

impl Schedule {
    fn valid(&self) -> bool {
        valid_id(&self.id)
            && valid_id(&self.query_id)
            && bounded(&self.name, 256)
            && self.name.trim() == self.name
            && [
                self.interval_minutes,
                self.minimum_hits,
                self.expected_minutes,
            ]
            .into_iter()
            .all(|n| (1..=MAX_SAFE).contains(&n))
    }

    fn expected_body(&self, tenant: &str, conf: &str) -> Option<Value> {
        let scheduled = "{{ctx.trigger.scheduled_time}}";
        let interval = format!("{}m", self.interval_minutes);
        let expected = json!({
            "input":{"search":{"indices":["aella-ser-*"],"reference":self.query_id,"aggs":{},
                "time_range":{"range":{"write_time":{"gte":format!("{scheduled}||-{interval}"),"lte":scheduled}}}}},
            "trigger":{"schedule":{"interval":interval}},
            "condition":{"compare":{"ctx.payload.hits.total.value":{"gte":self.minimum_hits}}},
            "actions":{},
            "metadata":{"name":self.name,"query_id":self.query_id,"interval":{"type":"m","value":self.interval_minutes},"actions":{}}
        });
        if serde_json::from_str::<Value>(conf).ok()? != expected {
            return None;
        }
        Some(
            json!({"name":self.name,"conf":conf,"cust_id":tenant,"tenants":[tenant],
            "tenant_grps":[],"per_tenant":false,"active":false}),
        )
    }
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct PlanBody {
    name: String,
    conf: String,
    cust_id: String,
    tenants: Vec<String>,
    tenant_grps: Vec<String>,
    per_tenant: bool,
    active: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanData {
    body: Value,
    body_json: String,
    query_revision: String,
    build_revision: String,
    registry_revision: String,
    identity_binding: String,
    tenant_id: String,
    organization_id: String,
}

impl PlanData {
    fn scope_valid(&self) -> bool {
        [
            &self.query_revision,
            &self.build_revision,
            &self.registry_revision,
            &self.identity_binding,
        ]
        .into_iter()
        .all(|s| revision(s))
            && valid_id(&self.tenant_id)
            && bounded(&self.organization_id, 256)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct WitnessData {
    id: String,
    name: String,
    active: bool,
    interval_minutes: u64,
    query_revision: String,
    build_revision: String,
    registry_revision: String,
    identity_binding: String,
    tenant_id: String,
    organization_id: String,
}

impl WitnessData {
    fn parse(parameters: &Schedule, query_revision: &str, result: &Value) -> io::Result<Self> {
        if result["status"] != "OK" || result.as_object().is_none_or(|o| o.len() != 2) {
            return Err(denied());
        }
        let data: Self = serde_json::from_value(result["data"].clone()).map_err(|_| denied())?;
        if !parameters.valid()
            || data.id != parameters.id
            || data.name != parameters.name
            || data.active
            || data.interval_minutes != parameters.interval_minutes
            || data.query_revision != query_revision
            || ![
                &data.query_revision,
                &data.build_revision,
                &data.registry_revision,
                &data.identity_binding,
            ]
            .into_iter()
            .all(|r| revision(r))
            || !valid_id(&data.tenant_id)
            || !bounded(&data.organization_id, 256)
        {
            return Err(denied());
        }
        Ok(data)
    }
}

struct AthPlan {
    site_id: Uuid,
    origin: String,
    parameters: Schedule,
    evidence: PlanData,
}

impl AthPlan {
    /// The inputs are selected by Core, and evidence comes from the exact
    /// fenced private Worker call, never the public MCP argument object.
    fn parse(site: &Site, parameters: &Value, result: &Value) -> io::Result<Self> {
        let origin = reach_netproxy::canonical_site_origin(&site.origin).map_err(|_| denied())?;
        if !eligible(site)
            || result["status"] != "NATIVE_PLAN"
            || result.as_object().is_none_or(|o| o.len() != 2)
        {
            return Err(denied());
        }
        let parameters: Schedule =
            serde_json::from_value(parameters.clone()).map_err(|_| denied())?;
        let evidence: PlanData =
            serde_json::from_value(result["data"].clone()).map_err(|_| denied())?;
        let wire: PlanBody = serde_json::from_str(&evidence.body_json).map_err(|_| denied())?;
        if !parameters.valid()
            || parameters.expected_minutes == parameters.interval_minutes
            || !evidence.scope_valid()
            || evidence.body_json.len() > 32768
            || serde_json::to_value(wire)? != evidence.body
        {
            return Err(denied());
        }
        let conf = evidence.body["conf"].as_str().ok_or_else(denied)?;
        if parameters.expected_body(&evidence.tenant_id, conf).as_ref() != Some(&evidence.body) {
            return Err(denied());
        }
        Ok(Self {
            site_id: site.site_id,
            origin,
            parameters,
            evidence,
        })
    }

    /// The API looks up the watcher by its ID and requires its cust_id.
    /// org_id may be absent on that same resource; it is actor evidence,
    /// not a partition that may allow a second concurrent reservation.
    /// Exact Worker bytes, parameters and all revisions bind the intent.
    fn with_material<T>(
        &self,
        f: impl FnOnce(&IntentMaterial<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        let e = &self.evidence;
        let canonical = serde_json::to_vec(&json!({
            "parameters":self.parameters,
            "body_json":e.body_json,
            "organization_id":e.organization_id,
        }))?;
        f(&IntentMaterial {
            origin: &self.origin,
            actor: &e.identity_binding,
            partition: &[&e.tenant_id],
            resource_kind: "ath.definition",
            resource_id: &self.parameters.id,
            operation: SCHEDULE,
            revisions: &[&e.build_revision, &e.registry_revision, &e.query_revision],
            canonical_input: &canonical,
        })
    }

    // The effect path will consume this opaque keyed intent after admission.
    // It is deliberately not called to reserve an intent on a read-only
    // inspection; that would strand durable reservations without effects.
    #[allow(dead_code)]
    fn derive(
        &self,
        key: &NativeIntentKey,
        txn: &Txn,
        request: Uuid,
    ) -> io::Result<KeyedNativeIntent> {
        self.with_material(|material| key.derive(txn, request, material))
    }

    /// Real durable reservation through the existing StateStore and LeaseManager.
    /// This preparation does not dispatch; the live allocation must still be
    /// checked by the private effect transport before consuming the permit.
    #[allow(dead_code)]
    fn reserve(
        &self,
        store: &StateStore,
        manager: &LeaseManager,
        lease: &Lease,
        key: &NativeIntentKey,
        request: Uuid,
    ) -> io::Result<(KeyedNativeIntent, Admission)> {
        if lease.site != self.site_id.to_string() {
            return Err(denied());
        }
        let intent = self.derive(key, &store.begin()?, request)?;
        let admission = manager
            .reserve_native(key, lease, &intent)
            .map_err(io::Error::other)?;
        Ok((intent, admission))
    }

    /// Rebuild the exact original plan, not a new plan generated from
    /// possibly changed upstream state. A recovery cannot issue a permit.
    #[allow(dead_code)]
    fn restore(site: &Site, lease: &Lease, recovered: &RecoveredIntent) -> io::Result<Self> {
        if lease.site != site.site_id.to_string() {
            return Err(denied());
        }
        let material = &recovered.material;
        let input: Vec<u8> =
            serde_json::from_value(material["canonical_input"].clone()).map_err(|_| denied())?;
        let saved: Value = serde_json::from_slice(&input).map_err(|_| denied())?;
        let body_json = saved["body_json"].as_str().ok_or_else(denied)?;
        let body: Value = serde_json::from_str(body_json).map_err(|_| denied())?;
        let result = json!({"status":"NATIVE_PLAN","data":{
            "body":body,"body_json":body_json,
            "query_revision":material["revisions"][2],
            "build_revision":material["revisions"][0],
            "registry_revision":material["revisions"][1],
            "identity_binding":material["actor"],
            "tenant_id":material["partition"][0],
            "organization_id":saved["organization_id"],
        }});
        let plan = Self::parse(site, &saved["parameters"], &result)?;
        plan.with_material(|m| {
            if material != &json!({
                "origin":m.origin,"actor":m.actor,"partition":m.partition,
                "resource_kind":m.resource_kind,"resource_id":m.resource_id,
                "operation":m.operation,"revisions":m.revisions,"canonical_input":m.canonical_input,
            }) {
                return Err(denied());
            }
            Ok(())
        })?;
        Ok(plan)
    }

    /// A positive witness for a different actor, native build, registry,
    /// query or scope is not settlement evidence for this intent. A mismatch
    /// never proves no effect. The caller must additionally prove quiescence
    /// and recheck the current lease/worker authority.
    #[allow(dead_code)]
    fn matching_witness(&self, result: &Value) -> io::Result<WitnessData> {
        let e = &self.evidence;
        let data = WitnessData::parse(&self.parameters, &e.query_revision, result)?;
        if data.build_revision != e.build_revision
            || data.registry_revision != e.registry_revision
            || data.identity_binding != e.identity_binding
            || data.tenant_id != e.tenant_id
            || data.organization_id != e.organization_id
        {
            return Err(denied());
        }
        Ok(data)
    }
}

fn recovery_parameters(input: &Value) -> io::Result<(Schedule, String)> {
    let mut input = input.clone();
    let revision = input
        .as_object_mut()
        .and_then(|v| v.remove("query_revision"))
        .and_then(|v| v.as_str().map(str::to_owned))
        .filter(|v| revision(v))
        .ok_or_else(denied)?;
    let parameters: Schedule = serde_json::from_value(input).map_err(|_| denied())?;
    if !parameters.valid() || parameters.interval_minutes == parameters.expected_minutes {
        return Err(denied());
    }
    Ok((parameters, revision))
}

/// Keep the private plan evidence behind the same Worker/lease/site/page
/// fence as native reads. Public preview remains unchanged.
pub(crate) fn validate_inspection(
    site: &Site,
    page: &str,
    input: &Value,
    outcome: PageOutcome,
) -> PageOutcome {
    let operation = input["operation"].as_str();
    let PageOutcome::Done {
        ref body,
        ref pages,
    } = outcome
    else {
        return outcome;
    };
    let exact_page = || pages.iter().any(|id| id == page);
    let valid = match (operation, body["status"].as_str()) {
        (Some(PLAN), Some("NATIVE_PLAN")) => {
            exact_page() && AthPlan::parse(site, &input["parameters"], body).is_ok()
        }
        (Some(PLAN), Some("UNCHANGED")) => {
            exact_page()
                && eligible(site)
                && serde_json::from_value::<Schedule>(input["parameters"].clone()).is_ok_and(|p| {
                    p.valid()
                        && p.interval_minutes == p.expected_minutes
                        && *body
                            == json!({"status":"UNCHANGED","data":{"id":p.id,"name":p.name,
                        "active":false,"interval_minutes":p.interval_minutes}})
                })
        }
        (Some(RECONCILE), Some("OK")) => {
            exact_page()
                && eligible(site)
                && recovery_parameters(&input["parameters"])
                    .is_ok_and(|(p, rev)| WitnessData::parse(&p, &rev, body).is_ok())
        }
        (_, Some("NATIVE_PLAN")) => false,
        (Some(PLAN), Some("OK")) => false,
        _ => true,
    };
    if valid {
        outcome
    } else {
        PageOutcome::Bare(tools::status("UPSTREAM_ERROR"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::tests::site;
    use reach_gateway::sites::Kind;
    use reach_state::{native_intent::Admission, StateStore};

    fn params() -> Value {
        json!({"id":"watcher-1","name":"Fixture ATH","query_id":"query-1",
            "interval_minutes":8,"minimum_hits":2,"expected_minutes":5})
    }
    fn plan() -> Value {
        let conf = json!({"input":{"search":{"indices":["aella-ser-*"],"reference":"query-1","aggs":{},
            "time_range":{"range":{"write_time":{"gte":"{{ctx.trigger.scheduled_time}}||-8m","lte":"{{ctx.trigger.scheduled_time}}"}}}}},
            "trigger":{"schedule":{"interval":"8m"}},"condition":{"compare":{"ctx.payload.hits.total.value":{"gte":2}}},
            "actions":{},"metadata":{"name":"Fixture ATH","query_id":"query-1","interval":{"type":"m","value":8},"actions":{}}});
        let body = json!({"name":"Fixture ATH","conf":conf.to_string(),"cust_id":"tenant-1",
            "tenants":["tenant-1"],"tenant_grps":[],"per_tenant":false,"active":false});
        json!({"status":"NATIVE_PLAN","data":{"body":body,"body_json":body.to_string(),
            "query_revision":"a".repeat(64),"build_revision":"b".repeat(64),
            "registry_revision":"c".repeat(64),"identity_binding":"d".repeat(64),
            "tenant_id":"tenant-1","organization_id":"org-1"}})
    }

    #[test]
    fn plan_is_exact_inactive_schedule_and_private_page_bound() {
        let dp = site("DP", "https://dp.example", Kind::Dp, Some("fixture"));
        let result = plan();
        assert!(AthPlan::parse(&dp, &params(), &result).is_ok());
        let input = json!({"operation":PLAN,"parameters":params()});
        let outcome = validate_inspection(
            &dp,
            "p1",
            &input,
            PageOutcome::Done {
                body: result.clone(),
                pages: vec!["p2".into()],
            },
        );
        assert_eq!(outcome, PageOutcome::Bare(tools::status("UPSTREAM_ERROR")));
        let web = site("Web", "https://dp.example", Kind::Generic, None);
        assert!(AthPlan::parse(&web, &params(), &result).is_err());
        for (field, value) in [
            ("tenant_id", json!("foreign")),
            ("organization_id", json!("")),
            ("build_revision", json!("bad")),
            ("body_json", json!("{}")),
        ] {
            let mut bad = result.clone();
            bad["data"][field] = value;
            assert!(AthPlan::parse(&dp, &params(), &bad).is_err(), "{field}");
        }
        let mut bad = result.clone();
        bad["data"]["body_json"] = json!(format!(
            "{{\"active\":true,{}",
            &bad["data"]["body_json"].as_str().unwrap()[1..]
        ));
        assert!(AthPlan::parse(&dp, &params(), &bad).is_err());
        let mut bad = result.clone();
        bad["data"]["body"]["active"] = json!(true);
        bad["data"]["body_json"] = json!(bad["data"]["body"].to_string());
        assert!(AthPlan::parse(&dp, &params(), &bad).is_err());
        let mut other = params();
        other["expected_minutes"] = json!(8);
        assert!(AthPlan::parse(&dp, &other, &result).is_err());
    }

    #[test]
    fn recovery_requires_original_positive_scope_and_revision() {
        let dp = site("DP", "https://dp.example", Kind::Dp, Some("fixture"));
        let original = plan();
        let parsed = AthPlan::parse(&dp, &params(), &original).unwrap();
        let mut parameters = params();
        parameters["query_revision"] = original["data"]["query_revision"].clone();
        let input = json!({"operation":RECONCILE,"parameters":parameters});
        let mut data = original["data"].clone();
        data.as_object_mut().unwrap().remove("body");
        data.as_object_mut().unwrap().remove("body_json");
        data["id"] = json!("watcher-1");
        data["name"] = json!("Fixture ATH");
        data["active"] = json!(false);
        data["interval_minutes"] = json!(8);
        let witness = json!({"status":"OK","data":data});
        assert!(parsed.matching_witness(&witness).is_ok());
        let check = |body: Value| {
            validate_inspection(
                &dp,
                "p1",
                &input,
                PageOutcome::Done {
                    body,
                    pages: vec!["p1".into()],
                },
            )
        };
        assert!(matches!(check(witness.clone()), PageOutcome::Done { .. }));
        for (field, value) in [
            ("query_revision", json!("e".repeat(64))),
            ("build_revision", json!("e".repeat(64))),
            ("registry_revision", json!("e".repeat(64))),
            ("identity_binding", json!("e".repeat(64))),
            ("tenant_id", json!("tenant-2")),
            ("organization_id", json!("org-2")),
            ("active", json!(true)),
            ("interval_minutes", json!(5)),
            ("id", json!("watcher-2")),
        ] {
            let mut bad = witness.clone();
            bad["data"][field] = value;
            assert!(parsed.matching_witness(&bad).is_err(), "{field}");
        }
        let mut bad = witness.clone();
        bad["data"]["query_revision"] = json!("e".repeat(64));
        assert_eq!(
            check(bad),
            PageOutcome::Bare(tools::status("UPSTREAM_ERROR"))
        );
        let mut bad = witness.clone();
        bad["data"]["unexpected"] = json!(true);
        assert_eq!(
            check(bad),
            PageOutcome::Bare(tools::status("UPSTREAM_ERROR"))
        );
        assert!(parsed
            .matching_witness(&json!({"status":"NOT_OBSERVED"}))
            .is_err());
    }

    #[test]
    fn durable_ath_plan_restores_exact_original_after_allocation_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open(dir.path()).unwrap();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        key.provision_new(&store).unwrap();
        let manager = LeaseManager::new(store.clone(), 5, 5, None).unwrap();
        let dp = site("DP", "https://dp.example", Kind::Dp, Some("fixture"));
        let session = manager.open_session("member", "conn").unwrap();
        let lease = manager
            .acquire_site(&session, &dp.site_id.to_string())
            .unwrap();
        let request = Uuid::new_v4();
        let original = AthPlan::parse(&dp, &params(), &plan()).unwrap();
        let (intent, admission) = original
            .reserve(&store, &manager, &lease, &key, request)
            .unwrap();
        let Admission::Reserved(permit) = admission else {
            panic!("expected reservation")
        };
        assert!(manager.begin_native_dispatch(&key, &lease, permit).unwrap());
        manager.revoke("member").unwrap();
        assert!(manager.recover_native(&key, &lease, request).is_err());
        let other_session = manager.open_session("other", "conn").unwrap();
        let other = manager
            .acquire_site(&other_session, &dp.site_id.to_string())
            .unwrap();
        assert!(manager.recover_native(&key, &other, request).is_err());
        manager.release(&other).unwrap();
        drop(manager);
        let store = StateStore::open(dir.path()).unwrap();
        let manager = LeaseManager::new(store.clone(), 5, 5, None).unwrap();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        let session = manager.open_session("member", "new-conn").unwrap();
        let lease = manager
            .acquire_site(&session, &dp.site_id.to_string())
            .unwrap();
        let recovered = manager
            .recover_native(&key, &lease, request)
            .unwrap()
            .unwrap();
        assert!(recovered.dispatched);
        assert!(recovered.intent == intent);
        let restored = AthPlan::restore(&dp, &lease, &recovered).unwrap();
        assert_eq!(restored.evidence.body_json, original.evidence.body_json);
        assert_eq!(
            restored.evidence.query_revision,
            original.evidence.query_revision
        );
        assert!(restored.parameters == original.parameters);
        assert_eq!(
            restored
                .reserve(&store, &manager, &lease, &key, request)
                .unwrap()
                .1,
            Admission::Pending
        );
        let mut moved = dp.clone();
        moved.origin = "https://other.example".into();
        assert!(AthPlan::restore(&moved, &lease, &recovered).is_err());
    }

    #[test]
    fn keyed_material_excludes_same_watcher_across_actors_orgs_and_registrations() {
        let a = site("DP A", "https://dp.example", Kind::Dp, Some("a"));
        let b = site("DP B", "https://dp.example", Kind::Dp, Some("b"));
        let first = plan();
        let mut second = first.clone();
        second["data"]["identity_binding"] = json!("e".repeat(64));
        second["data"]["organization_id"] = json!("org-2");
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open(dir.path()).unwrap();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        key.provision_new(&store).unwrap();
        let id = Uuid::new_v4();
        let derive = |site: &Site, data: &Value, request| {
            let txn = store.begin().unwrap();
            AthPlan::parse(site, &params(), data)
                .unwrap()
                .derive(&key, &txn, request)
                .unwrap()
        };
        let first_intent = derive(&a, &first, id);
        let other_intent = derive(&b, &second, Uuid::new_v4());
        let admission = key
            .reserve(
                &store,
                &first_intent,
                ("a", "site-a"),
                "lease-a",
                |_| Ok(()),
            )
            .unwrap();
        assert!(matches!(admission, Admission::Reserved(_)));
        assert_eq!(
            key.reserve(
                &store,
                &other_intent,
                ("b", "site-b"),
                "lease-b",
                |_| Ok(())
            )
            .unwrap(),
            Admission::TargetBusy
        );
        let mut revised = first.clone();
        revised["data"]["query_revision"] = json!("f".repeat(64));
        let changed = derive(&a, &revised, id);
        assert_eq!(
            key.reserve(&store, &changed, ("a", "site-a"), "lease-a", |_| Ok(()))
                .unwrap(),
            Admission::Conflict
        );
    }
}
