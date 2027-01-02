//! Typed private ATH schedule evidence. No write admission or public tool
//! is enabled by this parser. The Worker must establish native authority.
mod connector_config;
mod detection_config;
mod enrichment_config;
pub(crate) mod object_change;
mod receiver_config;
mod sensor_config;
mod traffic_config;
use super::{eligible, valid_id, AthRead};
use crate::{
    pages::Bounds,
    tools::{self, PageCall, PageOutcome},
};
use futures_util::future::BoxFuture;
use reach_gateway::sites::Site;
use reach_lease::{Lease, LeaseManager};
use reach_state::native_intent::{
    Admission, Cancellation, RecoveredIntent, Settlement, TerminalReceipt,
};
use reach_state::native_intent::{IntentMaterial, KeyedNativeIntent, NativeIntentKey};
use reach_state::{StateStore, Txn};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{io, time::Instant};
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expected_definition: Option<ExpectedDefinition>,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct ExpectedDefinition {
    name: String,
    minimum_hits: u64,
    revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    query_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    destination_query_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    activation: Option<Activation>,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Activation {
    expected_active: bool,
    desired_active: bool,
    query_revision: String,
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
            && self.expected_definition.as_ref().is_none_or(|p| {
                valid_name(&p.name)
                    && (1..=MAX_SAFE).contains(&p.minimum_hits)
                    && revision(&p.revision)
                    && p.query_id.as_deref().is_none_or(valid_id)
                    && p.destination_query_revision.as_deref().is_none_or(|r| {
                        revision(r) && p.query_id.as_ref().is_some_and(|id| id != &self.query_id)
                    })
                    && p.activation.as_ref().is_none_or(|a| {
                        revision(&a.query_revision)
                            && p.name == self.name
                            && p.minimum_hits == self.minimum_hits
                            && p.query_id.as_deref() == Some(self.query_id.as_str())
                            && p.destination_query_revision.is_none()
                            && self.expected_minutes == self.interval_minutes
                    })
            })
    }

    fn changed(&self) -> bool {
        self.expected_minutes != self.interval_minutes
            || self.expected_definition.as_ref().is_some_and(|p| {
                p.name != self.name
                    || p.minimum_hits != self.minimum_hits
                    || p.query_id.as_ref().is_some_and(|id| id != &self.query_id)
                    || p.activation
                        .as_ref()
                        .is_some_and(|a| a.expected_active != a.desired_active)
            })
    }

    fn desired_active(&self) -> bool {
        self.expected_definition
            .as_ref()
            .and_then(|p| p.activation.as_ref())
            .is_some_and(|a| a.desired_active)
    }

    fn expected_body(&self, tenant: &str, conf: &str) -> Option<Value> {
        let mut body = inactive_ath_body(
            &self.name,
            &self.query_id,
            self.interval_minutes,
            self.minimum_hits,
            tenant,
            conf,
        )?;
        body["active"] = json!(self.desired_active());
        Some(body)
    }
}
fn inactive_ath_body(
    name: &str,
    query_id: &str,
    interval_minutes: u64,
    minimum_hits: u64,
    tenant: &str,
    conf: &str,
) -> Option<Value> {
    let scheduled = "{{ctx.trigger.scheduled_time}}";
    let interval = format!("{}m", interval_minutes);
    let expected = json!({
        "input":{"search":{"indices":["aella-ser-*"],"reference":query_id,"aggs":{},
            "time_range":{"range":{"write_time":{"gte":format!("{scheduled}||-{interval}"),"lte":scheduled}}}}},
        "trigger":{"schedule":{"interval":interval}},
        "condition":{"compare":{"ctx.payload.hits.total.value":{"gte":minimum_hits}}},
        "actions":{},
        "metadata":{"name":name,"query_id":query_id,"interval":{"type":"m","value":interval_minutes},"actions":{}}
    });
    if serde_json::from_str::<Value>(conf).ok()? != expected {
        return None;
    }
    Some(
        json!({"name":name,"conf":conf,"cust_id":tenant,"tenants":[tenant],
            "tenant_grps":[],"per_tenant":false,"active":false}),
    )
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

#[derive(Deserialize, Serialize)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    minimum_hits: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    query_id: Option<String>,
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
            || data.active != parameters.desired_active()
            || data.interval_minutes != parameters.interval_minutes
            || data.minimum_hits
                != parameters
                    .expected_definition
                    .as_ref()
                    .map(|_| parameters.minimum_hits)
            || data.query_id.as_deref()
                != parameters
                    .expected_definition
                    .as_ref()
                    .and_then(|p| p.query_id.as_ref())
                    .map(|_| parameters.query_id.as_str())
            || data.query_revision != query_revision
            || parameters
                .expected_definition
                .as_ref()
                .and_then(|p| p.activation.as_ref())
                .is_some_and(|a| a.query_revision != query_revision)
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
        let parsed: Schedule = serde_json::from_value(parameters.clone()).map_err(|_| denied())?;
        if serde_json::to_value(&parsed)? != *parameters {
            return Err(denied());
        }
        let parameters = parsed;
        let evidence: PlanData =
            serde_json::from_value(result["data"].clone()).map_err(|_| denied())?;
        let wire: PlanBody = serde_json::from_str(&evidence.body_json).map_err(|_| denied())?;
        if !parameters.valid()
            || !parameters.changed()
            || !evidence.scope_valid()
            || parameters
                .expected_definition
                .as_ref()
                .and_then(|p| p.destination_query_revision.as_ref())
                .is_some_and(|r| r != &evidence.query_revision)
            || parameters
                .expected_definition
                .as_ref()
                .and_then(|p| p.activation.as_ref())
                .is_some_and(|a| a.query_revision != evidence.query_revision)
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
        let intent = self.with_material(|m| key.derive_from_store(store, request, m))?;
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

/// Closed set of private effects; no arbitrary method or operation is admitted.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteKind {
    Schedule,
    AthCreate,
    QueryCreate,
    DetectionCreate,
    Manual,
    QueryRename,
    CaseComment,
    WatchlistUpdate,
    SensorAssignment,
    LogSourceUpdate,
    SensorConfig,
    ConnectorConfig,
    ReceiverConfig,
    DetectionConfig,
    EnrichmentConfig,
    TrafficConfig,
    ObjectChange,
}
impl WriteKind {
    fn from_effect(op: &str) -> Option<Self> {
        match op {
            SCHEDULE => Some(Self::Schedule),
            "ath.definition.create" => Some(Self::AthCreate),
            "query.saved.create" => Some(Self::QueryCreate),
            "detection.profile.create" => Some(Self::DetectionCreate),
            "ath.run.manual" => Some(Self::Manual),
            "query.saved.rename" => Some(Self::QueryRename),
            "case.comment.create" => Some(Self::CaseComment),
            "watchlist.definition.update" => Some(Self::WatchlistUpdate),
            "sensor.profile.assign" => Some(Self::SensorAssignment),
            "log_source.routing.update" => Some(Self::LogSourceUpdate),
            "sensor.profile.configuration.update" => Some(Self::SensorConfig),
            "connector.configuration.update" => Some(Self::ConnectorConfig),
            "receiver.configuration.update" => Some(Self::ReceiverConfig),
            "detection.profile.configuration.update" => Some(Self::DetectionConfig),
            "enrichment.list.update" => Some(Self::EnrichmentConfig),
            "traffic.configuration.update" => Some(Self::TrafficConfig),
            object_change::EFFECT => Some(Self::ObjectChange),
            _ => None,
        }
    }
    fn plan(self) -> &'static str {
        match self {
            Self::Schedule => PLAN,
            Self::AthCreate => CREATE_ATH_PLAN,
            Self::QueryCreate => CREATE_QUERY_PLAN,
            Self::DetectionCreate => CREATE_DETECTION_PLAN,
            Self::Manual => "internal.ath.manual.plan",
            Self::QueryRename => "internal.query.rename.plan",
            Self::CaseComment => "internal.soc.case_comment.plan",
            Self::WatchlistUpdate => "internal.config.watchlist.plan",
            Self::SensorAssignment => "internal.config.sensor_assignment.plan",
            Self::LogSourceUpdate => "internal.config.log_source.plan",
            Self::SensorConfig => "internal.config.sensor_profile.plan",
            Self::ConnectorConfig => "internal.config.connector.plan",
            Self::ReceiverConfig => "internal.config.receiver.plan",
            Self::DetectionConfig => "internal.config.detection.plan",
            Self::EnrichmentConfig => "internal.config.enrichment.plan",
            Self::TrafficConfig => "internal.config.traffic.plan",
            Self::ObjectChange => object_change::PLAN,
        }
    }
    fn valid(self, parameters: &Value) -> bool {
        match self {
            Self::Schedule => serde_json::from_value::<Schedule>(parameters.clone())
                .is_ok_and(|p| p.valid() && p.changed()),
            Self::Manual => valid_manual_input(parameters),
            Self::QueryRename => valid_rename_input(parameters),
            Self::CaseComment => valid_case_comment_input(parameters),
            Self::WatchlistUpdate => valid_watchlist_input(parameters),
            Self::SensorAssignment => valid_sensor_assignment_input(parameters),
            Self::LogSourceUpdate => valid_log_source_input(parameters),
            Self::SensorConfig => sensor_config::valid_input(parameters),
            Self::ConnectorConfig => connector_config::valid_input(parameters),
            Self::ReceiverConfig => receiver_config::valid_input(parameters),
            Self::DetectionConfig => detection_config::valid_input(parameters),
            Self::EnrichmentConfig => enrichment_config::valid_input(parameters),
            Self::TrafficConfig => traffic_config::valid_input(parameters),
            Self::ObjectChange => object_change::valid_input(parameters),
            _ => valid_creation_input(self.plan(), parameters),
        }
    }
}
enum WritePlan {
    Schedule(AthPlan),
    Creation(CreationPlan),
    Manual(PinnedDefinitionPlan),
    QueryRename(PinnedDefinitionPlan),
    CaseComment(PinnedDefinitionPlan),
    WatchlistUpdate(PinnedDefinitionPlan),
    SensorAssignment(PinnedDefinitionPlan),
    LogSourceUpdate(PinnedDefinitionPlan),
    SensorConfig(PinnedDefinitionPlan),
    ConnectorConfig(PinnedDefinitionPlan),
    ReceiverConfig(PinnedDefinitionPlan),
    DetectionConfig(PinnedDefinitionPlan),
    EnrichmentConfig(PinnedDefinitionPlan),
    TrafficConfig(PinnedDefinitionPlan),
    ObjectChange(PinnedDefinitionPlan),
}
impl WritePlan {
    fn parse(kind: WriteKind, site: &Site, parameters: &Value, body: &Value) -> io::Result<Self> {
        match kind {
            WriteKind::Schedule => AthPlan::parse(site, parameters, body).map(Self::Schedule),
            WriteKind::Manual => {
                PinnedDefinitionPlan::parse(kind, site, parameters, body).map(Self::Manual)
            }
            WriteKind::QueryRename => {
                PinnedDefinitionPlan::parse(kind, site, parameters, body).map(Self::QueryRename)
            }
            WriteKind::CaseComment => {
                PinnedDefinitionPlan::parse(kind, site, parameters, body).map(Self::CaseComment)
            }
            WriteKind::WatchlistUpdate => {
                PinnedDefinitionPlan::parse(kind, site, parameters, body).map(Self::WatchlistUpdate)
            }
            WriteKind::SensorAssignment => {
                PinnedDefinitionPlan::parse(kind, site, parameters, body)
                    .map(Self::SensorAssignment)
            }
            WriteKind::LogSourceUpdate => {
                PinnedDefinitionPlan::parse(kind, site, parameters, body).map(Self::LogSourceUpdate)
            }
            WriteKind::SensorConfig => {
                PinnedDefinitionPlan::parse(kind, site, parameters, body).map(Self::SensorConfig)
            }
            WriteKind::ConnectorConfig => {
                PinnedDefinitionPlan::parse(kind, site, parameters, body).map(Self::ConnectorConfig)
            }
            WriteKind::ReceiverConfig => {
                PinnedDefinitionPlan::parse(kind, site, parameters, body).map(Self::ReceiverConfig)
            }
            WriteKind::DetectionConfig => {
                PinnedDefinitionPlan::parse(kind, site, parameters, body).map(Self::DetectionConfig)
            }
            WriteKind::EnrichmentConfig => {
                PinnedDefinitionPlan::parse(kind, site, parameters, body)
                    .map(Self::EnrichmentConfig)
            }
            WriteKind::TrafficConfig => {
                PinnedDefinitionPlan::parse(kind, site, parameters, body).map(Self::TrafficConfig)
            }
            WriteKind::ObjectChange => {
                PinnedDefinitionPlan::parse(kind, site, parameters, body).map(Self::ObjectChange)
            }
            _ => CreationPlan::parse(site, kind.plan(), parameters, body).map(Self::Creation),
        }
    }
    fn restore(site: &Site, lease: &Lease, recovered: &RecoveredIntent) -> io::Result<Self> {
        match WriteKind::from_effect(
            recovered.material["operation"]
                .as_str()
                .ok_or_else(denied)?,
        ) {
            Some(WriteKind::Schedule) => {
                AthPlan::restore(site, lease, recovered).map(Self::Schedule)
            }
            Some(kind @ WriteKind::Manual) => {
                PinnedDefinitionPlan::restore(kind, site, lease, recovered).map(Self::Manual)
            }
            Some(kind @ WriteKind::QueryRename) => {
                PinnedDefinitionPlan::restore(kind, site, lease, recovered).map(Self::QueryRename)
            }
            Some(kind @ WriteKind::CaseComment) => {
                PinnedDefinitionPlan::restore(kind, site, lease, recovered).map(Self::CaseComment)
            }
            Some(kind @ WriteKind::WatchlistUpdate) => {
                PinnedDefinitionPlan::restore(kind, site, lease, recovered)
                    .map(Self::WatchlistUpdate)
            }
            Some(kind @ WriteKind::SensorAssignment) => {
                PinnedDefinitionPlan::restore(kind, site, lease, recovered)
                    .map(Self::SensorAssignment)
            }
            Some(kind @ WriteKind::LogSourceUpdate) => {
                PinnedDefinitionPlan::restore(kind, site, lease, recovered)
                    .map(Self::LogSourceUpdate)
            }
            Some(kind @ WriteKind::SensorConfig) => {
                PinnedDefinitionPlan::restore(kind, site, lease, recovered).map(Self::SensorConfig)
            }
            Some(kind @ WriteKind::ConnectorConfig) => {
                PinnedDefinitionPlan::restore(kind, site, lease, recovered)
                    .map(Self::ConnectorConfig)
            }
            Some(kind @ WriteKind::ReceiverConfig) => {
                PinnedDefinitionPlan::restore(kind, site, lease, recovered)
                    .map(Self::ReceiverConfig)
            }
            Some(kind @ WriteKind::DetectionConfig) => {
                PinnedDefinitionPlan::restore(kind, site, lease, recovered)
                    .map(Self::DetectionConfig)
            }
            Some(kind @ WriteKind::EnrichmentConfig) => {
                PinnedDefinitionPlan::restore(kind, site, lease, recovered)
                    .map(Self::EnrichmentConfig)
            }
            Some(kind @ WriteKind::TrafficConfig) => {
                PinnedDefinitionPlan::restore(kind, site, lease, recovered).map(Self::TrafficConfig)
            }
            Some(kind @ WriteKind::ObjectChange) => {
                PinnedDefinitionPlan::restore(kind, site, lease, recovered).map(Self::ObjectChange)
            }
            Some(_) => CreationPlan::restore(site, lease, recovered).map(Self::Creation),
            None => Err(denied()),
        }
    }
    fn matches(&self, kind: WriteKind, parameters: &Value) -> bool {
        match self {
            Self::Schedule(p) => {
                kind == WriteKind::Schedule
                    && serde_json::to_value(&p.parameters).ok().as_ref() == Some(parameters)
            }
            Self::Creation(p) => {
                WriteKind::from_effect(p.operation) == Some(kind) && &p.parameters == parameters
            }
            Self::Manual(p) => kind == WriteKind::Manual && &p.parameters == parameters,
            Self::QueryRename(p) => kind == WriteKind::QueryRename && &p.parameters == parameters,
            Self::CaseComment(p) => kind == WriteKind::CaseComment && &p.parameters == parameters,
            Self::WatchlistUpdate(p) => {
                kind == WriteKind::WatchlistUpdate && &p.parameters == parameters
            }
            Self::SensorAssignment(p) => {
                kind == WriteKind::SensorAssignment && &p.parameters == parameters
            }
            Self::LogSourceUpdate(p) => {
                kind == WriteKind::LogSourceUpdate && &p.parameters == parameters
            }
            Self::SensorConfig(p) => kind == WriteKind::SensorConfig && &p.parameters == parameters,
            Self::ConnectorConfig(p) => {
                kind == WriteKind::ConnectorConfig && &p.parameters == parameters
            }
            Self::ReceiverConfig(p) => {
                kind == WriteKind::ReceiverConfig && &p.parameters == parameters
            }
            Self::DetectionConfig(p) => {
                kind == WriteKind::DetectionConfig && &p.parameters == parameters
            }
            Self::EnrichmentConfig(p) => {
                kind == WriteKind::EnrichmentConfig && &p.parameters == parameters
            }
            Self::TrafficConfig(p) => {
                kind == WriteKind::TrafficConfig && &p.parameters == parameters
            }
            Self::ObjectChange(p) => kind == WriteKind::ObjectChange && &p.parameters == parameters,
        }
    }
    fn reserve(&self, e: &ScheduleExecution<'_>) -> io::Result<(KeyedNativeIntent, Admission)> {
        match self {
            Self::Schedule(p) => {
                let intent = p.with_material(|m| e.key.derive_from_store(e.store, e.request, m))?;
                let admission = e
                    .ledger
                    .reserve_native(e.key, &intent)
                    .map_err(io::Error::other)?;
                Ok((intent, admission))
            }
            Self::Creation(p) => {
                let intent = p.with_material(|m| e.key.derive_from_store(e.store, e.request, m))?;
                let admission = e
                    .ledger
                    .reserve_native(e.key, &intent)
                    .map_err(io::Error::other)?;
                Ok((intent, admission))
            }
            Self::Manual(p)
            | Self::QueryRename(p)
            | Self::CaseComment(p)
            | Self::WatchlistUpdate(p)
            | Self::SensorAssignment(p)
            | Self::LogSourceUpdate(p)
            | Self::SensorConfig(p)
            | Self::ConnectorConfig(p)
            | Self::ReceiverConfig(p)
            | Self::DetectionConfig(p)
            | Self::EnrichmentConfig(p)
            | Self::TrafficConfig(p)
            | Self::ObjectChange(p) => p.reserve(e),
        }
    }
    fn workflow_scope(&self) -> Option<Value> {
        match self {
            Self::Schedule(p) => serde_json::to_value(&p.evidence)
                .ok()
                .map(|v| workflow_scope(&v)),
            Self::Creation(p) => serde_json::to_value(&p.evidence)
                .ok()
                .map(|v| workflow_scope(&v)),
            _ => None,
        }
    }

    fn reserve_workflow(
        &self,
        e: &ScheduleExecution<'_>,
        parent: Uuid,
    ) -> io::Result<(KeyedNativeIntent, Admission)> {
        let derive = |m: &IntentMaterial<'_>| e.key.derive_from_store(e.store, e.request, m);
        let intent = match self {
            Self::Schedule(p) => p.with_material(derive)?,
            Self::Creation(p) => p.with_material(derive)?,
            _ => return Err(denied()),
        };
        let admission = e
            .ledger
            .reserve_native_workflow_child(e.key, &intent, parent)
            .map_err(io::Error::other)?;
        Ok((intent, admission))
    }

    fn effect(&self) -> Value {
        match self {
            Self::Schedule(p) => {
                json!({"operation":SCHEDULE,"parameters":p.parameters,"plan":p.evidence})
            }
            // One worker message holds 4096 bytes. The Worker already caches this
            // exact plan, so name it by digest instead of sending its body twice.
            Self::Creation(p) if p.parameters.get("selected_tenant_id").is_some() => {
                json!({"operation":p.operation,"parameters":p.parameters,
                    "plan":{"sha256":watchlist_digest(&json!(p.evidence))}})
            }
            Self::ObjectChange(p) => {
                json!({"operation":p.operation,"parameters":p.parameters,
                    "plan":{"sha256":watchlist_digest(&p.evidence)}})
            }
            Self::Creation(p) => {
                json!({"operation":p.operation,"parameters":p.parameters,"plan":p.evidence})
            }
            Self::Manual(p)
            | Self::QueryRename(p)
            | Self::CaseComment(p)
            | Self::WatchlistUpdate(p)
            | Self::SensorAssignment(p)
            | Self::LogSourceUpdate(p)
            | Self::SensorConfig(p)
            | Self::ConnectorConfig(p)
            | Self::ReceiverConfig(p)
            | Self::DetectionConfig(p)
            | Self::EnrichmentConfig(p)
            | Self::TrafficConfig(p) => {
                json!({"operation":p.operation,"parameters":p.parameters,"plan":p.evidence})
            }
        }
    }
    fn readback(&self, assigned_id: Option<&str>) -> io::Result<Value> {
        match self {
            Self::ObjectChange(p) => {
                let parameters = object_change::recovery(&p.parameters, &p.evidence, assigned_id)
                    .ok_or_else(denied)?;
                Ok(json!({"operation":object_change::RECONCILE,"parameters":parameters}))
            }
            Self::TrafficConfig(p) if assigned_id.is_none() => Ok(
                json!({"operation":"internal.config.traffic.reconcile","parameters":traffic_config::witness(&p.parameters,&p.evidence)}),
            ),
            Self::EnrichmentConfig(p) if assigned_id.is_none() => Ok(
                json!({"operation":"internal.config.enrichment.reconcile","parameters":enrichment_config::witness(&p.parameters,&p.evidence)}),
            ),
            Self::DetectionConfig(p) if assigned_id.is_none() => Ok(
                json!({"operation":"internal.config.detection.reconcile","parameters":detection_config::witness(&p.parameters,&p.evidence)}),
            ),
            Self::ReceiverConfig(p) if assigned_id.is_none() => Ok(
                json!({"operation":"internal.config.receiver.reconcile","parameters":sensor_config::witness(&p.parameters,&p.evidence)}),
            ),
            Self::ConnectorConfig(p) if assigned_id.is_none() => Ok(
                json!({"operation":"internal.config.connector.reconcile","parameters":sensor_config::witness(&p.parameters,&p.evidence)}),
            ),
            Self::SensorConfig(p) if assigned_id.is_none() => Ok(
                json!({"operation":"internal.config.sensor_profile.reconcile","parameters":sensor_config::witness(&p.parameters,&p.evidence)}),
            ),
            Self::LogSourceUpdate(p) if assigned_id.is_none() => Ok(
                json!({"operation":"internal.config.log_source.reconcile","parameters":p.log_source_witness()?}),
            ),
            Self::SensorAssignment(p) if assigned_id.is_none() => {
                let mut params = p.parameters.clone();
                params
                    .as_object_mut()
                    .ok_or_else(denied)?
                    .extend(p.sensor_scope()?);
                Ok(
                    json!({"operation":"internal.config.sensor_assignment.reconcile","parameters":params}),
                )
            }
            Self::WatchlistUpdate(p) if assigned_id.is_none() => Ok(
                json!({"operation":"internal.config.watchlist.reconcile","parameters":p.watchlist_witness()?}),
            ),
            Self::CaseComment(p) => {
                // Without an ID the comment is looked for by its author and its exact text.
                if assigned_id.is_some_and(|id| !valid_id(id)) {
                    return Err(denied());
                }
                let mut parameters = p.parameters.clone();
                let map = parameters.as_object_mut().ok_or_else(denied)?;
                for k in [
                    "build_revision",
                    "organization_id",
                    "case_revision",
                    "comments_revision",
                    "identity_binding",
                    "registry_revision",
                ] {
                    map.insert(k.into(), p.evidence[k].clone());
                }
                map.insert("assigned_id".into(), json!(assigned_id));
                Ok(
                    json!({"operation":"internal.soc.case_comment.reconcile","parameters":parameters}),
                )
            }
            Self::QueryRename(p) if assigned_id.is_none() => {
                let mut parameters = p.parameters.clone();
                parameters
                    .as_object_mut()
                    .ok_or_else(denied)?
                    .extend(p.rename_scope()?);
                Ok(json!({"operation":"internal.query.rename.reconcile","parameters":parameters}))
            }
            Self::Schedule(p) if assigned_id.is_none() => {
                let mut parameters = serde_json::to_value(&p.parameters)?;
                parameters["query_revision"] = json!(p.evidence.query_revision);
                Ok(json!({"operation":RECONCILE,"parameters":parameters}))
            }
            Self::Creation(p) => {
                let id = assigned_id
                    .filter(|id| {
                        valid_id(id) && p.parameters["clone_source"]["id"].as_str() != Some(*id)
                    })
                    .ok_or_else(denied)?;
                let mut parameters = p.parameters.clone();
                let scope = p.scope()?;
                parameters.as_object_mut().ok_or_else(denied)?.extend(scope);
                parameters["assigned_id"] = json!(id);
                let operation = match p.operation {
                    "ath.definition.create" => "internal.ath.create.reconcile",
                    "query.saved.create" => "internal.query.create.reconcile",
                    "detection.profile.create" => "internal.config.detection.create.reconcile",
                    _ => return Err(denied()),
                };
                Ok(json!({"operation":operation,"parameters":parameters}))
            }
            _ => Err(denied()),
        }
    }
    fn witness(&self, result: &Value, assigned_id: Option<&str>) -> io::Result<Value> {
        match self {
            Self::ObjectChange(p) => {
                let parameters = object_change::recovery(&p.parameters, &p.evidence, assigned_id)
                    .ok_or_else(denied)?;
                if !object_change::witnessed(&parameters, result) {
                    return Err(denied());
                }
                Ok(result["data"].clone())
            }
            Self::TrafficConfig(p) if assigned_id.is_none() => {
                if *result
                    != json!({"status":"OK","data":traffic_config::witness(&p.parameters,&p.evidence)})
                {
                    return Err(denied());
                }
                Ok(result["data"].clone())
            }
            Self::EnrichmentConfig(p) if assigned_id.is_none() => {
                if *result
                    != json!({"status":"OK","data":enrichment_config::witness(&p.parameters,&p.evidence)})
                {
                    return Err(denied());
                }
                Ok(result["data"].clone())
            }
            Self::DetectionConfig(p) if assigned_id.is_none() => {
                if *result
                    != json!({"status":"OK","data":detection_config::witness(&p.parameters,&p.evidence)})
                {
                    return Err(denied());
                }
                Ok(result["data"].clone())
            }
            Self::ReceiverConfig(p) if assigned_id.is_none() => {
                if *result
                    != json!({"status":"OK","data":sensor_config::witness(&p.parameters,&p.evidence)})
                {
                    return Err(denied());
                }
                Ok(result["data"].clone())
            }
            Self::ConnectorConfig(p) if assigned_id.is_none() => {
                if *result
                    != json!({"status":"OK","data":sensor_config::witness(&p.parameters,&p.evidence)})
                {
                    return Err(denied());
                }
                Ok(result["data"].clone())
            }
            Self::SensorConfig(p) if assigned_id.is_none() => {
                if *result
                    != json!({"status":"OK","data":sensor_config::witness(&p.parameters,&p.evidence)})
                {
                    return Err(denied());
                }
                Ok(result["data"].clone())
            }
            Self::LogSourceUpdate(p) if assigned_id.is_none() => {
                if *result != json!({"status":"OK","data":p.log_source_witness()?}) {
                    return Err(denied());
                }
                Ok(result["data"].clone())
            }
            Self::SensorAssignment(p) if assigned_id.is_none() => {
                let expected = sensor_witness(&p.parameters, p.sensor_scope()?);
                if *result != json!({"status":"OK","data":expected}) {
                    return Err(denied());
                }
                Ok(result["data"].clone())
            }
            Self::WatchlistUpdate(p) if assigned_id.is_none() => {
                let expected = p.watchlist_witness()?;
                if *result != json!({"status":"OK","data":expected}) {
                    return Err(denied());
                }
                Ok(result["data"].clone())
            }
            Self::CaseComment(p) => {
                let d = &p.evidence;
                if !comment_witness(&p.parameters, d, assigned_id, result) {
                    return Err(denied());
                }
                Ok(result["data"].clone())
            }
            Self::QueryRename(p) if assigned_id.is_none() => {
                let mut expected = p.rename_scope()?;
                expected.insert("id".into(), p.parameters["id"].clone());
                expected.insert("name".into(), p.parameters["name"].clone());
                if *result != json!({"status":"OK","data":expected}) {
                    return Err(denied());
                }
                Ok(result["data"].clone())
            }
            Self::Schedule(p) if assigned_id.is_none() => {
                Ok(serde_json::to_value(p.matching_witness(result)?)?)
            }
            Self::Creation(p) => {
                let id = assigned_id
                    .filter(|id| {
                        valid_id(id) && p.parameters["clone_source"]["id"].as_str() != Some(*id)
                    })
                    .ok_or_else(denied)?;
                let mut expected = p.scope()?;
                expected.insert("id".into(), json!(id));
                if *result != json!({"status":"OK","data":expected}) {
                    return Err(denied());
                }
                Ok(result["data"].clone())
            }
            _ => Err(denied()),
        }
    }
}

/// Internal transport, pinned by Core to one current registered allocation.
/// There is no public effect route and no arbitrary operation chosen by MCP.
pub(crate) trait NativeScheduleTransport: Sync {
    fn current(&self) -> BoxFuture<'_, bool>;
    fn call(&self, call: PageCall) -> BoxFuture<'_, PageOutcome>;
}

/// The time a Case comment needs from its last plan to its readback, on the slowest product witnessed: on PoC APAC, with
/// 20 Alerts, 20 s were not enough to read the Case, send and hear back (2026-12-23).
const COMMENT_FINISH: std::time::Duration = std::time::Duration::from_secs(25);

/// How long a request that has been sent may still be followed, whatever is left of the call that sent it. The caller of a
/// call that runs out is answered in time all the same: this only lets Core learn the outcome instead of dropping it.
const SENT_FINISH: std::time::Duration = std::time::Duration::from_secs(25);
/// The product answers a manual run when the run is over, and the page waits 65 s for that. Core that stops listening before
/// the page does never learns an outcome the page was about to tell.
const RUN_FINISH: std::time::Duration = std::time::Duration::from_secs(75);

/// The trusted Core supplies the current site/lease and its existing state key.
/// A transport failure after the durable boundary must leave the intent pending.
pub(crate) struct ScheduleExecution<'a> {
    pub store: &'a StateStore,
    pub ledger: reach_lease::NativeLedger<'a>,
    pub key: &'a NativeIntentKey,
    pub lease: &'a Lease,
    pub site: &'a Site,
    pub page: &'a str,
    pub request: Uuid,
    pub parameters: Value,
    pub bounds: Bounds,
}

// Only AND/OR ordering is immaterial. Preserve every predicate, operand
// sequence and duplicate; reject unknown shapes instead of dropping fields.
fn same_query_conditions(expected: &Value, observed: &Value) -> bool {
    fn ordered(tree: &Value) -> Option<Vec<Vec<String>>> {
        let root = tree.as_object()?;
        if root.len() != 2 || tree["modifier"] != "or" {
            return None;
        }
        let groups = tree["conditions"].as_array()?;
        if !(1..=128).contains(&groups.len()) {
            return None;
        }
        let mut count = 0;
        let mut result = Vec::with_capacity(groups.len());
        for group in groups {
            if group.as_object()?.len() != 2 || group["modifier"] != "and" {
                return None;
            }
            let leaves = group["conditions"].as_array()?;
            count += leaves.len();
            if leaves.is_empty() || count > 1024 {
                return None;
            }
            let mut branch = Vec::with_capacity(leaves.len());
            for leaf in leaves {
                let case = leaf.get("caseSensitive");
                if leaf.as_object()?.len() != 4 + usize::from(case.is_some())
                    || case.is_some_and(|v| !v.is_boolean())
                    || !["field", "type", "op"].iter().all(|k| leaf[*k].is_string())
                    || !leaf["value"].is_array()
                {
                    return None;
                }
                branch.push(serde_json::to_string(leaf).ok()?);
            }
            branch.sort_unstable();
            result.push(branch);
        }
        result.sort_unstable();
        Some(result)
    }
    ordered(expected).is_some_and(|v| ordered(observed).as_ref() == Some(&v))
}

fn workflow_scope(data: &Value) -> Value {
    json!({"build_revision":data["build_revision"],"registry_revision":data["registry_revision"],
        "identity_binding":data["identity_binding"],"tenant_id":data["tenant_id"],
        "organization_id":data["organization_id"]})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConditionWorkflow {
    id: String,
    name: String,
    query_id: String,
    definition_revision: String,
    query_revision: String,
    interval_minutes: u64,
    minimum_hits: u64,
    new_query: Value,
    start: u64,
    end: u64,
}
impl ConditionWorkflow {
    fn valid(&self) -> bool {
        valid_id(&self.id)
            && valid_name(&self.name)
            && valid_id(&self.query_id)
            && revision(&self.definition_revision)
            && revision(&self.query_revision)
            && (1..=MAX_SAFE).contains(&self.interval_minutes)
            && (1..=MAX_SAFE).contains(&self.minimum_hits)
            && super::valid_preview_window(self.start, self.end)
            && valid_creation_input(CREATE_QUERY_PLAN, &self.new_query)
    }
    fn matches_watcher(&self, d: &Value) -> bool {
        d["id"] == self.id
            && d["name"] == self.name
            && d["active"] == false
            && d["query_id"] == self.query_id
            && d["definition_revision"] == self.definition_revision
            && d["interval_minutes"] == self.interval_minutes
            && d["minimum_hits"] == self.minimum_hits
            && d["definition_kind"] == "single_query_threshold_actionless"
    }
    fn conditions(&self, scope: &Value) -> Option<Value> {
        if self.new_query.get("expression").is_some() {
            compound_query(&self.new_query, Some(scope["build_revision"].as_str()?))
        } else {
            Some(
                json!({"modifier":"or","conditions":[{"modifier":"and","conditions":[{"field":"event_type","type":"string","op":"==","value":[self.new_query["event_type"]]}]}]}),
            )
        }
    }
    fn replacement(&self, id: &str, rev: &str) -> Value {
        json!({"id":self.id,"name":self.name,"query_id":id,"interval_minutes":self.interval_minutes,
            "minimum_hits":self.minimum_hits,"expected_minutes":self.interval_minutes,
            "expected_definition":{"name":self.name,"minimum_hits":self.minimum_hits,"revision":self.definition_revision,
                "query_id":self.query_id,"destination_query_revision":rev}})
    }
}

impl ScheduleExecution<'_> {
    fn available(&self) -> bool {
        !self.bounds.cancellation.is_cancelled()
            && self
                .bounds
                .deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                > 1100
    }

    async fn current(&self, transport: &dyn NativeScheduleTransport) -> bool {
        self.available() && transport.current().await && self.available()
    }

    async fn call(
        &self,
        transport: &dyn NativeScheduleTransport,
        operation: &str,
        input: Value,
    ) -> PageOutcome {
        let unsent = |other| {
            if operation == "native_effect" {
                PageOutcome::NotSent
            } else {
                other
            }
        };
        if !self.current(transport).await {
            return unsent(PageOutcome::Gone);
        }
        let remaining = self
            .bounds
            .deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u64;
        if remaining <= 1100 {
            return unsent(PageOutcome::Timeout);
        }
        let result = transport
            .call(PageCall {
                operation: operation.into(),
                page: self.page.into(),
                input,
                deadline_ms: remaining - 1100,
                cancellation: self.bounds.cancellation.clone(),
            })
            .await;
        if self.current(transport).await || matches!(result, PageOutcome::NotSent) {
            result
        } else {
            PageOutcome::Gone
        }
    }

    fn exact_body(&self, result: PageOutcome) -> Option<Value> {
        match result {
            PageOutcome::Done { body, pages } if pages.iter().any(|p| p == self.page) => Some(body),
            _ => None,
        }
    }

    fn child(&self, request: Uuid, parameters: Value) -> ScheduleExecution<'_> {
        ScheduleExecution {
            store: self.store,
            ledger: self.ledger.clone(),
            key: self.key,
            lease: self.lease,
            site: self.site,
            page: self.page,
            request,
            parameters,
            bounds: self.bounds.clone(),
        }
    }

    async fn workflow_read(
        &self,
        transport: &dyn NativeScheduleTransport,
        read: AthRead<'_>,
    ) -> Value {
        let Some(input) = read.input() else {
            return tools::status("INVALID_INPUT");
        };
        let result = self.call(transport, "native_read", input.clone()).await;
        self.exact_body(validate_inspection(self.site, self.page, &input, result))
            .unwrap_or_else(|| tools::status("ROUTE_UNAVAILABLE"))
    }

    async fn workflow_baseline(
        &self,
        transport: &dyn NativeScheduleTransport,
        p: &ConditionWorkflow,
    ) -> Result<Value, Value> {
        let w = self
            .workflow_read(transport, AthRead::WatcherDefinition(&p.id))
            .await;
        if w["status"] != "OK" {
            return Err(w);
        }
        if !p.matches_watcher(&w["data"]) {
            return Err(tools::status("REVISION_CHANGED"));
        }
        let deps = self
            .workflow_read(
                transport,
                AthRead::QueryDependencies {
                    id: &p.query_id,
                    query_revision: &p.query_revision,
                },
            )
            .await;
        if deps["status"] != "OK" {
            return Err(deps);
        }
        if !deps["data"]["references"].as_array().is_some_and(|rows| {
            rows.iter().any(|r| {
                r["id"] == p.id
                    && r["name"] == p.name
                    && r["active"] == false
                    && r["definition_revision"] == p.definition_revision
            })
        }) {
            return Err(tools::status("NOT_OBSERVED"));
        }
        let plan = self
            .workflow_read(
                transport,
                AthRead::PlanManualRun {
                    id: &p.id,
                    expected_name: &p.name,
                    definition_revision: &p.definition_revision,
                },
            )
            .await;
        if plan["status"] != "NATIVE_PLAN" {
            return Err(plan);
        }
        if plan["data"]["query_revision"] != p.query_revision {
            return Err(tools::status("REVISION_CHANGED"));
        }
        Ok(workflow_scope(&plan["data"]))
    }

    // Reconcile only matching original children; never allocate a replacement ID.
    // Terminal verification is historical, so the parent performs a fresh readback.
    async fn workflow_child(
        &self,
        transport: &dyn NativeScheduleTransport,
        request: Uuid,
        parameters: Value,
        kind: WriteKind,
        scope: &Value,
    ) -> Value {
        let status = tools::status;
        match self.ledger.native_receipt(self.key, request) {
            Ok(Some(TerminalReceipt::Verified)) => return status("VERIFIED"),
            Ok(Some(TerminalReceipt::Cancelled)) => return status("CANCELLED"),
            Err(_) => return status("OUTCOME_UNKNOWN"),
            _ => {}
        }
        let answer = self
            .child(request, parameters.clone())
            .run_kind_scoped(transport, kind, Some((self.request, scope)), None)
            .await;
        if answer["status"] == "PENDING" {
            // A matching plan is necessary even when PENDING came from admission.
            let Ok(Some(r)) = self.ledger.recover_native(self.key, request) else {
                return answer;
            };
            let Ok(plan) = WritePlan::restore(self.site, self.lease, &r) else {
                return status("CONFLICT");
            };
            let expected_kind = if request == self.request {
                return status("CONFLICT");
            } else if parameters.get("expected_definition").is_some() {
                WriteKind::Schedule
            } else {
                WriteKind::QueryCreate
            };
            if !plan.matches(expected_kind, &parameters)
                || plan.workflow_scope().as_ref() != Some(scope)
            {
                return status("CONFLICT");
            }
            if !r.dispatched || r.quiesced {
                return self.child(request, parameters).recover(transport).await;
            }
        }
        answer
    }

    /// Private create-preview-replace candidate; all effects use the existing executor.
    pub(crate) async fn run_condition_workflow(
        self,
        transport: &dyn NativeScheduleTransport,
    ) -> Value {
        let status = tools::status;
        if self.request.is_nil()
            || !valid_id(self.page)
            || !eligible(self.site)
            || self.lease.site != self.site.site_id.to_string()
        {
            return status("INVALID_INPUT");
        }
        if !self.current(transport).await {
            return status("ROUTE_UNAVAILABLE");
        }
        let previous = match self.ledger.recover_native_workflow(self.key, self.request) {
            Ok(v) => v,
            Err(_) => return status("OUTCOME_UNKNOWN"),
        };
        let params = previous
            .as_ref()
            .map(|c| c.input["parameters"].clone())
            .unwrap_or_else(|| self.parameters.clone());
        if !self.parameters.is_null() && params != self.parameters {
            return status("CONFLICT");
        }
        let Ok(p) = serde_json::from_value::<ConditionWorkflow>(params.clone()) else {
            return status("INVALID_INPUT");
        };
        if !p.valid() {
            return status("INVALID_INPUT");
        }
        let origin = match reach_netproxy::canonical_site_origin(&self.site.origin) {
            Ok(v) => v,
            Err(_) => return status("INVALID_INPUT"),
        };
        let mut checkpoint = if let Some(c) = previous {
            if c.input["origin"] != origin || c.input["account"] != json!(self.site.account) {
                return status("CONFLICT");
            }
            c
        } else {
            let scope = match self.workflow_baseline(transport, &p).await {
                Ok(v) => v,
                Err(v) => return v,
            };
            let input = json!({"parameters":params,"scope":scope,"origin":origin,"account":self.site.account});
            match self
                .ledger
                .bind_native_workflow(self.key, self.request, &input)
            {
                Ok(c) => c,
                Err(reach_lease::Error::State(e)) if e.kind() == io::ErrorKind::StorageFull => {
                    return json!({"status":"CAPACITY","data":{"reason":"native active record bytes or slots","effect":"none"}})
                }
                Err(_) => return status("OUTCOME_UNKNOWN"),
            }
        };
        let scope = checkpoint.input["scope"].clone();
        let Some(conditions) = p.conditions(&scope) else {
            return status("INVALID_INPUT");
        };
        let creation_receipt = self.ledger.native_receipt(self.key, checkpoint.create);
        if matches!(creation_receipt, Ok(None)) {
            // Only a not-yet-admitted effect needs the original baseline;
            // pending child recovery must not be mistaken for another create.
            match self.ledger.recover_native(self.key, checkpoint.create) {
                Ok(None) => match self.workflow_baseline(transport, &p).await {
                    Ok(v) if v == scope => {}
                    Ok(_) => return status("CONFLICT"),
                    Err(v) => return v,
                },
                Ok(Some(_)) => {}
                Err(_) => return status("OUTCOME_UNKNOWN"),
            }
        }
        let created = self
            .workflow_child(
                transport,
                checkpoint.create,
                p.new_query.clone(),
                WriteKind::QueryCreate,
                &scope,
            )
            .await;
        if created["status"] != "VERIFIED" {
            return created;
        }
        let id = match self
            .ledger
            .native_creation_receipt(self.key, checkpoint.create)
        {
            Ok(Some(id)) if valid_id(&id) && id != p.query_id => id,
            _ => return status("PENDING"),
        };
        if checkpoint.preview.is_none() {
            match self.workflow_baseline(transport, &p).await {
                Ok(v) if v == scope => {}
                Ok(_) => return status("CONFLICT"),
                Err(v) => return v,
            }
            let query = self
                .workflow_read(transport, AthRead::SavedDefinition(&id))
                .await;
            if query["status"] != "OK" {
                return query;
            }
            let d = &query["data"];
            if d["id"] != id
                || d["name"] != p.new_query["name"]
                || !same_query_conditions(&conditions, &d["conditions"])
            {
                return status("CONFLICT");
            }
            let Some(rev) = d["definition_revision"].as_str().filter(|v| revision(v)) else {
                return status("UPSTREAM_ERROR");
            };
            let preview = self
                .workflow_read(
                    transport,
                    AthRead::PinnedPreview {
                        id: &id,
                        start: p.start,
                        end: p.end,
                        query_revision: rev,
                        definition_revision: None,
                        profile_revision: p.new_query["profile_revision"].as_str(),
                    },
                )
                .await;
            if preview["status"] != "OK" {
                return preview;
            }
            if !self.current(transport).await {
                return status("PENDING");
            }
            checkpoint = match self.ledger.checkpoint_native_workflow_preview(
                self.key,
                self.request,
                &checkpoint,
                &preview["data"],
            ) {
                Ok(c) => c,
                Err(_) => return status("PENDING"),
            };
        }
        let Some(preview) = checkpoint.preview else {
            return status("PENDING");
        };
        let Some(rev) = preview["query_revision"].as_str().filter(|v| revision(v)) else {
            return status("PENDING");
        };
        if preview["id"] != id {
            return status("CONFLICT");
        }
        let replacement = p.replacement(&id, rev);
        if matches!(
            self.ledger.native_receipt(self.key, checkpoint.replace),
            Ok(None)
        ) {
            match self.ledger.recover_native(self.key, checkpoint.replace) {
                Ok(None) => match self.workflow_baseline(transport, &p).await {
                    Ok(v) if v == scope => {}
                    Ok(_) => return status("CONFLICT"),
                    Err(v) => return v,
                },
                Ok(Some(_)) => {}
                Err(_) => return status("OUTCOME_UNKNOWN"),
            }
        }
        let result = self
            .workflow_child(
                transport,
                checkpoint.replace,
                replacement.clone(),
                WriteKind::Schedule,
                &scope,
            )
            .await;
        if result["status"] != "VERIFIED" {
            return result;
        }
        // A terminal child receipt cannot certify current upstream state.
        let mut readback = replacement;
        readback["query_revision"] = json!(rev);
        let input = json!({"operation":RECONCILE,"parameters":readback});
        let result = self.call(transport, "native_read", input.clone()).await;
        let Some(witness) =
            self.exact_body(validate_inspection(self.site, self.page, &input, result))
        else {
            return status("PENDING");
        };
        if witness["status"] != "OK" {
            return witness;
        }
        if workflow_scope(&witness["data"]) != scope {
            return status("CONFLICT");
        }
        let old = self
            .workflow_read(transport, AthRead::SavedDefinition(&p.query_id))
            .await;
        if old["status"] != "OK" || old["data"]["definition_revision"] != p.query_revision {
            return status("REVISION_CHANGED");
        }
        // Re-read both definitions, even when the child receipts predate a restart.
        let query = self
            .workflow_read(transport, AthRead::SavedDefinition(&id))
            .await;
        if query["status"] != "OK" {
            return query;
        }
        let q = &query["data"];
        if q["definition_revision"] != rev
            || q["name"] != p.new_query["name"]
            || !same_query_conditions(&conditions, &q["conditions"])
        {
            return status("REVISION_CHANGED");
        }
        let watcher = self
            .workflow_read(transport, AthRead::WatcherDefinition(&p.id))
            .await;
        if watcher["status"] != "OK" {
            return watcher;
        }
        let w = &watcher["data"];
        if w["active"] != false
            || w["name"] != p.name
            || w["query_id"] != id
            || w["interval_minutes"] != p.interval_minutes
            || w["minimum_hits"] != p.minimum_hits
            || w["definition_revision"] == p.definition_revision
        {
            return status("REVISION_CHANGED");
        }
        if !self.current(transport).await {
            return status("OUTCOME_UNKNOWN");
        }
        json!({"status":"VERIFIED","data":{"definition_revision":w["definition_revision"],"query_revision":rev,
            "lifecycle":"inactive_definition_reverified","execution":"unverified","publication":"unverified","watcher_id":p.id,"query_id":id,"original_query_id":p.query_id,"preview":preview,
            "dependency_completeness":"unverified"}})
    }

    /// One actual execution candidate, using the same allocation through
    /// preflight, durable admission, effect and positive readback. This
    /// method is internal only until the recovery and product gates pass.
    pub(crate) async fn run(self, transport: &dyn NativeScheduleTransport) -> Value {
        self.run_kind(transport, WriteKind::Schedule).await
    }

    /// The fixed-account adapter returns the revision for the next explicit
    /// edit. A failed post-commit observation never starts another effect.
    pub(crate) async fn definition_step(
        self,
        transport: &dyn NativeScheduleTransport,
        create: bool,
    ) -> Value {
        let child = self.child(self.request, self.parameters.clone());
        let reply = if create {
            child.run_creation(transport, "ath.definition.create").await
        } else {
            child.run(transport).await
        };
        if reply["status"] != "VERIFIED" {
            return reply;
        }
        let p = &self.parameters;
        let Some(id) = (if create {
            reply["data"]["id"].as_str()
        } else {
            p["id"].as_str()
        }) else {
            return tools::status("OUTCOME_UNKNOWN");
        };
        let observed = self
            .workflow_read(transport, AthRead::WatcherDefinition(id))
            .await;
        if observed["status"] != "OK" || !self.current(transport).await {
            return tools::status("OUTCOME_UNKNOWN");
        }
        let d = &observed["data"];
        if !definition_matches(p, d, id) {
            return tools::status("REVISION_CHANGED");
        }
        json!({"status":"VERIFIED","data":{"id":id,"definition":d,"state":if create {"saved_and_reread"} else {"modified_and_reverified"},
            "execution":"unverified","publication":"unverified"}})
    }

    pub(crate) async fn run_creation(
        self,
        transport: &dyn NativeScheduleTransport,
        operation: &str,
    ) -> Value {
        match WriteKind::from_effect(operation) {
            Some(
                kind @ (WriteKind::AthCreate | WriteKind::QueryCreate | WriteKind::DetectionCreate),
            ) => self.run_kind(transport, kind).await,
            _ => tools::status("INVALID_INPUT"),
        }
    }

    pub(crate) async fn run_query_rename(self, transport: &dyn NativeScheduleTransport) -> Value {
        self.run_kind(transport, WriteKind::QueryRename).await
    }
    pub(crate) async fn run_manual(self, transport: &dyn NativeScheduleTransport) -> Value {
        self.run_kind(transport, WriteKind::Manual).await
    }
    pub(crate) async fn run_case_comment(self, transport: &dyn NativeScheduleTransport) -> Value {
        self.run_kind(transport, WriteKind::CaseComment).await
    }
    pub(crate) async fn run_watchlist(self, transport: &dyn NativeScheduleTransport) -> Value {
        self.run_kind(transport, WriteKind::WatchlistUpdate).await
    }
    pub(crate) async fn run_sensor_assignment(
        self,
        transport: &dyn NativeScheduleTransport,
    ) -> Value {
        self.run_kind(transport, WriteKind::SensorAssignment).await
    }
    pub(crate) async fn run_log_source_update(
        self,
        transport: &dyn NativeScheduleTransport,
    ) -> Value {
        self.run_kind(transport, WriteKind::LogSourceUpdate).await
    }
    pub(crate) async fn run_sensor_config(self, transport: &dyn NativeScheduleTransport) -> Value {
        self.run_kind(transport, WriteKind::SensorConfig).await
    }
    pub(crate) async fn run_connector_config(
        self,
        transport: &dyn NativeScheduleTransport,
    ) -> Value {
        self.run_kind(transport, WriteKind::ConnectorConfig).await
    }
    pub(crate) async fn run_receiver_config(
        self,
        transport: &dyn NativeScheduleTransport,
    ) -> Value {
        self.run_kind(transport, WriteKind::ReceiverConfig).await
    }
    pub(crate) async fn run_detection_config(
        self,
        transport: &dyn NativeScheduleTransport,
    ) -> Value {
        self.run_kind(transport, WriteKind::DetectionConfig).await
    }
    pub(crate) async fn run_enrichment_config(
        self,
        transport: &dyn NativeScheduleTransport,
    ) -> Value {
        self.run_kind(transport, WriteKind::EnrichmentConfig).await
    }
    pub(crate) async fn run_traffic_config(self, transport: &dyn NativeScheduleTransport) -> Value {
        self.run_kind(transport, WriteKind::TrafficConfig).await
    }
    async fn run_kind(self, transport: &dyn NativeScheduleTransport, kind: WriteKind) -> Value {
        self.run_kind_scoped(transport, kind, None, None).await
    }

    /// Read-only Worker plan for one Root-selected creation. No ledger entry.
    pub(crate) async fn plan_selected_ath(&self, transport: &dyn NativeScheduleTransport) -> Value {
        if !valid_id(self.page) || !eligible(self.site) || !valid_selected_ath(&self.parameters) {
            return tools::status("INVALID_INPUT");
        }
        let input = json!({"operation":CREATE_ATH_PLAN,"parameters":self.parameters});
        let result = self.call(transport, "native_read", input.clone()).await;
        let Some(body) = self.exact_body(validate_inspection(self.site, self.page, &input, result))
        else {
            return tools::status("ROUTE_UNAVAILABLE");
        };
        match body["status"].as_str() {
            Some("NATIVE_PLAN") => json!({"status":"OK","data":body["data"]}),
            Some(code) if code != "OK" && code != "UNCHANGED" => tools::status(code),
            _ => tools::status("UPSTREAM_ERROR"),
        }
    }

    /// Dispatch at most once, and only the plan the caller was shown.
    pub(crate) async fn run_planned_ath(
        self,
        transport: &dyn NativeScheduleTransport,
        expected: &Value,
    ) -> Value {
        if !valid_selected_ath(&self.parameters) {
            return tools::status("INVALID_INPUT");
        }
        self.run_kind_scoped(transport, WriteKind::AthCreate, None, Some(expected))
            .await
    }

    /// Recovery names the original request and its unchanged input. Never a write.
    pub(crate) async fn recover_planned_ath(
        self,
        transport: &dyn NativeScheduleTransport,
    ) -> Value {
        if let Some(settled) = self.settled() {
            return settled;
        }
        let pending = match self.ledger.recover_native(self.key, self.request) {
            Ok(Some(pending)) => pending,
            Ok(None) => return tools::status("NOT_OBSERVED"),
            Err(_) => return tools::status("OUTCOME_UNKNOWN"),
        };
        match WritePlan::restore(self.site, self.lease, &pending) {
            Ok(plan)
                if valid_selected_ath(&self.parameters)
                    && plan.matches(WriteKind::AthCreate, &self.parameters) =>
            {
                self.recover(transport).await
            }
            _ => tools::status("FORBIDDEN"),
        }
    }

    /// Read-only Worker plan for one object change. No ledger entry.
    pub(crate) async fn plan_change(&self, transport: &dyn NativeScheduleTransport) -> Value {
        if !valid_id(self.page)
            || !eligible(self.site)
            || !object_change::valid_input(&self.parameters)
        {
            return tools::status("INVALID_INPUT");
        }
        let input = json!({"operation":object_change::PLAN,"parameters":self.parameters});
        let result = self.call(transport, "native_read", input.clone()).await;
        let Some(body) = self.exact_body(validate_inspection(self.site, self.page, &input, result))
        else {
            return tools::status("ROUTE_UNAVAILABLE");
        };
        match body["status"].as_str() {
            Some("NATIVE_PLAN") => json!({"status":"OK","data":body["data"]}),
            Some(code) if code != "OK" => match super::lookup::told(&body) {
                Some(reason) => {
                    json!({"status": code, "data": {"reason": reason, "effect": "none"}})
                }
                None => tools::status(code),
            },
            _ => tools::status("UPSTREAM_ERROR"),
        }
    }

    pub(crate) async fn run_planned_change(
        self,
        transport: &dyn NativeScheduleTransport,
        expected: &Value,
    ) -> Value {
        self.run_kind_scoped(transport, WriteKind::ObjectChange, None, Some(expected))
            .await
    }

    pub(crate) async fn recover_planned_change(
        self,
        transport: &dyn NativeScheduleTransport,
    ) -> Value {
        if let Some(settled) = self.settled() {
            return settled;
        }
        let pending = match self.ledger.recover_native(self.key, self.request) {
            Ok(Some(pending)) => pending,
            Ok(None) => return tools::status("NOT_OBSERVED"),
            Err(_) => return tools::status("OUTCOME_UNKNOWN"),
        };
        match WritePlan::restore(self.site, self.lease, &pending) {
            Ok(plan) if plan.matches(WriteKind::ObjectChange, &self.parameters) => {
                self.recover(transport).await
            }
            _ => tools::status("FORBIDDEN"),
        }
    }

    pub(crate) async fn run_planned_comment(
        self,
        transport: &dyn NativeScheduleTransport,
        expected: &Value,
    ) -> Value {
        self.run_kind_scoped(transport, WriteKind::CaseComment, None, Some(expected))
            .await
    }
    async fn run_kind_scoped(
        mut self,
        transport: &dyn NativeScheduleTransport,
        kind: WriteKind,
        workflow: Option<(Uuid, &Value)>,
        expected_plan: Option<&Value>,
    ) -> Value {
        let status = tools::status;
        if self.request.is_nil()
            || !valid_id(self.page)
            || !eligible(self.site)
            || !kind.valid(&self.parameters)
            || self.lease.site != self.site.site_id.to_string()
        {
            return status("INVALID_INPUT");
        }
        if !self.current(transport).await {
            return status("ROUTE_UNAVAILABLE");
        }
        // Terminal IDs are consumed permanently, regardless of new input.
        // Historical results are queried separately and never represented as
        // success of a new execution or a fresh upstream observation.
        match self.ledger.native_receipt(self.key, self.request) {
            Ok(Some(_)) => return status("REQUEST_ID_IN_USE"),
            Ok(None) => {}
            Err(_) => return status("OUTCOME_UNKNOWN"),
        }
        // A pending intent is never replayed. Recover its original plan before
        // consulting current upstream state, which may already have changed.
        match self.ledger.recover_native(self.key, self.request) {
            Ok(Some(recovered)) => {
                return match WritePlan::restore(self.site, self.lease, &recovered) {
                    Ok(plan)
                        if plan.matches(kind, &self.parameters)
                            && workflow.is_none_or(|(_, scope)| {
                                plan.workflow_scope().as_ref() == Some(scope)
                            }) =>
                    {
                        if kind == WriteKind::Manual {
                            manual_ack_status(recovered.manual_ack)
                        } else {
                            status("PENDING")
                        }
                    }
                    _ => status("CONFLICT"),
                };
            }
            Ok(None) => {}
            Err(_) => return status("OUTCOME_UNKNOWN"),
        }
        let planned = self
            .call(
                transport,
                "native_read",
                json!({
                    "operation":kind.plan(),"parameters":self.parameters
                }),
            )
            .await;
        let Some(body) = self.exact_body(planned) else {
            return status("ROUTE_UNAVAILABLE");
        };
        if body["status"] != "NATIVE_PLAN" {
            return match body["status"].as_str() {
                Some(
                    code @ ("AUTH_REQUIRED"
                    | "UNSUPPORTED_BUILD"
                    | "READING_UNFINISHED"
                    | "OPERATION_UNAVAILABLE_ON_BUILD"
                    | "FORBIDDEN"
                    | "CONFLICT"
                    | "NOT_OBSERVED"
                    | "REVISION_CHANGED"
                    | "BROWSER_BUSY"
                    | "UNCHANGED"
                    | "IN_USE"
                    | "MUST_BE_INACTIVE"
                    | "DEFINITION_UNSUPPORTED"
                    | "INVALID_INPUT"),
                ) => status(code),
                _ => status("UPSTREAM_ERROR"),
            };
        }
        let Ok(plan) = WritePlan::parse(kind, self.site, &self.parameters, &body) else {
            return status("UPSTREAM_ERROR");
        };
        // A change can be planned where the product build does not admit it. It ends here, before anything is recorded.
        if kind == WriteKind::ObjectChange && body["data"]["context"]["build_admits_change"] != true
        {
            return status("OPERATION_UNAVAILABLE_ON_BUILD");
        }
        if !self.current(transport).await {
            return status("ROUTE_UNAVAILABLE");
        }
        if let Some(expected) = expected_plan.filter(|expected| **expected != body["data"]) {
            let before = &expected["context"]["dependencies"];
            let after = &body["data"]["context"]["dependencies"];
            if kind == WriteKind::ObjectChange && before != after {
                return json!({"status":"REVISION_CHANGED","data":{"reason":"query_revision_changed","planned":before,"observed":after,"effect":"none"}});
            }
            return status("REVISION_CHANGED");
        }
        // The effect reads the whole Case once more, sends, and the comment is then read back. With less time than
        // that left the answer could only be an unknown outcome, so nothing is put on record and nothing is sent.
        if kind == WriteKind::CaseComment
            && self
                .bounds
                .deadline
                .saturating_duration_since(Instant::now())
                < COMMENT_FINISH
        {
            return status("DEADLINE_REACHED");
        }
        let reservation = match workflow {
            Some((parent, scope)) if plan.workflow_scope().as_ref() == Some(scope) => {
                plan.reserve_workflow(&self, parent)
            }
            Some(_) => return status("CONFLICT"),
            None => plan.reserve(&self),
        };
        let Ok((intent, admission)) = reservation else {
            return status("OUTCOME_UNKNOWN");
        };
        let permit = match admission {
            Admission::Reserved(permit) => permit,
            Admission::Pending => return status("PENDING"),
            Admission::Verified | Admission::Cancelled => return status("REQUEST_ID_IN_USE"),
            Admission::Conflict => return status("CONFLICT"),
            Admission::TargetBusy => return status("TARGET_BUSY"),
            Admission::Capacity => {
                return json!({"status":"CAPACITY","data":{"reason":"native active record bytes or slots","effect":"none"}})
            }
        };
        if !self.current(transport).await {
            // We still own the unused permit and have not attempted the
            // durable dispatch transition. No other path can consume it.
            return match self.ledger.cancel_native_before_dispatch(self.key, &intent) {
                Ok(Cancellation::Cancelled | Cancellation::AlreadyCancelled) => status("CANCELLED"),
                _ => status("PENDING"),
            };
        }
        // The committed marker is the sole permission to invoke the private
        // effect transport. Even a failed/ambiguous marker is never retried.
        if !matches!(
            self.ledger.begin_native_dispatch(self.key, permit),
            Ok(true)
        ) {
            if self.ledger.turned_away() {
                // The write was closed before the mark was made, in the same transaction: it is not marked, and with
                // the reservation given up nothing holds the object.
                return match self.ledger.cancel_native_before_dispatch(self.key, &intent) {
                    Ok(Cancellation::Cancelled | Cancellation::AlreadyCancelled) => {
                        status("WRITE_NOT_ENABLED")
                    }
                    _ => status("PENDING"),
                };
            }
            return status("OUTCOME_UNKNOWN");
        }
        // From here on the request may be with the product. Neither a caller that left nor the rest of its time decides
        // whether the outcome is learned: what was sent is followed to its end, within a limit of its own.
        self.bounds.cancellation = tokio_util::sync::CancellationToken::new();
        let finish = match &plan {
            WritePlan::Manual(_) => RUN_FINISH,
            WritePlan::ObjectChange(p) if p.parameters["action"] == "run" => RUN_FINISH,
            _ => SENT_FINISH,
        };
        self.bounds.deadline = self.bounds.deadline.max(Instant::now() + finish);
        let effect = self.call(transport, "native_effect", plan.effect()).await;
        // It was turned away on its way to the browser: nothing was sent, and the object is not held by it.
        if matches!(effect, PageOutcome::NotSent) {
            return match self.ledger.cancel_native_unsent(self.key, &intent) {
                Ok(true) => status("CANCELLED"),
                _ => status("PENDING"),
            };
        }
        let Some(effect) = self.exact_body(effect) else {
            return status("PENDING");
        };
        // The page answers with one of these only before it sends anything, and the request gate saw nothing either.
        // That is proof of no effect, so the object is not held by a request that never left.
        if effect["status"] == "NATIVE_EFFECT_QUIESCED"
            && effect.as_object().is_some_and(|o| o.len() == 2)
            && effect["data"].as_object().is_some_and(|o| o.len() == 2)
            && effect["data"]["admitted"] == false
            // A request the gate let go but could not hand on is not known to have stayed.
            && effect["data"]["evaluator_status"]
                .as_str()
                .is_some_and(|word| word != "OUTCOME_UNKNOWN")
            && matches!(
                self.ledger.cancel_native_unsent(self.key, &intent),
                Ok(true)
            )
        {
            return status(match effect["data"]["evaluator_status"].as_str() {
                Some(
                    code @ ("REVISION_CHANGED" | "CONFLICT" | "NOT_OBSERVED" | "FORBIDDEN"
                    | "AUTH_REQUIRED" | "UPSTREAM_ERROR" | "BROWSER_BUSY" | "INVALID_INPUT"),
                ) => code,
                _ => "CANCELLED",
            });
        }
        if effect["status"] != "NATIVE_EFFECT_QUIESCED"
            || effect.as_object().is_none_or(|o| o.len() != 2)
            || effect["data"]["admitted"] != true
        {
            return status("PENDING");
        }
        let data = &effect["data"];
        if data["evaluator_status"] == "OUTCOME_UNKNOWN" && self.current(transport).await {
            if let Some(id) = data["observed_id"].as_str().filter(|id| valid_id(id)) {
                // Observations do not become assigned IDs or free the target.
                return json!({"status":"OUTCOME_UNKNOWN","data":{"observed_id":id,"started_by_this_request":"unknown"}});
            }
        }
        // The product answered this exact request with a refusal, and the page then read the object unchanged. Both
        // together are proof of no effect. A refusal alone is not.
        if data["evaluator_status"] == "UPSTREAM_REFUSED"
            && data.as_object().is_some_and(|o| o.len() == 3)
        {
            if let Some(reason) = data["reason"].as_str().filter(|r| r.len() <= 1200) {
                if self.current(transport).await
                    && matches!(
                        self.ledger.cancel_native_unsent(self.key, &intent),
                        Ok(true)
                    )
                {
                    return json!({"status":"UPSTREAM_REFUSED","data":{"product_message":reason}});
                }
            }
            return status("PENDING");
        }
        if matches!(&plan, WritePlan::Manual(_)) {
            // A response to the exact admitted request proves acknowledgement,
            // never execution or attribution of any later history row.
            let code = data["response_code"]
                .as_u64()
                .filter(|v| (200..=299).contains(v))
                .map(|v| v as u16);
            if data.as_object().is_some_and(|o| o.len() == 3)
                && data["evaluator_status"] == "NATIVE_MANUAL_ACK"
            {
                if let Some(code) = code {
                    if self.current(transport).await
                        && matches!(
                            self.ledger.mark_native_manual_ack(self.key, &intent, code),
                            Ok(true)
                        )
                    {
                        return manual_ack_status(Some(code));
                    }
                }
            }
            return status("PENDING");
        }
        let assigned_id = match &plan {
            WritePlan::Schedule(_)
            | WritePlan::QueryRename(_)
            | WritePlan::WatchlistUpdate(_)
            | WritePlan::SensorAssignment(_)
            | WritePlan::LogSourceUpdate(_)
            | WritePlan::SensorConfig(_)
            | WritePlan::ConnectorConfig(_)
            | WritePlan::ReceiverConfig(_)
            | WritePlan::DetectionConfig(_)
            | WritePlan::EnrichmentConfig(_)
            | WritePlan::TrafficConfig(_)
                if data.as_object().is_some_and(|o| o.len() == 2)
                    && matches!(
                        data["evaluator_status"].as_str(),
                        Some("OK" | "OUTCOME_UNKNOWN")
                    ) =>
            {
                None
            }
            WritePlan::ObjectChange(p)
                if !object_change::needs_receipt(&p.parameters)
                    && data.as_object().is_some_and(|o| o.len() == 2)
                    && matches!(
                        data["evaluator_status"].as_str(),
                        Some("OK" | "OUTCOME_UNKNOWN")
                    ) =>
            {
                None
            }
            WritePlan::ObjectChange(p)
                if object_change::needs_receipt(&p.parameters)
                    && data.as_object().is_some_and(|o| o.len() == 3)
                    && data["evaluator_status"] == "NATIVE_CREATION_RECEIPT" =>
            {
                let Some(id) = data["assigned_id"]
                    .as_str()
                    .filter(|id| valid_id(id) && p.parameters["id"] != *id)
                else {
                    return status("PENDING");
                };
                Some(id)
            }
            // It left, and no usable answer came back. The Case itself is asked whether the comment is there.
            WritePlan::CaseComment(_)
                if data.as_object().is_some_and(|o| o.len() == 2)
                    && data["evaluator_status"] == "OUTCOME_UNKNOWN" =>
            {
                None
            }
            WritePlan::CaseComment(_)
                if data.as_object().is_some_and(|o| o.len() == 3)
                    && data["evaluator_status"] == "NATIVE_CREATION_RECEIPT" =>
            {
                let Some(id) = data["assigned_id"].as_str().filter(|id| valid_id(id)) else {
                    return status("PENDING");
                };
                Some(id)
            }
            WritePlan::Creation(p)
                if data.as_object().is_some_and(|o| o.len() == 3)
                    && data["evaluator_status"] == "NATIVE_CREATION_RECEIPT" =>
            {
                let Some(id) = data["assigned_id"].as_str().filter(|id| {
                    valid_id(id) && p.parameters["clone_source"]["id"].as_str() != Some(*id)
                }) else {
                    return status("PENDING");
                };
                Some(id)
            }
            _ => return status("PENDING"),
        };
        // A creation receipt binds the assigned ID and quiescence atomically.
        // No ID, no readback by name, no replay, no successful settlement.
        if !self.current(transport).await {
            return status("PENDING");
        }
        let marked = match assigned_id {
            Some(id) => self
                .ledger
                .mark_native_creation_receipt(self.key, &intent, id),
            None => self.ledger.mark_native_quiesced(self.key, &intent),
        };
        if !matches!(marked, Ok(true)) {
            return status("PENDING");
        }
        self.settle(transport, &plan, &intent, assigned_id).await
    }

    /// A recovery request cannot select a different object or turn into a write.
    pub(crate) async fn recover_comment(
        self,
        transport: &dyn NativeScheduleTransport,
        tenant: &str,
        case: &str,
        sha: &str,
    ) -> Value {
        if let Some(settled) = self.settled() {
            return settled;
        }
        let pending = match self.ledger.recover_native(self.key, self.request) {
            Ok(Some(p)) => p,
            Ok(None) => return tools::status("NOT_OBSERVED"),
            Err(_) => return tools::status("OUTCOME_UNKNOWN"),
        };
        let Ok(WritePlan::CaseComment(plan)) = WritePlan::restore(self.site, self.lease, &pending)
        else {
            return tools::status("FORBIDDEN");
        };
        if plan.parameters["selected_tenant_id"] != tenant
            || plan.parameters["id"] != case
            || plan.parameters["analysis_sha256"] != sha
        {
            return tools::status("FORBIDDEN");
        }
        self.recover(transport).await
    }

    /// What the sealed history already says about the request, when it has ended: confirmed (with the object it
    /// created, when it created one) or cancelled before anything was sent. `None` while it has not ended. Every way of
    /// asking for an outcome looks here first, so a request that was confirmed after its caller left is told as
    /// confirmed to whoever asks, by its plan as by its ID, and is never told as one nobody has seen.
    fn settled(&self) -> Option<Value> {
        let status = tools::status;
        Some(match self.ledger.native_receipt(self.key, self.request) {
            Ok(None) => return None,
            Ok(Some(reach_state::native_intent::TerminalReceipt::Cancelled)) => status("CANCELLED"),
            // Confirmed before. This is that record, not a new look at the product.
            Ok(Some(reach_state::native_intent::TerminalReceipt::Verified)) => {
                match self.ledger.native_creation_receipt(self.key, self.request) {
                    Ok(Some(id)) => {
                        json!({"status":"VERIFIED","data":{"id":id,"confirmed":"earlier"}})
                    }
                    Ok(None) => json!({"status":"VERIFIED","data":{"confirmed":"earlier"}}),
                    Err(_) => status("OUTCOME_UNKNOWN"),
                }
            }
            Err(_) => status("OUTCOME_UNKNOWN"),
        })
    }

    /// Settle a request by its ID alone. Its plan, its browser and even its Work may be gone: the sealed history still
    /// holds what was sent. The operation and the tenant the caller names have to be the recorded ones. Never a write.
    pub(crate) async fn recover_request(
        self,
        transport: &dyn NativeScheduleTransport,
        operation: &str,
        tenant: &str,
    ) -> Value {
        let status = tools::status;
        if let Some(settled) = self.settled() {
            return settled;
        }
        let pending = match self.ledger.recover_native(self.key, self.request) {
            Ok(Some(pending)) => pending,
            Ok(None) => return status("NOT_OBSERVED"),
            Err(_) => return status("OUTCOME_UNKNOWN"),
        };
        let recorded = match WritePlan::restore(self.site, self.lease, &pending) {
            Ok(WritePlan::CaseComment(p)) => ("soc.case.comment.write", p.parameters),
            Ok(WritePlan::ObjectChange(p)) => ("change.apply", p.parameters),
            Ok(WritePlan::Creation(p)) if valid_selected_ath(&p.parameters) => {
                ("ath.create", p.parameters)
            }
            _ => return status("FORBIDDEN"),
        };
        if recorded.0 != operation || recorded.1["selected_tenant_id"] != tenant {
            return status("FORBIDDEN");
        }
        self.recover(transport).await
    }

    /// A separate private recovery path takes only a discovered request ID.
    /// The durable original plan, not new input or a new preflight, is used.
    pub(crate) async fn recover(self, transport: &dyn NativeScheduleTransport) -> Value {
        let status = tools::status;
        if self.request.is_nil()
            || !valid_id(self.page)
            || !eligible(self.site)
            || self.lease.site != self.site.site_id.to_string()
        {
            return status("INVALID_INPUT");
        }
        if !self.current(transport).await {
            return status("ROUTE_UNAVAILABLE");
        }
        let recovered = match self.ledger.recover_native(self.key, self.request) {
            Ok(Some(recovered)) => recovered,
            Ok(None) => return status("NOT_OBSERVED"),
            Err(_) => return status("OUTCOME_UNKNOWN"),
        };
        // Death, lease replacement and timeout alone are not quiescence.
        // Only a previously committed trusted completion permits readback.
        if !recovered.dispatched {
            if WritePlan::restore(self.site, self.lease, &recovered).is_err()
                || !self.current(transport).await
            {
                return status("PENDING");
            }
            return match self
                .ledger
                .cancel_abandoned_native(self.key, &recovered.intent)
            {
                Ok(Cancellation::Cancelled | Cancellation::AlreadyCancelled) => status("CANCELLED"),
                _ => status("PENDING"),
            };
        }
        let Ok(plan) = WritePlan::restore(self.site, self.lease, &recovered) else {
            return status("PENDING");
        };
        // A comment that is there is there, however its browser ended: the ledger still refuses while that browser lives.
        if !recovered.quiesced && !matches!(&plan, WritePlan::CaseComment(_)) {
            return status("PENDING");
        }
        if matches!(&plan, WritePlan::Manual(_)) {
            return manual_ack_status(recovered.manual_ack);
        }
        self.settle(
            transport,
            &plan,
            &recovered.intent,
            recovered.assigned_id.as_deref(),
        )
        .await
    }

    async fn settle(
        &self,
        transport: &dyn NativeScheduleTransport,
        plan: &WritePlan,
        intent: &KeyedNativeIntent,
        assigned_id: Option<&str>,
    ) -> Value {
        let status = tools::status;
        // Local completion is not an upstream transaction receipt. Exact
        // positive witness and current authority are still required.
        let Ok(recovery) = plan.readback(assigned_id) else {
            return status("PENDING");
        };
        let witness = self.call(transport, "native_read", recovery).await;
        let Some(witness) = self.exact_body(witness) else {
            return status("PENDING");
        };
        // Only a confirmed run names one. It is reported, and is no part of the evidence that is kept.
        let observed_run = witness.get("observed_run").cloned();
        let Ok(witness) = plan.witness(&witness, assigned_id) else {
            return status("PENDING");
        };
        let comment = matches!(plan, WritePlan::CaseComment(_));
        let found = witness["assigned_id"].as_str().filter(|_| comment);
        let Ok(digest) = self.ledger.evidence_digest(self.key, intent, &witness) else {
            return status("PENDING");
        };
        if !self.current(transport).await {
            return status("PENDING");
        }
        match self.ledger.confirm_native(self.key, intent, &digest) {
            Ok(Settlement::Verified | Settlement::AlreadyVerified) if comment => {
                json!({"status":"VERIFIED","data":{"id":found,
                    "other_comments_unchanged":witness["other_comments_unchanged"]}})
            }
            Ok(Settlement::Verified | Settlement::AlreadyVerified) => match assigned_id {
                Some(_) if observed_run.is_some() => {
                    json!({"status":"VERIFIED","data":{"observed_run":observed_run}})
                }
                Some(id) => json!({"status":"VERIFIED","data":{"id":id}}),
                None => match observed_run {
                    Some(run) => json!({"status":"VERIFIED","data":{"observed_run":run}}),
                    None => status("VERIFIED"),
                },
            },
            _ => status("PENDING"),
        }
    }
}

fn definition_matches(p: &Value, d: &Value, id: &str) -> bool {
    let previous = &p["expected_definition"];
    d["id"] == id
        && d["definition_kind"] == "single_query_threshold_actionless"
        && d["active"]
            == previous["activation"]["desired_active"]
                .as_bool()
                .unwrap_or(false)
        && d["definition_revision"].as_str().is_some_and(revision)
        && d["definition_revision"] != previous["revision"]
        && ["name", "query_id", "interval_minutes", "minimum_hits"]
            .iter()
            .all(|k| d[*k] == p[*k])
}

#[test]
fn definition_round_trip_refuses_stale_or_substituted_fields() {
    let mut p = json!({"name":"n","query_id":"q","interval_minutes":5,"minimum_hits":2});
    let mut d = p.clone();
    d["id"] = json!("w");
    d["active"] = json!(false);
    d["definition_kind"] = json!("single_query_threshold_actionless");
    d["definition_revision"] = json!("a".repeat(64));
    assert!(definition_matches(&p, &d, "w"));
    p["expected_definition"] = json!({"revision":d["definition_revision"]});
    assert!(!definition_matches(&p, &d, "w"));
    d["definition_revision"] = json!("b".repeat(64));
    assert!(definition_matches(&p, &d, "w"));
    for key in [
        "name",
        "query_id",
        "interval_minutes",
        "minimum_hits",
        "active",
        "id",
    ] {
        let mut forged = d.clone();
        forged[key] = Value::Null;
        assert!(!definition_matches(&p, &forged, "w"));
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
    if !parameters.valid()
        || !parameters.changed()
        || parameters
            .expected_definition
            .as_ref()
            .and_then(|p| p.activation.as_ref())
            .is_some_and(|a| a.query_revision != revision)
    {
        return Err(denied());
    }
    Ok((parameters, revision))
}

// Private creation plans share the schedule executor's durable boundary.
const CREATE_ATH_PLAN: &str = "internal.ath.create.plan";
const CREATE_QUERY_PLAN: &str = "internal.query.create.plan";
const CREATE_DETECTION_PLAN: &str = "internal.config.detection.create.plan";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateAth {
    name: String,
    query_id: String,
    interval_minutes: u64,
    minimum_hits: u64,
    clone_source: Option<CloneSource>,
    selected_tenant_id: Option<String>,
    alert: Option<AthAlert>,
    /// Where a playbook for a tenant looks. Without it, in the Alerts.
    data_source: Option<Value>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CloneSource {
    id: String,
    name: String,
    revision: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateQuery {
    name: String,
    event_type: String,
}
// Independently reconstruct the bounded native tree from the original typed
// input and the same reviewed profile used by the Worker. The fixture entry
// is compiled into test binaries only, not production Core.
fn reviewed_query_profile(pin: &str, build: Option<&str>) -> Option<Value> {
    let entries: Vec<Value> = serde_json::from_str(include_str!(
        "../../../../../native-api/query_creation_profiles.json"
    ))
    .ok()?;
    #[cfg(test)]
    let entries: Vec<Value> = entries
        .into_iter()
        .chain(
            serde_json::from_str::<Vec<Value>>(include_str!(
                "../../tests/support/query_creation_profiles.json"
            ))
            .ok()?,
        )
        .collect();
    // Keep a single unambiguous, immutable capability per build and revision.
    let mut matches = entries.iter().filter(|entry| {
        entry["revision"] == pin && build.is_none_or(|b| entry["profile"]["build"] == b)
    });
    let profile = matches.next()?["profile"].clone();
    if matches.next().is_some() {
        return None;
    }
    Some(profile)
}

fn compound_query(parameters: &Value, build: Option<&str>) -> Option<Value> {
    let p = parameters.as_object()?;
    if p.len() != 3 || serde_json::to_vec(parameters).ok()?.len() > 8192 {
        return None;
    }
    let name = p.get("name")?.as_str()?;
    let pin = p.get("profile_revision")?.as_str()?;
    if !valid_name(name)
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_. -".contains(&b))
        || !revision(pin)
    {
        return None;
    }
    let profile = reviewed_query_profile(pin, build)?;
    let branches = usize::try_from(profile["limits"]["branches"].as_u64()?).ok()?;
    let leaves = usize::try_from(profile["limits"]["leaves"].as_u64()?).ok()?;
    if !(1..=128).contains(&branches) || !(1..=1024).contains(&leaves) {
        return None;
    }
    fn expand(
        node: &Value,
        fields: &[Value],
        limits: (usize, usize),
        depth: usize,
        nodes: &mut usize,
    ) -> Option<Vec<Vec<Value>>> {
        *nodes += 1;
        if *nodes > 2048 || depth > 16 {
            return None;
        }
        let obj = node.as_object()?;
        let (branches, leaves) = limits;
        if obj.len() == 3 {
            let name = obj.get("field")?.as_str()?;
            let operator = obj.get("operator")?.as_str()?;
            let values = obj.get("values")?.as_array()?;
            let field = fields.iter().find(|f| f["name"] == name)?;
            let op = field["operators"]
                .as_array()?
                .iter()
                .find(|o| o["id"] == operator)?;
            let count = values.len() as u64;
            if count < op["min"].as_u64()? || count > op["max"].as_u64()? {
                return None;
            }
            let kind = field["kind"].as_str()?;
            if !values.iter().all(|v| match kind {
                "string" => v.as_str().is_some_and(|s| bounded(s, 256)),
                "number" => v
                    .as_f64()
                    .is_some_and(|n| n.is_finite() && n.abs() <= MAX_SAFE as f64),
                "boolean" => v.is_boolean(),
                _ => false,
            }) {
                return None;
            }
            let mut leaf =
                json!({"field":name,"type":field["nativeType"],"op":op["native"],"value":values});
            if let Some(case) = field.get("caseSensitive") {
                if kind != "string" || !case.is_boolean() {
                    return None;
                }
                leaf["caseSensitive"] = case.clone();
            }
            return Some(vec![vec![leaf]]);
        }
        if obj.len() != 1 {
            return None;
        }
        let (and, children) = if let Some(v) = obj.get("all") {
            (true, v.as_array()?)
        } else {
            (false, obj.get("any")?.as_array()?)
        };
        if children.is_empty() || children.len() > 128 {
            return None;
        }
        let mut groups = if and { vec![vec![]] } else { vec![] };
        for child in children {
            let part = expand(child, fields, limits, depth + 1, nodes)?;
            if and {
                if groups.len().checked_mul(part.len())? > branches {
                    return None;
                }
                groups = groups
                    .iter()
                    .flat_map(|a| {
                        part.iter().map(move |b| {
                            let mut g = a.clone();
                            g.extend(b.iter().cloned());
                            g
                        })
                    })
                    .collect();
            } else {
                groups.extend(part);
            }
            if groups.len() > branches || groups.iter().map(Vec::len).sum::<usize>() > leaves {
                return None;
            }
        }
        Some(groups)
    }
    let groups = expand(
        p.get("expression")?,
        profile["fields"].as_array()?,
        (branches, leaves),
        0,
        &mut 0,
    )?;
    let conditions = json!({"modifier":"or","conditions":groups.into_iter().map(|g|json!({"modifier":"and","conditions":g})).collect::<Vec<_>>()});
    (serde_json::to_vec(&conditions).ok()?.len() <= 16384).then_some(conditions)
}

fn valid_name(value: &str) -> bool {
    bounded(value, 256) && value.trim() == value
}
/// One Custom Alert action. The product UI refuses an ATH without an action.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AthAlert {
    #[serde(rename = "type")]
    kind: String,
    fidelity: u64,
    severity: u64,
}
impl CreateAth {
    /// `Some` only for a complete, bounded Root-selected request.
    fn selected(&self) -> Option<(&str, &AthAlert)> {
        let (tenant, alert) = (self.selected_tenant_id.as_deref()?, self.alert.as_ref()?);
        let score = 1..=100;
        (super::valid_selected_tenant(tenant)
            && self.clone_source.is_none()
            && self.interval_minutes <= 10_080
            && self.name.len() <= 128
            && self.name.starts_with(|c: char| c.is_ascii_alphanumeric())
            && self
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" _.-".contains(&b))
            && (1..=128).contains(&alert.kind.len())
            && alert
                .kind
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && score.contains(&alert.fidelity)
            && score.contains(&alert.severity)
            && self
                .data_source
                .as_ref()
                .is_none_or(super::lookup::data_source))
        .then_some((tenant, alert))
    }
}

/// The exact inactive body the reviewed product UI submits for one query, one
/// total-hits condition and one Create Alert action. Built here independently
/// of the Worker so that a different plan is never admitted.
fn selected_ath_body(p: &CreateAth, owner: &str, conf: &str) -> Option<Value> {
    let (tenant, alert) = p.selected()?;
    let (condition, action, label) = (
        "ReachCondition00000000001",
        "ReachAction00000000000001",
        "TotalHits",
    );
    let script = "def list = ctx.payload.hits.hits; return [ 'filtered': list, 'filtered_total': list.length];";
    let scheduled = "{{ctx.trigger.scheduled_time}}";
    let interval = format!("{}m", p.interval_minutes);
    let mut observed: Value = serde_json::from_str(conf).ok()?;
    // The UI nests its condition form as JSON text. Compare it as data.
    let conditions: Value =
        serde_json::from_str(observed["metadata"]["conditions"].as_str()?).ok()?;
    observed["metadata"]["conditions"] = conditions;
    let expected = json!({
        "metadata":{"name":p.name,"aggs":"[]","additionalExtractedFields":{},
            "conditions":{condition:{"name":label,"type":"compare_value","condition_list_key":null,"condition_list_name":"",
                "condition_list_path_root":"","condition_list_path_branch":"","condition_value_path":"hits.total.value",
                "condition_transform":script,"input_value":p.minimum_hits,"input_list_type":"some",
                "input_comparator":"gte","input_value_type":"long"}},
            "actions":{action:label},"firewall":"[]","slack":"[]",
            "interval":{"type":"m","value":p.interval_minutes},"query_id":p.query_id},
        "trigger":{"schedule":{"interval":interval},"timezone":"UTC"},
        "input":{"search":{"reference":p.query_id,"indices":p.data_source.clone().unwrap_or(json!(["aella-ser-*"])),"aggs":{},
            "time_range":{"range":{"write_time":{"gte":format!("{scheduled}||-{interval}"),"lte":scheduled}}}}},
        "condition":{"always":{}},
        "actions":{action:{"condition":{"compare":{"ctx.payload.hits.total.value":{"gte":p.minimum_hits}}},
            "event":{"name":alert.kind,"event_combine":false,"event_fidelity":alert.fidelity,
                "event_severity":alert.severity,"event_source":"playbook"},
            "deduplication":{"deduplicate":true,"default_config":true,"time_window":"5m","add_to_incident":false,"whitelist_fields":[]},
            "transform":{"script":{"source":script}}}}
    });
    (observed == expected).then(|| {
        json!({"active":false,"name":p.name,"description":"Created by DataRelay Reach. Inactive until a person enables it.",
            "cust_id":tenant,"tenants":[tenant],"tenant_grps":[],"per_tenant":false,"conf":conf,"created_user":owner})
    })
}

/// Public `ath.create.plan` parameters are the private creation input itself.
pub(super) fn valid_selected_ath(value: &Value) -> bool {
    value
        .as_object()
        .is_some_and(|o| match o.get("data_source") {
            None => o.len() == 6,
            Some(names) => o.len() == 7 && super::lookup::data_source(names),
        })
        && valid_creation_input(CREATE_ATH_PLAN, value)
}

pub(super) fn valid_creation_input(operation: &str, value: &Value) -> bool {
    match operation {
        CREATE_DETECTION_PLAN => {
            value.as_object().is_some_and(|m| m.len() == 1)
                && value["name"].as_str().is_some_and(|s| {
                    valid_name(s)
                        && s != "Default Profile"
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_ -".contains(&b))
                })
        }
        CREATE_ATH_PLAN => serde_json::from_value::<CreateAth>(value.clone()).is_ok_and(|p| {
            valid_name(&p.name)
                && valid_id(&p.query_id)
                && (1..=MAX_SAFE).contains(&p.interval_minutes)
                && (1..=MAX_SAFE).contains(&p.minimum_hits)
                && (!value.as_object().is_some_and(|o| {
                    ["selected_tenant_id", "alert", "data_source"]
                        .iter()
                        .any(|key| o.contains_key(*key))
                }) || p.selected().is_some())
                && (!value
                    .as_object()
                    .is_some_and(|o| o.contains_key("clone_source"))
                    || p.clone_source.as_ref().is_some_and(|s| {
                        valid_id(&s.id)
                            && valid_name(&s.name)
                            && s.name != p.name
                            && revision(&s.revision)
                    }))
        }),
        CREATE_QUERY_PLAN if value.get("expression").is_some() => {
            compound_query(value, None).is_some()
        }
        CREATE_QUERY_PLAN => serde_json::from_value::<CreateQuery>(value.clone()).is_ok_and(|p| {
            valid_name(&p.name)
                && p.name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_. -".contains(&b))
                && bounded(&p.event_type, 256)
                && !p.event_type.trim().is_empty()
        }),
        _ => false,
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CreationEvidence {
    body: Value,
    body_json: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    query_revision: Option<String>,
    build_revision: String,
    registry_revision: String,
    identity_binding: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    tenant_id: Option<String>,
    organization_id: String,
}
fn validate_creation_plan(
    site: &Site,
    operation: &str,
    parameters: &Value,
    result: &Value,
) -> bool {
    if !eligible(site)
        || result["status"] != "NATIVE_PLAN"
        || !valid_creation_input(operation, parameters)
        || result.as_object().is_none_or(|o| o.len() != 2)
        || reach_netproxy::canonical_site_origin(&site.origin).is_err()
    {
        return false;
    }
    let Ok(e) = serde_json::from_value::<CreationEvidence>(result["data"].clone()) else {
        return false;
    };
    if ![&e.build_revision, &e.registry_revision, &e.identity_binding]
        .into_iter()
        .all(|r| revision(r))
        || (if operation == CREATE_DETECTION_PLAN {
            result["data"].get("tenant_id").is_some()
                || result["data"].get("query_revision").is_some()
        } else {
            !e.tenant_id.as_deref().is_some_and(valid_id)
        })
        || !bounded(&e.organization_id, 256)
        || e.body_json.len() > 32768
        || serde_json::from_str::<Value>(&e.body_json).ok().as_ref() != Some(&e.body)
    {
        return false;
    }
    match operation {
        CREATE_DETECTION_PLAN => e.body==json!({"name":parameters["name"]}),
        CREATE_ATH_PLAN => {
            let Ok(p) = serde_json::from_value::<CreateAth>(parameters.clone()) else {
                return false;
            };
            let Some(owner) = site.account.as_ref() else {
                return false;
            };
            if !e.query_revision.as_deref().is_some_and(revision) {
                return false;
            }
            let Some(conf) = e.body["conf"].as_str() else {
                return false;
            };
            if let Some((tenant, _)) = p.selected() {
                return e.tenant_id.as_deref() == Some(tenant)
                    && selected_ath_body(&p, owner, conf).as_ref() == Some(&e.body);
            }
            // Reuse the schedule's exact actionless body constructor, not a second definition.
            let Some(mut expected) = inactive_ath_body(
                &p.name,
                &p.query_id,
                p.interval_minutes,
                p.minimum_hits,
                e.tenant_id.as_deref().unwrap_or_default(),
                conf,
            ) else {
                return false;
            };
            expected["created_user"] = json!(owner);
            e.body == expected
        }
        CREATE_QUERY_PLAN if parameters.get("expression").is_some() => {
            !result["data"].as_object().is_some_and(|o| o.contains_key("query_revision"))
                && compound_query(parameters,Some(&e.build_revision)).is_some_and(|conditions|
                    e.body == json!({"name":parameters["name"],"cust_id":e.tenant_id,"conditions":conditions}))
        }
        CREATE_QUERY_PLAN => {
            let Ok(p) = serde_json::from_value::<CreateQuery>(parameters.clone()) else {
                return false;
            };
            !result["data"]
                .as_object()
                .is_some_and(|o| o.contains_key("query_revision"))
                && e.body
                    == json!({"name":p.name,"cust_id":e.tenant_id,"conditions":{"modifier":"or",
                "conditions":[{"modifier":"and","conditions":[{"field":"event_type","type":"string",
                "op":"==","value":[p.event_type]}]}]}})
        }
        _ => false,
    }
}

/// Durable identity for a reviewed creation plan. A name is the exclusion
/// target, never proof of a server-assigned resource ID. Only the existing
/// ledger is used; the effect executor must still consume a one-shot permit.
#[allow(dead_code)]
struct CreationPlan {
    site_id: Uuid,
    origin: String,
    operation: &'static str,
    resource_kind: &'static str,
    parameters: Value,
    evidence: CreationEvidence,
}
#[allow(dead_code)]
impl CreationPlan {
    fn parse(site: &Site, operation: &str, parameters: &Value, result: &Value) -> io::Result<Self> {
        if !validate_creation_plan(site, operation, parameters, result) {
            return Err(denied());
        }
        let (operation, resource_kind) = match operation {
            CREATE_ATH_PLAN => ("ath.definition.create", "ath.creation-name"),
            CREATE_QUERY_PLAN => ("query.saved.create", "query.creation-name"),
            CREATE_DETECTION_PLAN => ("detection.profile.create", "detection.creation-name"),
            _ => return Err(denied()),
        };
        Ok(Self {
            site_id: site.site_id,
            origin: reach_netproxy::canonical_site_origin(&site.origin).map_err(|_| denied())?,
            operation,
            resource_kind,
            parameters: parameters.clone(),
            evidence: serde_json::from_value(result["data"].clone()).map_err(|_| denied())?,
        })
    }

    fn scope(&self) -> io::Result<serde_json::Map<String, Value>> {
        let mut value = serde_json::to_value(&self.evidence)?;
        let scope = value.as_object_mut().ok_or_else(denied)?;
        scope.remove("body");
        scope.remove("body_json");
        Ok(std::mem::take(scope))
    }

    fn with_material<T>(
        &self,
        f: impl FnOnce(&IntentMaterial<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        let e = &self.evidence;
        let mut revisions = vec![e.build_revision.as_str(), e.registry_revision.as_str()];
        if let Some(query) = &e.query_revision {
            revisions.push(query);
        }
        if let Some(source) = self.parameters["clone_source"]["revision"].as_str() {
            revisions.push(source);
        }
        if let Some(profile) = self.parameters["profile_revision"].as_str() {
            revisions.push(profile);
        }
        let canonical = serde_json::to_vec(&json!({
            "parameters":self.parameters,
            "body_json":e.body_json,
            "organization_id":e.organization_id,
        }))?;
        let name = self.parameters["name"].as_str().ok_or_else(denied)?;
        f(&IntentMaterial {
            origin: &self.origin,
            actor: &e.identity_binding,
            partition: &[e.tenant_id.as_deref().unwrap_or(&e.organization_id)],
            resource_kind: self.resource_kind,
            resource_id: name,
            operation: self.operation,
            revisions: &revisions,
            canonical_input: &canonical,
        })
    }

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
        let intent = self.with_material(|m| key.derive_from_store(store, request, m))?;
        let admission = manager
            .reserve_native(key, lease, &intent)
            .map_err(io::Error::other)?;
        Ok((intent, admission))
    }

    fn restore(site: &Site, lease: &Lease, recovered: &RecoveredIntent) -> io::Result<Self> {
        if lease.site != site.site_id.to_string() {
            return Err(denied());
        }
        let material = &recovered.material;
        let operation = match material["operation"].as_str() {
            Some("ath.definition.create") => CREATE_ATH_PLAN,
            Some("query.saved.create") => CREATE_QUERY_PLAN,
            Some("detection.profile.create") => CREATE_DETECTION_PLAN,
            _ => return Err(denied()),
        };
        let bytes: Vec<u8> =
            serde_json::from_value(material["canonical_input"].clone()).map_err(|_| denied())?;
        let saved: Value = serde_json::from_slice(&bytes).map_err(|_| denied())?;
        let body_json = saved["body_json"].as_str().ok_or_else(denied)?;
        let body: Value = serde_json::from_str(body_json).map_err(|_| denied())?;
        let mut data = json!({
            "body":body, "body_json":body_json,
            "build_revision":material["revisions"][0],
            "registry_revision":material["revisions"][1],
            "identity_binding":material["actor"],
            "organization_id":saved["organization_id"],
        });
        if operation != CREATE_DETECTION_PLAN {
            data["tenant_id"] = material["partition"][0].clone();
        }
        if operation == CREATE_ATH_PLAN {
            data["query_revision"] = material["revisions"][2].clone();
        }
        let plan = Self::parse(
            site,
            operation,
            &saved["parameters"],
            &json!({"status":"NATIVE_PLAN","data":data}),
        )?;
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
}

/// Keep the private plan evidence behind the same Worker/lease/site/page
/// fence as native reads. Public preview remains unchanged.
fn valid_manual_input(params: &Value) -> bool {
    params.as_object().is_some_and(|p| p.len() == 3)
        && params["id"].as_str().is_some_and(valid_id)
        && params["expected_name"].as_str().is_some_and(valid_name)
        && params["definition_revision"].as_str().is_some_and(revision)
}
fn manual_ack_status(code: Option<u16>) -> Value {
    match code {
        Some(code) => json!({"status":"ACKNOWLEDGED_UNVERIFIED","data":{"response_code":code}}),
        None => tools::status("PENDING"),
    }
}

struct PinnedDefinitionPlan {
    site_id: Uuid,
    origin: String,
    operation: &'static str,
    resource_kind: &'static str,
    parameters: Value,
    evidence: Value,
}
impl PinnedDefinitionPlan {
    fn parse(kind: WriteKind, site: &Site, parameters: &Value, result: &Value) -> io::Result<Self> {
        let (operation, resource_kind, valid) = match kind {
            WriteKind::Manual => (
                "ath.run.manual",
                "ath.definition",
                valid_manual_plan(site, parameters, result),
            ),
            WriteKind::QueryRename => (
                "query.saved.rename",
                "query.definition",
                valid_rename_plan(site, parameters, result),
            ),
            WriteKind::CaseComment => (
                "case.comment.create",
                "case",
                valid_case_comment_plan(site, parameters, result),
            ),
            WriteKind::WatchlistUpdate => (
                "watchlist.definition.update",
                "watchlist.definition",
                valid_watchlist_plan(site, parameters, result),
            ),
            WriteKind::SensorAssignment => (
                "sensor.profile.assign",
                "sensor.assignment",
                valid_sensor_assignment_plan(site, parameters, result),
            ),
            WriteKind::LogSourceUpdate => (
                "log_source.routing.update",
                "log_source.routing",
                valid_log_source_plan(site, parameters, result),
            ),
            WriteKind::SensorConfig => (
                "sensor.profile.configuration.update",
                "sensor.profile",
                sensor_config::valid_plan(site, parameters, result),
            ),
            WriteKind::ConnectorConfig => (
                "connector.configuration.update",
                "connector.configuration",
                connector_config::valid_plan(site, parameters, result),
            ),
            WriteKind::ReceiverConfig => (
                "receiver.configuration.update",
                "receiver.configuration",
                receiver_config::valid_plan(site, parameters, result),
            ),
            WriteKind::DetectionConfig => (
                "detection.profile.configuration.update",
                "detection.profile",
                detection_config::valid_plan(site, parameters, result),
            ),
            WriteKind::EnrichmentConfig => (
                "enrichment.list.update",
                "enrichment.list",
                enrichment_config::valid_plan(site, parameters, result),
            ),
            WriteKind::TrafficConfig => (
                "traffic.configuration.update",
                if parameters["kind"] == "group" {
                    "traffic.group"
                } else {
                    "traffic.application"
                },
                traffic_config::valid_plan(site, parameters, result),
            ),
            WriteKind::ObjectChange => (
                object_change::EFFECT,
                object_change::resource_kind(parameters),
                object_change::valid_plan(site, parameters, result),
            ),
            _ => return Err(denied()),
        };
        if result["status"] != "NATIVE_PLAN" || !valid {
            return Err(denied());
        }
        Ok(Self {
            site_id: site.site_id,
            origin: reach_netproxy::canonical_site_origin(&site.origin).map_err(|_| denied())?,
            operation,
            resource_kind,
            parameters: parameters.clone(),
            evidence: result["data"].clone(),
        })
    }
    fn log_source_witness(&self) -> io::Result<Value> {
        if self.operation != "log_source.routing.update" {
            return Err(denied());
        }
        let d = &self.evidence;
        let b = &d["body"][0];
        Ok(
            json!({"id":self.parameters["id"],"ingestion_port":b["ingestion_port"],"tls":b["tls"],"udp":b["udp"],
            "parser_port":b["parser_port"],"parser_port_name":b["parser_port_name"],"address_count":b["addresses"].as_array().ok_or_else(denied)?.len(),
            "desired_revision":d["desired_revision"],"build_revision":d["build_revision"],"tenant_id":d["tenant_id"],
            "organization_id":d["organization_id"],"propagation":"NOT_VERIFIED",
            "identity_binding":d["identity_binding"],"registry_revision":d["registry_revision"]}),
        )
    }
    fn sensor_scope(&self) -> io::Result<serde_json::Map<String, Value>> {
        if self.operation != "sensor.profile.assign" {
            return Err(denied());
        }
        let mut map = self.evidence.as_object().ok_or_else(denied)?.clone();
        map.remove("body");
        map.remove("body_json");
        Ok(map)
    }
    fn watchlist_witness(&self) -> io::Result<Value> {
        if self.operation != "watchlist.definition.update" {
            return Err(denied());
        }
        let d = &self.evidence;
        let b = &d["body"];
        Ok(
            json!({"id":self.parameters["id"],"name":b["name"],"type":b["type"],"value_count":b["values"].as_array().ok_or_else(denied)?.len(),
          "desired_revision":d["desired_revision"],"build_revision":d["build_revision"],"tenant_id":d["tenant_id"],
          "organization_id":d["organization_id"],"identity_binding":d["identity_binding"],"registry_revision":d["registry_revision"]}),
        )
    }
    fn rename_scope(&self) -> io::Result<serde_json::Map<String, Value>> {
        if self.operation != "query.saved.rename" {
            return Err(denied());
        }
        let mut map = self.evidence.as_object().ok_or_else(denied)?.clone();
        for k in ["body", "body_json", "definition_revision"] {
            map.remove(k);
        }
        Ok(map)
    }
    fn with_material<T>(
        &self,
        f: impl FnOnce(&IntentMaterial<'_>) -> io::Result<T>,
    ) -> io::Result<T> {
        let d = &self.evidence;
        let field = |k: &str| d[k].as_str().ok_or_else(denied);
        let canonical =
            serde_json::to_vec(&json!({"parameters":self.parameters,"evidence":self.evidence}))?;
        if self.operation == "detection.profile.configuration.update" {
            return f(&IntentMaterial {
                origin: &self.origin,
                actor: field("identity_binding")?,
                partition: &[field("organization_id")?],
                resource_kind: if self.parameters["kind"] == "assign" {
                    "detection.tenant-roster"
                } else {
                    self.resource_kind
                },
                resource_id: if self.parameters["kind"] == "assign" {
                    "organization-roster"
                } else {
                    self.parameters["id"].as_str().ok_or_else(denied)?
                },
                operation: self.operation,
                revisions: &[
                    field("build_revision")?,
                    field("registry_revision")?,
                    field("definition_revision")?,
                    field("desired_revision")?,
                ],
                canonical_input: &canonical,
            });
        }
        if self.operation == "sensor.profile.assign" {
            return f(&IntentMaterial {
                origin: &self.origin,
                actor: field("identity_binding")?,
                partition: &[field("tenant_id")?],
                resource_kind: self.resource_kind,
                resource_id: self.parameters["id"].as_str().ok_or_else(denied)?,
                operation: self.operation,
                revisions: &[
                    field("build_revision")?,
                    field("registry_revision")?,
                    field("definition_revision")?,
                    field("desired_revision")?,
                    field("profile_revision")?,
                ],
                canonical_input: &canonical,
            });
        }
        if self.operation == "case.comment.create" {
            return f(&IntentMaterial {
                origin: &self.origin,
                actor: field("identity_binding")?,
                partition: &[field("tenant_id")?],
                resource_kind: self.resource_kind,
                resource_id: self.parameters["id"].as_str().ok_or_else(denied)?,
                operation: self.operation,
                revisions: &[
                    field("build_revision")?,
                    field("registry_revision")?,
                    field("case_revision")?,
                    field("comments_revision")?,
                    field("relation_revision")?,
                    field("inventory_sha256")?,
                    field("analysis_sha256")?,
                ],
                canonical_input: &canonical,
            });
        }
        f(&IntentMaterial {
            origin: &self.origin,
            actor: field("identity_binding")?,
            partition: &[field("tenant_id")?],
            resource_kind: self.resource_kind,
            resource_id: if self.operation == object_change::EFFECT {
                object_change::resource_id(&self.parameters).ok_or_else(denied)?
            } else {
                self.parameters["id"].as_str().ok_or_else(denied)?
            },
            operation: self.operation,
            revisions: &[
                field("build_revision")?,
                field("registry_revision")?,
                field(if self.operation == "ath.run.manual" {
                    "query_revision"
                } else {
                    "desired_revision"
                })?,
                field("definition_revision")?,
            ],
            canonical_input: &canonical,
        })
    }
    fn reserve(&self, e: &ScheduleExecution<'_>) -> io::Result<(KeyedNativeIntent, Admission)> {
        if e.lease.site != self.site_id.to_string() {
            return Err(denied());
        }
        let intent = self.with_material(|m| e.key.derive_from_store(e.store, e.request, m))?;
        let admission = e
            .ledger
            .reserve_native(e.key, &intent)
            .map_err(io::Error::other)?;
        Ok((intent, admission))
    }
    fn restore(
        kind: WriteKind,
        site: &Site,
        lease: &Lease,
        recovered: &RecoveredIntent,
    ) -> io::Result<Self> {
        if lease.site != site.site_id.to_string()
            || (!matches!(kind, WriteKind::CaseComment | WriteKind::ObjectChange)
                && recovered.assigned_id.is_some())
            || recovered
                .assigned_id
                .as_deref()
                .is_some_and(|id| !valid_id(id))
        {
            return Err(denied());
        }
        let material = &recovered.material;
        let input: Vec<u8> =
            serde_json::from_value(material["canonical_input"].clone()).map_err(|_| denied())?;
        let saved: Value = serde_json::from_slice(&input).map_err(|_| denied())?;
        let plan = Self::parse(
            kind,
            site,
            &saved["parameters"],
            &json!({"status":"NATIVE_PLAN","data":saved["evidence"]}),
        )?;
        plan.with_material(|m|{
            if material!=&json!({"origin":m.origin,"actor":m.actor,"partition":m.partition,"resource_kind":m.resource_kind,
              "resource_id":m.resource_id,"operation":m.operation,"revisions":m.revisions,"canonical_input":m.canonical_input}){return Err(denied());}
            Ok(())
        })?;
        Ok(plan)
    }
}

fn route_name(v: &Value) -> bool {
    v.as_str()
        .is_some_and(|s| bounded(s, 256) && !s.trim().is_empty())
}
fn route_port(v: &Value) -> bool {
    v.as_u64().is_some_and(|n| (1..=65535).contains(&n))
}
fn route_addresses(v: &Value) -> bool {
    let mut seen = std::collections::HashSet::new();
    v.as_array().is_some_and(|a| {
        !a.is_empty()
            && a.len() <= 128
            && a.iter()
                .all(|x| route_name(x) && seen.insert(x.as_str().unwrap()))
    })
}
fn source_ip(v: &Value) -> Option<std::net::IpAddr> {
    let s = v.as_str()?;
    if !s
        .bytes()
        .all(|b| b.is_ascii_hexdigit() || matches!(b, b'.' | b':'))
    {
        return None;
    }
    s.parse().ok()
}
fn source_ips(v: &Value) -> Option<std::collections::HashSet<std::net::IpAddr>> {
    if !route_addresses(v) {
        return None;
    }
    let mut seen = std::collections::HashSet::new();
    for x in v.as_array()? {
        if !seen.insert(source_ip(x)?) {
            return None;
        }
    }
    Some(seen)
}
fn valid_log_source_input(p: &Value) -> bool {
    let c = &p["change"];
    p.as_object().is_some_and(|m| m.len() == 3)
        && p["id"].as_str().is_some_and(valid_id)
        && p["definition_revision"].as_str().is_some_and(revision)
        && match c["kind"].as_str() {
            Some("parser") => {
                c.as_object().is_some_and(|m| m.len() == 3)
                    && route_port(&c["parser_port"])
                    && route_name(&c["parser_port_name"])
            }
            Some("add_addresses") => {
                c.as_object().is_some_and(|m| m.len() == 2) && source_ips(&c["addresses"]).is_some()
            }
            _ => false,
        }
}
fn route_fields(d: &Value) -> bool {
    matches!(d["ingestion_port"].as_u64(), Some(443 | 514 | 6514))
        && d["tls"].is_boolean()
        && d["udp"].is_boolean()
        && route_port(&d["parser_port"])
        && route_name(&d["parser_port_name"])
}
fn valid_log_source_plan(site: &Site, p: &Value, result: &Value) -> bool {
    let d = &result["data"];
    let b = &d["before"];
    if !eligible(site)
        || !valid_log_source_input(p)
        || result["status"] != "NATIVE_PLAN"
        || !result.as_object().is_some_and(|m| m.len() == 2)
        || !d.as_object().is_some_and(|m| m.len() == 10)
        || !d["tenant_id"]
            .as_str()
            .is_some_and(super::valid_selected_tenant)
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
        || d["definition_revision"] != p["definition_revision"]
        || d["definition_revision"] == d["desired_revision"]
        || *b
            != json!({"_id":p["id"],"cust_id":d["tenant_id"],"org_id":d["organization_id"],"addresses":b["addresses"],"ingestion_port":b["ingestion_port"],
          "tls":b["tls"],"udp":b["udp"],"parser_port":b["parser_port"],"parser_port_name":b["parser_port_name"]})
        || !route_fields(b)
        || !route_addresses(&b["addresses"])
        || watchlist_digest(b).as_deref() != d["definition_revision"].as_str()
    {
        return false;
    }
    let c = &p["change"];
    let mut desired = b.clone();
    if c["kind"] == "parser" {
        desired["parser_port"] = c["parser_port"].clone();
        desired["parser_port_name"] = c["parser_port_name"].clone();
    } else {
        let Some(old) = source_ips(&b["addresses"]) else {
            return false;
        };
        let mut addresses = b["addresses"].as_array().expect("validated").clone();
        for x in c["addresses"].as_array().expect("validated") {
            if !old.contains(&source_ip(x).expect("validated")) {
                addresses.push(x.clone());
            }
        }
        desired["addresses"] = json!(addresses);
    }
    if !route_addresses(&desired["addresses"])
        || watchlist_digest(&desired).as_deref() != d["desired_revision"].as_str()
    {
        return false;
    }
    desired.as_object_mut().expect("validated").remove("org_id");
    let body = json!([desired]);
    d["body"] == body
        && d["body_json"].as_str().is_some_and(|s| {
            s.len() <= 32768 && serde_json::from_str::<Value>(s).is_ok_and(|v| v == body)
        })
        && serde_json::to_vec(&json!({"parameters":p,"evidence":d})).is_ok_and(|b| b.len() <= 65536)
}
fn valid_log_source_projection(d: &Value, k: &str) -> bool {
    d["id"].as_str().is_some_and(valid_id)
        && route_fields(d)
        && d["address_count"]
            .as_u64()
            .is_some_and(|n| (1..=128).contains(&n))
        && d[k].as_str().is_some_and(revision)
        && d["build_revision"].as_str().is_some_and(revision)
        && d["tenant_id"]
            .as_str()
            .is_some_and(super::valid_selected_tenant)
        && d["organization_id"]
            .as_str()
            .is_some_and(|s| bounded(s, 256))
        && d["propagation"] == "NOT_VERIFIED"
}
fn sensor_ref(v: &Value) -> bool {
    v.as_object().is_some_and(|m| m.len() == 2)
        && v["profile_id"].as_str().is_some_and(valid_id)
        && v["policy_group"]
            .as_str()
            .is_some_and(|s| bounded(s, 256) && !s.trim().is_empty())
}
fn valid_sensor_assignment_input(p: &Value) -> bool {
    p.as_object().is_some_and(|m| m.len() == 3)
        && p["id"].as_str().is_some_and(valid_id)
        && sensor_ref(&p["expected"])
        && sensor_ref(&p["assignment"])
        && p["expected"] != p["assignment"]
}
fn sensor_scope_valid(d: &Value) -> bool {
    d["tenant_id"]
        .as_str()
        .is_some_and(super::valid_selected_tenant)
        && d["organization_id"]
            .as_str()
            .is_some_and(|s| bounded(s, 256))
        && [
            "build_revision",
            "definition_revision",
            "desired_revision",
            "profile_revision",
            "identity_binding",
            "registry_revision",
        ]
        .iter()
        .all(|k| d[*k].as_str().is_some_and(revision))
        && d["definition_revision"] != d["desired_revision"]
}
fn valid_sensor_assignment_plan(site: &Site, p: &Value, result: &Value) -> bool {
    let d = &result["data"];
    let host = &d["body"]["entities"][0]["name"];
    if !eligible(site)
        || !valid_sensor_assignment_input(p)
        || result["status"] != "NATIVE_PLAN"
        || !result.as_object().is_some_and(|m| m.len() == 2)
        || !d.as_object().is_some_and(|m| m.len() == 10)
        || !sensor_scope_valid(d)
        || !host.as_str().is_some_and(|s| bounded(s, 256))
    {
        return false;
    }
    let project = |r: &Value| {
        json!({"id":p["id"],"hostname":host,"tenant_id":d["tenant_id"],"organization_id":d["organization_id"],
        "profile_id":r["profile_id"],"policy_group":r["policy_group"]})
    };
    let a = &p["assignment"];
    let body = json!({"policy_grp":a["policy_group"],"entities":[{"engid":p["id"],"name":host,"data":{
        "cust_id":d["tenant_id"],"sifter_policy_id":a["profile_id"],"sifter_policy":a["policy_group"]}}]});
    watchlist_digest(&project(&p["expected"])).as_deref() == d["definition_revision"].as_str()
        && watchlist_digest(&project(a)).as_deref() == d["desired_revision"].as_str()
        && d["body"] == body
        && d["body_json"].as_str().is_some_and(|s| {
            s.len() <= 8192 && serde_json::from_str::<Value>(s).is_ok_and(|v| v == body)
        })
}
fn sensor_witness(p: &Value, mut scope: serde_json::Map<String, Value>) -> Value {
    scope.insert("engid".into(), p["id"].clone());
    scope.insert("profile_id".into(), p["assignment"]["profile_id"].clone());
    scope.insert(
        "policy_group".into(),
        p["assignment"]["policy_group"].clone(),
    );
    scope.insert("propagation".into(), json!("NOT_VERIFIED"));
    Value::Object(scope)
}
fn valid_sensor_assignment_reconcile(site: &Site, p: &Value, result: &Value) -> bool {
    let Some(mut scope) = p.as_object().cloned() else {
        return false;
    };
    let mut original = serde_json::Map::new();
    for k in ["id", "expected", "assignment"] {
        let Some(v) = scope.remove(k) else {
            return false;
        };
        original.insert(k.into(), v);
    }
    let original = Value::Object(original);
    eligible(site)
        && valid_sensor_assignment_input(&original)
        && scope.len() == 8
        && sensor_scope_valid(&Value::Object(scope.clone()))
        && *result == json!({"status":"OK","data":sensor_witness(&original,scope)})
}
fn watchlist_name(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        valid_name(s)
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" _.()-".contains(&b))
    })
}
fn watchlist_type(v: &Value) -> bool {
    matches!(v.as_str(), Some("number" | "string" | "ip" | "date"))
}
fn watchlist_values(kind: &Value, v: &Value) -> bool {
    let mut seen = std::collections::HashSet::new();
    v.as_array().is_some_and(|items| {
        !items.is_empty()
            && items.len() <= 2000
            && serde_json::to_vec(v).is_ok_and(|b| b.len() <= 8192)
            && items.iter().all(|x| {
                let valid = if kind == "number" {
                    x.as_f64()
                        .is_some_and(|n| n.is_finite() && n.abs() <= MAX_SAFE as f64)
                } else {
                    x.as_str().is_some_and(|s| bounded(s, 256))
                };
                valid && seen.insert(x.to_string())
            })
    })
}
fn watchlist_digest(v: &Value) -> Option<String> {
    use sha2::{Digest, Sha256};
    Some(format!("{:x}", Sha256::digest(serde_json::to_vec(v).ok()?)))
}
fn valid_watchlist_input(p: &Value) -> bool {
    let c = &p["change"];
    p.as_object().is_some_and(|m| m.len() == 5)
        && p["id"].as_str().is_some_and(valid_id)
        && watchlist_name(&p["expected_name"])
        && watchlist_type(&p["type"])
        && p["definition_revision"].as_str().is_some_and(revision)
        && c.as_object().is_some_and(|m| m.len() == 2)
        && match c["kind"].as_str() {
            Some("rename") => watchlist_name(&c["name"]) && c["name"] != p["expected_name"],
            Some("add" | "remove") => watchlist_values(&p["type"], &c["values"]),
            _ => false,
        }
}
fn valid_watchlist_plan(site: &Site, p: &Value, result: &Value) -> bool {
    let d = &result["data"];
    let before = &d["before"];
    if !eligible(site)
        || !valid_watchlist_input(p)
        || result["status"] != "NATIVE_PLAN"
        || !result.as_object().is_some_and(|m| m.len() == 2)
        || !d.as_object().is_some_and(|m| m.len() == 10)
        || !d["tenant_id"]
            .as_str()
            .is_some_and(super::valid_selected_tenant)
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
        || d["definition_revision"] != p["definition_revision"]
        || d["definition_revision"] == d["desired_revision"]
        || *before
            != json!({"id":p["id"],"name":p["expected_name"],"type":p["type"],"values":before["values"],
          "tenant_id":d["tenant_id"],"organization_id":d["organization_id"]})
        || !watchlist_values(&p["type"], &before["values"])
        || watchlist_digest(before).as_deref() != d["definition_revision"].as_str()
    {
        return false;
    }
    let c = &p["change"];
    let mut values = before["values"].as_array().expect("validated").clone();
    match c["kind"].as_str() {
        Some("add") => {
            for x in c["values"].as_array().expect("validated") {
                if !values.contains(x) {
                    values.push(x.clone());
                }
            }
        }
        Some("remove") => {
            values.retain(|x| !c["values"].as_array().expect("validated").contains(x))
        }
        Some("rename") => {}
        _ => return false,
    }
    let mut desired = before.clone();
    if c["kind"] == "rename" {
        desired["name"] = c["name"].clone();
    }
    desired["values"] = json!(values);
    let body = json!({"name":desired["name"],"cust_id":d["tenant_id"],"type":p["type"],"values":desired["values"]});
    watchlist_values(&p["type"], &desired["values"])
        && watchlist_digest(&desired).as_deref() == d["desired_revision"].as_str()
        && d["body"] == body
        && d["body_json"].as_str().is_some_and(|s| {
            s.len() <= 12288 && serde_json::from_str::<Value>(s).is_ok_and(|v| v == body)
        })
        && serde_json::to_vec(&json!({"parameters":p,"evidence":d})).is_ok_and(|b| b.len() <= 65536)
}
fn valid_watchlist_projection(d: &Value, revision_key: &str) -> bool {
    d["id"].as_str().is_some_and(valid_id)
        && watchlist_name(&d["name"])
        && watchlist_type(&d["type"])
        && d["value_count"]
            .as_u64()
            .is_some_and(|n| (1..=2000).contains(&n))
        && d[revision_key].as_str().is_some_and(revision)
        && d["build_revision"].as_str().is_some_and(revision)
        && d["tenant_id"]
            .as_str()
            .is_some_and(super::valid_selected_tenant)
        && d["organization_id"]
            .as_str()
            .is_some_and(|s| bounded(s, 256))
}
fn valid_rename_input(p: &Value) -> bool {
    let name = |v: &Value| {
        v.as_str().is_some_and(|s| {
            valid_name(s)
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_. -".contains(&b))
        })
    };
    p.as_object().is_some_and(|o| o.len() == 4)
        && p["id"].as_str().is_some_and(valid_id)
        && name(&p["expected"])
        && name(&p["name"])
        && p["expected"] != p["name"]
        && p["definition_revision"].as_str().is_some_and(revision)
}
fn valid_rename_plan(site: &Site, p: &Value, result: &Value) -> bool {
    let d = &result["data"];
    let body = json!({"name":p["name"]});
    let exact_wire = body.to_string();
    eligible(site)
        && valid_rename_input(p)
        && result["status"] == "NATIVE_PLAN"
        && result.as_object().is_some_and(|o| o.len() == 2)
        && d.as_object().is_some_and(|o| o.len() == 9)
        && d["body"] == body
        && d["body_json"].as_str().is_some_and(|s| s == exact_wire)
        && d["definition_revision"] == p["definition_revision"]
        && d["desired_revision"] != d["definition_revision"]
        && [
            "desired_revision",
            "build_revision",
            "registry_revision",
            "identity_binding",
        ]
        .iter()
        .all(|k| d[*k].as_str().is_some_and(revision))
        && d["tenant_id"].as_str().is_some_and(valid_id)
        && d["organization_id"]
            .as_str()
            .is_some_and(|v| bounded(v, 256))
}

// Manual execution is not a desired-state mutation. This evidence is only
// a read-only candidate plan; it cannot reserve, dispatch, or settle a run.
fn valid_manual_plan(site: &Site, params: &Value, result: &Value) -> bool {
    let Some(p) = params.as_object() else {
        return false;
    };
    let (Some(id), Some(name), Some(def_rev)) = (
        params["id"].as_str(),
        params["expected_name"].as_str(),
        params["definition_revision"].as_str(),
    ) else {
        return false;
    };
    if !eligible(site)
        || p.len() != 3
        || !valid_id(id)
        || !valid_name(name)
        || !revision(def_rev)
        || result.as_object().is_none_or(|o| o.len() != 2)
    {
        return false;
    }
    let d = &result["data"];
    let Some(data) = d.as_object() else {
        return false;
    };
    let Some(tenant) = d["tenant_id"].as_str().filter(|v| valid_id(v)) else {
        return false;
    };
    let Some(org) = d["organization_id"].as_str().filter(|v| bounded(v, 256)) else {
        return false;
    };
    if data.len() != 10
        || d["definition_revision"] != def_rev
        || ![
            "query_revision",
            "build_revision",
            "registry_revision",
            "identity_binding",
        ]
        .iter()
        .all(|k| d[*k].as_str().is_some_and(revision))
        || !data.contains_key("previous_start")
        || !(d["previous_start"].is_null()
            || d["previous_start"]
                .as_u64()
                .is_some_and(|v| (1..=MAX_SAFE).contains(&v)))
    {
        return false;
    }
    let b = &d["body"];
    let Some(fields) = b.as_object() else {
        return false;
    };
    let Some(wire) = d["body_json"].as_str().filter(|v| v.len() <= 32768) else {
        return false;
    };
    if serde_json::from_str::<Value>(wire).ok().as_ref() != Some(b)
        || fields.keys().any(|k| {
            !matches!(
                k.as_str(),
                "_id"
                    | "id"
                    | "name"
                    | "description"
                    | "cust_id"
                    | "org_id"
                    | "conf"
                    | "active"
                    | "default"
                    | "in_default_state"
                    | "created_user"
                    | "last_modified_user"
                    | "per_tenant"
                    | "query_ids"
                    | "tenants"
                    | "tenant_grps"
                    | "recipients"
                    | "custom_sec_events"
                    | "version"
                    | "data"
                    | "disp_status"
                    | "last_checked"
                    | "last_triggered"
                    | "query_id"
                    | "query_name"
                    | "is_using_built_in_detection"
            )
        })
        || b["id"] != id
        || b["name"] != name
        || b["cust_id"] != tenant
        || b["org_id"] != org
        || b["disp_status"] != "Inactive"
        || b["last_checked"] != ""
        || b["last_triggered"] != ""
        || b["is_using_built_in_detection"] != false
        || b["default"] == true
        || ["recipients", "custom_sec_events"]
            .iter()
            .any(|k| fields.contains_key(*k) && b[*k].as_array().is_none_or(|a| !a.is_empty()))
    {
        return false;
    }
    let Some(query) = b["query_id"].as_str().filter(|v| valid_id(v)) else {
        return false;
    };
    if b["query_ids"] != json!([query])
        || !b["query_name"].as_str().is_some_and(|v| bounded(v, 256))
    {
        return false;
    }
    let Some(conf) = b["conf"].as_str() else {
        return false;
    };
    let def = &b["data"];
    if serde_json::from_str::<Value>(conf).ok().as_ref() != Some(def) {
        return false;
    }
    let (Some(minutes), Some(hits)) = (
        def["metadata"]["interval"]["value"].as_u64(),
        def["condition"]["compare"]["ctx.payload.hits.total.value"]["gte"].as_u64(),
    ) else {
        return false;
    };
    if ![minutes, hits]
        .into_iter()
        .all(|v| (1..=MAX_SAFE).contains(&v))
    {
        return false;
    }
    inactive_ath_body(name, query, minutes, hits, tenant, conf).is_some_and(|expected| {
        expected
            .as_object()
            .is_some_and(|o| o.iter().all(|(k, v)| b[k] == *v))
    })
}

fn valid_query_dependencies(p: &Value, body: &Value) -> bool {
    let d = &body["data"];
    if !p.as_object().is_some_and(|o| o.len() == 2)
        || !p["id"].as_str().is_some_and(valid_id)
        || !p["query_revision"].as_str().is_some_and(revision)
        || !body.as_object().is_some_and(|o| o.len() == 2)
        || !d.as_object().is_some_and(|o| o.len() == 7)
        || d["id"] != p["id"]
        || d["query_revision"] != p["query_revision"]
        || d["completeness"] != "unverified"
    {
        return false;
    }
    let mut seen = std::collections::HashSet::new();
    for key in ["references", "other_observed", "unresolved"] {
        let Some(rows) = d[key].as_array() else {
            return false;
        };
        if rows.len() > 32 {
            return false;
        }
        for row in rows {
            let Some(id) = row["id"].as_str().filter(|s| valid_id(s)) else {
                return false;
            };
            if !seen.insert(id)
                || !row["name"].as_str().is_some_and(|s| bounded(s, 256))
                || !row["active"].is_boolean()
            {
                return false;
            }
            if key == "unresolved" {
                if !row.as_object().is_some_and(|o| o.len() == 4)
                    || !matches!(
                        row["reason"].as_str(),
                        Some("not_observed" | "upstream_error")
                    )
                {
                    return false;
                }
            } else if !row.as_object().is_some_and(|o| o.len() == 5)
                || !row["query_id"].as_str().is_some_and(valid_id)
                || !row["definition_revision"].as_str().is_some_and(revision)
                || (row["query_id"] == p["id"]) != (key == "references")
            {
                return false;
            }
        }
    }
    seen.len() <= 32 && d["inventory_count"] == json!(seen.len())
}

fn valid_ath_lifecycle(p: &Value, body: &Value) -> bool {
    let d = &body["data"];
    let w = &d["definition"];
    let q = &d["query"];
    let positive = |v: &Value| v.as_u64().is_some_and(|n| (1..=MAX_SAFE).contains(&n));
    if !p.as_object().is_some_and(|o| o.len() == 4)
        || !p["id"].as_str().is_some_and(valid_id)
        || !p["expected_active"].is_boolean()
        || !["definition_revision", "query_revision"]
            .iter()
            .all(|k| p[*k].as_str().is_some_and(revision))
        || !body.as_object().is_some_and(|o| o.len() == 2)
        || !d.as_object().is_some_and(|o| o.len() == 7)
        || d["snapshot"] != "non_atomic"
        || d["attribution"] != "unverified"
        || d["completeness"] != "unverified"
        || !w.as_object().is_some_and(|o| o.len() == 8)
        || w["id"] != p["id"]
        || w["active"] != p["expected_active"]
        || w["definition_revision"] != p["definition_revision"]
        || w["definition_kind"] != "single_query_threshold_actionless"
        || !w["name"].as_str().is_some_and(|s| bounded(s, 256))
        || !w["query_id"].as_str().is_some_and(valid_id)
        || !positive(&w["interval_minutes"])
        || !positive(&w["minimum_hits"])
        || !q.as_object().is_some_and(|o| o.len() == 2)
        || q["id"] != w["query_id"]
        || q["definition_revision"] != p["query_revision"]
    {
        return false;
    }
    ["manual", "scheduled"].iter().all(|kind| {
        let h = &d[*kind];
        if h["state"] == "not_observed" {
            return h.as_object().is_some_and(|o| o.len() == 1);
        }
        h["state"] == "observed"
            && h.as_object().is_some_and(|o| o.len() == 2)
            && valid_fixed_run(&p["id"], kind, &h["run"])
    })
}

fn valid_fixed_run(id: &Value, kind: &str, r: &Value) -> bool {
    let positive = |v: &Value| v.as_u64().is_some_and(|n| (1..=MAX_SAFE).contains(&n));
    matches!(kind, "manual" | "scheduled")
        && r.as_object().is_some_and(|o| o.len() == 5)
        && r["id"] == *id
        && r["kind"] == kind
        && positive(&r["start_ts"])
        && positive(&r["end_ts"])
        && r["end_ts"].as_u64() >= r["start_ts"].as_u64()
        && r["stages"].as_object().is_some_and(|o| {
            !o.is_empty()
                && o.iter().all(|(k, v)| {
                    matches!(
                        k.as_str(),
                        "schedule" | "check" | "input" | "condition" | "action"
                    ) && matches!(
                        v.as_str(),
                        Some("success" | "failure" | "partial" | "skipped")
                    )
                })
        })
}

/// Independently check every fixed-account ATH leaf before consuming it in
/// Core. Worker-side authorization and account proof remain mandatory.
fn valid_fixed_ath_leaf(op: &str, p: &Value, body: &Value) -> bool {
    let d = &body["data"];
    let keys = |v: &Value, n: usize| v.as_object().is_some_and(|o| o.len() == n);
    let name = |v: &Value| v.as_str().is_some_and(|s| bounded(s, 256));
    let id = |v: &Value| v.as_str().is_some_and(valid_id);
    let positive = |v: &Value| v.as_u64().is_some_and(|n| (1..=MAX_SAFE).contains(&n));
    let summary = |v: &Value, watcher: bool| {
        keys(v, if watcher { 3 } else { 2 })
            && id(&v["id"])
            && name(&v["name"])
            && (!watcher || v["active"].is_boolean())
    };
    if !keys(body, 2) {
        return false;
    }
    match op {
        "query.saved.list" | "alert.watcher.list" => {
            let mut seen = std::collections::HashSet::new();
            keys(p, 0)
                && keys(d, 2)
                && d["completeness"] == "unverified"
                && d["items"].as_array().is_some_and(|rows| {
                    rows.len() <= 1000
                        && rows.iter().all(|v| {
                            summary(v, op == "alert.watcher.list")
                                && seen.insert(v["id"].as_str().unwrap())
                        })
                })
        }
        "query.saved.detail" | "alert.watcher.detail" => {
            keys(p, 1)
                && id(&p["id"])
                && d["id"] == p["id"]
                && summary(d, op == "alert.watcher.detail")
        }
        "ath.run.history" => {
            keys(p, 2)
                && id(&p["id"])
                && p["kind"]
                    .as_str()
                    .is_some_and(|k| valid_fixed_run(&p["id"], k, d))
        }
        "query.saved.definition" => {
            keys(p, 1)
                && id(&p["id"])
                && keys(d, 5)
                && d["id"] == p["id"]
                && name(&d["name"])
                && d["definition_revision"].as_str().is_some_and(revision)
                && d["semantics"] == "unverified"
                && selected_condition_evidence(&d["conditions"], true)
        }
        "ath.definition.read" => {
            keys(p, 1)
                && id(&p["id"])
                && keys(d, 8)
                && d["id"] == p["id"]
                && name(&d["name"])
                && d["active"].is_boolean()
                && id(&d["query_id"])
                && positive(&d["interval_minutes"])
                && positive(&d["minimum_hits"])
                && d["definition_revision"].as_str().is_some_and(revision)
                && d["definition_kind"] == "single_query_threshold_actionless"
        }
        _ => false,
    }
}

fn valid_selected_inventory(p: &Value, body: &Value, detail: bool) -> bool {
    let d = &body["data"];
    let mut seen = std::collections::HashSet::new();
    body.as_object().is_some_and(|o| o.len() == 2)
        && p.as_object()
            .is_some_and(|o| o.len() == if detail { 2 } else { 1 })
        && (!detail || p["id"].as_str().is_some_and(valid_id))
        && p["selected_tenant_id"]
            .as_str()
            .is_some_and(super::valid_selected_tenant)
        && d.as_object().is_some_and(|o| o.len() == 4)
        && d["selected_tenant_id"] == p["selected_tenant_id"]
        && d["completeness"] == "unverified"
        && d["execution_authority"] == "unverified"
        && d["items"].as_array().is_some_and(|rows| {
            rows.len() <= 1000
                && (!detail || (rows.len() == 1 && rows[0]["id"] == p["id"]))
                && rows.iter().all(|row| {
                    row.as_object().is_some_and(|o| o.len() == 3)
                        && row["id"]
                            .as_str()
                            .is_some_and(|id| valid_id(id) && seen.insert(id))
                        && row["name"].as_str().is_some_and(|name| {
                            !name.trim().is_empty()
                                && name.len() <= 256
                                && !name.chars().any(char::is_control)
                        })
                        && matches!(row["scope"].as_str(), Some("selected" | "shared"))
                })
        })
}

fn valid_selected_watcher_summary(row: &Value) -> bool {
    row.as_object().is_some_and(|o| o.len() == 6)
        && row["id"].as_str().is_some_and(super::valid_watcher_handle)
        && row["logical_id"].as_str().is_some_and(|id| {
            !id.is_empty()
                && id.len() <= 128
                && id.trim() == id
                && id.as_bytes()[0].is_ascii_alphanumeric()
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'_' | b'-'))
        })
        && row["name"]
            .as_str()
            .is_some_and(|n| !n.trim().is_empty() && bounded(n, 256))
        && row["active"].is_boolean()
        && matches!(row["scope"].as_str(), Some("selected" | "shared"))
        && matches!(
            row["organization_evidence"].as_str(),
            Some("matched" | "not_returned")
        )
}

fn valid_selected_watchers(p: &Value, body: &Value, detail: bool) -> bool {
    let d = &body["data"];
    let mut ids = std::collections::HashSet::new();
    let mut logical = std::collections::HashSet::new();
    body.as_object().is_some_and(|o| o.len() == 2)
        && p.as_object()
            .is_some_and(|o| o.len() == if detail { 2 } else { 1 })
        && (!detail || p["id"].as_str().is_some_and(super::valid_watcher_handle))
        && p["selected_tenant_id"]
            .as_str()
            .is_some_and(super::valid_selected_tenant)
        && d.as_object().is_some_and(|o| o.len() == 5)
        && d["selected_tenant_id"] == p["selected_tenant_id"]
        && d["coverage"] == "explicit_assignment_projection"
        && d["completeness"] == "unverified"
        && d["execution_authority"] == "unverified"
        && d["items"].as_array().is_some_and(|rows| {
            rows.len() <= 1000
                && (!detail || (rows.len() == 1 && rows[0]["id"] == p["id"]))
                && rows.iter().all(|row| {
                    valid_selected_watcher_summary(row)
                        && ids.insert(row["id"].as_str().unwrap())
                        && logical.insert(row["logical_id"].as_str().unwrap())
                })
        })
}

fn valid_selected_history(h: &Value, w: &Value) -> bool {
    let Some(runs) = h["runs"].as_array() else {
        return false;
    };
    if h["attribution"] != "unverified" || h["completeness"] != "unverified" {
        return false;
    }
    if h["state"] == "not_observed" {
        return h.as_object().is_some_and(|o| o.len() == 4) && runs.is_empty();
    }
    if h["state"] != "observed"
        || h["scope"] != w["scope"]
        || !h
            .as_object()
            .is_some_and(|o| o.len() == 5 + usize::from(o.contains_key("omitted")))
        // Runs that are not told are counted: the older ones, and those in a form nobody reviewed.
        || h.get("omitted").is_some_and(|omitted| {
            let count = |name: &str| omitted[name].as_u64().filter(|n| *n <= MAX_SAFE);
            omitted.as_object().is_none_or(|o| o.len() != 2)
                || count("older").zip(count("unrecognized")).is_none_or(|(a, b)| a + b == 0)
        })
        || runs.len() > 33
    {
        return false;
    }
    let mut seen = std::collections::HashSet::new();
    let mut manual = 0;
    let mut scheduled = 0;
    for r in runs {
        match r["kind"].as_str() {
            Some("manual") => manual += 1,
            Some("scheduled") => scheduled += 1,
            _ => return false,
        }
        let times = r["start_ts"]
            .as_u64()
            .zip(r["end_ts"].as_u64())
            .is_some_and(|(s, e)| s > 0 && s <= e && e <= MAX_SAFE);
        if !r
            .as_object()
            .is_some_and(|o| o.len() == 7 + usize::from(o.contains_key("outcome_evidence")))
            || !valid_selected_run_outcome(r)
            || !times
            || !r["run_id_sha256"]
                .as_str()
                .is_some_and(|id| revision(id) && seen.insert(id))
            || !r["config_token_sha256"].as_str().is_some_and(revision)
            || !matches!(
                r["scope_evidence"].as_str(),
                Some("history_row_only" | "matched")
            )
            || !r["stages"].as_object().is_some_and(|o| {
                !o.is_empty()
                    && o.iter().all(|(k, v)| {
                        matches!(
                            k.as_str(),
                            "schedule" | "check" | "input" | "condition" | "action"
                        ) && matches!(
                            v.as_str(),
                            Some("success" | "failure" | "partial" | "skipped")
                        )
                    })
            })
        {
            return false;
        }
    }
    manual <= 1 && scheduled <= 32
}

fn valid_selected_run_outcome(run: &Value) -> bool {
    let Some(e) = run.get("outcome_evidence") else {
        return true;
    };
    let Some(o) = e.as_object() else {
        return false;
    };
    if o.len() != 3 + usize::from(o.contains_key("terminal_skip"))
        || !["hits", "emitted_events", "duration_ms"]
            .iter()
            .all(|k| e[*k].as_u64().is_some_and(|n| n <= MAX_SAFE))
    {
        return false;
    }
    match e.get("terminal_skip") {
        None => true,
        Some(reason) => {
            e["hits"] == 0
                && e["emitted_events"] == 0
                && match reason.as_str() {
                    Some("no_hits") => {
                        run["stages"]["input"] == "success"
                            && run["stages"]["condition"] == "skipped"
                    }
                    Some("check_failed") => run["stages"]["check"] == "failure",
                    _ => false,
                }
        }
    }
}

// Independent bounds and cross-field checks for optional read-only shape
// evidence. It cannot change definition_kind or qualify a write.
fn valid_action_configuration(w: &Value) -> bool {
    let Some(v) = w.get("configuration_evidence") else {
        return true;
    };
    let count = |key: &str| v[key].as_u64().filter(|n| *n <= 64);
    let Some(actions) = count("action_count").filter(|n| *n > 0) else {
        return false;
    };
    if v["layout"] == "shared_webhook_actions" {
        return w["definition_kind"] == "unrecognized"
            && w["scope"] == "shared"
            && v.as_object().is_some_and(|o| o.len() == 5)
            && v["semantics"] == "unverified"
            && count("webhook_action_count")
                .zip(count("universal_webhook_action_count"))
                .is_some_and(|(a, b)| (1..=actions).contains(&(a + b)));
    }
    let Some(conditions) = count("action_condition_count").filter(|n| *n <= actions) else {
        return false;
    };
    let custom = v["layout"] == "custom_alert_action_local";
    let custom_valid = if custom {
        let c = &v["custom_alert"];
        w["scope"] == "selected"
            && w["organization_evidence"] == "matched"
            && w["query_ids"].as_array().is_some_and(|a| a.len() == 1)
            && (v["default_definition"] == false || v["default_definition"] == "not_returned")
            && actions == 1
            && conditions == 1
            && count("condition_count") == Some(1)
            && count("email_action_count") == Some(0)
            && count("calculation_count") == Some(0)
            && v["total_hits_gte"].as_array().is_some_and(|a| a.len() == 1)
            && c.as_object().is_some_and(|o| o.len() == 12)
            && c["event_name"].as_str().is_some_and(|s| {
                s.strip_prefix("custom_").is_some_and(|n| {
                    (1..=121).contains(&n.len())
                        && n.bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                })
            })
            && c["event_source"] == "playbook"
            && [
                "event_combine",
                "deduplicate",
                "default_config",
                "add_to_incident",
            ]
            .iter()
            .all(|k| c[*k].is_boolean())
            && ["event_fidelity", "event_severity"]
                .iter()
                .all(|k| c[*k].as_u64().is_some_and(|n| (1..=MAX_SAFE).contains(&n)))
            && c["time_window"].as_str().is_some_and(|s| {
                s.strip_suffix('m').is_some_and(|n| {
                    (1..=15).contains(&n.len())
                        && !n.starts_with('0')
                        && n.bytes().all(|b| b.is_ascii_digit())
                })
            })
            && c["whitelist_field_count"] == 0
            && ["condition_name", "timezone"].iter().all(|k| {
                c[*k]
                    .as_str()
                    .is_some_and(|s| !s.is_empty() && bounded(s, 256))
            })
    } else {
        false
    };
    w["definition_kind"] == "unrecognized"
        && v.as_object()
            .is_some_and(|o| o.len() == 10 + usize::from(custom))
        && (if custom {
            custom_valid
        } else {
            v["layout"] == "action_local_conditions" && v["default_definition"].is_boolean()
        })
        && v["interval_minutes"]
            .as_u64()
            .is_some_and(|n| (1..=999_999_999_999_999).contains(&n))
        && count("calculation_count").is_some()
        && count("condition_count").is_some()
        && count("email_action_count").is_some_and(|n| n <= actions)
        && v["total_hits_gte"].as_array().is_some_and(|rows| {
            rows.len() <= conditions as usize
                && rows
                    .iter()
                    .all(|r| r.as_u64().is_some_and(|n| (1..=MAX_SAFE).contains(&n)))
                && rows
                    .windows(2)
                    .all(|pair| pair[0].as_u64() <= pair[1].as_u64())
        })
        && v["semantics"] == "unverified"
}
fn valid_embedded_conditions(q: &Value, w: &Value) -> bool {
    let Some(e) = q.get("embedded_conditions") else {
        return true;
    };
    w["definition_kind"] == "unrecognized"
        && w["query_ids"].as_array().is_some_and(|v| v.len() == 1)
        && e.as_object().is_some_and(|v| v.len() == 4)
        && e["semantics"] == "unverified"
        && ["embedded_sha256", "saved_sha256"]
            .iter()
            .all(|k| e[*k].as_str().is_some_and(revision))
        && e["comparison"]
            == if e["embedded_sha256"] == e["saved_sha256"] {
                "exact_match"
            } else {
                "different"
            }
}

// A selected definition is structural evidence only. Reuse the same
// validator whether it appears in a lifecycle, dependency or leaf result.
fn valid_selected_definition(w: &Value) -> bool {
    let Some(ids) = w["query_ids"].as_array() else {
        return false;
    };
    let simple = w["definition_kind"] == "single_query_threshold_actionless";
    let mut seen = std::collections::HashSet::new();
    let summary = json!({"id":w["id"],"logical_id":w["logical_id"],"name":w["name"],
        "active":w["active"],"scope":w["scope"],"organization_evidence":w["organization_evidence"]});
    valid_selected_watcher_summary(&summary)
        && valid_action_configuration(w)
        && w.as_object().is_some_and(|o| {
            o.len()
                == if simple {
                    11
                } else {
                    9 + usize::from(w.get("configuration_evidence").is_some())
                }
        })
        && w["definition_revision"].as_str().is_some_and(revision)
        && ids.len() <= 16
        && ids
            .iter()
            .all(|id| id.as_str().is_some_and(|s| valid_id(s) && seen.insert(s)))
        && if simple {
            ids.len() == 1
                && ["interval_minutes", "minimum_hits"]
                    .iter()
                    .all(|k| w[*k].as_u64().is_some_and(|n| (1..=MAX_SAFE).contains(&n)))
        } else {
            w["definition_kind"] == "unrecognized"
                && w.get("interval_minutes").is_none()
                && w.get("minimum_hits").is_none()
        }
}

fn valid_selected_references(p: &Value, body: &Value) -> bool {
    let d = &body["data"];
    p.as_object().is_some_and(|o| o.len() == 2)
        && p["selected_tenant_id"]
            .as_str()
            .is_some_and(super::valid_selected_tenant)
        && p["id"].as_str().is_some_and(super::valid_watcher_handle)
        && body.as_object().is_some_and(|o| o.len() == 2)
        && d.as_object().is_some_and(|o| o.len() == 5)
        && d["selected_tenant_id"] == p["selected_tenant_id"]
        && d["snapshot"] == "non_atomic"
        && d["completeness"] == "unverified"
        && d["execution_authority"] == "unverified"
        && d["definition"]["id"] == p["id"]
        && valid_selected_definition(&d["definition"])
}

pub(super) fn valid_selected_lifecycle(p: &Value, body: &Value) -> bool {
    let d = &body["data"];
    let w = &d["definition"];
    let Some(ids) = w["query_ids"].as_array() else {
        return false;
    };
    let Some(queries) = d["queries"].as_array() else {
        return false;
    };
    let mut seen = std::collections::HashSet::new();
    p.as_object()
        .is_some_and(|o| o.len() == 3 + usize::from(p.get("expected_revision").is_some()))
        && p["selected_tenant_id"]
            .as_str()
            .is_some_and(super::valid_selected_tenant)
        && p["id"].as_str().is_some_and(super::valid_watcher_handle)
        && p["desired_active"].is_boolean()
        && p.get("expected_revision")
            .is_none_or(|r| r.as_str().is_some_and(revision) && *r == w["definition_revision"])
        && body.as_object().is_some_and(|o| o.len() == 2)
        && d.as_object().is_some_and(|o| o.len() == 10)
        && valid_selected_history(&d["history"], w)
        && d["selected_tenant_id"] == p["selected_tenant_id"]
        && d["desired_active"] == p["desired_active"]
        && d["change_required"] == json!(w["active"] != p["desired_active"])
        && d["wire_contract"] == "unverified"
        && d["execution_authority"] == "unverified"
        && d["snapshot"] == "non_atomic"
        && d["completeness"] == "unverified"
        && valid_selected_definition(w)
        && w["id"] == p["id"]
        && ids.len() == queries.len()
        && ids.iter().zip(queries).all(|(id, q)| {
            id.as_str()
                .is_some_and(|id| valid_id(id) && seen.insert(id))
                && q["id"] == *id
                && if q["state"] == "not_observed" {
                    q.as_object().is_some_and(|o| o.len() == 2)
                } else {
                    q["state"] == "observed"
                        && q.as_object().is_some_and(|o| {
                            o.len() == 5 + usize::from(q.get("embedded_conditions").is_some())
                        })
                        && valid_embedded_conditions(q, w)
                        && q["name"]
                            .as_str()
                            .is_some_and(|n| !n.trim().is_empty() && bounded(n, 256))
                        && matches!(q["scope"].as_str(), Some("selected" | "shared"))
                        && q["definition_revision"].as_str().is_some_and(revision)
                }
        })
}

// Independent validation of selected review evidence. This is not a
// capability grant: all selected historical execution remains unqualified.
fn selected_condition_evidence(tree: &Value, bare: bool) -> bool {
    let Some(groups) = tree["conditions"].as_array() else {
        return false;
    };
    let flat = !bare && tree["modifier"] == "and";
    let branches = if flat {
        std::slice::from_ref(tree)
    } else {
        groups.as_slice()
    };
    let mut count = 0;
    tree.as_object().is_some_and(|o| o.len() == 2)
        && (flat || tree["modifier"] == "or")
        && (1..=128).contains(&branches.len())
        && branches.iter().all(|g| {
            let Some(leaves) = g["conditions"].as_array() else {
                return false;
            };
            count += leaves.len();
            g.as_object().is_some_and(|o| o.len() == 2)
                && g["modifier"] == "and"
                && !leaves.is_empty()
                && count <= 1024
                && leaves.iter().all(|l| {
                    let extra = l.get("caseSensitive");
                    l.as_object()
                        .is_some_and(|o| o.len() == 4 + usize::from(extra.is_some()))
                        && extra.is_none_or(|v| !bare && v.is_boolean())
                        && [("field", 256), ("type", 64), ("op", 64)]
                            .iter()
                            .all(|(k, max)| l[*k].as_str().is_some_and(|v| bounded(v, *max)))
                        && l["value"].as_array().is_some_and(|a| {
                            a.len() <= 64
                                && a.iter().all(|v| {
                                    v.is_boolean()
                                        || v.as_str().is_some_and(|v| bounded(v, 256))
                                        || v.as_f64().is_some_and(|n| {
                                            n.is_finite() && n.abs() <= MAX_SAFE as f64
                                        })
                                })
                        })
                })
        })
}
fn valid_selected_query_definition(p: &Value, d: &Value) -> bool {
    d.as_object().is_some_and(|o| o.len() == 10)
        && d["selected_tenant_id"] == p["selected_tenant_id"]
        && d["id"] == p["id"]
        && d["name"]
            .as_str()
            .is_some_and(|s| !s.trim().is_empty() && bounded(s, 256))
        && matches!(d["scope"].as_str(), Some("selected" | "shared"))
        && d["definition_revision"].as_str().is_some_and(revision)
        && d["build_revision"].as_str().is_some_and(revision)
        && d["semantics"] == "unverified"
        && d["execution_authority"] == "unverified"
        && matches!(
            d["execution_shape"].as_str(),
            Some("bare_conditions" | "extended_definition")
        )
        && selected_condition_evidence(&d["conditions"], d["execution_shape"] == "bare_conditions")
}
// Decode only the historical subset already witnessed by the existing
// compiler, then independently reconstruct it from the reviewed profile.
// Do not use this for authorization or invent a selected POST contract.
fn selected_preview_profile(q: &Value, pin: &str) -> bool {
    let Some(profile) = reviewed_query_profile(pin, q["build_revision"].as_str()) else {
        return false;
    };
    let Some(groups) = q["conditions"]["conditions"].as_array() else {
        return false;
    };
    let Some(fields) = profile["fields"].as_array() else {
        return false;
    };
    if serde_json::to_vec(&q["conditions"]).map_or(true, |v| v.len() > 16384)
        || !profile["limits"]["branches"]
            .as_u64()
            .is_some_and(|n| groups.len() as u64 <= n)
        || !profile["limits"]["leaves"].as_u64().is_some_and(|n| {
            groups
                .iter()
                .map(|g| g["conditions"].as_array().map_or(1025, Vec::len))
                .sum::<usize>() as u64
                <= n
        })
    {
        return false;
    }
    groups.iter().all(|group| {
        group["conditions"].as_array().is_some_and(|leaves| {
            leaves.iter().all(|leaf| {
                let Some(values) = leaf["value"].as_array() else {
                    return false;
                };
                values.len() == 1
                    && match (
                        leaf["field"].as_str(),
                        leaf["type"].as_str(),
                        leaf["op"].as_str(),
                    ) {
                        (Some("event_type"), Some("string"), Some("==")) => {
                            values[0].as_str().is_some_and(|s| !s.trim().is_empty())
                        }
                        (Some("score"), Some("number"), Some(">=")) => values[0].is_number(),
                        _ => false,
                    }
                    && fields.iter().any(|f| {
                        f["name"] == leaf["field"]
                            && f["nativeType"] == leaf["type"]
                            && match f["kind"].as_str() {
                                Some("string") => values[0].is_string(),
                                Some("number") => values[0].is_number(),
                                _ => false,
                            }
                            && f["operators"].as_array().is_some_and(|ops| {
                                ops.iter().any(|op| {
                                    op["native"] == leaf["op"]
                                        && op["min"].as_u64().is_some_and(|n| n <= 1)
                                        && op["max"].as_u64().is_some_and(|n| n >= 1)
                                })
                            })
                    })
            })
        })
    })
}
fn valid_selected_query_review(p: &Value, body: &Value) -> bool {
    let d = &body["data"];
    let q = &d["query"];
    let preview = &d["preview"];
    if !body.as_object().is_some_and(|o| o.len() == 2)
        || !p
            .as_object()
            .is_some_and(|o| o.len() == 2 + usize::from(p.get("profile_revision").is_some()))
        || !p["id"].as_str().is_some_and(valid_id)
        || !p["selected_tenant_id"]
            .as_str()
            .is_some_and(super::valid_selected_tenant)
        || !p
            .get("profile_revision")
            .is_none_or(|v| v.as_str().is_some_and(revision))
        || !d.as_object().is_some_and(|o| o.len() == 10)
        || d["selected_tenant_id"] != p["selected_tenant_id"]
        || d["snapshot"] != "non_atomic"
        || d["completeness"] != "unverified"
        || d["execution_authority"] != "unverified"
        || !valid_selected_query_definition(p, q)
        || preview["state"] != "not_executed"
        || preview.get("profile_revision") != p.get("profile_revision")
        || !preview
            .as_object()
            .is_some_and(|o| o.len() == 2 + usize::from(p.get("profile_revision").is_some()))
    {
        return false;
    }
    let reason = if q["scope"] == "shared" {
        "shared_definition"
    } else if q["execution_shape"] == "extended_definition" {
        "extended_definition"
    } else if p["profile_revision"]
        .as_str()
        .is_some_and(|pin| selected_preview_profile(q, pin))
    {
        "selected_wire_unverified"
    } else {
        "profile_unqualified"
    };
    if preview["reason"] != reason {
        return false;
    }
    let mut summaries = Vec::new();
    for category in ["references", "other_observed", "unresolved"] {
        let Some(rows) = d[category].as_array() else {
            return false;
        };
        if rows.len() > 32 {
            return false;
        }
        for w in rows {
            let summary = json!({"id":w["id"],"logical_id":w["logical_id"],"name":w["name"],"active":w["active"],
                "scope":w["scope"],"organization_evidence":w["organization_evidence"]});
            summaries.push(summary);
            if category == "unresolved" {
                if !w.as_object().is_some_and(|o| o.len() == 7)
                    || !matches!(
                        w["reason"].as_str(),
                        Some("not_observed" | "upstream_error")
                    )
                {
                    return false;
                }
            } else {
                let Some(ids) = w["query_ids"].as_array() else {
                    return false;
                };
                if !valid_selected_definition(w)
                    || ids.contains(&p["id"]) != (category == "references")
                {
                    return false;
                }
            }
        }
    }
    summaries.len() <= 32
        && d["inventory_count"] == json!(summaries.len())
        && valid_selected_watchers(
            &json!({"selected_tenant_id":p["selected_tenant_id"]}),
            &json!({"status":"OK","data":{"selected_tenant_id":p["selected_tenant_id"],"items":summaries,
            "coverage":"explicit_assignment_projection","completeness":"unverified","execution_authority":"unverified"}}),
            false,
        )
}

// Private, exact Case comment input; only trusted Artifact admission can
// enter the effect executor. This parser alone confers no authority.
/// The comment as the product shows it: this Case, tenant and person, this analysis, one ID.
fn comment_witness(p: &Value, d: &Value, assigned_id: Option<&str>, result: &Value) -> bool {
    let found = &result["data"];
    found["assigned_id"].as_str().is_some_and(valid_id)
        && assigned_id.is_some_and(|id| found["assigned_id"] == id)
        && found["other_comments_unchanged"].is_boolean()
        && *result
            == json!({"status":"OK","data":{"id":p["id"],"assigned_id":found["assigned_id"],
                "tenant_id":p["selected_tenant_id"],"organization_id":d["organization_id"],
                "analysis_sha256":p["analysis_sha256"],"identity_binding":d["identity_binding"],
                "other_comments_unchanged":found["other_comments_unchanged"]}})
}

fn valid_case_comment_input(p: &Value) -> bool {
    let Some(comment) = p["comment"].as_str() else {
        return false;
    };
    let Some(artifact) = p["analysis_sha256"].as_str().filter(|s| revision(s)) else {
        return false;
    };
    p.as_object().is_some_and(|o|o.len()==6)
        && p["id"].as_str().is_some_and(valid_id)
        && p["selected_tenant_id"].as_str().is_some_and(super::valid_selected_tenant)
        && ["relation_revision","inventory_sha256"].iter().all(|k|p[*k].as_str().is_some_and(revision))
        && comment.len()<=4000
        && !comment.chars().any(|c| c.is_control() && c!='\n' && c!='\t')
        && comment.starts_with(&format!("DataRelay Reach | External AI assessment (not native AI verdict)\nArtifact SHA-256: {artifact}\n"))
}
fn valid_case_comment_plan(site: &Site, p: &Value, result: &Value) -> bool {
    let d = &result["data"];
    let body = json!({"comment":p["comment"]});
    eligible(site)
        && valid_case_comment_input(p)
        && result.as_object().is_some_and(|o| o.len() == 2)
        && result["status"] == "NATIVE_PLAN"
        && d.as_object().is_some_and(|o| o.len() == 12)
        && d["body"] == body
        && serde_json::to_string(&body).ok().as_deref() == d["body_json"].as_str()
        && d["tenant_id"] == p["selected_tenant_id"]
        && d["organization_id"]
            .as_str()
            .is_some_and(|s| bounded(s, 256))
        && [
            "case_revision",
            "comments_revision",
            "build_revision",
            "registry_revision",
            "identity_binding",
            "relation_revision",
            "analysis_sha256",
            "inventory_sha256",
        ]
        .iter()
        .all(|k| d[*k].as_str().is_some_and(revision))
        && ["relation_revision", "analysis_sha256", "inventory_sha256"]
            .iter()
            .all(|k| d[*k] == p[*k])
}
fn valid_case_comment_reconcile(site: &Site, p: &Value, result: &Value) -> bool {
    let mut input = p.clone();
    let Some(map) = input.as_object_mut() else {
        return false;
    };
    for k in [
        "assigned_id",
        "build_revision",
        "organization_id",
        "case_revision",
        "comments_revision",
        "identity_binding",
        "registry_revision",
    ] {
        map.remove(k);
    }
    eligible(site)
        && valid_case_comment_input(&input)
        && p.as_object().is_some_and(|o| o.len() == 13)
        && (p["assigned_id"].is_null() || p["assigned_id"].as_str().is_some_and(valid_id))
        && p["organization_id"]
            .as_str()
            .is_some_and(|s| bounded(s, 256))
        && [
            "build_revision",
            "case_revision",
            "comments_revision",
            "identity_binding",
            "registry_revision",
        ]
        .iter()
        .all(|k| p[*k].as_str().is_some_and(revision))
        && comment_witness(p, p, p["assigned_id"].as_str(), result)
}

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
    if matches!(
        operation,
        Some(
            "internal.work.tenant.verify"
                | "internal.soc.admission.verify"
                | "internal.ath.selected_inventory"
                | "internal.ath.selected_detail"
                | "internal.soc.selected_cases"
                | "internal.soc.selected_case_inventory"
                | "internal.soc.selected_alerts"
                | "internal.soc.selected_alert"
                | "internal.soc.selected_alert_sources"
                | "internal.ath.selected_lifecycle"
                | super::lookup::OPERATION
        )
    ) && body["status"] == "OK"
        && body["data"]["selected_tenant_id"].is_string()
        && body["data"]["selected_tenant_id"] != input["parameters"]["selected_tenant_id"]
    {
        return PageOutcome::Bare(tools::status("FORBIDDEN"));
    }
    let exact_page = || pages.iter().any(|id| id == page);
    if matches!(
        operation,
        Some(
            "query.saved.list"
                | "query.saved.detail"
                | "alert.watcher.list"
                | "alert.watcher.detail"
                | "ath.run.history"
                | "query.saved.definition"
                | "ath.definition.read"
                | "internal.query.selected_definition"
                | "internal.ath.selected_references"
        )
    ) && body["status"] != "OK"
    {
        let status = body["status"].as_str().filter(|s| {
            matches!(
                *s,
                "AUTH_REQUIRED"
                    | "UNSUPPORTED_BUILD"
                    | "DEFINITION_UNSUPPORTED"
                    | "READING_UNFINISHED"
                    | "OPERATION_UNAVAILABLE_ON_BUILD"
                    | "FORBIDDEN"
                    | "CONFLICT"
                    | "NOT_OBSERVED"
                    | "REVISION_CHANGED"
                    | "INVALID_INPUT"
                    | "UPSTREAM_ERROR"
                    | "LIMIT_EXCEEDED"
                    | "DEADLINE_REACHED"
                    | "BROWSER_BUSY"
                    | "ROUTE_UNAVAILABLE"
            )
        });
        return PageOutcome::Bare(tools::status(if exact_page() && eligible(site) {
            status.unwrap_or("UPSTREAM_ERROR")
        } else {
            "UPSTREAM_ERROR"
        }));
    }
    if operation == Some(super::config_review::INGESTION_OBSERVE) {
        if !exact_page()
            || !eligible(site)
            || !super::config_review::valid_ingestion_parameters(&input["parameters"])
        {
            return PageOutcome::Bare(tools::status("UPSTREAM_ERROR"));
        }
        if body["status"] == "OK" {
            return if super::config_review::valid_ingestion_result(&input["parameters"], body) {
                outcome
            } else {
                PageOutcome::Bare(tools::status("UPSTREAM_ERROR"))
            };
        }
        let code = body["status"]
            .as_str()
            .filter(|s| {
                matches!(
                    *s,
                    "AUTH_REQUIRED"
                        | "UNSUPPORTED_BUILD"
                        | "OPERATION_UNAVAILABLE_ON_BUILD"
                        | "FORBIDDEN"
                        | "NOT_OBSERVED"
                        | "REVISION_CHANGED"
                        | "INVALID_INPUT"
                        | "UPSTREAM_ERROR"
                        | "LIMIT_EXCEEDED"
                        | "DEADLINE_REACHED"
                        | "BROWSER_BUSY"
                        | "ROUTE_UNAVAILABLE"
                )
            })
            .unwrap_or("UPSTREAM_ERROR");
        return PageOutcome::Bare(tools::status(code));
    }
    let valid = match (operation, body["status"].as_str()) {
        (Some("internal.work.tenant.verify" | "internal.soc.admission.verify"), Some("OK")) => {
            let p = &input["parameters"];
            let d = &body["data"];
            exact_page()
                && eligible(site)
                // By name too, when a name was asked for: the worker compared both in one read.
                && p.as_object().is_some_and(|o| {
                    o.len() == 1
                        || o.len() == 2
                            && operation == Some("internal.work.tenant.verify")
                            && o.get("tenant_name").is_some_and(Value::is_string)
                })
                && p["selected_tenant_id"]
                    .as_str()
                    .is_some_and(super::valid_selected_tenant)
                && matches!(d["role"].as_str(), Some("root" | "partner" | "tenant"))
                && *body
                    == json!({"status":"OK","data":{"selected_tenant_id":p["selected_tenant_id"],
                    "role":d["role"],"source":"native_roster","authorization":"unverified"}})
        }
        (
            Some("internal.work.tenant.verify" | "internal.soc.admission.verify"),
            Some("UNCHANGED" | "NATIVE_PLAN"),
        ) => false,
        (Some(PLAN), Some("NATIVE_PLAN")) => {
            exact_page() && AthPlan::parse(site, &input["parameters"], body).is_ok()
        }
        (Some(PLAN), Some("UNCHANGED")) => {
            exact_page()
                && eligible(site)
                && serde_json::from_value::<Schedule>(input["parameters"].clone()).is_ok_and(|p| {
                    p.valid()
                        && !p.changed()
                        && *body
                            == json!({"status":"UNCHANGED","data":{"id":p.id,"name":p.name,
                        "active":p.desired_active(),"interval_minutes":p.interval_minutes}})
                })
        }
        (Some(RECONCILE), Some("OK")) => {
            exact_page()
                && eligible(site)
                && recovery_parameters(&input["parameters"])
                    .is_ok_and(|(p, rev)| WitnessData::parse(&p, &rev, body).is_ok())
        }
        (
            Some(op @ (CREATE_ATH_PLAN | CREATE_QUERY_PLAN | CREATE_DETECTION_PLAN)),
            Some("NATIVE_PLAN"),
        ) => exact_page() && CreationPlan::parse(site, op, &input["parameters"], body).is_ok(),
        (
            Some(CREATE_ATH_PLAN | CREATE_QUERY_PLAN | CREATE_DETECTION_PLAN),
            Some("OK" | "UNCHANGED"),
        ) => false,
        (Some("internal.config.detection.create.reconcile"), Some("OK")) => {
            let p = &input["parameters"];
            exact_page()
                && eligible(site)
                && p.as_object().is_some_and(|m| m.len() == 6)
                && valid_creation_input(CREATE_DETECTION_PLAN, &json!({"name":p["name"]}))
                && p["assigned_id"].as_str().is_some_and(valid_id)
                && p["organization_id"]
                    .as_str()
                    .is_some_and(|s| bounded(s, 256) && !s.trim().is_empty())
                && ["build_revision", "registry_revision", "identity_binding"]
                    .iter()
                    .all(|k| p[*k].as_str().is_some_and(revision))
                && *body
                    == json!({"status":"OK","data":{"id":p["assigned_id"],"build_revision":p["build_revision"],"organization_id":p["organization_id"],"identity_binding":p["identity_binding"],"registry_revision":p["registry_revision"]}})
        }
        (Some("internal.config.detection.create.reconcile"), Some("UNCHANGED" | "NATIVE_PLAN")) => {
            false
        }
        (Some("internal.ath.manual.plan"), Some("NATIVE_PLAN")) => {
            exact_page() && valid_manual_plan(site, &input["parameters"], body)
        }
        (Some("internal.ath.manual.plan"), Some("OK" | "UNCHANGED")) => false,
        (Some(op @ ("internal.query.saved.test" | "internal.ath.query.preview")), Some("OK")) => {
            let p = &input["parameters"];
            let d = &body["data"];
            let ath = op == "internal.ath.query.preview";
            let profile = p.get("profile_revision");
            let extra = usize::from(profile.is_some());
            exact_page()
                && eligible(site)
                && body.as_object().is_some_and(|o| o.len() == 2)
                && p.as_object()
                    .is_some_and(|o| o.len() == (if ath { 5 } else { 4 }) + extra)
                && d.as_object()
                    .is_some_and(|o| o.len() == (if ath { 11 } else { 7 }) + extra)
                && p["id"].as_str().is_some_and(valid_id)
                && p["query_revision"].as_str().is_some_and(revision)
                && d["id"] == p["id"]
                && d["query_revision"] == p["query_revision"]
                && profile.is_none_or(|v| v.as_str().is_some_and(revision))
                && d.get("profile_revision") == profile
                && d["window_start"] == p["start"]
                && d["window_end"] == p["end"]
                && p["start"]
                    .as_u64()
                    .zip(p["end"].as_u64())
                    .is_some_and(|(s, e)| super::valid_preview_window(s, e))
                && d["completeness"] == "unverified"
                && d["reported_total"]
                    .as_u64()
                    .is_some_and(|n| n <= MAX_SAFE && d["match_observed"] == json!(n > 0))
                && (!ath
                    || (p["definition_revision"].as_str().is_some_and(revision)
                        && d["definition_revision"] == p["definition_revision"]
                        && d["query_id"].as_str().is_some_and(valid_id)
                        && d["minimum_hits"].as_u64().is_some_and(|h| {
                            h > 0
                                && h <= MAX_SAFE
                                && d["threshold_met"]
                                    == json!(d["reported_total"].as_u64().is_some_and(|n| n >= h))
                        })))
        }
        (Some("internal.query.saved.test" | "internal.ath.query.preview"), Some("UNCHANGED")) => {
            false
        }
        (Some("internal.soc.case_comment.plan"), Some("NATIVE_PLAN")) => {
            exact_page() && valid_case_comment_plan(site, &input["parameters"], body)
        }
        (Some("internal.soc.case_comment.plan"), Some("OK" | "UNCHANGED")) => false,
        (Some("internal.soc.case_comment.reconcile"), Some("OK")) => {
            exact_page() && valid_case_comment_reconcile(site, &input["parameters"], body)
        }
        (Some("internal.soc.case_comment.reconcile"), Some("UNCHANGED")) => false,
        (Some(object_change::PLAN), Some("NATIVE_PLAN")) => {
            exact_page() && object_change::valid_plan(site, &input["parameters"], body)
        }
        (Some(object_change::RECONCILE), Some("OK")) => {
            exact_page() && object_change::valid_recovery(site, &input["parameters"], body)
        }
        (Some(object_change::PLAN | object_change::RECONCILE), Some("OK" | "NATIVE_PLAN")) => false,
        (Some("internal.config.traffic.inspect"), Some("OK")) => {
            let p = &input["parameters"];
            let d = &body["data"];
            exact_page()
                && eligible(site)
                && p.as_object().is_some_and(|m| m.len() == 3)
                && p["id"] == d["id"]
                && p["kind"] == d["kind"]
                && p["cust_id"] == d["tenant_id"]
                && traffic_config::valid_kind(&p["kind"])
                && body.as_object().is_some_and(|m| m.len() == 2)
                && d.as_object().is_some_and(|m| m.len() == 7)
                && sensor_config::valid_projection(d, "definition_revision")
        }
        (Some("internal.config.traffic.plan"), Some("NATIVE_PLAN")) => {
            exact_page() && traffic_config::valid_plan(site, &input["parameters"], body)
        }
        (Some("internal.config.traffic.reconcile"), Some("OK")) => {
            let p = &input["parameters"];
            exact_page()
                && eligible(site)
                && p.as_object().is_some_and(|m| m.len() == 9)
                && traffic_config::valid_kind(&p["kind"])
                && sensor_config::valid_projection(p, "desired_revision")
                && ["identity_binding", "registry_revision"]
                    .iter()
                    .all(|k| p[*k].as_str().is_some_and(revision))
                && *body == json!({"status":"OK","data":p})
        }
        (
            Some(
                "internal.config.traffic.inspect"
                | "internal.config.traffic.plan"
                | "internal.config.traffic.reconcile",
            ),
            Some("OK" | "UNCHANGED" | "NATIVE_PLAN"),
        ) => false,
        (Some("internal.config.enrichment.inspect"), Some("OK")) => {
            let p = &input["parameters"];
            let d = &body["data"];
            exact_page()
                && eligible(site)
                && p.as_object().is_some_and(|m| {
                    if p["id"] == "custom-geo" {
                        m.len() == 2 && enrichment_config::valid_ip(&p["ip"]) && p["ip"] == d["ip"]
                    } else {
                        m.len() == 1
                    }
                })
                && p["id"] == d["id"]
                && enrichment_config::valid_id(&p["id"])
                && body.as_object().is_some_and(|m| m.len() == 2)
                && d.as_object()
                    .is_some_and(|m| m.len() == if p["id"] == "custom-geo" { 7 } else { 6 })
                && sensor_config::valid_projection(d, "definition_revision")
        }
        (Some("internal.config.enrichment.plan"), Some("NATIVE_PLAN")) => {
            exact_page() && enrichment_config::valid_plan(site, &input["parameters"], body)
        }
        (Some("internal.config.enrichment.reconcile"), Some("OK")) => {
            let p = &input["parameters"];
            exact_page()
                && eligible(site)
                && p.as_object().is_some_and(|m| {
                    if p["id"] == "custom-geo" {
                        m.len() == 9 && enrichment_config::valid_ip(&p["ip"])
                    } else {
                        m.len() == 8
                    }
                })
                && enrichment_config::valid_id(&p["id"])
                && sensor_config::valid_projection(p, "desired_revision")
                && ["identity_binding", "registry_revision"]
                    .iter()
                    .all(|k| p[*k].as_str().is_some_and(revision))
                && *body == json!({"status":"OK","data":p})
        }
        (
            Some(
                "internal.config.enrichment.inspect"
                | "internal.config.enrichment.plan"
                | "internal.config.enrichment.reconcile",
            ),
            Some("OK" | "UNCHANGED" | "NATIVE_PLAN"),
        ) => false,
        (Some("internal.config.detection.inspect"), Some("OK")) => {
            let p = &input["parameters"];
            let d = &body["data"];
            exact_page()
                && eligible(site)
                && p.as_object()
                    .is_some_and(|m| m.len() == 1 || m.len() == 2 && p["kind"] == "assign")
                && p["id"] == d["id"]
                && body.as_object().is_some_and(|m| m.len() == 2)
                && d.as_object().is_some_and(|m| m.len() == 5)
                && detection_config::valid_projection(d, "definition_revision")
        }
        (Some("internal.config.detection.plan"), Some("NATIVE_PLAN")) => {
            exact_page() && detection_config::valid_plan(site, &input["parameters"], body)
        }
        (Some("internal.config.detection.reconcile"), Some("OK")) => {
            let p = &input["parameters"];
            exact_page()
                && eligible(site)
                && p.as_object()
                    .is_some_and(|m| m.len() == 7 || m.len() == 8 && p["kind"] == "assign")
                && detection_config::valid_projection(p, "desired_revision")
                && ["identity_binding", "registry_revision"]
                    .iter()
                    .all(|k| p[*k].as_str().is_some_and(revision))
                && *body == json!({"status":"OK","data":p})
        }
        (
            Some(
                "internal.config.detection.inspect"
                | "internal.config.detection.plan"
                | "internal.config.detection.reconcile",
            ),
            Some("OK" | "UNCHANGED" | "NATIVE_PLAN"),
        ) => false,
        (Some("internal.config.receiver.inspect"), Some("OK")) => {
            let p = &input["parameters"];
            let d = &body["data"];
            exact_page()
                && eligible(site)
                && p.as_object().is_some_and(|m| m.len() == 2)
                && p["id"] == d["id"]
                && p["selected_tenant_id"] == d["tenant_id"]
                && body.as_object().is_some_and(|m| m.len() == 2)
                && d.as_object().is_some_and(|m| m.len() == 6)
                && sensor_config::valid_projection(d, "definition_revision")
        }
        (Some("internal.config.receiver.plan"), Some("NATIVE_PLAN")) => {
            exact_page() && receiver_config::valid_plan(site, &input["parameters"], body)
        }
        (Some("internal.config.receiver.reconcile"), Some("OK")) => {
            let p = &input["parameters"];
            exact_page()
                && eligible(site)
                && p.as_object().is_some_and(|m| m.len() == 8)
                && sensor_config::valid_projection(p, "desired_revision")
                && ["identity_binding", "registry_revision"]
                    .iter()
                    .all(|k| p[*k].as_str().is_some_and(revision))
                && *body == json!({"status":"OK","data":p})
        }
        (
            Some(
                "internal.config.receiver.inspect"
                | "internal.config.receiver.plan"
                | "internal.config.receiver.reconcile",
            ),
            Some("OK" | "UNCHANGED" | "NATIVE_PLAN"),
        ) => false,
        (Some("internal.config.connector.inspect"), Some("OK")) => {
            let p = &input["parameters"];
            let d = &body["data"];
            exact_page()
                && eligible(site)
                && p.as_object().is_some_and(|m| m.len() == 1)
                && p["id"] == d["id"]
                && body.as_object().is_some_and(|m| m.len() == 2)
                && d.as_object().is_some_and(|m| m.len() == 6)
                && sensor_config::valid_projection(d, "definition_revision")
        }
        (Some("internal.config.connector.plan"), Some("NATIVE_PLAN")) => {
            exact_page() && connector_config::valid_plan(site, &input["parameters"], body)
        }
        (Some("internal.config.connector.reconcile"), Some("OK")) => {
            let p = &input["parameters"];
            exact_page()
                && eligible(site)
                && p.as_object().is_some_and(|m| m.len() == 8)
                && sensor_config::valid_projection(p, "desired_revision")
                && ["identity_binding", "registry_revision"]
                    .iter()
                    .all(|k| p[*k].as_str().is_some_and(revision))
                && *body == json!({"status":"OK","data":p})
        }
        (
            Some(
                "internal.config.connector.inspect"
                | "internal.config.connector.plan"
                | "internal.config.connector.reconcile",
            ),
            Some("OK" | "UNCHANGED" | "NATIVE_PLAN"),
        ) => false,
        (Some("internal.config.sensor_profile.inspect"), Some("OK")) => {
            let p = &input["parameters"];
            let d = &body["data"];
            exact_page()
                && eligible(site)
                && p.as_object().is_some_and(|m| m.len() == 1)
                && p["id"] == d["id"]
                && body.as_object().is_some_and(|m| m.len() == 2)
                && d.as_object().is_some_and(|m| m.len() == 6)
                && sensor_config::valid_projection(d, "definition_revision")
        }
        (Some("internal.config.sensor_profile.plan"), Some("NATIVE_PLAN")) => {
            exact_page() && sensor_config::valid_plan(site, &input["parameters"], body)
        }
        (Some("internal.config.sensor_profile.reconcile"), Some("OK")) => {
            let p = &input["parameters"];
            exact_page()
                && eligible(site)
                && p.as_object().is_some_and(|m| m.len() == 8)
                && sensor_config::valid_projection(p, "desired_revision")
                && ["identity_binding", "registry_revision"]
                    .iter()
                    .all(|k| p[*k].as_str().is_some_and(revision))
                && *body == json!({"status":"OK","data":p})
        }
        (
            Some(
                "internal.config.sensor_profile.inspect"
                | "internal.config.sensor_profile.plan"
                | "internal.config.sensor_profile.reconcile",
            ),
            Some("OK" | "UNCHANGED" | "NATIVE_PLAN"),
        ) => false,
        (Some("internal.config.log_source.inspect"), Some("OK")) => {
            let p = &input["parameters"];
            let d = &body["data"];
            exact_page()
                && eligible(site)
                && p.as_object().is_some_and(|m| m.len() == 1)
                && p["id"] == d["id"]
                && body.as_object().is_some_and(|m| m.len() == 2)
                && d.as_object().is_some_and(|m| m.len() == 12)
                && valid_log_source_projection(d, "definition_revision")
        }
        (Some("internal.config.log_source.plan"), Some("NATIVE_PLAN")) => {
            exact_page() && valid_log_source_plan(site, &input["parameters"], body)
        }
        (Some("internal.config.log_source.reconcile"), Some("OK")) => {
            let p = &input["parameters"];
            exact_page()
                && eligible(site)
                && p.as_object().is_some_and(|m| m.len() == 14)
                && valid_log_source_projection(p, "desired_revision")
                && ["identity_binding", "registry_revision"]
                    .iter()
                    .all(|k| p[*k].as_str().is_some_and(revision))
                && *body == json!({"status":"OK","data":p})
        }
        (
            Some(
                "internal.config.log_source.inspect"
                | "internal.config.log_source.plan"
                | "internal.config.log_source.reconcile",
            ),
            Some("OK" | "UNCHANGED" | "NATIVE_PLAN"),
        ) => false,
        (Some("internal.config.sensor_assignment.plan"), Some("NATIVE_PLAN")) => {
            exact_page() && valid_sensor_assignment_plan(site, &input["parameters"], body)
        }
        (Some("internal.config.sensor_assignment.reconcile"), Some("OK")) => {
            exact_page() && valid_sensor_assignment_reconcile(site, &input["parameters"], body)
        }
        (
            Some(
                "internal.config.sensor_assignment.plan"
                | "internal.config.sensor_assignment.reconcile",
            ),
            Some("OK" | "UNCHANGED" | "NATIVE_PLAN"),
        ) => false,
        (Some("internal.config.watchlist.inspect"), Some("OK")) => {
            let p = &input["parameters"];
            let d = &body["data"];
            exact_page()
                && eligible(site)
                && p.as_object().is_some_and(|m| m.len() == 1)
                && p["id"] == d["id"]
                && body.as_object().is_some_and(|m| m.len() == 2)
                && d.as_object().is_some_and(|m| m.len() == 8)
                && valid_watchlist_projection(d, "definition_revision")
        }
        (Some("internal.config.watchlist.plan"), Some("NATIVE_PLAN")) => {
            exact_page() && valid_watchlist_plan(site, &input["parameters"], body)
        }
        (Some("internal.config.watchlist.reconcile"), Some("OK")) => {
            let p = &input["parameters"];
            exact_page()
                && eligible(site)
                && p.as_object().is_some_and(|m| m.len() == 10)
                && valid_watchlist_projection(p, "desired_revision")
                && ["identity_binding", "registry_revision"]
                    .iter()
                    .all(|k| p[*k].as_str().is_some_and(revision))
                && *body == json!({"status":"OK","data":p})
        }
        (
            Some(
                "internal.config.watchlist.inspect"
                | "internal.config.watchlist.plan"
                | "internal.config.watchlist.reconcile",
            ),
            Some("OK" | "UNCHANGED" | "NATIVE_PLAN"),
        ) => false,
        (Some("internal.query.rename.plan"), Some("NATIVE_PLAN")) => {
            exact_page() && valid_rename_plan(site, &input["parameters"], body)
        }
        (Some("internal.query.rename.plan"), Some("OK" | "UNCHANGED")) => false,
        (
            Some(
                op @ ("query.saved.list"
                | "query.saved.detail"
                | "alert.watcher.list"
                | "alert.watcher.detail"
                | "ath.run.history"
                | "query.saved.definition"
                | "ath.definition.read"),
            ),
            Some("OK"),
        ) => exact_page() && eligible(site) && valid_fixed_ath_leaf(op, &input["parameters"], body),
        (Some("internal.query.selected_definition"), Some("OK")) => {
            let p = &input["parameters"];
            exact_page()
                && eligible(site)
                && p.as_object().is_some_and(|o| o.len() == 2)
                && p["id"].as_str().is_some_and(valid_id)
                && p["selected_tenant_id"]
                    .as_str()
                    .is_some_and(super::valid_selected_tenant)
                && body.as_object().is_some_and(|o| o.len() == 2)
                && valid_selected_query_definition(p, &body["data"])
        }
        (Some("internal.ath.selected_references"), Some("OK")) => {
            exact_page() && eligible(site) && valid_selected_references(&input["parameters"], body)
        }
        (Some("internal.query.selected_review"), Some("OK")) => {
            exact_page()
                && eligible(site)
                && valid_selected_query_review(&input["parameters"], body)
        }
        (Some("internal.query.selected_review"), Some("UNCHANGED")) => false,
        (Some("internal.ath.selected_lifecycle"), Some("OK")) => {
            exact_page() && eligible(site) && valid_selected_lifecycle(&input["parameters"], body)
        }
        (Some("internal.ath.selected_lifecycle"), Some("UNCHANGED")) => false,
        (Some("internal.ath.lifecycle"), Some("OK")) => {
            exact_page() && eligible(site) && valid_ath_lifecycle(&input["parameters"], body)
        }
        (Some("internal.ath.lifecycle"), Some("UNCHANGED")) => false,
        (
            Some(op @ ("internal.query.selected_inventory" | "internal.query.selected_detail")),
            Some("OK"),
        ) => {
            exact_page()
                && eligible(site)
                && valid_selected_inventory(
                    &input["parameters"],
                    body,
                    op == "internal.query.selected_detail",
                )
        }
        (
            Some("internal.query.selected_inventory" | "internal.query.selected_detail"),
            Some("UNCHANGED"),
        ) => false,
        (
            Some(op @ ("internal.ath.selected_inventory" | "internal.ath.selected_detail")),
            Some("OK"),
        ) => {
            exact_page()
                && eligible(site)
                && valid_selected_watchers(
                    &input["parameters"],
                    body,
                    op == "internal.ath.selected_detail",
                )
        }
        (
            Some("internal.ath.selected_inventory" | "internal.ath.selected_detail"),
            Some("UNCHANGED"),
        ) => false,
        (Some("internal.query.dependencies"), Some("OK")) => {
            exact_page() && eligible(site) && valid_query_dependencies(&input["parameters"], body)
        }
        (Some("internal.query.dependencies"), Some("UNCHANGED")) => false,
        (Some(super::lookup::OPERATION), Some("OK")) => {
            exact_page()
                && eligible(site)
                && super::lookup::valid_result(&input["parameters"], body)
        }
        (Some(super::lookup::OPERATION), Some("UNCHANGED")) => false,
        (Some(op), Some("OK")) if super::soc::operation(op) => {
            exact_page()
                && eligible(site)
                && super::soc::valid_result(op, &input["parameters"], body)
        }
        (Some(op), Some("UNCHANGED")) if super::soc::operation(op) => false,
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

    #[test]
    fn unsupported_build_is_redacted_and_page_bound() {
        let site = site(
            "fixture",
            "https://fixture.invalid",
            Kind::Dp,
            Some("fixture"),
        );
        for (page, code, expected) in [
            ("page", "UNSUPPORTED_BUILD", "UNSUPPORTED_BUILD"),
            ("other", "UNSUPPORTED_BUILD", "UPSTREAM_ERROR"),
            (
                "page",
                "OPERATION_UNAVAILABLE_ON_BUILD",
                "OPERATION_UNAVAILABLE_ON_BUILD",
            ),
            ("other", "OPERATION_UNAVAILABLE_ON_BUILD", "UPSTREAM_ERROR"),
        ] {
            let outcome = validate_inspection(
                &site,
                "page",
                &json!({"operation":"query.saved.list"}),
                PageOutcome::Done {
                    body: json!({"status":code,"data":"private"}),
                    pages: vec![page.into()],
                },
            );
            assert!(
                matches!(outcome, PageOutcome::Bare(body) if body == json!({"status":expected}))
            );
        }
    }

    #[test]
    fn work_tenant_proof_requires_exact_page_roster_and_unverified_authority() {
        let site = site(
            "fixture",
            "https://fixture.invalid",
            Kind::Dp,
            Some("fixture"),
        );
        for operation in [
            "internal.work.tenant.verify",
            "internal.soc.admission.verify",
        ] {
            let input =
                json!({"operation":operation,"parameters":{"selected_tenant_id":"tenant-a"}});
            let body = json!({"status":"OK","data":{"selected_tenant_id":"tenant-a","role":"root","source":"native_roster","authorization":"unverified"}});
            let check = |body: Value, page: &str| {
                validate_inspection(
                    &site,
                    "page",
                    &input,
                    PageOutcome::Done {
                        body,
                        pages: vec![page.into()],
                    },
                )
            };
            assert!(matches!(
                check(body.clone(), "page"),
                PageOutcome::Done { .. }
            ));
            for (key, value) in [
                ("selected_tenant_id", json!("tenant-b")),
                ("source", json!("ui")),
                ("authorization", json!("granted")),
                ("role", json!("unknown")),
            ] {
                let mut bad = body.clone();
                bad["data"][key] = value;
                assert!(matches!(check(bad, "page"), PageOutcome::Bare(_)));
            }
            assert!(matches!(check(body, "foreign-page"), PageOutcome::Bare(_)));
        }
    }

    #[test]
    fn ath_leaf_routes_independently_reject_substituted_projection() {
        let site = site(
            "fixture",
            "https://fixture.invalid",
            Kind::Dp,
            Some("fixture"),
        );
        let rev = "a".repeat(64);
        let query = json!({"id":"query-1","name":"Fixture query"});
        let watcher = json!({"id":"watcher-1","name":"Fixture ATH","active":false});
        let conditions = json!({"modifier":"or","conditions":[{"modifier":"and","conditions":[
            {"field":"event_type","type":"string","op":"==","value":["dns"]}]}]});
        let selected_id = "0123456789abcdef01234567";
        let selected = json!({"id":selected_id,"logical_id":"Selected ATH","name":"Fixture ATH","active":false,
            "scope":"selected","organization_evidence":"matched","definition_revision":rev,
            "definition_kind":"single_query_threshold_actionless","query_ids":["query-1"],
            "interval_minutes":5,"minimum_hits":2});
        let scenarios = [
            (
                "query.saved.list",
                json!({}),
                json!({"items":[query],"completeness":"unverified"}),
            ),
            ("query.saved.detail", json!({"id":"query-1"}), query.clone()),
            (
                "alert.watcher.list",
                json!({}),
                json!({"items":[watcher],"completeness":"unverified"}),
            ),
            (
                "alert.watcher.detail",
                json!({"id":"watcher-1"}),
                watcher.clone(),
            ),
            (
                "ath.run.history",
                json!({"id":"watcher-1","kind":"manual"}),
                json!({"id":"watcher-1","kind":"manual","start_ts":1000,"end_ts":2000,"stages":{"input":"success","action":"skipped"}}),
            ),
            (
                "query.saved.definition",
                json!({"id":"query-1"}),
                json!({"id":"query-1","name":"Fixture query","conditions":conditions,"definition_revision":rev,"semantics":"unverified"}),
            ),
            (
                "ath.definition.read",
                json!({"id":"watcher-1"}),
                json!({"id":"watcher-1","name":"Fixture ATH","active":false,"query_id":"query-1","interval_minutes":5,
                    "minimum_hits":2,"definition_revision":rev,"definition_kind":"single_query_threshold_actionless"}),
            ),
            (
                "internal.query.selected_definition",
                json!({"selected_tenant_id":"tenant-a","id":"query-1"}),
                json!({"selected_tenant_id":"tenant-a","id":"query-1","name":"Fixture query","scope":"selected",
                    "conditions":conditions,"definition_revision":rev,"build_revision":rev,"execution_shape":"bare_conditions",
                    "semantics":"unverified","execution_authority":"unverified"}),
            ),
            (
                "internal.ath.selected_references",
                json!({"selected_tenant_id":"tenant-a","id":selected_id}),
                json!({"selected_tenant_id":"tenant-a","definition":selected,"snapshot":"non_atomic","completeness":"unverified","execution_authority":"unverified"}),
            ),
        ];
        for (op, parameters, data) in scenarios {
            let input = json!({"operation":op,"parameters":parameters});
            let check = |body: Value, page: &str| {
                validate_inspection(
                    &site,
                    "page",
                    &input,
                    PageOutcome::Done {
                        body,
                        pages: vec![page.into()],
                    },
                )
            };
            let good = json!({"status":"OK","data":data});
            assert!(
                matches!(check(good.clone(), "page"), PageOutcome::Done { .. }),
                "{op}: {good}"
            );
            let bad = |body| {
                assert!(
                    matches!(check(body,"page"),PageOutcome::Bare(ref v) if v == &json!({"status":"UPSTREAM_ERROR"})),
                    "{op}"
                )
            };
            assert!(
                matches!(check(good.clone(), "foreign-page"), PageOutcome::Bare(_)),
                "{op}"
            );
            let mut extra = good.clone();
            extra["data"]["tenant_secret"] = json!("foreign");
            bad(extra);
            let mut modified = good.clone();
            match op {
                "query.saved.list" | "alert.watcher.list" => {
                    modified["data"]["items"] = json!([data["items"][0], data["items"][0]]);
                }
                "ath.run.history" => modified["data"]["end_ts"] = json!(999),
                "query.saved.definition" => {
                    modified["data"]["conditions"]["conditions"][0]["conditions"][0]
                        ["caseSensitive"] = json!(false)
                }
                "ath.definition.read" => modified["data"]["minimum_hits"] = json!(0),
                "internal.query.selected_definition" => {
                    modified["data"]["selected_tenant_id"] = json!("tenant-b")
                }
                "internal.ath.selected_references" => {
                    modified["data"]["definition"]["query_ids"] = json!(["query-1", "query-1"])
                }
                _ => modified["data"]["id"] = json!("foreign"),
            }
            bad(modified);
            bad(json!({"status":"UNCHANGED","data":data}));
            assert!(
                matches!(check(json!({"status":"FORBIDDEN","data":{"tenant_secret":"foreign"}}),"page"),
                PageOutcome::Bare(ref v) if v == &json!({"status":"FORBIDDEN"})),
                "{op}"
            );
        }
    }

    #[test]
    fn selected_lab_flat_conditions_remain_extended_unqualified_evidence() {
        let tree = json!({"modifier":"and","conditions":[{"caseSensitive":false,"field":"event_type","op":"==","type":"string","value":["lab-a","lab-b"]}]});
        assert!(selected_condition_evidence(&tree, false));
        assert!(!selected_condition_evidence(&tree, true));
        let mut bad = tree.clone();
        bad["conditions"][0]["unknown"] = json!(true);
        assert!(!selected_condition_evidence(&bad, false));
    }

    #[test]
    fn case_comment_plan_rejects_forged_scope_body_and_receipt() {
        let site = site(
            "fixture",
            "https://fixture.invalid",
            Kind::Dp,
            Some("fixture"),
        );
        let rev = "a".repeat(64);
        let p = json!({"id":"case-1","selected_tenant_id":"tenant-a",
            "comment":format!("DataRelay Reach | External AI assessment (not native AI verdict)\nArtifact SHA-256: {rev}\nSummary"),
            "relation_revision":rev,"analysis_sha256":rev,"inventory_sha256":rev});
        let body = json!({"comment":p["comment"]});
        let result = json!({"status":"NATIVE_PLAN","data":{"body":body,"body_json":serde_json::to_string(&body).unwrap(),
            "tenant_id":"tenant-a","organization_id":"org-a","case_revision":rev,"comments_revision":rev,
            "build_revision":rev,"registry_revision":rev,"identity_binding":rev,"relation_revision":rev,
            "analysis_sha256":rev,"inventory_sha256":rev}});
        assert!(valid_case_comment_plan(&site, &p, &result));
        for (field, value) in [
            ("tenant_id", json!("tenant-b")),
            ("body_json", json!("{}")),
            ("analysis_sha256", json!("b".repeat(64))),
            ("inventory_sha256", json!("c".repeat(64))),
            ("relation_revision", json!("d".repeat(64))),
            ("comments_revision", json!("bad")),
            ("identity_binding", json!("bad")),
            ("organization_id", json!("")),
        ] {
            let mut bad = result.clone();
            bad["data"][field] = value;
            assert!(!valid_case_comment_plan(&site, &p, &bad), "{field}");
        }
    }
    #[tokio::test]
    async fn a_comment_that_could_not_be_read_back_in_time_is_not_sent() {
        struct Transport {
            plan: Value,
            calls: reach_sync::Mutex<Vec<String>>,
        }
        impl NativeScheduleTransport for Transport {
            fn current(&self) -> BoxFuture<'_, bool> {
                Box::pin(async { true })
            }
            fn call(&self, call: PageCall) -> BoxFuture<'_, PageOutcome> {
                Box::pin(async move {
                    self.calls.lock().unwrap().push(call.operation.clone());
                    if call.operation == "native_effect" {
                        return PageOutcome::Timeout;
                    }
                    PageOutcome::Done {
                        body: self.plan.clone(),
                        pages: vec!["p1".into()],
                    }
                })
            }
        }
        let rev = "a".repeat(64);
        let p = json!({"id":"case-1","selected_tenant_id":"tenant-a",
            "comment":format!("DataRelay Reach | External AI assessment (not native AI verdict)\nArtifact SHA-256: {rev}\nSummary"),
            "relation_revision":rev,"analysis_sha256":rev,"inventory_sha256":rev});
        let body = json!({"comment":p["comment"]});
        let plan = json!({"status":"NATIVE_PLAN","data":{"body":body,"body_json":serde_json::to_string(&body).unwrap(),
            "tenant_id":"tenant-a","organization_id":"org-a","case_revision":rev,"comments_revision":rev,
            "build_revision":rev,"registry_revision":rev,"identity_binding":rev,"relation_revision":rev,
            "analysis_sha256":rev,"inventory_sha256":rev}});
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
        for (seconds, status, calls) in [
            (15, "DEADLINE_REACHED", vec!["native_read"]),
            (40, "PENDING", vec!["native_read", "native_effect"]),
        ] {
            let request = Uuid::new_v4();
            let transport = Transport {
                plan: plan.clone(),
                calls: reach_sync::Mutex::new(Vec::new()),
            };
            let answer = ScheduleExecution {
                store: &store,
                ledger: manager.native_ledger(&lease),
                key: &key,
                lease: &lease,
                site: &dp,
                page: "p1",
                request,
                parameters: p.clone(),
                bounds: Bounds {
                    deadline: Instant::now() + std::time::Duration::from_secs(seconds),
                    cancellation: tokio_util::sync::CancellationToken::new(),
                },
            }
            .run_planned_comment(&transport, &plan["data"])
            .await;
            assert_eq!(answer["status"], status);
            assert_eq!(*transport.calls.lock().unwrap(), calls);
            // Nothing is on record when nothing was sent, so the same plan can be used again.
            assert_eq!(
                manager
                    .recover_native(&key, &lease, request)
                    .unwrap()
                    .is_some(),
                status == "PENDING"
            );
        }
    }

    #[test]
    fn selected_query_review_rejects_forged_scope_dependencies_and_preview() {
        let entries: Value = serde_json::from_str(include_str!(
            "../../tests/support/query_creation_profiles.json"
        ))
        .unwrap();
        let profile = &entries[0];
        let pin = profile["revision"].as_str().unwrap();
        let p = json!({"id":"q","selected_tenant_id":"tenant-a","profile_revision":pin});
        let conditions = json!({"modifier":"or","conditions":[{"modifier":"and","conditions":[
            {"field":"event_type","type":"string","op":"==","value":["dns"]},
            {"field":"score","type":"number","op":">=","value":[70]}]}]});
        let watcher = json!({"id":"aaaaaaaaaaaaaaaaaaaaaaaa","logical_id":"Fixture ATH","name":"Fixture ATH","active":false,
            "scope":"selected","organization_evidence":"matched","definition_revision":"a".repeat(64),
            "definition_kind":"single_query_threshold_actionless","query_ids":["q"],"interval_minutes":5,"minimum_hits":2});
        let good = json!({"status":"OK","data":{"selected_tenant_id":"tenant-a",
            "query":{"selected_tenant_id":"tenant-a","id":"q","name":"Fixture query","scope":"selected","conditions":conditions,
                "definition_revision":"b".repeat(64),"build_revision":profile["profile"]["build"],"execution_shape":"bare_conditions",
                "semantics":"unverified","execution_authority":"unverified"},
            "inventory_count":1,"references":[watcher],"other_observed":[],"unresolved":[],
            "preview":{"state":"not_executed","reason":"selected_wire_unverified","profile_revision":pin},
            "snapshot":"non_atomic","completeness":"unverified","execution_authority":"unverified"}});
        assert!(valid_selected_query_review(&p, &good));
        for (pointer, replacement) in [
            ("/data/selected_tenant_id", json!("tenant-b")),
            ("/data/query/selected_tenant_id", json!("tenant-b")),
            ("/data/query/id", json!("other")),
            (
                "/data/query/conditions/conditions/0/conditions/1/value/0",
                json!("70"),
            ),
            (
                "/data/query/conditions/conditions/0/conditions/1/op",
                json!(">"),
            ),
            ("/data/query/build_revision", json!("f".repeat(64))),
            ("/data/query/scope", json!("shared")),
            ("/data/query/execution_shape", json!("extended_definition")),
            ("/data/references/0/query_ids/0", json!("other")),
            ("/data/references/0/minimum_hits", json!(0)),
            ("/data/inventory_count", json!(2)),
            ("/data/preview/state", json!("executed")),
            ("/data/preview/reason", json!("profile_unqualified")),
            ("/data/preview/profile_revision", json!("f".repeat(64))),
            ("/data/execution_authority", json!("granted")),
        ] {
            let mut bad = good.clone();
            *bad.pointer_mut(pointer).unwrap() = replacement;
            assert!(!valid_selected_query_review(&p, &bad), "{pointer}");
        }
        let mut bad = good.clone();
        bad["data"]["query"]["conditions"]["conditions"][0]["conditions"][0]["caseSensitive"] =
            json!(false);
        assert!(!valid_selected_query_review(&p, &bad));
        bad["data"]["query"]["execution_shape"] = json!("extended_definition");
        bad["data"]["preview"]["reason"] = json!("extended_definition");
        assert!(valid_selected_query_review(&p, &bad));
        bad["data"]["query"]["scope"] = json!("shared");
        bad["data"]["preview"]["reason"] = json!("shared_definition");
        assert!(valid_selected_query_review(&p, &bad));
        bad["data"]["other_observed"] = bad["data"]["references"].clone();
        bad["data"]["inventory_count"] = json!(2);
        assert!(!valid_selected_query_review(&p, &bad));
    }

    #[test]
    fn selected_lifecycle_checks_pinned_change_and_query_evidence() {
        let rev = "a".repeat(64);
        let p = json!({"selected_tenant_id":"tenant-a","id":"aaaaaaaaaaaaaaaaaaaaaaaa","desired_active":true,"expected_revision":rev});
        let mut body = json!({"status":"OK","data":{"selected_tenant_id":"tenant-a","definition":{
            "id":"aaaaaaaaaaaaaaaaaaaaaaaa","logical_id":"Shared ATH definition","name":"Shared ATH","active":false,
            "scope":"shared","organization_evidence":"not_returned","definition_revision":rev,
            "definition_kind":"single_query_threshold_actionless","query_ids":["q-shared"],"interval_minutes":5,"minimum_hits":2},
            "queries":[{"id":"q-shared","name":"Shared","scope":"shared","state":"observed","definition_revision":rev}],
            "history":{"state":"observed","scope":"shared","attribution":"unverified","completeness":"unverified","runs":[
                {"kind":"scheduled","run_id_sha256":rev,"config_token_sha256":rev,"start_ts":1,"end_ts":2,"scope_evidence":"history_row_only","stages":{"check":"failure"}}]},
            "desired_active":true,"change_required":true,"wire_contract":"unverified","execution_authority":"unverified",
            "snapshot":"non_atomic","completeness":"unverified"}});
        assert!(valid_selected_lifecycle(&p, &body));
        let run = &mut body["data"]["history"]["runs"][0];
        run["outcome_evidence"] =
            json!({"hits":0,"emitted_events":0,"duration_ms":11,"terminal_skip":"check_failed"});
        assert!(valid_selected_lifecycle(&p, &body));
        body["data"]["history"]["runs"][0]["outcome_evidence"]["emitted_events"] = json!(1);
        assert!(!valid_selected_lifecycle(&p, &body));
        body["data"]["history"]["runs"][0]
            .as_object_mut()
            .unwrap()
            .remove("outcome_evidence");
        body["data"]["change_required"] = json!(false);
        assert!(!valid_selected_lifecycle(&p, &body));
        body["data"]["change_required"] = json!(true);
        body["data"]["queries"][0]["id"] = json!("other");
        assert!(!valid_selected_lifecycle(&p, &body));
        body["data"]["queries"][0] = json!({"id":"q-shared","state":"not_observed"});
        assert!(valid_selected_lifecycle(&p, &body));
        body["data"]["history"]["scope"] = json!("selected");
        assert!(!valid_selected_lifecycle(&p, &body));
        body["data"]["history"]["scope"] = json!("shared");
        let run = body["data"]["history"]["runs"][0].clone();
        body["data"]["history"]["runs"]
            .as_array_mut()
            .unwrap()
            .push(run);
        assert!(!valid_selected_lifecycle(&p, &body));
        body["data"]["history"]["runs"]
            .as_array_mut()
            .unwrap()
            .pop();
        body["data"]["history"]["attribution"] = json!("verified");
        assert!(!valid_selected_lifecycle(&p, &body));
        body["data"]["history"]["attribution"] = json!("unverified");
        body["data"]["wire_contract"] = json!("qualified");
        assert!(!valid_selected_lifecycle(&p, &body));
    }
    #[test]
    fn embedded_conditions_compare_exact_digests_without_authority() {
        let mut w = json!({"definition_kind":"unrecognized","query_ids":["q1"]});
        let mut q = json!({"embedded_conditions":{"embedded_sha256":"a".repeat(64),"saved_sha256":"a".repeat(64),
            "comparison":"exact_match","semantics":"unverified"}});
        assert!(valid_embedded_conditions(&q, &w));
        q["embedded_conditions"]["comparison"] = json!("different");
        assert!(!valid_embedded_conditions(&q, &w));
        q["embedded_conditions"]["saved_sha256"] = json!("b".repeat(64));
        assert!(valid_embedded_conditions(&q, &w));
        w["definition_kind"] = json!("single_query_threshold_actionless");
        assert!(!valid_embedded_conditions(&q, &w));
    }
    #[test]
    fn observed_action_structure_never_qualifies_an_executable_definition() {
        let mut w = json!({"definition_kind":"unrecognized","configuration_evidence":{
            "layout":"action_local_conditions","default_definition":true,"interval_minutes":5,
            "calculation_count":0,"condition_count":1,"action_count":1,"email_action_count":1,
            "action_condition_count":1,"total_hits_gte":[2],"semantics":"unverified"}});
        assert!(valid_action_configuration(&w));
        w["configuration_evidence"]["email_action_count"] = json!(2);
        assert!(!valid_action_configuration(&w));
        w["configuration_evidence"]["email_action_count"] = json!(1);
        w["definition_kind"] = json!("single_query_threshold_actionless");
        assert!(!valid_action_configuration(&w));
    }
    #[test]
    fn shared_webhook_evidence_is_positive_and_bounded_without_authority() {
        let mut w = json!({"definition_kind":"unrecognized","scope":"shared",
            "configuration_evidence":{"layout":"shared_webhook_actions","action_count":2,
            "webhook_action_count":1,"universal_webhook_action_count":1,"semantics":"unverified"}});
        assert!(valid_action_configuration(&w));
        w["scope"] = json!("selected");
        assert!(!valid_action_configuration(&w));
        w["scope"] = json!("shared");
        w["configuration_evidence"]["universal_webhook_action_count"] = json!(2);
        assert!(!valid_action_configuration(&w));
        w["configuration_evidence"]["universal_webhook_action_count"] = json!(0);
        w["configuration_evidence"]["webhook_action_count"] = json!(0);
        assert!(!valid_action_configuration(&w));
    }

    #[test]
    fn observed_custom_alert_structure_is_selected_read_evidence_only() {
        let mut w = json!({"definition_kind":"unrecognized","scope":"selected","organization_evidence":"matched","query_ids":["q1"],"configuration_evidence":{
            "layout":"custom_alert_action_local","default_definition":"not_returned","interval_minutes":60,
            "calculation_count":0,"condition_count":1,"action_count":1,"email_action_count":0,"action_condition_count":1,"total_hits_gte":[2],"semantics":"unverified",
            "custom_alert":{"event_name":"custom_fixture","event_source":"playbook","event_combine":false,"event_fidelity":1,"event_severity":1,
                "deduplicate":true,"default_config":true,"time_window":"5m","add_to_incident":false,"whitelist_field_count":0,"condition_name":"LabHits","timezone":"Asia/Seoul"}}});
        assert!(valid_action_configuration(&w));
        for (key, bad) in [
            ("event_name", json!("shared")),
            ("event_fidelity", json!(0)),
            ("time_window", json!("0m")),
            ("whitelist_field_count", json!(1)),
        ] {
            let mut drift = w.clone();
            drift["configuration_evidence"]["custom_alert"][key] = bad;
            assert!(!valid_action_configuration(&drift));
        }
        w["scope"] = json!("shared");
        assert!(!valid_action_configuration(&w));
        w["scope"] = json!("selected");
        w["definition_kind"] = json!("single_query_threshold_actionless");
        assert!(!valid_action_configuration(&w));
    }

    #[test]
    fn selected_watcher_checks_storage_handle_and_logical_identity() {
        let p = json!({"selected_tenant_id":"tenant-a","id":"aaaaaaaaaaaaaaaaaaaaaaaa"});
        let mut body = json!({"status":"OK","data":{"selected_tenant_id":"tenant-a","items":[{
            "id":"aaaaaaaaaaaaaaaaaaaaaaaa","logical_id":"Shared ATH definition","name":"Shared ATH","active":false,
            "scope":"shared","organization_evidence":"not_returned"}],"coverage":"explicit_assignment_projection",
            "completeness":"unverified","execution_authority":"unverified"}});
        assert!(valid_selected_watchers(&p, &body, true));
        body["data"]["items"][0]["logical_id"] = json!("../outside");
        assert!(!valid_selected_watchers(&p, &body, true));
        body["data"]["items"][0]["logical_id"] = json!("Shared ATH definition");
        body["data"]["items"][0]["id"] = json!("bbbbbbbbbbbbbbbbbbbbbbbb");
        assert!(!valid_selected_watchers(&p, &body, true));
        body["data"]["items"][0]["id"] = p["id"].clone();
        body["data"]["execution_authority"] = json!("granted");
        assert!(!valid_selected_watchers(&p, &body, true));
    }

    #[test]
    fn selected_inventory_rejects_foreign_scope_and_unverified_grant() {
        let input = super::super::AthRead::SelectedQueries("tenant-a")
            .input()
            .unwrap();
        assert!(super::super::AthRead::SelectedQueries("ALL-TENANTS")
            .input()
            .is_none());
        let p = &input["parameters"];
        let mut body = json!({"status":"OK","data":{"selected_tenant_id":"tenant-a",
            "items":[{"id":"q","name":"Shared","scope":"shared"}],"completeness":"unverified","execution_authority":"unverified"}});
        assert!(valid_selected_inventory(p, &body, false));
        body["data"]["selected_tenant_id"] = json!("tenant-b");
        assert!(!valid_selected_inventory(p, &body, false));
        body["data"]["selected_tenant_id"] = json!("tenant-a");
        body["data"]["execution_authority"] = json!("granted");
        assert!(!valid_selected_inventory(p, &body, false));
        body["data"]["execution_authority"] = json!("unverified");
        body["data"]["items"][0]["scope"] = json!("foreign");
        assert!(!valid_selected_inventory(p, &body, false));
    }

    #[test]
    fn workflow_conditions_ignore_only_boolean_order() {
        let a = json!({"field":"event_type","type":"string","op":"==","value":["dns","http"]});
        let b = json!({"field":"score","type":"number","op":">=","value":[70]});
        let original = json!({"modifier":"or","conditions":[{"modifier":"and","conditions":[a.clone(),b.clone()]},{"modifier":"and","conditions":[a.clone()]}]});
        let reordered = json!({"modifier":"or","conditions":[{"modifier":"and","conditions":[a.clone()]},{"modifier":"and","conditions":[b.clone(),a.clone()]}]});
        assert!(same_query_conditions(&original, &reordered));
        let mut bad = reordered.clone();
        bad["conditions"][1]["conditions"][1]["value"] = json!(["http", "dns"]);
        assert!(!same_query_conditions(&original, &bad));
        let mut bad = reordered.clone();
        bad["conditions"][1]["conditions"]
            .as_array_mut()
            .unwrap()
            .push(b);
        assert!(!same_query_conditions(&original, &bad));
        let mut bad = reordered.clone();
        bad["conditions"][0]["conditions"][0]["unknown"] = json!(true);
        assert!(!same_query_conditions(&original, &bad));
        assert!(!same_query_conditions(&Value::Null, &Value::Null));
    }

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
    fn manual_plan_requires_exact_inactive_definition_and_noncausal_history() {
        let dp = site("DP", "https://dp.example", Kind::Dp, Some("fixture"));
        let mut candidate = plan();
        let rev = "e".repeat(64);
        let params =
            json!({"id":"watcher-1","expected_name":"Fixture ATH","definition_revision":rev});
        let b = &mut candidate["data"]["body"];
        b["id"] = json!("watcher-1");
        b["org_id"] = json!("org-1");
        b["query_id"] = json!("query-1");
        b["query_name"] = json!("Fixture query");
        b["query_ids"] = json!(["query-1"]);
        b["data"] = serde_json::from_str(b["conf"].as_str().unwrap()).unwrap();
        b["disp_status"] = json!("Inactive");
        b["last_checked"] = json!("");
        b["last_triggered"] = json!("");
        b["is_using_built_in_detection"] = json!(false);
        candidate["data"]["body_json"] = json!(b.to_string());
        candidate["data"]["definition_revision"] = json!(rev);
        candidate["data"]["previous_start"] = json!(1000);
        assert!(valid_manual_plan(&dp, &params, &candidate));
        for (key, value) in [
            ("active", json!(true)),
            ("query_id", json!("different")),
            ("recipients", json!(["recipient"])),
            ("unreviewed", json!(true)),
        ] {
            let mut changed = candidate.clone();
            changed["data"]["body"][key] = value;
            changed["data"]["body_json"] = json!(changed["data"]["body"].to_string());
            assert!(!valid_manual_plan(&dp, &params, &changed), "{key}");
        }
        let mut wrong = candidate.clone();
        wrong["data"]["previous_start"] = json!(0);
        assert!(!valid_manual_plan(&dp, &params, &wrong));
        let mut wrong = candidate.clone();
        wrong["data"]["definition_revision"] = json!("f".repeat(64));
        assert!(!valid_manual_plan(&dp, &params, &wrong));
        assert!(WriteKind::Manual.valid(&params));
    }

    #[test]
    fn compound_case_flag_is_pinned_and_preserved() {
        let profiles: Value = serde_json::from_str(include_str!(
            "../../tests/support/query_creation_profiles.json"
        ))
        .unwrap();
        let profile = &profiles[1];
        let build = profile["profile"]["build"].as_str().unwrap();
        let p = json!({"name":"Case fixture","expression":{"field":"event_type","operator":"eq","values":["DNS"]},"profile_revision":profile["revision"]});
        let compiled = compound_query(&p, Some(build)).unwrap();
        assert_eq!(
            compiled["conditions"][0]["conditions"][0]["caseSensitive"],
            false
        );
        let mut different = compiled.clone();
        different["conditions"][0]["conditions"][0]["caseSensitive"] = json!(true);
        assert!(!same_query_conditions(&compiled, &different));
        different["conditions"][0]["conditions"][0]
            .as_object_mut()
            .unwrap()
            .remove("caseSensitive");
        assert!(!same_query_conditions(&compiled, &different));
        assert!(same_query_conditions(&compiled, &compiled));
        let mut invalid = p.clone();
        invalid["expression"]["caseSensitive"] = json!(true);
        assert!(compound_query(&invalid, Some(build)).is_none());
    }

    #[test]
    fn compound_creation_binds_reviewed_profile_build_and_exact_tree() {
        let profiles: Value = serde_json::from_str(include_str!(
            "../../tests/support/query_creation_profiles.json"
        ))
        .unwrap();
        let pin = &profiles[0]["revision"];
        let build = profiles[0]["profile"]["build"].as_str().unwrap();
        let leaf = |field: &str, operator: &str, value: Value| json!({"field":field,"operator":operator,"values":[value]});
        let expression = json!({"all":[{"any":[leaf("event_type","eq",json!("dns")),leaf("event_type","eq",json!("http"))]},leaf("score","gte",json!(70))]});
        let parameters =
            json!({"name":"Compound fixture","expression":expression,"profile_revision":pin});
        let conditions = compound_query(&parameters, Some(build)).unwrap();
        assert_eq!(
            conditions,
            json!({"modifier":"or","conditions":[
                {"modifier":"and","conditions":[{"field":"event_type","type":"string","op":"==","value":["dns"]},{"field":"score","type":"number","op":">=","value":[70]}]},
                {"modifier":"and","conditions":[{"field":"event_type","type":"string","op":"==","value":["http"]},{"field":"score","type":"number","op":">=","value":[70]}]}
            ]})
        );
        assert!(compound_query(&parameters, Some(&"a".repeat(64))).is_none());
        let mut wrong = parameters.clone();
        wrong["profile_revision"] = json!("b".repeat(64));
        assert!(compound_query(&wrong, Some(build)).is_none());
        for expr in [
            leaf("unknown", "eq", json!("x")),
            leaf("score", "gte", json!("70")),
            json!({"all":[]}),
            json!({"any":vec![leaf("event_type","eq",json!("dns"));9]}),
            json!({"all":[{"any":vec![leaf("event_type","eq",json!("dns"));4]},{"any":vec![leaf("event_type","eq",json!("http"));4]}]}),
        ] {
            let mut wrong = parameters.clone();
            wrong["expression"] = expr;
            assert!(compound_query(&wrong, Some(build)).is_none());
        }
        let dp = site("DP", "https://dp.example", Kind::Dp, Some("fixture"));
        let body = json!({"name":parameters["name"],"cust_id":"tenant-1","conditions":conditions});
        let mut evidence = plan();
        evidence["data"]
            .as_object_mut()
            .unwrap()
            .remove("query_revision");
        evidence["data"]["build_revision"] = json!(build);
        evidence["data"]["body"] = body.clone();
        evidence["data"]["body_json"] = json!(body.to_string());
        let parsed = CreationPlan::parse(&dp, CREATE_QUERY_PLAN, &parameters, &evidence).unwrap();
        parsed
            .with_material(|material| {
                assert_eq!(material.revisions[2], pin.as_str().unwrap());
                Ok(())
            })
            .unwrap();
        evidence["data"]["body"]["conditions"]["conditions"][1]["conditions"][1]["value"] =
            json!([71]);
        evidence["data"]["body_json"] = json!(evidence["data"]["body"].to_string());
        assert!(CreationPlan::parse(&dp, CREATE_QUERY_PLAN, &parameters, &evidence).is_err());
    }

    #[test]
    fn creation_plans_reject_wrong_scope_body_and_unqualified_effects() {
        let dp = site("DP", "https://dp.example", Kind::Dp, Some("fixture"));
        let mut ath = plan();
        let mut p = params();
        p.as_object_mut().unwrap().remove("id");
        p.as_object_mut().unwrap().remove("expected_minutes");
        ath["data"]["body"]["created_user"] = json!("fixture");
        ath["data"]["body_json"] = json!(ath["data"]["body"].to_string());
        assert!(validate_creation_plan(&dp, CREATE_ATH_PLAN, &p, &ath));
        let mut clone = p.clone();
        clone["clone_source"] = json!({"id":"watcher-1","name":"Source","revision":"a".repeat(64)});
        let parsed = CreationPlan::parse(&dp, CREATE_ATH_PLAN, &clone, &ath).unwrap();
        parsed
            .with_material(|m| {
                assert_eq!(m.revisions[3], "a".repeat(64));
                Ok(())
            })
            .unwrap();
        assert!(WritePlan::Creation(parsed)
            .readback(Some("watcher-1"))
            .is_err());
        for source in [
            Value::Null,
            json!({"id":"watcher-1","name":p["name"],"revision":"a".repeat(64)}),
            json!({"id":"watcher-1","name":"Source","revision":"bad"}),
        ] {
            clone["clone_source"] = source;
            assert!(!valid_creation_input(CREATE_ATH_PLAN, &clone));
        }

        let mut wrong_status = ath.clone();
        wrong_status["status"] = json!("OK");
        assert!(CreationPlan::parse(&dp, CREATE_ATH_PLAN, &p, &wrong_status).is_err());
        let mut bad = ath.clone();
        bad["data"]["body"]["active"] = json!(true);
        bad["data"]["body_json"] = json!(bad["data"]["body"].to_string());
        assert!(!validate_creation_plan(&dp, CREATE_ATH_PLAN, &p, &bad));
        let mut bad = ath.clone();
        bad["data"]["body"]["created_user"] = json!("foreign");
        bad["data"]["body_json"] = json!(bad["data"]["body"].to_string());
        assert!(!validate_creation_plan(&dp, CREATE_ATH_PLAN, &p, &bad));
        let input = json!({"operation":CREATE_ATH_PLAN,"parameters":p});
        assert!(matches!(
            validate_inspection(
                &dp,
                "p1",
                &input,
                PageOutcome::Done {
                    body: ath,
                    pages: vec!["p2".into()]
                }
            ),
            PageOutcome::Bare(_)
        ));
        let p = json!({"name":"Fixture query","event_type":"dns"});
        let mut q = plan();
        q["data"].as_object_mut().unwrap().remove("query_revision");
        q["data"]["body"] = json!({"name":"Fixture query","cust_id":"tenant-1","conditions":{"modifier":"or","conditions":[{"modifier":"and","conditions":[{"field":"event_type","type":"string","op":"==","value":["dns"]}]}]}});
        q["data"]["body_json"] = json!(q["data"]["body"].to_string());
        assert!(validate_creation_plan(&dp, CREATE_QUERY_PLAN, &p, &q));
        q["data"]["tenant_id"] = json!("other");
        assert!(!validate_creation_plan(&dp, CREATE_QUERY_PLAN, &p, &q));
        assert!(!valid_creation_input(
            CREATE_QUERY_PLAN,
            &json!({"name":"Fixture query","event_type":"dns","cust_id":"tenant-1"})
        ));
    }

    #[test]
    fn selected_ath_plan_matches_the_worker_body_and_refuses_every_change() {
        let example: Value =
            serde_json::from_str(include_str!("../../tests/support/selected_ath_body.json"))
                .unwrap();
        let (p, body) = (&example["parameters"], &example["body"]);
        let tenant = p["selected_tenant_id"].as_str().unwrap();
        let dp = site(
            "DP",
            "https://dp.example",
            Kind::Dp,
            Some(example["owner"].as_str().unwrap()),
        );
        let with = |body: &Value, tenant: &str| {
            let mut e = plan();
            e["data"]["tenant_id"] = json!(tenant);
            e["data"]["body"] = body.clone();
            e["data"]["body_json"] = json!(body.to_string());
            e
        };
        assert!(valid_selected_ath(p));
        let good = with(body, tenant);
        let parsed = CreationPlan::parse(&dp, CREATE_ATH_PLAN, p, &good).unwrap();
        parsed
            .with_material(|m| {
                assert_eq!(m.partition, &[tenant]);
                assert_eq!(m.resource_id, p["name"]);
                Ok(())
            })
            .unwrap();
        // The whole effect request must fit one worker message.
        let digest = watchlist_digest(&good["data"]).unwrap();
        let effect = WritePlan::Creation(parsed).effect();
        assert_eq!(effect["plan"], json!({"sha256":digest}));
        assert!(effect.to_string().len() < 2048);
        assert!(!validate_creation_plan(
            &dp,
            CREATE_ATH_PLAN,
            p,
            &with(body, "other")
        ));
        for (key, value) in [
            ("active", json!(true)),
            ("cust_id", json!("all-tenants")),
            ("tenants", json!([tenant, "other"])),
            ("tenant_grps", json!(["g"])),
            ("per_tenant", json!(true)),
            ("created_user", json!("other")),
            ("description", json!("")),
            ("name", json!("other")),
            ("extra", json!(1)),
        ] {
            let mut bad = body.clone();
            bad[key] = value;
            assert!(
                !validate_creation_plan(&dp, CREATE_ATH_PLAN, p, &with(&bad, tenant)),
                "{key}"
            );
        }
        let conf: Value = serde_json::from_str(body["conf"].as_str().unwrap()).unwrap();
        for pointer in [
            "/actions/ReachAction00000000000001/event/name",
            "/actions/ReachAction00000000000001/event/event_severity",
            "/actions/ReachAction00000000000001/transform/script/source",
            "/actions/ReachAction00000000000001/deduplication/add_to_incident",
            "/actions/ReachAction00000000000001/condition/compare",
            "/input/search/reference",
            "/input/search/indices",
            "/trigger/schedule/interval",
            "/metadata/query_id",
            "/metadata/conditions",
            "/condition",
        ] {
            let mut changed = conf.clone();
            *changed.pointer_mut(pointer).unwrap() = json!("other");
            let mut bad = body.clone();
            bad["conf"] = json!(changed.to_string());
            assert!(
                !validate_creation_plan(&dp, CREATE_ATH_PLAN, p, &with(&bad, tenant)),
                "{pointer}"
            );
        }
        let mut second = conf.clone();
        second["actions"]["Email"] = json!({"email":{}});
        let mut bad = body.clone();
        bad["conf"] = json!(second.to_string());
        assert!(!validate_creation_plan(
            &dp,
            CREATE_ATH_PLAN,
            p,
            &with(&bad, tenant)
        ));
        // The two halves of a Root-selected request are never separable.
        for key in ["selected_tenant_id", "alert"] {
            let mut half = p.clone();
            half.as_object_mut().unwrap().remove(key);
            assert!(!valid_creation_input(CREATE_ATH_PLAN, &half));
            assert!(!valid_selected_ath(&half));
        }
        let mut clone = p.clone();
        clone["clone_source"] = json!({"id":"w","name":"Source","revision":"a".repeat(64)});
        assert!(!valid_creation_input(CREATE_ATH_PLAN, &clone));
    }

    #[test]
    fn creation_reservation_restores_original_and_excludes_cross_actor_name() {
        for operation in [CREATE_ATH_PLAN, CREATE_QUERY_PLAN] {
            let dir = tempfile::tempdir().unwrap();
            let store = StateStore::open(dir.path()).unwrap();
            let key = NativeIntentKey::from_state_key(&[42; 32]);
            key.provision_new(&store).unwrap();
            let manager = LeaseManager::new(store.clone(), 5, 5, None).unwrap();
            let a = site("DP A", "https://dp.example", Kind::Dp, Some("fixture"));
            let b = site("DP B", "https://dp.example", Kind::Dp, Some("other"));
            let mut data = plan();
            let mut parameters = params();
            if operation == CREATE_ATH_PLAN {
                parameters.as_object_mut().unwrap().remove("id");
                parameters
                    .as_object_mut()
                    .unwrap()
                    .remove("expected_minutes");
                data["data"]["body"]["created_user"] = json!("fixture");
            } else {
                parameters = json!({"name":"Fixture ATH","event_type":"dns"});
                data["data"]
                    .as_object_mut()
                    .unwrap()
                    .remove("query_revision");
                data["data"]["body"] = json!({"name":"Fixture ATH","cust_id":"tenant-1","conditions":{"modifier":"or",
                    "conditions":[{"modifier":"and","conditions":[{"field":"event_type","type":"string","op":"==","value":["dns"]}]}]}});
            }
            data["data"]["body_json"] = json!(data["data"]["body"].to_string());
            let original = CreationPlan::parse(&a, operation, &parameters, &data).unwrap();
            let sa = manager.open_session("a", "conn-a").unwrap();
            let la = manager.acquire_site(&sa, &a.site_id.to_string()).unwrap();
            let request = Uuid::new_v4();
            let (intent, admission) = original
                .reserve(&store, &manager, &la, &key, request)
                .unwrap();
            let Admission::Reserved(permit) = admission else {
                panic!("reservation expected")
            };
            let mut second = data.clone();
            second["data"]["identity_binding"] = json!("e".repeat(64));
            second["data"]["organization_id"] = json!("org-2");
            second["data"]["build_revision"] = json!("f".repeat(64));
            if operation == CREATE_ATH_PLAN {
                second["data"]["body"]["created_user"] = json!("other");
                second["data"]["body_json"] = json!(second["data"]["body"].to_string());
            }
            let other = CreationPlan::parse(&b, operation, &parameters, &second).unwrap();
            let sb = manager.open_session("b", "conn-b").unwrap();
            let lb = manager.acquire_site(&sb, &b.site_id.to_string()).unwrap();
            assert!(original
                .reserve(&store, &manager, &lb, &key, Uuid::new_v4())
                .is_err());
            assert_eq!(
                other
                    .reserve(&store, &manager, &lb, &key, Uuid::new_v4())
                    .unwrap()
                    .1,
                Admission::TargetBusy
            );
            assert!(manager.begin_native_dispatch(&key, &la, permit).unwrap());
            assert!(!matches!(
                manager.mark_native_creation_receipt(&key, &lb, &intent, "assigned-42"),
                Ok(true)
            ));
            assert!(manager
                .mark_native_creation_receipt(&key, &la, &intent, "assigned-42")
                .unwrap());
            manager.revoke("a").unwrap();
            drop(manager);
            let store = StateStore::open(dir.path()).unwrap();
            let manager = LeaseManager::new(store.clone(), 5, 5, None).unwrap();
            let sa = manager.open_session("a", "new-conn").unwrap();
            let la = manager.acquire_site(&sa, &a.site_id.to_string()).unwrap();
            let recovered = manager.recover_native(&key, &la, request).unwrap().unwrap();
            assert!(recovered.dispatched && recovered.intent == intent && recovered.quiesced);
            assert_eq!(recovered.assigned_id.as_deref(), Some("assigned-42"));
            assert_eq!(
                manager
                    .native_creation_receipt(&key, &la, request)
                    .unwrap()
                    .as_deref(),
                Some("assigned-42")
            );
            assert!(!manager
                .mark_native_creation_receipt(&key, &la, &intent, "wrong-id")
                .unwrap());
            let restored = CreationPlan::restore(&a, &la, &recovered).unwrap();
            assert_eq!(restored.evidence.body_json, original.evidence.body_json);
            assert_eq!(
                restored
                    .reserve(&store, &manager, &la, &key, request)
                    .unwrap()
                    .1,
                Admission::Pending
            );
            let mut moved = a.clone();
            moved.origin = "https://other.example".into();
            assert!(CreationPlan::restore(&moved, &la, &recovered).is_err());
        }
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
    fn log_source_plan_preserves_routing_and_rejects_forged_address_changes() {
        let dp = site("DP", "https://dp.example", Kind::Dp, Some("fixture"));
        let before = json!({"_id":"log-1","cust_id":"tenant-a","org_id":"org-a","addresses":["192.0.2.1","2001:db8::1"],
            "ingestion_port":514,"tls":false,"udp":true,"parser_port":5523,"parser_port_name":"AIX"});
        let mut desired = before.clone();
        desired["addresses"] = json!(["192.0.2.1", "2001:db8::1", "192.0.2.2"]);
        let original = watchlist_digest(&before).unwrap();
        let next = watchlist_digest(&desired).unwrap();
        let p = json!({"id":"log-1","definition_revision":original,"change":{"kind":"add_addresses","addresses":["2001:0db8:0:0:0:0:0:1","192.0.2.2"]}});
        desired.as_object_mut().unwrap().remove("org_id");
        let body = json!([desired]);
        let plan = json!({"status":"NATIVE_PLAN","data":{"before":before,"body":body,"body_json":body.to_string(),"definition_revision":original,
            "desired_revision":next,"tenant_id":"tenant-a","organization_id":"org-a","build_revision":"b".repeat(64),
            "identity_binding":"c".repeat(64),"registry_revision":"d".repeat(64)}});
        let parsed = WritePlan::parse(WriteKind::LogSourceUpdate, &dp, &p, &plan).unwrap();
        let read = parsed.readback(None).unwrap();
        assert!(parsed
            .witness(&json!({"status":"OK","data":read["parameters"]}), None)
            .is_ok());
        let mut bad = plan.clone();
        bad["data"]["body"][0]["tls"] = json!(true);
        bad["data"]["body_json"] = json!(bad["data"]["body"].to_string());
        assert!(WritePlan::parse(WriteKind::LogSourceUpdate, &dp, &p, &bad).is_err());
        let mut bad = read["parameters"].clone();
        bad["address_count"] = json!(1);
        assert!(parsed
            .witness(&json!({"status":"OK","data":bad}), None)
            .is_err());
    }

    #[test]
    fn sensor_assignment_plan_checks_exact_device_and_destination_scope() {
        let dp = site("DP", "https://dp.example", Kind::Dp, Some("fixture"));
        let p = json!({"id":"sensor-1","expected":{"profile_id":"old","policy_group":"group-old"},
            "assignment":{"profile_id":"new","policy_group":"group-new"}});
        let project = |v: &Value| {
            json!({"id":"sensor-1","hostname":"fixture-sensor","tenant_id":"tenant-a",
            "organization_id":"org-a","profile_id":v["profile_id"],"policy_group":v["policy_group"]})
        };
        let body = json!({"policy_grp":"group-new","entities":[{"engid":"sensor-1","name":"fixture-sensor","data":{
            "cust_id":"tenant-a","sifter_policy_id":"new","sifter_policy":"group-new"}}]});
        let plan = json!({"status":"NATIVE_PLAN","data":{"body":body,"body_json":body.to_string(),
            "definition_revision":watchlist_digest(&project(&p["expected"])).unwrap(),
            "desired_revision":watchlist_digest(&project(&p["assignment"])).unwrap(),"profile_revision":"a".repeat(64),
            "build_revision":"b".repeat(64),"registry_revision":"c".repeat(64),"identity_binding":"d".repeat(64),
            "tenant_id":"tenant-a","organization_id":"org-a"}});
        let parsed = WritePlan::parse(WriteKind::SensorAssignment, &dp, &p, &plan).unwrap();
        let read = parsed.readback(None).unwrap();
        let params = &read["parameters"];
        let mut scope = params.as_object().unwrap().clone();
        for key in ["id", "expected", "assignment"] {
            scope.remove(key);
        }
        let witness = json!({"status":"OK","data":sensor_witness(&p,scope)});
        assert!(valid_sensor_assignment_reconcile(&dp, params, &witness));
        assert!(parsed.witness(&witness, None).is_ok());
        let mut forged = witness.clone();
        forged["data"]["profile_revision"] = json!("f".repeat(64));
        assert!(parsed.witness(&forged, None).is_err());
        let mut bad = plan.clone();
        bad["data"]["body"]["entities"][0]["engid"] = json!("foreign");
        bad["data"]["body_json"] = json!(bad["data"]["body"].to_string());
        assert!(WritePlan::parse(WriteKind::SensorAssignment, &dp, &p, &bad).is_err());
    }

    #[test]
    fn watchlist_plan_independently_checks_delta_body_and_positive_witness() {
        let dp = site("DP", "https://dp.example", Kind::Dp, Some("fixture"));
        let before = json!({"id":"w1","name":"Watchlist","type":"string","values":["a","b"],"tenant_id":"tenant-a","organization_id":"org-a"});
        let mut desired = before.clone();
        desired["values"] = json!(["a", "b", "c"]);
        let original = watchlist_digest(&before).unwrap();
        let next = watchlist_digest(&desired).unwrap();
        let p = json!({"id":"w1","expected_name":"Watchlist","type":"string","definition_revision":original,"change":{"kind":"add","values":["b","c"]}});
        let body =
            json!({"name":"Watchlist","cust_id":"tenant-a","type":"string","values":["a","b","c"]});
        let plan = json!({"status":"NATIVE_PLAN","data":{"before":before,"body":body,"body_json":body.to_string(),"definition_revision":original,
            "desired_revision":next,"tenant_id":"tenant-a","organization_id":"org-a","build_revision":"b".repeat(64),
            "identity_binding":"c".repeat(64),"registry_revision":"d".repeat(64)}});
        let parsed = WritePlan::parse(WriteKind::WatchlistUpdate, &dp, &p, &plan).unwrap();
        let input = parsed.readback(None).unwrap();
        assert!(parsed
            .witness(&json!({"status":"OK","data":input["parameters"]}), None)
            .is_ok());
        let mut bad = plan.clone();
        bad["data"]["body"]["values"] = json!(["b", "c"]);
        bad["data"]["body_json"] = json!(bad["data"]["body"].to_string());
        assert!(WritePlan::parse(WriteKind::WatchlistUpdate, &dp, &p, &bad).is_err());
        let mut bad = plan.clone();
        bad["data"]["before"]["tenant_id"] = json!("foreign");
        assert!(WritePlan::parse(WriteKind::WatchlistUpdate, &dp, &p, &bad).is_err());
        let mut bad = input["parameters"].clone();
        bad["value_count"] = json!(2);
        assert!(parsed
            .witness(&json!({"status":"OK","data":bad}), None)
            .is_err());
    }

    #[test]
    fn activation_plan_preserves_exact_definition_and_query_revision() {
        let dp = site("DP", "https://dp.example", Kind::Dp, Some("fixture"));
        let mut input = params();
        input["expected_minutes"] = input["interval_minutes"].clone();
        input["expected_definition"] = json!({"name":input["name"],"minimum_hits":input["minimum_hits"],
            "revision":"e".repeat(64),"query_id":input["query_id"],
            "activation":{"expected_active":false,"desired_active":true,"query_revision":"a".repeat(64)}});
        let mut result = plan();
        result["data"]["body"]["active"] = json!(true);
        result["data"]["body_json"] = json!(result["data"]["body"].to_string());
        let parsed = AthPlan::parse(&dp, &input, &result).unwrap();
        assert!(parsed.parameters.desired_active());
        let mut bad = input.clone();
        bad["expected_definition"]["activation"]["query_revision"] = json!("f".repeat(64));
        assert!(AthPlan::parse(&dp, &bad, &result).is_err());
        bad = input.clone();
        bad["expected_definition"]["name"] = json!("other");
        assert!(AthPlan::parse(&dp, &bad, &result).is_err());
        bad = input.clone();
        bad["expected_minutes"] = json!(9999);
        assert!(AthPlan::parse(&dp, &bad, &result).is_err());
        assert!(AthPlan::parse(&dp, &input, &plan()).is_err());
        input["expected_definition"]["activation"] =
            json!({"expected_active":true,"desired_active":false,"query_revision":"a".repeat(64)});
        assert!(AthPlan::parse(&dp, &input, &plan()).is_ok());
    }
    #[test]
    fn replacement_requires_exact_previewed_destination_revision_when_supplied() {
        let dp = site("DP", "https://dp.example", Kind::Dp, Some("fixture"));
        let mut input = params();
        input["expected_minutes"] = json!(8);
        input["expected_definition"] = json!({"name":"Fixture ATH","minimum_hits":2,
            "revision":"e".repeat(64),"query_id":"old-query","destination_query_revision":"a".repeat(64)});
        assert!(AthPlan::parse(&dp, &input, &plan()).is_ok());
        input["expected_definition"]["destination_query_revision"] = json!("f".repeat(64));
        assert!(AthPlan::parse(&dp, &input, &plan()).is_err());
        input["expected_definition"]["destination_query_revision"] = json!("a".repeat(64));
        input["expected_definition"]["query_id"] = json!("query-1");
        assert!(AthPlan::parse(&dp, &input, &plan()).is_err());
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

    struct FixtureTransport<'a> {
        manager: &'a LeaseManager,
        key: &'a NativeIntentKey,
        lease: &'a Lease,
        request: Uuid,
        responses: reach_sync::Mutex<std::collections::VecDeque<PageOutcome>>,
        calls: reach_sync::Mutex<Vec<String>>,
        fences: std::sync::atomic::AtomicUsize,
        stale_at: usize,
    }

    impl NativeScheduleTransport for FixtureTransport<'_> {
        fn current(&self) -> BoxFuture<'_, bool> {
            Box::pin(async move {
                self.fences
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                    + 1
                    < self.stale_at
            })
        }
        fn call(&self, call: PageCall) -> BoxFuture<'_, PageOutcome> {
            Box::pin(async move {
                assert_eq!(call.page, "p1");
                assert!(call.deadline_ms > 0);
                if call.operation == "native_effect" {
                    // This is an independent StateStore transaction, not a
                    // mocked permit: the marker must already be durable.
                    let pending = self
                        .manager
                        .recover_native(self.key, self.lease, self.request)
                        .unwrap()
                        .unwrap();
                    assert!(pending.dispatched);
                    assert_eq!(call.input["operation"], SCHEDULE);
                    assert_eq!(call.input["parameters"], params());
                    assert_eq!(call.input["plan"], plan()["data"]);
                } else if call.input["operation"] == RECONCILE {
                    assert_eq!(
                        call.input["parameters"]["query_revision"],
                        plan()["data"]["query_revision"]
                    );
                } else {
                    assert_eq!(call.input["operation"], PLAN);
                }
                self.calls.lock().unwrap().push(call.operation);
                self.responses
                    .lock()
                    .unwrap()
                    .pop_front()
                    .expect("unexpected transport call")
            })
        }
    }

    fn done(body: Value) -> PageOutcome {
        PageOutcome::Done {
            body,
            pages: vec!["p1".into()],
        }
    }
    fn effect(evaluator: &str) -> PageOutcome {
        done(
            json!({"status":"NATIVE_EFFECT_QUIESCED","data":{"admitted":true,"evaluator_status":evaluator}}),
        )
    }
    fn fixture_witness() -> Value {
        let mut data = plan()["data"].clone();
        data.as_object_mut().unwrap().remove("body");
        data.as_object_mut().unwrap().remove("body_json");
        data["id"] = json!("watcher-1");
        data["name"] = json!("Fixture ATH");
        data["active"] = json!(false);
        data["interval_minutes"] = json!(8);
        json!({"status":"OK","data":data})
    }

    #[tokio::test]
    async fn creation_executor_persists_id_before_readback_and_never_replays() {
        struct Carrier<'a> {
            manager: &'a LeaseManager,
            key: &'a NativeIntentKey,
            lease: &'a Lease,
            request: Uuid,
            steps: reach_sync::Mutex<std::collections::VecDeque<(String, Value, PageOutcome)>>,
        }
        impl NativeScheduleTransport for Carrier<'_> {
            fn current(&self) -> BoxFuture<'_, bool> {
                Box::pin(async { true })
            }
            fn call(&self, call: PageCall) -> BoxFuture<'_, PageOutcome> {
                Box::pin(async move {
                    let (op, input, result) = self
                        .steps
                        .lock()
                        .unwrap()
                        .pop_front()
                        .expect("unexpected IPC");
                    assert_eq!(call.operation, op);
                    assert_eq!(call.input, input);
                    if op == "native_effect" {
                        let r = self
                            .manager
                            .recover_native(self.key, self.lease, self.request)
                            .unwrap()
                            .unwrap();
                        assert!(r.dispatched && !r.quiesced && r.assigned_id.is_none());
                    } else if input["parameters"]["assigned_id"].is_string() {
                        let r = self
                            .manager
                            .recover_native(self.key, self.lease, self.request)
                            .unwrap()
                            .unwrap();
                        assert!(r.dispatched && r.quiesced);
                        assert_eq!(r.assigned_id.as_deref(), Some("assigned-42"));
                    }
                    result
                })
            }
        }
        for kind in [WriteKind::AthCreate, WriteKind::QueryCreate] {
            for scenario in ["success", "timeout", "no-id", "foreign", "readback-lost"] {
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
                let mut evidence = plan();
                let mut parameters = params();
                if kind == WriteKind::AthCreate {
                    parameters.as_object_mut().unwrap().remove("id");
                    parameters
                        .as_object_mut()
                        .unwrap()
                        .remove("expected_minutes");
                    evidence["data"]["body"]["created_user"] = json!("fixture");
                } else {
                    parameters = json!({"name":"Fixture query","event_type":"dns"});
                    evidence["data"]
                        .as_object_mut()
                        .unwrap()
                        .remove("query_revision");
                    evidence["data"]["body"] = json!({"name":"Fixture query","cust_id":"tenant-1","conditions":{"modifier":"or","conditions":[{"modifier":"and","conditions":[{"field":"event_type","type":"string","op":"==","value":["dns"]}]}]}});
                }
                evidence["data"]["body_json"] = json!(evidence["data"]["body"].to_string());
                let operation = if kind == WriteKind::AthCreate {
                    "ath.definition.create"
                } else {
                    "query.saved.create"
                };
                let mut scope = evidence["data"].as_object().unwrap().clone();
                scope.remove("body");
                scope.remove("body_json");
                let mut read_params = parameters.clone();
                read_params.as_object_mut().unwrap().extend(scope.clone());
                read_params["assigned_id"] = json!("assigned-42");
                let read_op = if kind == WriteKind::AthCreate {
                    "internal.ath.create.reconcile"
                } else {
                    "internal.query.create.reconcile"
                };
                let read_input = json!({"operation":read_op,"parameters":read_params});
                scope.insert("id".into(), json!("assigned-42"));
                let witness = json!({"status":"OK","data":scope});
                let mut wrong = witness.clone();
                wrong["data"]["id"] = json!("another-id");
                let mut steps = vec![
                    (
                        "native_read".into(),
                        json!({"operation":kind.plan(),"parameters":parameters}),
                        done(evidence.clone()),
                    ),
                    (
                        "native_effect".into(),
                        json!({"operation":operation,"parameters":parameters,"plan":evidence["data"]}),
                        match scenario {
                            "timeout" => PageOutcome::Timeout,
                            "no-id" => effect("OUTCOME_UNKNOWN"),
                            _ => done(
                                json!({"status":"NATIVE_EFFECT_QUIESCED","data":{"admitted":true,"evaluator_status":"NATIVE_CREATION_RECEIPT","assigned_id":"assigned-42"}}),
                            ),
                        },
                    ),
                ];
                if !matches!(scenario, "timeout" | "no-id") {
                    steps.push((
                        "native_read".into(),
                        read_input.clone(),
                        match scenario {
                            "foreign" => done(wrong),
                            "readback-lost" => PageOutcome::Timeout,
                            _ => done(witness.clone()),
                        },
                    ));
                }
                let carrier = Carrier {
                    manager: &manager,
                    key: &key,
                    lease: &lease,
                    request,
                    steps: reach_sync::Mutex::new(steps.into()),
                };
                let execute = || ScheduleExecution {
                    store: &store,
                    ledger: manager.native_ledger(&lease),
                    key: &key,
                    lease: &lease,
                    site: &dp,
                    page: "p1",
                    request,
                    parameters: parameters.clone(),
                    bounds: Bounds {
                        deadline: Instant::now() + std::time::Duration::from_secs(30),
                        cancellation: tokio_util::sync::CancellationToken::new(),
                    },
                };
                let result = execute().run_creation(&carrier, operation).await;
                if scenario == "success" {
                    assert_eq!(
                        result,
                        json!({"status":"VERIFIED","data":{"id":"assigned-42"}})
                    );
                    assert_eq!(
                        execute().run_creation(&carrier, operation).await["status"],
                        "REQUEST_ID_IN_USE"
                    );
                } else {
                    assert_eq!(result["status"], "PENDING", "{scenario}");
                    assert_eq!(
                        execute().run_creation(&carrier, operation).await["status"],
                        "PENDING"
                    );
                    if matches!(scenario, "foreign" | "readback-lost") {
                        carrier.steps.lock().unwrap().push_back((
                            "native_read".into(),
                            read_input,
                            done(witness),
                        ));
                        assert_eq!(
                            execute().recover(&carrier).await,
                            json!({"status":"VERIFIED","data":{"id":"assigned-42"}})
                        );
                    } else {
                        assert_eq!(execute().recover(&carrier).await["status"], "PENDING");
                    }
                }
                assert!(carrier.steps.lock().unwrap().is_empty());
            }
        }
    }

    #[tokio::test]
    async fn executor_uses_durable_marker_and_refuses_ambiguous_replay() {
        let mut foreign = fixture_witness();
        foreign["data"]["identity_binding"] = json!("e".repeat(64));
        let scenarios = [
            (
                "success",
                vec![done(plan()), effect("OK"), done(fixture_witness())],
                usize::MAX,
                "VERIFIED",
                3,
                Some(Admission::Verified),
            ),
            (
                "lost-response-after-local-quiescence",
                vec![
                    done(plan()),
                    effect("OUTCOME_UNKNOWN"),
                    done(fixture_witness()),
                ],
                usize::MAX,
                "VERIFIED",
                3,
                Some(Admission::Verified),
            ),
            (
                "lost-worker-reply",
                vec![done(plan()), PageOutcome::Timeout],
                usize::MAX,
                "PENDING",
                2,
                Some(Admission::Pending),
            ),
            (
                "missing-quiescence",
                vec![done(plan()), done(json!({"status":"OK"}))],
                usize::MAX,
                "PENDING",
                2,
                Some(Admission::Pending),
            ),
            (
                "foreign-witness",
                vec![done(plan()), effect("OK"), done(foreign)],
                usize::MAX,
                "PENDING",
                3,
                Some(Admission::Pending),
            ),
            (
                "replaced-before-marker",
                vec![done(plan())],
                5,
                "CANCELLED",
                1,
                Some(Admission::Cancelled),
            ),
            (
                "replaced-after-marker",
                vec![done(plan())],
                6,
                "CANCELLED",
                1,
                Some(Admission::Cancelled),
            ),
        ];
        for (name, replies, stale_at, expected, count, expected_admission) in scenarios {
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
            let transport = FixtureTransport {
                manager: &manager,
                key: &key,
                lease: &lease,
                request,
                responses: reach_sync::Mutex::new(replies.into()),
                calls: reach_sync::Mutex::new(Vec::new()),
                fences: std::sync::atomic::AtomicUsize::new(0),
                stale_at,
            };
            let execution = |parameters: Value| ScheduleExecution {
                store: &store,
                ledger: manager.native_ledger(&lease),
                key: &key,
                lease: &lease,
                site: &dp,
                page: "p1",
                request,
                parameters,
                bounds: Bounds {
                    deadline: Instant::now() + std::time::Duration::from_secs(30),
                    cancellation: tokio_util::sync::CancellationToken::new(),
                },
            };
            assert_eq!(
                execution(params()).run(&transport).await["status"],
                expected,
                "{name}"
            );
            assert_eq!(transport.calls.lock().unwrap().len(), count, "{name}");
            assert!(transport.responses.lock().unwrap().is_empty(), "{name}");
            assert!(
                transport
                    .calls
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|op| *op == "native_effect")
                    .count()
                    <= 1
            );
            let original = AthPlan::parse(&dp, &params(), &plan()).unwrap();
            assert_eq!(
                Some(
                    original
                        .reserve(&store, &manager, &lease, &key, request)
                        .unwrap()
                        .1
                ),
                expected_admission,
                "{name}"
            );
            if expected == "VERIFIED" || expected == "CANCELLED" {
                let replay = FixtureTransport {
                    manager: &manager,
                    key: &key,
                    lease: &lease,
                    request,
                    responses: reach_sync::Mutex::new(Default::default()),
                    calls: reach_sync::Mutex::new(vec![]),
                    fences: std::sync::atomic::AtomicUsize::new(0),
                    stale_at: usize::MAX,
                };
                assert_eq!(
                    execution(params()).run(&replay).await["status"],
                    "REQUEST_ID_IN_USE"
                );
                let mut changed = params();
                changed["interval_minutes"] = json!(9);
                assert_eq!(
                    execution(changed).run(&replay).await["status"],
                    "REQUEST_ID_IN_USE"
                );
                assert!(replay.calls.lock().unwrap().is_empty());
                assert_eq!(
                    manager.native_receipt(&key, &lease, request).unwrap(),
                    Some(if expected == "VERIFIED" {
                        reach_state::native_intent::TerminalReceipt::Verified
                    } else {
                        reach_state::native_intent::TerminalReceipt::Cancelled
                    })
                );
            }
            if expected == "PENDING" {
                assert!(
                    manager
                        .recover_native(&key, &lease, request)
                        .unwrap()
                        .unwrap()
                        .dispatched
                );
                let replay = FixtureTransport {
                    manager: &manager,
                    key: &key,
                    lease: &lease,
                    request,
                    responses: reach_sync::Mutex::new(Default::default()),
                    calls: reach_sync::Mutex::new(Vec::new()),
                    fences: std::sync::atomic::AtomicUsize::new(0),
                    stale_at: usize::MAX,
                };
                assert_eq!(execution(params()).run(&replay).await["status"], "PENDING");
                let mut altered = params();
                altered["interval_minutes"] = json!(9);
                assert_eq!(execution(altered).run(&replay).await["status"], "CONFLICT");
                assert!(replay.calls.lock().unwrap().is_empty());
            }
        }
    }

    // Both executions are forced past the fresh-plan stage together.
    // Admission and the actual durable dispatch marker, not a lucky
    // ordering of preflight reads, must select exactly one effect.
    #[tokio::test]
    async fn concurrent_schedule_execution_grants_one_durable_effect() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct RacingTransport<'a> {
            barrier: &'a tokio::sync::Barrier,
            effects: &'a AtomicUsize,
            manager: &'a LeaseManager,
            key: &'a NativeIntentKey,
            lease: &'a Lease,
            request: Uuid,
        }
        impl NativeScheduleTransport for RacingTransport<'_> {
            fn current(&self) -> BoxFuture<'_, bool> {
                Box::pin(async { true })
            }
            fn call(&self, call: PageCall) -> BoxFuture<'_, PageOutcome> {
                Box::pin(async move {
                    match call.input["operation"].as_str() {
                        Some(PLAN) => {
                            self.barrier.wait().await;
                            done(plan())
                        }
                        Some(SCHEDULE) => {
                            assert_eq!(call.operation, "native_effect");
                            assert!(
                                self.manager
                                    .recover_native(self.key, self.lease, self.request)
                                    .unwrap()
                                    .unwrap()
                                    .dispatched
                            );
                            self.effects.fetch_add(1, Ordering::SeqCst);
                            // Simulate a lost response after dispatch. The
                            // target must stay excluded through the race.
                            PageOutcome::Timeout
                        }
                        _ => panic!("unexpected operation"),
                    }
                })
            }
        }
        for same_id in [false, true] {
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
            let first = Uuid::new_v4();
            let second = if same_id { first } else { Uuid::new_v4() };
            let barrier = tokio::sync::Barrier::new(2);
            let effects = AtomicUsize::new(0);
            let transport = |request| RacingTransport {
                barrier: &barrier,
                effects: &effects,
                manager: &manager,
                key: &key,
                lease: &lease,
                request,
            };
            let left = transport(first);
            let right = transport(second);
            let execution = |request| ScheduleExecution {
                store: &store,
                ledger: manager.native_ledger(&lease),
                key: &key,
                lease: &lease,
                site: &dp,
                page: "p1",
                request,
                parameters: params(),
                bounds: Bounds {
                    deadline: Instant::now() + std::time::Duration::from_secs(30),
                    cancellation: tokio_util::sync::CancellationToken::new(),
                },
            };
            let (a, b) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(execution(first).run(&left), execution(second).run(&right))
            })
            .await
            .unwrap();
            assert_eq!(effects.load(Ordering::SeqCst), 1);
            let statuses = [a["status"].as_str().unwrap(), b["status"].as_str().unwrap()];
            if same_id {
                assert_eq!(statuses, ["PENDING", "PENDING"]);
            } else {
                assert!(statuses.contains(&"PENDING") && statuses.contains(&"TARGET_BUSY"));
            }
            let pending = manager.discover_native(&key, &lease).unwrap();
            assert_eq!(pending.len(), 1);
            assert!(pending[0].dispatched && !pending[0].quiesced);
        }
    }

    #[tokio::test]
    async fn workflow_child_cancels_abandoned_reservation_without_replay() {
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
        let parent = Uuid::new_v4();
        let parameters = json!({"name":"Fixture query","event_type":"dns"});
        let mut evidence = plan();
        evidence["data"]
            .as_object_mut()
            .unwrap()
            .remove("query_revision");
        evidence["data"]["body"] = json!({"name":"Fixture query","cust_id":"tenant-1","conditions":{"modifier":"or","conditions":[{"modifier":"and","conditions":[{"field":"event_type","type":"string","op":"==","value":["dns"]}]}]}});
        evidence["data"]["body_json"] = json!(evidence["data"]["body"].to_string());
        let original =
            WritePlan::parse(WriteKind::QueryCreate, &dp, &parameters, &evidence).unwrap();
        let scope = original.workflow_scope().unwrap();
        let checkpoint = manager
            .bind_native_workflow(
                &key,
                &lease,
                parent,
                &json!({"parameters":parameters,"scope":scope}),
            )
            .unwrap();
        let execution = |l, request, parameters| ScheduleExecution {
            store: &store,
            ledger: manager.native_ledger(l),
            key: &key,
            lease: l,
            site: &dp,
            page: "p1",
            request,
            parameters,
            bounds: Bounds {
                deadline: Instant::now() + std::time::Duration::from_secs(30),
                cancellation: tokio_util::sync::CancellationToken::new(),
            },
        };
        let (_, admission) = original
            .reserve_workflow(
                &execution(&lease, checkpoint.create, parameters.clone()),
                parent,
            )
            .unwrap();
        let Admission::Reserved(permit) = admission else {
            panic!("expected reservation")
        };
        let other = manager.open_session("member", "replacement").unwrap();
        let replacement = manager
            .acquire_site(&other, &dp.site_id.to_string())
            .unwrap();
        let transport = FixtureTransport {
            manager: &manager,
            key: &key,
            lease: &replacement,
            request: checkpoint.create,
            responses: reach_sync::Mutex::new(Default::default()),
            calls: reach_sync::Mutex::new(vec![]),
            fences: std::sync::atomic::AtomicUsize::new(0),
            stale_at: usize::MAX,
        };
        assert_eq!(
            execution(&replacement, parent, Value::Null)
                .workflow_child(
                    &transport,
                    checkpoint.create,
                    parameters.clone(),
                    WriteKind::QueryCreate,
                    &scope
                )
                .await["status"],
            "PENDING"
        );
        manager.release(&lease).unwrap();
        assert_eq!(
            execution(&replacement, parent, Value::Null)
                .workflow_child(
                    &transport,
                    checkpoint.create,
                    parameters.clone(),
                    WriteKind::QueryCreate,
                    &scope
                )
                .await["status"],
            "CANCELLED"
        );
        assert_eq!(
            execution(&replacement, parent, Value::Null)
                .workflow_child(
                    &transport,
                    checkpoint.create,
                    parameters,
                    WriteKind::QueryCreate,
                    &scope
                )
                .await["status"],
            "CANCELLED"
        );
        assert!(transport.calls.lock().unwrap().is_empty());
        assert!(!manager
            .begin_native_dispatch(&key, &replacement, permit)
            .unwrap());
    }

    #[tokio::test]
    async fn settlement_between_reads_changes_pending_to_cancelled() {
        use reach_lease::Settled;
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
        let ledger = manager.native_ledger(&lease);
        let request = Uuid::new_v4();
        let (intent, _permit) = AthPlan::parse(&dp, &params(), &plan())
            .unwrap()
            .reserve(&store, &manager, &lease, &key, request)
            .unwrap();
        assert!(matches!(
            ledger.how_far(&key, request).unwrap(),
            Settled::Open
        ));
        assert!(matches!(
            ledger.cancel_native_before_dispatch(&key, &intent).unwrap(),
            reach_state::native_intent::Cancellation::Cancelled
        ));
        assert!(matches!(
            ledger.how_far(&key, request).unwrap(),
            Settled::Cancelled
        ));
    }

    #[tokio::test]
    async fn abandoned_pre_dispatch_recovery_cancels_without_ipc() {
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
        let (_, admission) = original
            .reserve(&store, &manager, &lease, &key, request)
            .unwrap();
        let Admission::Reserved(permit) = admission else {
            panic!("expected reservation")
        };
        let other = manager.open_session("member", "replacement").unwrap();
        let replacement = manager
            .acquire_site(&other, &dp.site_id.to_string())
            .unwrap();
        let transport = FixtureTransport {
            manager: &manager,
            key: &key,
            lease: &replacement,
            request,
            responses: reach_sync::Mutex::new(Default::default()),
            calls: reach_sync::Mutex::new(vec![]),
            fences: std::sync::atomic::AtomicUsize::new(0),
            stale_at: usize::MAX,
        };
        let execution = || ScheduleExecution {
            store: &store,
            ledger: manager.native_ledger(&replacement),
            key: &key,
            lease: &replacement,
            site: &dp,
            page: "p1",
            request,
            parameters: Value::Null,
            bounds: Bounds {
                deadline: Instant::now() + std::time::Duration::from_secs(30),
                cancellation: tokio_util::sync::CancellationToken::new(),
            },
        };
        assert_eq!(execution().recover(&transport).await["status"], "PENDING");
        manager.release(&lease).unwrap();
        assert_eq!(execution().recover(&transport).await["status"], "CANCELLED");
        assert!(transport.calls.lock().unwrap().is_empty());
        assert!(!manager
            .begin_native_dispatch(&key, &replacement, permit)
            .unwrap());
        assert_eq!(
            manager.native_receipt(&key, &replacement, request).unwrap(),
            Some(reach_state::native_intent::TerminalReceipt::Cancelled)
        );
    }

    #[tokio::test]
    async fn restart_recovery_reads_only_after_durable_local_completion() {
        for quiesced in [false, true] {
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
            if quiesced {
                assert!(manager.mark_native_quiesced(&key, &lease, &intent).unwrap());
            }
            manager.revoke("member").unwrap();
            drop(manager);
            let store = StateStore::open(dir.path()).unwrap();
            let manager = LeaseManager::new(store.clone(), 5, 5, None).unwrap();
            let session = manager.open_session("member", "replacement").unwrap();
            let lease = manager
                .acquire_site(&session, &dp.site_id.to_string())
                .unwrap();
            let inventory = manager.discover_native(&key, &lease).unwrap();
            assert_eq!(inventory.len(), 1);
            assert_eq!(inventory[0].request, request);
            assert_eq!(inventory[0].quiesced, quiesced);
            let mut foreign = fixture_witness();
            foreign["data"]["identity_binding"] = json!("e".repeat(64));
            let replies = if quiesced {
                vec![done(foreign), done(fixture_witness())]
            } else {
                vec![]
            };
            let transport = FixtureTransport {
                manager: &manager,
                key: &key,
                lease: &lease,
                request,
                responses: reach_sync::Mutex::new(replies.into()),
                calls: reach_sync::Mutex::new(vec![]),
                fences: std::sync::atomic::AtomicUsize::new(0),
                stale_at: usize::MAX,
            };
            let execution = || ScheduleExecution {
                store: &store,
                ledger: manager.native_ledger(&lease),
                key: &key,
                lease: &lease,
                site: &dp,
                page: "p1",
                request,
                parameters: Value::Null,
                bounds: Bounds {
                    deadline: Instant::now() + std::time::Duration::from_secs(30),
                    cancellation: tokio_util::sync::CancellationToken::new(),
                },
            };
            assert_eq!(execution().recover(&transport).await["status"], "PENDING");
            assert_eq!(manager.discover_native(&key, &lease).unwrap().len(), 1);
            if quiesced {
                assert_eq!(execution().recover(&transport).await["status"], "VERIFIED");
                assert!(manager.discover_native(&key, &lease).unwrap().is_empty());
                assert_eq!(
                    transport.calls.lock().unwrap().as_slice(),
                    ["native_read", "native_read"]
                );
            } else {
                assert!(transport.calls.lock().unwrap().is_empty());
            }
        }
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
