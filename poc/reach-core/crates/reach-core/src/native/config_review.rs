//! Compare stored configuration with a previously observed or desired revision.
//! This is a bounded post-install readback, not a deployment or propagation test.
use super::{
    eligible, valid_id, valid_revision, valid_selected_tenant, validate_inspection,
    NativeScheduleTransport,
};
use crate::{
    pages::Bounds,
    tools::{self, PageCall, PageOutcome},
};
use reach_gateway::sites::Site;
use serde_json::{json, Value};
use std::{collections::HashSet, time::Instant};

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub(crate) enum ConfigKind {
    SensorProfile,
    Connector,
    LogSource,
    Receiver,
}
impl ConfigKind {
    fn operation(self) -> &'static str {
        match self {
            Self::SensorProfile => "internal.config.sensor_profile.inspect",
            Self::Connector => "internal.config.connector.inspect",
            Self::LogSource => "internal.config.log_source.inspect",
            Self::Receiver => "internal.config.receiver.inspect",
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::SensorProfile => "sensor_profile",
            Self::Connector => "connector",
            Self::LogSource => "log_source",
            Self::Receiver => "receiver",
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ConfigTarget<'a> {
    pub kind: ConfigKind,
    pub id: &'a str,
    pub expected_revision: &'a str,
}

/// Scope values are comparison expectations, never proof or execution authority.
pub(crate) struct ConfigReview<'a> {
    pub tenant: &'a str,
    pub organization: &'a str,
    pub build_revision: &'a str,
    pub selected: bool,
    pub targets: &'a [ConfigTarget<'a>],
}

impl ConfigReview<'_> {
    pub(crate) fn valid(&self) -> bool {
        let mut seen = HashSet::new();
        valid_selected_tenant(self.tenant)
            && !self.organization.is_empty()
            && self.organization.len() <= 256
            && !self.organization.chars().any(char::is_control)
            && valid_revision(self.build_revision)
            && (1..=16).contains(&self.targets.len())
            && self.targets.iter().all(|t| {
                valid_id(t.id)
                    && valid_revision(t.expected_revision)
                    && (t.kind == ConfigKind::Receiver) == self.selected
                    && seen.insert((t.kind, t.id))
            })
    }

    pub(crate) async fn observe(
        &self,
        transport: &dyn NativeScheduleTransport,
        site: &Site,
        page: &str,
        bounds: &Bounds,
    ) -> Value {
        if !self.valid() {
            return tools::status("INVALID_INPUT");
        }
        if !eligible(site) {
            return tools::status("FORBIDDEN");
        }
        let mut items = Vec::with_capacity(self.targets.len());
        let mut matched = 0;
        let mut drifted = 0;
        let mut missing = 0;
        for target in self.targets {
            if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
                return tools::status("DEADLINE_REACHED");
            }
            if !transport.current().await {
                return tools::status("ROUTE_UNAVAILABLE");
            }
            let remaining = bounds
                .deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as u64;
            if remaining <= 1100 {
                return tools::status("DEADLINE_REACHED");
            }
            let parameters = if self.selected {
                json!({"id":target.id,"selected_tenant_id":self.tenant})
            } else {
                json!({"id":target.id})
            };
            let input = json!({"operation":target.kind.operation(),"parameters":parameters});
            let outcome = transport
                .call(PageCall {
                    operation: "native_read".into(),
                    page: page.into(),
                    input: input.clone(),
                    deadline_ms: remaining - 1100,
                    cancellation: bounds.cancellation.clone(),
                })
                .await;
            if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
                return tools::status("DEADLINE_REACHED");
            }
            if !transport.current().await {
                return tools::status("ROUTE_UNAVAILABLE");
            }
            let observed = match validate_inspection(site, page, &input, outcome) {
                PageOutcome::Done { body, pages } if pages.iter().any(|p| p == page) => body,
                PageOutcome::Bare(body) if body["status"] != "OK" => body,
                PageOutcome::Busy => return tools::status("BROWSER_BUSY"),
                PageOutcome::Timeout | PageOutcome::Cancelled => {
                    return tools::status("DEADLINE_REACHED")
                }
                _ => return tools::status("ROUTE_UNAVAILABLE"),
            };
            let mut item = json!({"kind":target.kind.name(),"id":target.id,"expected_revision":target.expected_revision});
            match observed["status"].as_str() {
                Some("OK") => {
                    let d = &observed["data"];
                    if d["tenant_id"] != self.tenant || d["organization_id"] != self.organization {
                        return tools::status("FORBIDDEN");
                    }
                    if d["build_revision"] != self.build_revision {
                        return tools::status("REVISION_CHANGED");
                    }
                    let Some(revision) = d["definition_revision"]
                        .as_str()
                        .filter(|s| valid_revision(s))
                    else {
                        return tools::status("UPSTREAM_ERROR");
                    };
                    let state = if revision == target.expected_revision {
                        matched += 1;
                        "MATCHED"
                    } else {
                        drifted += 1;
                        "DRIFTED"
                    };
                    item["state"] = json!(state);
                    item["observed_revision"] = json!(revision);
                }
                Some("NOT_OBSERVED") => {
                    missing += 1;
                    item["state"] = json!("NOT_OBSERVED");
                }
                Some("AUTH_REQUIRED") => return tools::status("AUTH_REQUIRED"),
                Some("UNSUPPORTED_BUILD") => return tools::status("UNSUPPORTED_BUILD"),
                Some("OPERATION_UNAVAILABLE_ON_BUILD") => {
                    return tools::status("OPERATION_UNAVAILABLE_ON_BUILD")
                }
                Some("FORBIDDEN") => return tools::status("FORBIDDEN"),
                Some("REVISION_CHANGED") => return tools::status("REVISION_CHANGED"),
                Some("DEADLINE_REACHED") => return tools::status("DEADLINE_REACHED"),
                Some("BROWSER_BUSY") => return tools::status("BROWSER_BUSY"),
                Some("ROUTE_UNAVAILABLE") => return tools::status("ROUTE_UNAVAILABLE"),
                Some("LIMIT_EXCEEDED") => return tools::status("LIMIT_EXCEEDED"),
                _ => return tools::status("UPSTREAM_ERROR"),
            }
            items.push(item);
        }
        if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
            return tools::status("DEADLINE_REACHED");
        }
        if !transport.current().await {
            return tools::status("ROUTE_UNAVAILABLE");
        }
        // A missing object is not a negative deployment/ingestion witness.
        json!({"status":"OK","data":{
            "expected_tenant_id":self.tenant,"expected_organization_id":self.organization,"expected_build_revision":self.build_revision,
            "scope_observed":matched+drifted>0,
            "scope":if self.selected {"selected_receiver"} else {"fixed_account"},
            "requested_count":self.targets.len(),"matched_count":matched,"drifted_count":drifted,"not_observed_count":missing,
            "configuration_readback":if matched==self.targets.len() {"ALL_REQUESTED_MATCHED"} else {"NOT_ALL_REQUESTED_MATCHED"},
            "items":items,"snapshot":"non_atomic","propagation":"NOT_VERIFIED","ingestion":"NOT_VERIFIED","effect":"none",
            "execution_authority":"unverified"
        }})
    }
}

/// Fixed-account installation evidence. A saved assignment and a matching
/// normalized sample are distinct from proof of propagation or causality.
pub(crate) const INGESTION_OBSERVE: &str = "internal.config.ingestion.observe";

pub(crate) fn valid_ingestion_parameters(p: &Value) -> bool {
    let scalar = |k: &str| {
        p[k].as_str().is_some_and(|s| {
            !s.trim().is_empty() && s.len() <= 256 && !s.chars().any(char::is_control)
        })
    };
    p.as_object().is_some_and(|o| o.len() == 10)
        && p["tenant_id"].as_str().is_some_and(valid_selected_tenant)
        && p["build_revision"].as_str().is_some_and(valid_revision)
        && ["sensor_id", "profile_id"]
            .iter()
            .all(|k| p[*k].as_str().is_some_and(valid_id))
        && ["organization_id", "source", "parser", "event_type"]
            .iter()
            .all(|k| scalar(k))
        && p["start"]
            .as_u64()
            .zip(p["end"].as_u64())
            .is_some_and(|(s, e)| {
                e > s && e - s <= 3600000 && e <= crate::now() && e <= 9_007_199_254_740_991
            })
}

pub(crate) fn valid_ingestion_result(p: &Value, body: &Value) -> bool {
    let d = &body["data"];
    let sample = |v: &Value, allowed: &[&str]| {
        v.as_object().is_some_and(|o| o.len() == 5)
            && v["window_start"] == p["start"]
            && v["window_end"] == p["end"]
            && v["completeness"] == "unverified"
            && v["reported_total"].as_u64().is_some_and(|n| {
                n <= 9_007_199_254_740_991
                    && if n == 0 {
                        v["sample"] == "not_observed"
                    } else {
                        v["sample"].as_str().is_some_and(|s| allowed.contains(&s))
                    }
            })
    };
    valid_ingestion_parameters(p)
        && body.as_object().is_some_and(|o| o.len() == 2)
        && body["status"] == "OK"
        && d.as_object().is_some_and(|o| o.len() == 12)
        && [
            "tenant_id",
            "organization_id",
            "build_revision",
            "sensor_id",
        ]
        .iter()
        .all(|k| d[*k] == p[*k])
        && d["expected_profile_id"] == p["profile_id"]
        && d["observed_profile_id"].as_str().is_some_and(valid_id)
        && d["assignment"]
            == if d["observed_profile_id"] == p["profile_id"] {
                "SAVED_AND_ASSIGNED"
            } else {
                "ASSIGNMENT_MISMATCH"
            }
        && sample(&d["normalized"], &["normalized_match", "parser_error"])
        && sample(&d["parser_errors"], &["parser_error", "empty_error_field"])
        && d["propagation"] == "NOT_VERIFIED"
        && d["causality"] == "unverified"
        && d["effect"] == "none"
}

impl ConfigReview<'_> {
    pub(crate) async fn installation(
        &self,
        transport: &dyn NativeScheduleTransport,
        site: &Site,
        page: &str,
        bounds: &Bounds,
        evidence: Value,
    ) -> Value {
        if self.selected
            || !self.valid()
            || !valid_ingestion_parameters(&evidence)
            || evidence["tenant_id"] != self.tenant
            || evidence["organization_id"] != self.organization
            || evidence["build_revision"] != self.build_revision
            || !self
                .targets
                .iter()
                .any(|t| t.kind == ConfigKind::SensorProfile && evidence["profile_id"] == t.id)
            || !self.targets.iter().any(|t| t.kind == ConfigKind::LogSource)
        {
            return tools::status("INVALID_INPUT");
        }
        let before = self.observe(transport, site, page, bounds).await;
        if before["status"] != "OK" {
            return before;
        }
        if before["data"]["configuration_readback"] != "ALL_REQUESTED_MATCHED" {
            return json!({"status":"OK","data":{"configuration":before["data"],"installation":"CONFIGURATION_MISMATCH","ingestion":"NOT_RUN","propagation":"NOT_VERIFIED","effect":"none"}});
        }
        if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
            return tools::status("DEADLINE_REACHED");
        }
        if !transport.current().await {
            return tools::status("ROUTE_UNAVAILABLE");
        }
        let remaining = bounds
            .deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u64;
        if remaining <= 1100 {
            return tools::status("DEADLINE_REACHED");
        }
        let input = json!({"operation":INGESTION_OBSERVE,"parameters":evidence});
        let outcome = transport
            .call(PageCall {
                operation: "native_read".into(),
                page: page.into(),
                input: input.clone(),
                deadline_ms: remaining - 1100,
                cancellation: bounds.cancellation.clone(),
            })
            .await;
        if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
            return tools::status("DEADLINE_REACHED");
        }
        if !transport.current().await {
            return tools::status("ROUTE_UNAVAILABLE");
        }
        let observed = match validate_inspection(site, page, &input, outcome) {
            PageOutcome::Done { body, pages }
                if pages.iter().any(|p| p == page) && body["status"] == "OK" =>
            {
                body
            }
            PageOutcome::Done { body, .. } | PageOutcome::Bare(body) if body["status"] != "OK" => {
                return tools::status(body["status"].as_str().unwrap_or("UPSTREAM_ERROR"))
            }
            PageOutcome::Busy => return tools::status("BROWSER_BUSY"),
            PageOutcome::Timeout | PageOutcome::Cancelled => {
                return tools::status("DEADLINE_REACHED")
            }
            _ => return tools::status("ROUTE_UNAVAILABLE"),
        };
        let after = self.observe(transport, site, page, bounds).await;
        if after["status"] != "OK" {
            return after;
        }
        if before != after {
            return tools::status("REVISION_CHANGED");
        }
        json!({"status":"OK","data":{"configuration":after["data"],"installation":"OBSERVATIONS_COLLECTED",
            "runtime_observation":observed["data"],"propagation":"NOT_VERIFIED","snapshot":"non_atomic","causality":"unverified","effect":"none"}})
    }
}
