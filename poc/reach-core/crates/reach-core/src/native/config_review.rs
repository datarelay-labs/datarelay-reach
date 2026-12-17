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
