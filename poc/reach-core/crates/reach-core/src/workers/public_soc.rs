//! Public Work operations. Only validated SocRead inputs cross the Worker boundary.
use super::*;
use crate::{
    native::{source, NativeScheduleTransport},
    pages::Bounds,
    tools::status,
};
use reach_lease::work::Scope;
use sha2::{Digest, Sha256};

const PLAN: &str = "reach-case-comment-plan-v1";
const ATH_PLAN: &str = "reach-ath-create-plan-v1";
const CHANGE_PLAN: &str = "reach-object-change-plan-v1";

/// A read that runs into its deadline ends the browser it ran in, a moment before the deadline itself. The caller is
/// told about the deadline then, not about a browser that is gone.
fn interrupted(code: &'static str, deadline: Instant) -> &'static str {
    if code == "ROUTE_UNAVAILABLE" && deadline <= Instant::now() + Duration::from_millis(1_100) {
        "DEADLINE_REACHED"
    } else {
        code
    }
}

impl Workers {
    pub(crate) async fn public_soc(
        &self,
        scope: &Scope,
        args: &Value,
        input: Value,
        bounds: Bounds,
    ) -> Value {
        let op = args["operation_id"].as_str().unwrap_or_default();
        let site = args["site_id"].as_str().unwrap_or_default();
        let page = args["page_id"].as_str().unwrap_or_default();
        let p = &args["parameters"];
        let tenant = p["selected_tenant_id"].as_str().unwrap_or_default();
        let ath = matches!(
            op,
            "ath.create.plan" | "ath.create" | "change.plan" | "change.apply"
        );
        let write = matches!(op, "soc.case.comment.write" | "ath.create" | "change.apply");
        if !self.settings.native_reads {
            return status("ROUTE_UNAVAILABLE");
        }
        if !self.settings.works.current(scope) {
            return crate::work::ended(&scope.work);
        }
        let enabled = self
            .settings
            .native_write_tenants
            .iter()
            .any(|t| t == tenant);
        if write && !enabled {
            return status("WRITE_NOT_ENABLED");
        }
        // A write is sent only after its intent is recorded. Without any provisioned history nothing can be sent, so
        // say that instead of an unknown outcome. Recovery keeps the unknown answer: a lost history proves nothing.
        let provisioned = !enabled
            || tokio::task::block_in_place(|| {
                self.settings.store.begin_read().map_or(true, |txn| {
                    reach_state::native_intent::NativeIntentKey::provisioned(&txn)
                })
            });
        if write && !provisioned {
            return status(if p["recover_only"] == true {
                "OUTCOME_UNKNOWN"
            } else {
                "WRITE_NOT_ENABLED"
            });
        }
        let enabled = enabled && provisioned;
        let Some(mut pin) = self.pin_native(scope, site).await else {
            return self.finish_native_scope(scope, status("ROUTE_UNAVAILABLE"));
        };
        pin.scoped_alert_read = match op {
            "soc.alert.detail" => Some("soc.alert.detail"),
            "soc.case.inventory" => Some("soc.case.inventory"),
            _ => None,
        };
        let current = || pin.tenant_current(page, tenant);
        if !current() {
            return status("FORBIDDEN");
        }
        let check = || {
            if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
                Err("DEADLINE_REACHED")
            } else if !current() {
                Err("ROUTE_UNAVAILABLE")
            } else {
                Ok(())
            }
        };
        let result = if ath {
            self.dispatch_ath(&pin, args, &bounds, check).await
        } else {
            self.dispatch_soc(&pin, args, input, &bounds, check).await
        };
        let mut answer = result.unwrap_or_else(status);
        if !pin.current().await || check().is_err() {
            return self.finish_native_scope(
                scope,
                status(if write {
                    "OUTCOME_UNKNOWN"
                } else {
                    interrupted(
                        check().err().unwrap_or("ROUTE_UNAVAILABLE"),
                        bounds.deadline,
                    )
                }),
            );
        }
        if write && answer["status"] == "VERIFIED" {
            answer["status"] = json!("OK");
            answer["data"]["readback"] = json!("VERIFIED");
        }
        if answer["status"] == "OK" {
            if op == "change.plan" {
                answer["data"]["write_enabled"] = json!(enabled && self.change_enabled(p));
            } else if ath {
                answer["data"]["write_enabled"] = json!(enabled);
            } else {
                answer["data"]["writeback"] = crate::native::writeback_capabilities(
                    enabled,
                    &self.settings.native_change_actions,
                );
            }
            answer["data"]["provenance_scope"] = json!({"work_session":scope.work,"selected_tenant_id":tenant,"operation":op,
                "request_sha256":format!("{:x}",Sha256::digest(serde_json::to_vec(args).expect("JSON request")))});
            answer["site_id"] = json!(site);
            answer["page_id"] = json!(page);
        }
        self.finish_native_artifact(scope, answer)
    }

    /// A tenant alone never opens a change. Its exact `object.action` has to be listed too.
    fn change_enabled(&self, p: &Value) -> bool {
        let action = format!(
            "{}.{}",
            p["object"].as_str().unwrap_or_default(),
            p["action"].as_str().unwrap_or_default()
        );
        self.settings.native_change_actions.contains(&action)
    }

    /// Plan first, then at most one request from that exact plan.
    async fn dispatch_ath(
        &self,
        pin: &PinnedNative<'_>,
        args: &Value,
        bounds: &Bounds,
        check: impl Fn() -> Result<(), &'static str> + Copy,
    ) -> Result<Value, &'static str> {
        let (scope, site) = (pin.scope, pin.site);
        let page = args["page_id"].as_str().ok_or("INVALID_INPUT")?;
        let p = &args["parameters"];
        let tenant = p["selected_tenant_id"].as_str().ok_or("INVALID_INPUT")?;
        let allocation = soc_analysis::allocation_digest(scope, &pin.lease, &pin.record);
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        let execution = |request: Uuid, parameters: Value| crate::native::ScheduleExecution {
            store: &self.settings.store,
            ledger: pin.ledger(),
            key: &key,
            lease: &pin.lease,
            site: &pin.record,
            page,
            request,
            parameters,
            bounds: bounds.clone(),
        };
        check()?;
        let artifacts = pin.artifacts().await.ok_or("ROUTE_UNAVAILABLE")?;
        let change = args["operation_id"]
            .as_str()
            .is_some_and(|op| op.starts_with("change."));
        let format = if change { CHANGE_PLAN } else { ATH_PLAN };
        if matches!(
            args["operation_id"].as_str(),
            Some("ath.create.plan" | "change.plan")
        ) {
            let request = Uuid::new_v4();
            let planner = execution(request, p.clone());
            let plan = if change {
                planner.plan_change(pin).await
            } else {
                planner.plan_selected_ath(pin).await
            };
            if plan["status"] != "OK" {
                return Ok(plan);
            }
            let doc = json!({"format":format,"request_id":request,"work_session":scope.work,"work_generation":scope.generation,
                "allocation_sha256":allocation,"worker_generation":pin.generation,"control_epoch":pin.control_epoch,
                "site_id":site,"page_id":page,"tenant":tenant,"parameters":p,"worker_plan":plan["data"]});
            check()?;
            let reply = tokio::task::block_in_place(|| {
                artifacts.lock().unwrap().store_generated_json(&doc, check)
            });
            let receipt = reply
                .data
                .filter(|_| reply.status == "OK")
                .ok_or(reply.status)?;
            let receipt =
                crate::pages::annotate(json!({"data":receipt}), site, Some(page))["data"].clone();
            if change {
                return Ok(
                    json!({"status":"OK","data":{"plan":receipt,"request_id":request,"effect":"none",
                    "preview":crate::native::change_preview(p,&plan["data"])}}),
                );
            }
            return Ok(
                json!({"status":"OK","data":{"plan":receipt,"request_id":request,"effect":"none",
                "preview":{"name":p["name"],"query_id":p["query_id"],"query_revision":plan["data"]["query_revision"],
                    "interval_minutes":p["interval_minutes"],"minimum_hits":p["minimum_hits"],"alert":p["alert"],
                    "tenants":[tenant],"active":false}}}),
            );
        }
        let receipt = source(&p["plan"]).ok_or("INVALID_INPUT")?;
        let doc = tokio::task::block_in_place(|| {
            crate::native::read_admitted_analysis(&mut artifacts.lock().unwrap(), &receipt)
        })?;
        if doc["format"] != format
            || doc["allocation_sha256"] != allocation
            || doc["tenant"] != tenant
            || doc["parameters"]["selected_tenant_id"] != tenant
            || doc["site_id"] != site
            || doc["page_id"] != page
            || doc["work_session"] != scope.work
            || doc["work_generation"] != scope.generation
        {
            return Err("FORBIDDEN");
        }
        let request = serde_json::from_value::<Uuid>(doc["request_id"].clone())
            .map_err(|_| "INVALID_INPUT")?;
        check()?;
        let execution = execution(request, doc["parameters"].clone());
        let mut answer = if p["recover_only"] == true {
            if change {
                execution.recover_planned_change(pin).await
            } else {
                execution.recover_planned_ath(pin).await
            }
        } else {
            if doc["worker_generation"] != pin.generation
                || doc["control_epoch"] != pin.control_epoch
            {
                return Err("FORBIDDEN");
            }
            if change && !self.change_enabled(&doc["parameters"]) {
                return Err("WRITE_NOT_ENABLED");
            }
            match pin.ledger().native_receipt(&key, request) {
                Ok(Some(_)) => return Err("REQUEST_ID_IN_USE"),
                Ok(None) => {}
                Err(_) => return Err("OUTCOME_UNKNOWN"),
            }
            if !matches!(pin.ledger().recover_native(&key, request), Ok(None)) {
                return Err("OUTCOME_UNKNOWN");
            }
            if change {
                execution.run_planned_change(pin, &doc["worker_plan"]).await
            } else {
                execution.run_planned_ath(pin, &doc["worker_plan"]).await
            }
        };
        if answer["status"] == "PENDING" {
            return Err("OUTCOME_UNKNOWN");
        }
        if answer["status"] == "VERIFIED" {
            // A confirmed plan has served, so its slot may go to a later one. An unknown outcome keeps its plan for
            // `recover_only`.
            tokio::task::block_in_place(|| {
                artifacts.lock().unwrap().read(
                    receipt.id,
                    &reach_artifact::ReadOptions {
                        offset: Some(0),
                        limit: Some(4 * 1024 * 1024),
                        defer_delivery: false,
                    },
                )
            });
        }
        if answer["status"] == "VERIFIED" && change {
            let done = &doc["parameters"];
            let assigned = answer["data"]["id"].clone();
            let run = answer["data"]["observed_run"].clone();
            answer["data"] =
                json!({"object":done["object"],"action":done["action"],"id":done["id"]});
            if !assigned.is_null() {
                // Creations report the logical ID the product assigned.
                answer["data"]["assigned_id"] = assigned;
                answer["data"]["name"] = done["name"].clone();
            }
            // Right after our own request the later run is ours. A recovery comes at any time and may see someone else's.
            if !run.is_null() && p["recover_only"] != true {
                answer["data"]["observed_run"] = run;
            }
        } else if answer["status"] == "VERIFIED" {
            answer["data"]["name"] = doc["parameters"]["name"].clone();
            answer["data"]["active"] = json!(false);
        }
        Ok(answer)
    }

    async fn dispatch_soc(
        &self,
        pin: &PinnedNative<'_>,
        args: &Value,
        input: Value,
        bounds: &Bounds,
        check: impl Fn() -> Result<(), &'static str> + Copy,
    ) -> Result<Value, &'static str> {
        let scope = pin.scope;
        let site = pin.site;
        let page = args["page_id"].as_str().ok_or("INVALID_INPUT")?;
        let p = &args["parameters"];
        let tenant = p["selected_tenant_id"].as_str().ok_or("INVALID_INPUT")?;
        let op = args["operation_id"].as_str().ok_or("INVALID_INPUT")?;
        let allocation = soc_analysis::allocation_digest(scope, &pin.lease, &pin.record);
        let sources = || {
            p["sources"]
                .as_array()
                .into_iter()
                .flatten()
                .map(source)
                .collect::<Option<Vec<_>>>()
                .ok_or("INVALID_INPUT")
        };
        check()?;

        let value = match op {
            "soc.case.list" | "soc.case.inventory" | "soc.alert.detail" => {
                self.collect_soc(
                    pin,
                    page,
                    input,
                    bounds.clone(),
                    1,
                    None,
                    None,
                    p["include_source"] != true,
                )
                .await
            }
            "soc.case.evidence" => {
                if let Some(id) = p["id"].as_str() {
                    self.native_soc_case_evidence(scope, site, page, tenant, id, bounds.clone())
                        .await
                } else {
                    let target = source(&p["target"]).ok_or("INVALID_INPUT")?;
                    let prefix = sources()?;
                    let answer = self
                        .native_soc_case_evidence_prefix(
                            scope,
                            site,
                            page,
                            tenant,
                            &target,
                            &prefix,
                            bounds.clone(),
                        )
                        .await;
                    if answer["status"] != "OK" || p["resume"] != true {
                        answer
                    } else {
                        check()?;
                        self.native_soc_resume_case_evidence(
                            scope,
                            site,
                            page,
                            tenant,
                            &target,
                            prefix.last().ok_or("INVALID_INPUT")?,
                            bounds.clone(),
                        )
                        .await
                    }
                }
            }
            "soc.analysis.admit" => {
                let target = source(&p["target"]).ok_or("INVALID_INPUT")?;
                let analysis = self
                    .native_soc_analysis_artifact(
                        scope,
                        site,
                        page,
                        tenant,
                        &target,
                        &sources()?,
                        &serde_json::to_vec(&p["analysis"]).map_err(|_| "INVALID_INPUT")?,
                        bounds.clone(),
                    )
                    .await;
                if analysis["status"] != "OK" {
                    return Ok(analysis);
                }
                check()?;
                let a = source(&analysis["data"]).ok_or("ARTIFACT_UNAVAILABLE")?;
                let review = self
                    .native_soc_analysis_review_artifact(
                        scope,
                        site,
                        page,
                        tenant,
                        &a,
                        bounds.clone(),
                    )
                    .await;
                if review["status"] != "OK" {
                    return Ok(review);
                }
                check()?;
                let r = source(&review["data"]).ok_or("ARTIFACT_UNAVAILABLE")?;
                let handoff = self
                    .native_soc_reviewed_handoff(scope, site, page, tenant, &a, &r, bounds.clone())
                    .await;
                if handoff["status"] != "OK" {
                    return Ok(handoff);
                }
                json!({"status":"OK","data":{"analysis":analysis["data"],"review":review["data"],"handoff":handoff["data"],"provenance":"external_analysis","native_verdict":false,"effect":"none"}})
            }
            "soc.case.comment.plan" => {
                let a = source(&p["analysis"]).ok_or("INVALID_INPUT")?;
                let plan = self
                    .case_comment_pinned(pin, page, tenant, &a, bounds.clone(), true, None)
                    .await;
                if plan["status"] != "OK" {
                    return Ok(plan);
                }
                let request = Uuid::new_v4();
                let doc = json!({"format":PLAN,"request_id":request,"work_session":scope.work,"work_generation":scope.generation,
                        "allocation_sha256":allocation,"worker_generation":pin.generation,"control_epoch":pin.control_epoch,
                        "site_id":site,"page_id":page,"tenant":tenant,"analysis":p["analysis"],"case_id":plan["data"]["preview"]["parameters"]["id"],"worker_plan":plan["data"]["worker_plan"]});
                let artifacts = pin.artifacts().await.ok_or("ROUTE_UNAVAILABLE")?;
                check()?;
                let reply = tokio::task::block_in_place(|| {
                    artifacts.lock().unwrap().store_generated_json(&doc, check)
                });
                let receipt = reply
                    .data
                    .filter(|_| reply.status == "OK")
                    .ok_or(reply.status)?;
                let receipt = crate::pages::annotate(json!({"data":receipt}), site, Some(page))
                    ["data"]
                    .clone();
                json!({"status":"OK","data":{"plan":receipt,"request_id":request,"preview":plan["data"]["preview"],"effect":"none"}})
            }
            "soc.case.comment.write" => {
                let receipt = source(&p["plan"]).ok_or("INVALID_INPUT")?;
                let artifacts = pin.artifacts().await.ok_or("ROUTE_UNAVAILABLE")?;
                let doc = tokio::task::block_in_place(|| {
                    crate::native::read_admitted_analysis(&mut artifacts.lock().unwrap(), &receipt)
                })?;
                if doc["format"] != PLAN
                    || doc["allocation_sha256"] != allocation
                    || doc["tenant"] != tenant
                    || doc["site_id"] != site
                    || doc["page_id"] != page
                    || doc["work_session"] != scope.work
                    || doc["work_generation"] != scope.generation
                {
                    return Err("FORBIDDEN");
                }
                let request = serde_json::from_value::<Uuid>(doc["request_id"].clone())
                    .map_err(|_| "INVALID_INPUT")?;
                let a = source(&doc["analysis"]).ok_or("INVALID_INPUT")?;
                let id = doc["case_id"].as_str().ok_or("INVALID_INPUT")?;
                check()?;
                if p["recover_only"] == true {
                    self.native_soc_comment_batch(
                        scope,
                        site,
                        page,
                        tenant,
                        &[(request, id, a)],
                        true,
                        bounds.clone(),
                    )
                    .await
                } else {
                    if doc["worker_generation"] != pin.generation
                        || doc["control_epoch"] != pin.control_epoch
                    {
                        return Err("FORBIDDEN");
                    }
                    let key = reach_state::native_intent::NativeIntentKey::from_state_key(
                        &self.settings.state_key,
                    );
                    match pin.ledger().native_receipt(&key, request) {
                        Ok(Some(_)) => return Err("REQUEST_ID_IN_USE"),
                        Ok(None) => {}
                        Err(_) => return Err("OUTCOME_UNKNOWN"),
                    }
                    if !matches!(pin.ledger().recover_native(&key, request), Ok(None)) {
                        return Err("OUTCOME_UNKNOWN");
                    }
                    let answer = self
                        .case_comment_pinned(
                            pin,
                            page,
                            tenant,
                            &a,
                            bounds.clone(),
                            false,
                            Some((request, Some(&doc["worker_plan"]))),
                        )
                        .await;
                    if answer["status"] == "PENDING" {
                        return Err("OUTCOME_UNKNOWN");
                    }
                    answer
                }
            }
            _ => return Err("INVALID_INPUT"),
        };
        Ok(value)
    }
}

#[cfg(test)]
mod interrupted_tests {
    use super::*;

    #[test]
    fn a_browser_lost_to_the_deadline_is_reported_as_the_deadline() {
        let soon = Instant::now() + Duration::from_millis(900);
        let later = Instant::now() + Duration::from_secs(20);
        assert_eq!(interrupted("ROUTE_UNAVAILABLE", soon), "DEADLINE_REACHED");
        assert_eq!(interrupted("ROUTE_UNAVAILABLE", later), "ROUTE_UNAVAILABLE");
        assert_eq!(interrupted("FORBIDDEN", soon), "FORBIDDEN");
    }
}
