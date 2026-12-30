//! Private admission of externally authored analysis against Core-produced
//! source receipts. Public comment dispatch additionally requires a sealed plan.
use super::*;
use crate::native::{
    case_comment_room, load_alert_comment_observation, load_alert_comment_observation_page,
    load_alert_comment_observations, load_alert_comment_plans, load_analysis_review,
    load_case_comment_plan, package_from_receipts, AlertCommentObservation, AnalysisSource,
    NativeScheduleTransport, NativeSourceWitness, SocRead, DURABLE_ANALYSIS_REVIEW_LIMIT,
    INLINE_ANALYSIS_REVIEW_LIMIT,
};
use sha2::{Digest, Sha256};

// The scope and all input receipts are part of the step. Observation times
// assigned by the server are excluded so a retry can find the first receipt.
fn step_key(value: &Value) -> String {
    let mut input = value.clone();
    if let Some(fields) = input.as_object_mut() {
        fields.remove("observed_at_ms");
        fields.remove("prepared_at_ms");
    }
    format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&input).expect("JSON"))
    )
}

enum SocHandoff<'a> {
    Create {
        source: &'a AnalysisSource<'a>,
        review: &'a AnalysisSource<'a>,
    },
    Readback(&'a AnalysisSource<'a>),
}

enum ReviewDelivery<'a> {
    Inline,
    Store,
    /// As `Store`, for a call that may be the second try of one whose answer was lost.
    Resume,
    Readback(&'a AnalysisSource<'a>),
}

enum AlertReadbackSelection<'a> {
    Explicit(&'a [(&'a str, &'a str)]),
    PreparedPage { offset: usize, limit: usize },
}

pub(super) fn allocation_digest(
    scope: &reach_lease::work::Scope,
    lease: &Lease,
    site: &Site,
) -> String {
    // Do not expose original lease/session identifiers in the artifact.
    format!(
        "{:x}",
        Sha256::digest(
            serde_json::to_vec(&(&scope.work, scope.generation, lease, site))
                .expect("serializable scope")
        )
    )
}

impl Workers {
    // Local receipt admission and comment planning can precede any DP call.
    // Require a fresh unrestricted build on the same already-bound tenant.
    async fn verify_soc_admission(
        transport: &PinnedNative<'_>,
        page: &str,
        tenant: &str,
        bounds: &crate::pages::Bounds,
    ) -> Result<(), &'static str> {
        Self::read_pinned_native_observation(
            transport,
            page,
            Some(tenant),
            json!({"operation":"internal.soc.admission.verify",
                   "parameters":{"selected_tenant_id":tenant}}),
            bounds,
        )
        .await
        .map(|_| ())
    }

    // Reuse the same pinned read transport, deadline and independent Core
    // validator. A source mismatch is not authority to replace the evidence.
    async fn recheck_soc_sources(
        transport: &PinnedNative<'_>,
        tenant: &str,
        page: &str,
        witnesses: &[NativeSourceWitness],
        bounds: &crate::pages::Bounds,
    ) -> Result<(), &'static str> {
        // One after the other, twenty cited Alerts took longer than a whole call may (PoC APAC, 2026-12-23).
        for group in witnesses.chunks(crate::native::SOURCES_AT_ONCE) {
            let remaining = bounds
                .deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as u64;
            if remaining <= 1100 || bounds.cancellation.is_cancelled() {
                return Err("DEADLINE_REACHED");
            }
            if !transport.current().await {
                return Err("ROUTE_UNAVAILABLE");
            }
            let input = NativeSourceWitness::group_input(group, tenant);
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
                return Err("DEADLINE_REACHED");
            }
            if !transport.current().await {
                return Err("ROUTE_UNAVAILABLE");
            }
            match crate::native::validate_inspection(&transport.record, page, &input, outcome) {
                PageOutcome::Done { body, pages }
                    if pages.iter().any(|p| p == page) && body["status"] == "OK" =>
                {
                    if !NativeSourceWitness::group_matches(group, tenant, &body) {
                        return Err("REVISION_CHANGED");
                    }
                }
                PageOutcome::Done { body, .. } | PageOutcome::Bare(body)
                    if body["status"] != "OK" =>
                {
                    return Err(match body["status"].as_str() {
                        Some("AUTH_REQUIRED") => "AUTH_REQUIRED",
                        Some("UNSUPPORTED_BUILD") => "UNSUPPORTED_BUILD",
                        Some("READING_UNFINISHED") => "READING_UNFINISHED",
                        Some("OPERATION_UNAVAILABLE_ON_BUILD") => "OPERATION_UNAVAILABLE_ON_BUILD",
                        Some("FORBIDDEN") => "FORBIDDEN",
                        Some("NOT_OBSERVED") => "REVISION_CHANGED",
                        Some("LIMIT_EXCEEDED") => "LIMIT_EXCEEDED",
                        _ => "UPSTREAM_ERROR",
                    });
                }
                PageOutcome::Timeout | PageOutcome::Cancelled => return Err("DEADLINE_REACHED"),
                PageOutcome::Busy => return Err("BROWSER_BUSY"),
                _ => return Err("ROUTE_UNAVAILABLE"),
            }
        }
        Ok(())
    }
    /// A private read-only preflight for the existing Case comment operation.
    /// The actual Worker effect plan, actor binding and ledger are separate.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_case_comment_preview(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        source: &AnalysisSource<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.native_soc_case_comment_preflight(
            scope, site, page, tenant, source, bounds, false, None,
        )
        .await
    }

    /// Read-only Worker plan with bound actor and current comment-list revision.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_case_comment_write_plan(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        source: &AnalysisSource<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.native_soc_case_comment_preflight(
            scope, site, page, tenant, source, bounds, true, None,
        )
        .await
    }

    /// Private lab execution candidate. No public MCP write registration.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn execute_native_soc_case_comment(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        source: &AnalysisSource<'_>,
        request: Uuid,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.native_soc_case_comment_preflight(
            scope,
            site,
            page,
            tenant,
            source,
            bounds,
            false,
            Some(request),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn native_soc_case_comment_preflight(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        source: &AnalysisSource<'_>,
        bounds: crate::pages::Bounds,
        worker_plan: bool,
        execute: Option<Uuid>,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        self.case_comment_pinned(
            &transport,
            page,
            tenant,
            source,
            bounds,
            worker_plan,
            execute.map(|id| (id, None)),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn case_comment_pinned(
        &self,
        transport: &PinnedNative<'_>,
        page: &str,
        tenant: &str,
        source: &AnalysisSource<'_>,
        bounds: crate::pages::Bounds,
        worker_plan: bool,
        execute: Option<(Uuid, Option<&Value>)>,
    ) -> Value {
        let scope = transport.scope;
        let site = transport.site;
        if !transport.tenant_current(page, tenant) {
            return crate::tools::status("FORBIDDEN");
        }
        if let Err(code) = Self::verify_soc_admission(transport, page, tenant, &bounds).await {
            return crate::tools::status(code);
        }
        let check = || {
            if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
                return Err("DEADLINE_REACHED");
            }
            if !transport.tenant_current(page, tenant) {
                return Err("ROUTE_UNAVAILABLE");
            }
            Ok(())
        };
        let Some(artifacts) = transport.artifacts().await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let plan = tokio::task::block_in_place(|| {
            check()?;
            let mut store = artifacts.lock().unwrap();
            load_case_comment_plan(
                &mut store,
                source,
                tenant,
                site,
                page,
                &allocation_digest(scope, &transport.lease, &transport.record),
                now(),
            )
        });
        let plan = match plan {
            Ok(v) => v,
            Err(code) => return crate::tools::status(code),
        };
        if let Err(code) =
            Self::recheck_soc_sources(transport, tenant, page, &plan.source_witnesses, &bounds)
                .await
        {
            return crate::tools::status(code);
        }
        if let Some((request, Some(approved))) = execute {
            let parameters = match plan.approved_parameters(approved) {
                Ok(parameters) => parameters,
                Err(code) => return crate::tools::status(code),
            };
            if let Err(code) = check() {
                return crate::tools::status(code);
            }
            let key = reach_state::native_intent::NativeIntentKey::from_state_key(
                &self.settings.state_key,
            );
            let answer = crate::native::ScheduleExecution {
                store: &self.settings.store,
                ledger: transport.ledger(),
                key: &key,
                lease: &transport.lease,
                site: &transport.record,
                page,
                request,
                parameters,
                bounds,
            }
            .run_planned_comment(transport, approved)
            .await;
            return self.finish_native_scope(scope, answer);
        }
        let Some(input) = (SocRead::SelectedCaseInventory {
            tenant: &plan.tenant,
            id: &plan.case_id,
        })
        .input() else {
            return crate::tools::status("INVALID_INPUT");
        };
        let remaining = bounds
            .deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u64;
        if remaining <= 1100 {
            return crate::tools::status("DEADLINE_REACHED");
        }
        if let Err(code) = check() {
            return crate::tools::status(code);
        }
        let outcome = transport
            .call(PageCall {
                operation: "native_read".into(),
                page: page.into(),
                input: input.clone(),
                deadline_ms: remaining - 1100,
                cancellation: bounds.cancellation.clone(),
            })
            .await;
        if let Err(code) = check() {
            return crate::tools::status(code);
        }
        match crate::native::validate_inspection(&transport.record, page, &input, outcome) {
            PageOutcome::Done { body, pages }
                if pages.iter().any(|p| p == page) && body["status"] == "OK" =>
            {
                match plan.verify_current(&body) {
                    Ok(data) if execute.is_some() => {
                        let parameters = json!({"id":data["parameters"]["id"],"comment":data["parameters"]["comment"],
                            "selected_tenant_id":tenant,"relation_revision":data["relation_revision"],
                            "analysis_sha256":data["analysis_artifact"]["sha256"],"inventory_sha256":data["inventory_sha256"]});
                        if let Err(code) = check() {
                            return crate::tools::status(code);
                        }
                        let key = reach_state::native_intent::NativeIntentKey::from_state_key(
                            &self.settings.state_key,
                        );
                        let (request, _) = execute.expect("checked");
                        let execution = crate::native::ScheduleExecution {
                            store: &self.settings.store,
                            ledger: transport.ledger(),
                            key: &key,
                            lease: &transport.lease,
                            site: &transport.record,
                            page,
                            request,
                            parameters,
                            bounds,
                        };
                        self.finish_native_scope(scope, execution.run_case_comment(transport).await)
                    }
                    Ok(data) if worker_plan => {
                        let request = json!({"operation":"internal.soc.case_comment.plan","parameters":{
                            "id":data["parameters"]["id"],"comment":data["parameters"]["comment"],
                            "selected_tenant_id":tenant,"relation_revision":data["relation_revision"],
                            "analysis_sha256":data["analysis_artifact"]["sha256"],"inventory_sha256":data["inventory_sha256"]}});
                        let remaining = bounds
                            .deadline
                            .saturating_duration_since(Instant::now())
                            .as_millis() as u64;
                        if remaining <= 1100 {
                            return crate::tools::status("DEADLINE_REACHED");
                        }
                        let outcome = transport
                            .call(PageCall {
                                operation: "native_read".into(),
                                page: page.into(),
                                input: request.clone(),
                                deadline_ms: remaining - 1100,
                                cancellation: bounds.cancellation.clone(),
                            })
                            .await;
                        if let Err(code) = check() {
                            return crate::tools::status(code);
                        }
                        match crate::native::validate_inspection(
                            &transport.record,
                            page,
                            &request,
                            outcome,
                        ) {
                            PageOutcome::Done { body, pages }
                                if pages.iter().any(|p| p == page)
                                    && body["status"] == "NATIVE_PLAN" =>
                            {
                                json!({"status":"OK","data":{"preview":data,"worker_plan":body["data"],"effect":"none"}})
                            }
                            PageOutcome::Done { body, .. } | PageOutcome::Bare(body)
                                if body["status"] != "OK" && body["status"] != "NATIVE_PLAN" =>
                            {
                                crate::tools::status(
                                    body["status"].as_str().unwrap_or("UPSTREAM_ERROR"),
                                )
                            }
                            PageOutcome::Timeout | PageOutcome::Cancelled => {
                                crate::tools::status("DEADLINE_REACHED")
                            }
                            PageOutcome::Busy => crate::tools::status("BROWSER_BUSY"),
                            _ => crate::tools::status("ROUTE_UNAVAILABLE"),
                        }
                    }
                    Ok(data) => json!({"status":"OK","data":data}),
                    Err(code) => crate::tools::status(code),
                }
            }
            PageOutcome::Done { body, .. } | PageOutcome::Bare(body) if body["status"] != "OK" => {
                crate::tools::status(body["status"].as_str().unwrap_or("UPSTREAM_ERROR"))
            }
            PageOutcome::Timeout | PageOutcome::Cancelled => {
                crate::tools::status("DEADLINE_REACHED")
            }
            PageOutcome::Busy => crate::tools::status("BROWSER_BUSY"),
            _ => crate::tools::status("ROUTE_UNAVAILABLE"),
        }
    }

    /// Private Case-only adapter. The caller retains each request ID. Recovery
    /// is a distinct operation and cannot enter the execution branch.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_comment_batch(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        items: &[(Uuid, &str, AnalysisSource<'_>)],
        recover_only: bool,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let status = crate::tools::status;
        if !distinct_comments(items) {
            return status("INVALID_INPUT");
        }
        let Some(pin) = self.pin_native(scope, site).await else {
            return status("ROUTE_UNAVAILABLE");
        };
        if !pin.tenant_current(page, tenant) {
            return status("FORBIDDEN");
        }
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        if !recover_only {
            // Reject wrong receipts, duplicate/reused requests or stale targets
            // before the first effect. Repeat source checks at item dispatch.
            for (request, case, source) in items {
                match (
                    pin.ledger().native_receipt(&key, *request),
                    pin.ledger().recover_native(&key, *request),
                ) {
                    (Ok(None), Ok(None)) => {}
                    (Ok(Some(_)), _) => return status("REQUEST_ID_IN_USE"),
                    _ => return status("OUTCOME_UNKNOWN"),
                }
                let preview = self
                    .case_comment_pinned(&pin, page, tenant, source, bounds.clone(), false, None)
                    .await;
                if preview["status"] != "OK" {
                    return preview;
                }
                if preview["data"]["parameters"]["id"] != *case {
                    return status("FORBIDDEN");
                }
            }
        }
        let mut results = Vec::with_capacity(items.len());
        let mut unknown = false;
        let mut verified = 0;
        for (request, case, source) in items {
            if !pin.tenant_current(page, tenant) || !pin.current().await {
                return self.finish_native_scope(scope, status("OUTCOME_UNKNOWN"));
            }
            let answer = if unknown && !recover_only
                || bounds.cancellation.is_cancelled()
                || Instant::now() >= bounds.deadline
            {
                status("NOT_ATTEMPTED")
            } else if recover_only {
                crate::native::ScheduleExecution {
                    store: &self.settings.store,
                    ledger: pin.ledger(),
                    key: &key,
                    lease: &pin.lease,
                    site: &pin.record,
                    page,
                    request: *request,
                    parameters: Value::Null,
                    bounds: bounds.clone(),
                }
                .recover_comment(&pin, tenant, case, source.sha256)
                .await
            } else {
                self.case_comment_pinned(
                    &pin,
                    page,
                    tenant,
                    source,
                    bounds.clone(),
                    false,
                    Some((*request, None)),
                )
                .await
            };
            let code = answer["status"].as_str().unwrap_or("OUTCOME_UNKNOWN");
            let code = if matches!(code, "PENDING" | "OUTCOME_UNKNOWN") {
                unknown = true;
                "OUTCOME_UNKNOWN"
            } else {
                code
            };
            if code == "VERIFIED" {
                verified += 1
            }
            results.push(
                json!({"request_id":request,"case_id":case,"analysis_sha256":source.sha256,
                "status":code,"replay":false}),
            );
        }
        if !pin.current().await || !pin.tenant_current(page, tenant) {
            return self.finish_native_scope(scope, status("OUTCOME_UNKNOWN"));
        }
        self.finish_native_scope(scope,json!({"status":if unknown {"OUTCOME_UNKNOWN"}else if verified==items.len() {"VERIFIED"}else{"PARTIAL"},
            "data":{"items":results,"verified_count":verified,"selected_tenant_id":tenant,
            "provenance":"external_analysis","native_verdict":false,"coverage":"requested_cases_only","recovery_only":recover_only}}))
    }
    /// Generate a bounded, per-alert writeback manifest in the existing
    /// Artifact Engine. The fresh target read and source receipt must belong
    /// to the same allocation. No unsupported native effect is dispatched.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_alert_comment_plans(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        source: &AnalysisSource<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        if !transport.tenant_current(page, tenant) {
            return crate::tools::status("FORBIDDEN");
        }
        let Some(artifacts) = transport.artifacts().await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let check = || {
            if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
                return Err("DEADLINE_REACHED");
            }
            if !transport.tenant_current(page, tenant) {
                return Err("ROUTE_UNAVAILABLE");
            }
            Ok(())
        };
        let plan = tokio::task::block_in_place(|| {
            check()?;
            load_alert_comment_plans(
                &mut artifacts.lock().unwrap(),
                source,
                tenant,
                site,
                page,
                &allocation_digest(scope, &transport.lease, &transport.record),
                now(),
            )
        });
        let plan = match plan {
            Ok(v) => v,
            Err(code) => return crate::tools::status(code),
        };
        if !transport.current().await {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        }
        if let Err(code) =
            Self::recheck_soc_sources(&transport, tenant, page, &plan.source_witnesses, &bounds)
                .await
        {
            return crate::tools::status(code);
        }
        let body = match Self::read_pinned_native_observation(
            &transport,
            page,
            Some(tenant),
            plan.input(),
            &bounds,
        )
        .await
        {
            Ok(body) => body,
            Err(code) => return crate::tools::status(code),
        };
        let mut manifest = match plan.verify_current(&body) {
            Ok(v) => v,
            Err(code) => return crate::tools::status(code),
        };
        manifest["work_session"] = json!(scope.work);
        manifest["work_generation"] = json!(scope.generation);
        manifest["site_id"] = json!(site);
        manifest["page_id"] = json!(page);
        manifest["allocation_sha256"] = json!(allocation_digest(
            scope,
            &transport.lease,
            &transport.record
        ));
        let reply = tokio::task::block_in_place(|| {
            let mut store = artifacts.lock().unwrap();
            store.store_generated_json(&manifest, check)
        });
        let answer = match reply.data {
            Some(data) if reply.status == "OK" => {
                crate::pages::annotate(json!({"status":"OK","data":data}), site, Some(page))
            }
            _ => crate::tools::status(reply.status),
        };
        self.finish_native_artifact(scope, answer)
    }

    /// Verify a small stored analysis without preparing any effect.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_analysis_review(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        source: &AnalysisSource<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.native_soc_analysis_review_inner(
            scope,
            site,
            page,
            tenant,
            source,
            ReviewDelivery::Inline,
            bounds,
        )
        .await
    }

    /// Durable review rechecks the target a second time after all exact SER
    /// reads and retains a redacted, receipt-bound summary on success only.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_analysis_review_artifact(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        source: &AnalysisSource<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.native_soc_analysis_review_inner(
            scope,
            site,
            page,
            tenant,
            source,
            ReviewDelivery::Store,
            bounds,
        )
        .await
    }

    /// The same for an admission, which may be asked for again after its answer was lost: a review that is there already is
    /// given back as such, when the target has not changed since.
    pub(crate) async fn native_soc_analysis_review_resumed(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        source: &AnalysisSource<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.native_soc_analysis_review_inner(
            scope,
            site,
            page,
            tenant,
            source,
            ReviewDelivery::Resume,
            bounds,
        )
        .await
    }

    /// Reopen an independently retained review for the exact original analysis.
    /// No DP request is made and a retained observation is never called fresh.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_analysis_review_readback(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        source: &AnalysisSource<'_>,
        receipt: &AnalysisSource<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.native_soc_analysis_review_inner(
            scope,
            site,
            page,
            tenant,
            source,
            ReviewDelivery::Readback(receipt),
            bounds,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn native_soc_analysis_review_inner(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        source: &AnalysisSource<'_>,
        delivery: ReviewDelivery<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        if !transport.tenant_current(page, tenant) {
            return crate::tools::status("FORBIDDEN");
        }
        let Some(artifacts) = transport.artifacts().await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let allocation = allocation_digest(scope, &transport.lease, &transport.record);
        let check = || {
            if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
                return Err("DEADLINE_REACHED");
            }
            if !transport.tenant_current(page, tenant) {
                return Err("ROUTE_UNAVAILABLE");
            }
            Ok(())
        };
        let outcome = async {
            check()?;
            let limit = if matches!(delivery, ReviewDelivery::Inline) {
                INLINE_ANALYSIS_REVIEW_LIMIT
            } else {
                DURABLE_ANALYSIS_REVIEW_LIMIT
            };
            let review = tokio::task::block_in_place(|| {
                load_analysis_review(
                    &mut artifacts.lock().unwrap(),
                    source,
                    tenant,
                    site,
                    page,
                    &allocation,
                    now(),
                    limit,
                )
            })?;
            let data = if let ReviewDelivery::Readback(receipt) = delivery {
                tokio::task::block_in_place(|| {
                    review.verify_receipt(
                        &mut artifacts.lock().unwrap(),
                        receipt,
                        site,
                        page,
                        tenant,
                        &allocation,
                        now(),
                    )
                })?
            } else {
                let store = matches!(delivery, ReviewDelivery::Store | ReviewDelivery::Resume);
                let target = || {
                    Self::read_pinned_native_observation(
                        &transport,
                        page,
                        Some(tenant),
                        review.input(),
                        &bounds,
                    )
                };
                let strict_target = |result: Result<Value, &'static str>| {
                    let body = result.map_err(|code| {
                        if code == "NOT_OBSERVED" {
                            "REVISION_CHANGED"
                        } else {
                            code
                        }
                    })?;
                    review.verify_target(&body)
                };
                strict_target(target().await)?;
                if matches!(delivery, ReviewDelivery::Resume) {
                    // The review of this very analysis is there already, and its target is still as it was. Its events were
                    // read then and not now, so it says that it is the one of before.
                    let key = step_key(&review.receipt_body(site, page, tenant, &allocation));
                    let kept = crate::evidence::when_free(&artifacts).generated_step(&key);
                    if let Some(mut data) = kept {
                        check()?;
                        data["from_before"] = json!(true);
                        return Ok(crate::pages::annotate(
                            json!({"status":"OK","data":data}),
                            site,
                            Some(page),
                        ));
                    }
                }
                for segment in review.witnesses.chunks(DURABLE_ANALYSIS_REVIEW_LIMIT) {
                    Self::recheck_soc_sources(&transport, tenant, page, segment, &bounds).await?;
                }
                if store {
                    strict_target(target().await)?;
                    check()?;
                    if !transport.current().await {
                        return Err("ROUTE_UNAVAILABLE");
                    }
                    let mut report = review.receipt_body(site, page, tenant, &allocation);
                    report["observed_at_ms"] = json!(now());
                    let reply = tokio::task::block_in_place(|| {
                        artifacts.lock().unwrap().store_generated_step(
                            &step_key(&report),
                            &report,
                            check,
                        )
                    });
                    reply
                        .data
                        .filter(|_| reply.status == "OK")
                        .ok_or(reply.status)?
                } else {
                    review.reviewed()
                }
            };
            // Once committed, the receipt survives a deadline in the next stage.
            if !matches!(delivery, ReviewDelivery::Store | ReviewDelivery::Resume) {
                check()?;
                if !transport.current().await {
                    return Err("ROUTE_UNAVAILABLE");
                }
            }
            Ok(crate::pages::annotate(
                json!({"status":"OK","data":data}),
                site,
                Some(page),
            ))
        }
        .await;
        self.finish_native_artifact(scope, outcome.unwrap_or_else(crate::tools::status))
    }

    /// Prepare a scoped reviewer briefing from retained analysis and review
    /// receipts, or verify an existing briefing without any upstream call.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_reviewed_handoff(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        source: &AnalysisSource<'_>,
        review: &AnalysisSource<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.native_soc_reviewed_handoff_inner(
            scope,
            site,
            page,
            tenant,
            SocHandoff::Create { source, review },
            bounds,
        )
        .await
    }

    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_reviewed_handoff_readback(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        receipt: &AnalysisSource<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.native_soc_reviewed_handoff_inner(
            scope,
            site,
            page,
            tenant,
            SocHandoff::Readback(receipt),
            bounds,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn native_soc_reviewed_handoff_inner(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        request: SocHandoff<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        if !transport.tenant_current(page, tenant) {
            return crate::tools::status("FORBIDDEN");
        }
        let Some(artifacts) = transport.artifacts().await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let check = || {
            if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
                return Err("DEADLINE_REACHED");
            }
            if !transport.tenant_current(page, tenant) {
                return Err("ROUTE_UNAVAILABLE");
            }
            Ok(())
        };
        let allocation = allocation_digest(scope, &transport.lease, &transport.record);
        let readback = matches!(request, SocHandoff::Readback(_));
        let loaded = tokio::task::block_in_place(|| {
            check()?;
            let mut store = artifacts.lock().unwrap();
            match request {
                SocHandoff::Create { source, review } => crate::native::load_soc_handoff(
                    &mut store,
                    source,
                    review,
                    tenant,
                    site,
                    page,
                    &allocation,
                    now(),
                ),
                SocHandoff::Readback(receipt) => crate::native::verify_soc_handoff(
                    &mut store,
                    receipt,
                    tenant,
                    site,
                    page,
                    &allocation,
                    now(),
                ),
            }
        });
        let outcome = async {
            let value = loaded?;
            check()?;
            if !transport.current().await {
                return Err("ROUTE_UNAVAILABLE");
            }
            let data = if readback {
                value
            } else {
                let reply = tokio::task::block_in_place(|| {
                    artifacts
                        .lock()
                        .unwrap()
                        .store_generated_step(&step_key(&value), &value, check)
                });
                reply
                    .data
                    .filter(|_| reply.status == "OK")
                    .ok_or(reply.status)?
            };
            Ok(crate::pages::annotate(
                json!({"status":"OK","data":data}),
                site,
                Some(page),
            ))
        }
        .await;
        self.finish_native_artifact(scope, outcome.unwrap_or_else(crate::tools::status))
    }

    /// Exact read-only observation from an immutable, previously generated
    /// Alert plan. No public registration or write/effect reconciliation.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_alert_comment_observe(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        manifest: &AnalysisSource<'_>,
        id: &str,
        index: &str,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        if !transport.tenant_current(page, tenant) {
            return crate::tools::status("FORBIDDEN");
        }
        let Some(artifacts) = transport.artifacts().await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let check = || {
            if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
                return Err("DEADLINE_REACHED");
            }
            if !transport.tenant_current(page, tenant) {
                return Err("ROUTE_UNAVAILABLE");
            }
            Ok(())
        };
        let plan = tokio::task::block_in_place(|| {
            check()?;
            load_alert_comment_observation(
                &mut artifacts.lock().unwrap(),
                manifest,
                tenant,
                site,
                page,
                &allocation_digest(scope, &transport.lease, &transport.record),
                id,
                index,
            )
        });
        let plan = match plan {
            Ok(v) => v,
            Err(code) => return crate::tools::status(code),
        };
        let mut data = match Self::observe_alert_comment_pinned(
            &transport, page, tenant, &plan, &bounds,
        )
        .await
        {
            Ok(v) => v,
            Err(code) => return crate::tools::status(code),
        };
        data["manifest_sha256"] = json!(manifest.sha256);
        self.finish_native_artifact(
            scope,
            crate::pages::annotate(json!({"status":"OK","data":data}), site, Some(page)),
        )
    }

    /// Read back several explicitly selected prepared Alert comments under
    /// a single admitted allocation and immutable manifest. A record-local
    /// missing/malformed result is distinct from a loss of authorization.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_alert_comments_observe(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        manifest: &AnalysisSource<'_>,
        refs: &[(&str, &str)],
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.native_soc_alert_comments_readback(
            scope,
            site,
            page,
            tenant,
            manifest,
            AlertReadbackSelection::Explicit(refs),
            bounds,
        )
        .await
    }

    /// Read a page of PREPARED comments directly from the bound manifest.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_alert_comments_review_page(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        manifest: &AnalysisSource<'_>,
        offset: usize,
        limit: usize,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.native_soc_alert_comments_readback(
            scope,
            site,
            page,
            tenant,
            manifest,
            AlertReadbackSelection::PreparedPage { offset, limit },
            bounds,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn native_soc_alert_comments_readback(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        manifest: &AnalysisSource<'_>,
        selection: AlertReadbackSelection<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        if !transport.tenant_current(page, tenant) {
            return crate::tools::status("FORBIDDEN");
        }
        let Some(artifacts) = transport.artifacts().await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
            return crate::tools::status("DEADLINE_REACHED");
        }
        let plans = tokio::task::block_in_place(|| {
            let mut store = artifacts.lock().unwrap();
            let allocation = allocation_digest(scope, &transport.lease, &transport.record);
            match selection {
                AlertReadbackSelection::Explicit(refs) => load_alert_comment_observations(
                    &mut store,
                    manifest,
                    tenant,
                    site,
                    page,
                    &allocation,
                    refs,
                )
                .map(|plans| (plans, None)),
                AlertReadbackSelection::PreparedPage { offset, limit } => {
                    load_alert_comment_observation_page(
                        &mut store,
                        manifest,
                        tenant,
                        site,
                        page,
                        &allocation,
                        offset,
                        limit,
                    )
                    .map(|(plans, progress)| (plans, Some(progress)))
                }
            }
        });
        let (plans, progress) = match plans {
            Ok(v) => v,
            Err(code) => return crate::tools::status(code),
        };
        let mut items = Vec::with_capacity(plans.len());
        let mut exact = 0usize;
        let mut failed = 0usize;
        for plan in &plans {
            match Self::observe_alert_comment_pinned(&transport, page, tenant, plan, &bounds).await
            {
                Ok(data) => {
                    if data["observation"] == "observed_exact_once" {
                        exact += 1;
                    }
                    items.push(json!({"status":"OK","data":data}));
                }
                Err(code @ ("NOT_OBSERVED" | "UPSTREAM_ERROR" | "LIMIT_EXCEEDED")) => {
                    failed += 1;
                    items.push(json!({"status":code,"alert":plan.reference()}));
                }
                Err(code) => return crate::tools::status(code),
            }
        }
        if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
            return crate::tools::status("DEADLINE_REACHED");
        }
        if !transport.tenant_current(page, tenant) || !transport.current().await {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        }
        let mut data = json!({"selected_tenant_id":tenant,"manifest_sha256":manifest.sha256,
            "requested_count":plans.len(),"observed_exact_once_count":exact,"read_error_count":failed,
            "items":items,"completeness":"unverified","execution_authority":"unverified",
            "wire_contract":"unverified","effect":"none"});
        if let Some(progress) = progress {
            data["manifest_page"] = progress;
        }
        self.finish_native_artifact(
            scope,
            crate::pages::annotate(json!({"status":"OK","data":data}), site, Some(page)),
        )
    }

    async fn observe_alert_comment_pinned(
        transport: &super::native_worker::PinnedNative<'_>,
        page: &str,
        tenant: &str,
        plan: &AlertCommentObservation,
        bounds: &crate::pages::Bounds,
    ) -> Result<Value, &'static str> {
        if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
            return Err("DEADLINE_REACHED");
        }
        if !transport.tenant_current(page, tenant) || !transport.current().await {
            return Err("ROUTE_UNAVAILABLE");
        }
        let input = plan.input(tenant);
        let remaining = bounds
            .deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u64;
        if remaining <= 1100 {
            return Err("DEADLINE_REACHED");
        }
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
            return Err("DEADLINE_REACHED");
        }
        if !transport.tenant_current(page, tenant) || !transport.current().await {
            return Err("ROUTE_UNAVAILABLE");
        }
        let body =
            match crate::native::validate_inspection(&transport.record, page, &input, outcome) {
                PageOutcome::Done { body, pages }
                    if pages.iter().any(|p| p == page) && body["status"] == "OK" =>
                {
                    body
                }
                PageOutcome::Done { body, .. } | PageOutcome::Bare(body)
                    if body["status"] != "OK" =>
                {
                    return Err(match body["status"].as_str() {
                        Some("NOT_OBSERVED") => "NOT_OBSERVED",
                        Some("LIMIT_EXCEEDED") => "LIMIT_EXCEEDED",
                        Some("FORBIDDEN") => "FORBIDDEN",
                        Some("AUTH_REQUIRED") => "AUTH_REQUIRED",
                        Some("UNSUPPORTED_BUILD") => "UNSUPPORTED_BUILD",
                        Some("READING_UNFINISHED") => "READING_UNFINISHED",
                        Some("OPERATION_UNAVAILABLE_ON_BUILD") => "OPERATION_UNAVAILABLE_ON_BUILD",
                        Some("DEADLINE_REACHED") => "DEADLINE_REACHED",
                        Some("BROWSER_BUSY") => "BROWSER_BUSY",
                        Some("ROUTE_UNAVAILABLE") => "ROUTE_UNAVAILABLE",
                        _ => "UPSTREAM_ERROR",
                    })
                }
                PageOutcome::Timeout | PageOutcome::Cancelled => return Err("DEADLINE_REACHED"),
                PageOutcome::Busy => return Err("BROWSER_BUSY"),
                _ => return Err("ROUTE_UNAVAILABLE"),
            };
        plan.observe(tenant, &body)
    }

    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_analysis_artifact(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        target: &AnalysisSource<'_>,
        collections: &[AnalysisSource<'_>],
        analysis: &[u8],
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        if !transport.tenant_current(page, tenant) {
            return crate::tools::status("FORBIDDEN");
        }
        if let Err(code) = Self::verify_soc_admission(&transport, page, tenant, &bounds).await {
            return crate::tools::status(code);
        }
        let Some(artifacts) = transport.artifacts().await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let check = || {
            if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
                return Err("DEADLINE_REACHED");
            }
            if !transport.tenant_current(page, tenant) {
                return Err("ROUTE_UNAVAILABLE");
            }
            Ok(())
        };
        let why = std::cell::RefCell::new(None);
        let mut room = None;
        let reply = tokio::task::block_in_place(|| {
            let mut store = artifacts.lock().unwrap();
            let mut package = match package_from_receipts(
                &mut store,
                tenant,
                target,
                collections,
                analysis,
                site,
                page,
                &allocation_digest(scope, &transport.lease, &transport.record),
                now(),
                check,
                &why,
            ) {
                Ok(v) => v,
                Err(code) => return reach_artifact::Reply::refused(code),
            };
            room = case_comment_room(&package);
            package["work_session"] = json!(scope.work);
            package["work_generation"] = json!(scope.generation);
            store.store_generated_step(&step_key(&package), &package, check)
        });
        let answer = match reply.data {
            Some(mut data) if reply.status == "OK" => {
                if let Some(room) = room {
                    data["case_comment"] = room;
                }
                crate::pages::annotate(json!({"status":"OK","data":data}), site, Some(page))
            }
            _ => match why.into_inner() {
                Some(reason) if reply.status == "INVALID_INPUT" => json!({"status":reply.status,
                    "data":{"effect":"none","reason":reason}}),
                _ => crate::tools::status(reply.status),
            },
        };
        self.finish_native_artifact(scope, answer)
    }
}
fn distinct_comments(items: &[(Uuid, &str, AnalysisSource<'_>)]) -> bool {
    let mut requests = std::collections::HashSet::new();
    let mut cases = std::collections::HashSet::new();
    let mut receipts = std::collections::HashSet::new();
    (1..=16).contains(&items.len())
        && items.iter().all(|(request, case, source)| {
            !request.is_nil()
                && requests.insert(*request)
                && cases.insert(*case)
                && !case.is_empty()
                && receipts.insert(source.sha256)
                && source.sha256.len() == 64
                && source
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

#[test]
fn comment_batch_refuses_duplicate_case_receipt_or_request() {
    let a = "a".repeat(64);
    let b = "b".repeat(64);
    let x = AnalysisSource {
        id: "x",
        sha256: &a,
    };
    let y = AnalysisSource {
        id: "y",
        sha256: &b,
    };
    let one = Uuid::new_v4();
    let two = Uuid::new_v4();
    let first = (one, "1", x.clone());
    assert!(distinct_comments(&[first.clone(), (two, "2", y.clone())]));
    for bad in [(one, "2", y.clone()), (two, "1", y), (two, "2", x)] {
        assert!(!distinct_comments(&[first.clone(), bad]));
    }
    assert!(!distinct_comments(&[]));
}
