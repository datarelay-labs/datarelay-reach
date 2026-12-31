//! Native plugin transport adapter. One registered allocation per operation.
//! The shared WorkRegistry supplies the admitted scope.
use super::*;
use crate::native::NativeScheduleTransport;

enum HistoricalReviewMode<'a> {
    Preview,
    Compare(crate::native::PreviewRevision<'a>),
    ThresholdStudy(&'a [u64]),
}

/// Ephemeral proof from an explicit roster read in this exact work allocation.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct NativeTenantBinding {
    work_generation: u64,
    worker_generation: u64,
    control_epoch: u64,
    verified: bool,
    page: String,
    tenant: String,
}
impl NativeTenantBinding {
    /// The tenant that was verified, or none's name.
    pub(super) fn tenant(&self) -> &str {
        if self.verified {
            &self.tenant
        } else {
            ""
        }
    }

    fn same_target(
        &self,
        work_generation: u64,
        worker_generation: u64,
        page: &str,
        tenant: &str,
    ) -> bool {
        self.work_generation == work_generation
            && self.worker_generation == worker_generation
            && self.page == page
            && self.tenant == tenant
    }
    /// The same Work, browser and tenant. Another page of that browser is verified anew, and is no other binding.
    fn same_tenant(&self, work_generation: u64, worker_generation: u64, tenant: &str) -> bool {
        self.work_generation == work_generation
            && self.worker_generation == worker_generation
            && self.tenant == tenant
    }
    /// A provider-confirmed tenant is recorded for this exact Work generation, worker and control epoch.
    pub(super) fn current(&self, work_generation: u64, worker_generation: u64, epoch: u64) -> bool {
        self.verified
            && self.control_epoch == epoch
            && self.work_generation == work_generation
            && self.worker_generation == worker_generation
    }
    fn matches(
        &self,
        work_generation: u64,
        worker_generation: u64,
        epoch: u64,
        page: &str,
        tenant: &str,
    ) -> bool {
        self.verified
            && self.control_epoch == epoch
            && self.same_target(work_generation, worker_generation, page, tenant)
    }
}
pub(super) const TENANT_VERIFY: &str = "internal.work.tenant.verify";

/// An internal native effect transport never re-routes to a new browser.
pub(super) struct PinnedNative<'a> {
    pub(super) workers: &'a Workers,
    pub(super) scope: &'a reach_lease::work::Scope,
    pub(super) site: &'a str,
    pub(super) worker: Arc<WorkerHandle>,
    pub(super) control: Arc<Control>,
    pub(super) lease: Lease,
    pub(super) record: Site,
    pub(super) generation: u64,
    pub(super) control_epoch: u64,
    pub(super) scoped_alert_read: Option<&'static str>,
    /// What a request of this call has to pass when it leaves.
    pub(super) gate: std::sync::OnceLock<Arc<dyn reach_lease::SendGate>>,
    _operation: Operation,
}

/// A build may be approved for exact GETs of Alerts only, and its worker asks for which reviewed read one is made. The
/// reads that Core itself makes around an analysis and a comment name an exact Alert or an exact Case. Which build the
/// site runs is known where the read is made, so every one says it.
fn reviewed_read(input: &Value) -> Option<&'static str> {
    if input.get("scoped_alert_read").is_some() {
        return None;
    }
    match input["operation"].as_str()? {
        "internal.soc.selected_alert" | "internal.soc.selected_alert_sources" => {
            Some("soc.alert.detail")
        }
        "internal.soc.selected_case_inventory" => Some("soc.case.inventory"),
        "internal.soc.selected_alerts" => Some("soc.alert.list"),
        _ => None,
    }
}

impl crate::native::NativeScheduleTransport for PinnedNative<'_> {
    fn current(&self) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            if !self.control_epoch_current() {
                return false;
            }
            self.workers
                .native_route(self.scope, self.site)
                .await
                .is_some_and(|(worker, control, lease, record)| {
                    Arc::ptr_eq(&worker, &self.worker)
                        && Arc::ptr_eq(&control, &self.control)
                        && worker.generation() == self.generation
                        && lease == self.lease
                        && record == self.record
                        && self.control_epoch_current()
                })
        })
    }

    fn call(&self, mut call: PageCall) -> BoxFuture<'_, PageOutcome> {
        if call.operation == "native_read" {
            if let Some(read) = reviewed_read(&call.input) {
                call.input["scoped_alert_read"] = json!(read);
            }
        }
        Box::pin(async move {
            let effect = call.operation == "native_effect";
            // Up to the call on the worker nothing has left the Core, which matters to a write alone.
            let unsent = |other| {
                if effect {
                    PageOutcome::NotSent
                } else {
                    other
                }
            };
            // One page of one signed-in browser answers one of these at a time. Calls that meet there wait their turn, in the
            // order they came and for as long as their own caller does: an AI client that asks for two things at once gets
            // two answers.
            let waiting = Instant::now();
            let _gate = tokio::select! {
                biased;
                () = call.cancellation.cancelled() => return unsent(PageOutcome::Cancelled),
                gate = tokio::time::timeout(
                    Duration::from_millis(call.deadline_ms),
                    self.control.native_scope_gate.lock(),
                ) => match gate {
                    Ok(gate) => gate,
                    Err(_) => return unsent(PageOutcome::Busy),
                },
            };
            let waited = waiting.elapsed().as_millis() as u64;
            // What is left has to be enough for an answer.
            if waited > 0 && call.deadline_ms < waited + 1000 {
                return unsent(PageOutcome::Busy);
            }
            call.deadline_ms -= waited;
            if !self.ready() || !self.current().await {
                return unsent(PageOutcome::Gone);
            }
            let verify =
                call.operation == "native_read" && call.input["operation"] == TENANT_VERIFY;
            let selected = call.input["parameters"]["selected_tenant_id"].as_str();
            if call.input["parameters"].get("selected_tenant_id").is_some() && selected.is_none() {
                return unsent(PageOutcome::Bare(crate::tools::status("INVALID_INPUT")));
            }
            let epoch = self.control_epoch;
            // Explicit verification is the only way to initialize this binding.
            // Bound work cannot invoke implicit-account operations that do not
            // identify a tenant. Existing unbound fixed-account paths remain
            // separate and are not claimed as selected-tenant support.
            let permitted = {
                let state = self.control.native_tenant.lock().unwrap();
                match (state.as_ref(), selected, verify) {
                    (None, Some(t), true) => crate::native::valid_selected_tenant(t),
                    (None, None, false) => true,
                    // Which tenants the account has is asked of the account and reads nothing of any tenant.
                    (Some(_), None, false) => {
                        call.input["operation"] == crate::native::roster::OPERATION
                    }
                    (Some(b), Some(t), true) => {
                        b.same_tenant(self.scope.generation, self.generation, t)
                    }
                    (Some(b), Some(t), false) => {
                        b.matches(self.scope.generation, self.generation, epoch, &call.page, t)
                    }
                    _ => false,
                }
            };
            if !permitted {
                return unsent(PageOutcome::Bare(crate::tools::status("FORBIDDEN")));
            }
            if verify {
                if let Some(b) = self.control.native_tenant.lock().unwrap().as_mut() {
                    b.verified = false;
                }
            }
            let input = call.input.clone();
            let page = call.page.clone();
            let cancellation = call.cancellation.clone();
            let outcome = self
                .workers
                .call_on_worker(
                    self.worker.clone(),
                    self.control.clone(),
                    call,
                    Some(Operation::begin(&self.control)),
                    None,
                )
                .await;
            if matches!(outcome, PageOutcome::NotSent) {
                return outcome;
            }
            if !self.ready() {
                return PageOutcome::Gone;
            }
            if !verify {
                return outcome;
            }
            if cancellation.is_cancelled() || !self.current().await {
                return PageOutcome::Gone;
            }
            let outcome = crate::native::validate_inspection(&self.record, &page, &input, outcome);
            if matches!(&outcome,PageOutcome::Done{body,..} if body["status"]=="OK") {
                let t = input["parameters"]["selected_tenant_id"]
                    .as_str()
                    .expect("validated selected tenant");
                let mut state = self.control.native_tenant.lock().unwrap();
                if state
                    .as_ref()
                    .is_some_and(|b| !b.same_tenant(self.scope.generation, self.generation, t))
                {
                    return PageOutcome::Bare(crate::tools::status("FORBIDDEN"));
                }
                *state = Some(NativeTenantBinding {
                    work_generation: self.scope.generation,
                    worker_generation: self.generation,
                    control_epoch: epoch,
                    verified: true,
                    page,
                    tenant: t.to_owned(),
                });
            }
            outcome
        })
    }
}

impl PinnedNative<'_> {
    // A plan, read, receipt or effect that started before a handoff cannot
    // become current again just because the same allocation returns to AI.
    fn control_epoch_current(&self) -> bool {
        self.control.native_epoch.load(Ordering::Acquire) == self.control_epoch
    }

    pub(super) fn tenant_current(&self, page: &str, tenant: &str) -> bool {
        self.ready()
            && self
                .control
                .native_tenant
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|b| {
                    b.matches(
                        self.scope.generation,
                        self.generation,
                        self.control_epoch,
                        page,
                        tenant,
                    )
                })
    }
    /// The Work is already bound to a tenant, and to another one than this.
    pub(super) fn other_tenant(&self, tenant: &str) -> bool {
        self.control
            .native_tenant
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|b| {
                b.work_generation == self.scope.generation
                    && b.worker_generation == self.generation
                    && b.tenant != tenant
            })
    }
    pub(super) fn tenant(&self) -> Option<String> {
        self.control
            .native_tenant
            .lock()
            .unwrap()
            .as_ref()
            .filter(|b| {
                b.work_generation == self.scope.generation && b.worker_generation == self.generation
            })
            .map(|b| b.tenant.clone())
    }
    pub(super) fn ledger(&self) -> reach_lease::NativeLedger<'_> {
        // pin_native validates the authenticated member and work ID before construction.
        let ledger = self
            .workers
            .settings
            .leases
            .scoped_native_ledger(&self.lease, &self.workers.settings.works, self.scope)
            .expect("validated native scope");
        match self.gate.get() {
            Some(gate) => ledger.gated(gate.clone()),
            None => ledger,
        }
    }
    pub(super) fn ready(&self) -> bool {
        self.workers
            .settings
            .auth
            .allows(&self.scope.member, reach_gateway::member::team::Engine::Api)
            && self.control_epoch_current()
            && self.workers.settings.works.current(self.scope)
            && self.workers.connection_current(&self.scope.member)
            && self.worker.generation() == self.generation
            && self.control.ready.load(Ordering::Acquire)
            && !self.control.closed.load(Ordering::Acquire)
            && self.worker.ended().is_none()
            && self
                .workers
                .settings
                .leases
                .scoped_native_ledger(&self.lease, &self.workers.settings.works, self.scope)
                .and_then(|l| l.native_lease_current())
                .is_ok()
            && self
                .workers
                .settings
                .registry
                .list(&self.scope.member)
                .is_ok_and(|sites| sites.contains(&self.record))
    }
    pub(super) async fn artifacts(&self) -> Option<Arc<Mutex<ArtifactStore<ArtifactSession>>>> {
        if !self.ready() {
            return None;
        }
        let artifacts = {
            let live = self.workers.live.lock().await;
            live.get(&(
                self.scope.member.clone(),
                self.scope.work.clone(),
                self.site.to_owned(),
            ))
            .filter(|e| {
                Arc::ptr_eq(&e.worker, &self.worker)
                    && Arc::ptr_eq(&e.control, &self.control)
                    && e.lease == self.lease
                    && e.site == self.record
            })
            .map(|e| e.artifacts.clone())
        };
        if self.ready() {
            artifacts
        } else {
            None
        }
    }
}

impl Workers {
    pub(super) fn finish_native_artifact(
        &self,
        scope: &reach_lease::work::Scope,
        value: Value,
    ) -> Value {
        let value = self.finish_native_scope(scope, value);
        if value["status"] != "OK" {
            return value;
        }
        match crate::work::stamp(reach_gateway::mcp::BindingReply::Status(value), &scope.work) {
            reach_gateway::mcp::BindingReply::Status(body) => body,
            reach_gateway::mcp::BindingReply::Result(_) => unreachable!("status in, status out"),
        }
    }

    pub(super) fn finish_native_scope(
        &self,
        scope: &reach_lease::work::Scope,
        value: Value,
    ) -> Value {
        if self.settings.works.current(scope) {
            value
        } else {
            crate::work::ended(&scope.work)
        }
    }

    pub(super) async fn pin_native<'a>(
        &'a self,
        scope: &'a reach_lease::work::Scope,
        site: &'a str,
    ) -> Option<PinnedNative<'a>> {
        let (worker, control, lease, record) = self.native_route(scope, site).await?;
        let generation = worker.generation();
        let control_epoch = control.native_epoch.load(Ordering::Acquire);
        let operation = Operation::begin(&control);
        if !operation.admitted() || !control.ready.load(Ordering::Acquire) {
            return None;
        }
        Some(PinnedNative {
            scoped_alert_read: None,
            gate: std::sync::OnceLock::new(),
            _operation: operation,
            workers: self,
            scope,
            site,
            worker,
            control,
            lease,
            record,
            generation,
            control_epoch,
        })
    }

    pub(crate) async fn native_page_read(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        call: PageCall,
    ) -> PageOutcome {
        if call.operation != "native_read" {
            return PageOutcome::Gone;
        }
        let Some(transport) = self.pin_native(scope, site).await else {
            return PageOutcome::Gone;
        };
        let cancellation = call.cancellation.clone();
        if cancellation.is_cancelled() {
            return PageOutcome::Cancelled;
        }
        let input = call.input.clone();
        let page = call.page.clone();
        let outcome = transport.call(call).await;
        if cancellation.is_cancelled() {
            return PageOutcome::Cancelled;
        }
        if !transport.current().await {
            return PageOutcome::Gone;
        }
        if matches!(&outcome, PageOutcome::Done{body,..} if body["status"]=="OK")
            && input["parameters"]["selected_tenant_id"]
                .as_str()
                .is_some_and(|tenant| !transport.tenant_current(&page, tenant))
        {
            return PageOutcome::Gone;
        }
        crate::native::validate_inspection(&transport.record, &page, &input, outcome)
    }

    /// The build the worker of the site told. It tells it before it refuses a read for it, on the event line, which is
    /// read beside the answers: a moment is enough for the word to arrive.
    pub(crate) async fn native_build(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
    ) -> Option<String> {
        let (_, control, _, _) = self.native_route(scope, site).await?;
        Some(Self::build_told(&control).await?.0)
    }

    /// The build and whether it is a candidate. `None`: the worker has not told it, so nothing that depends on it is known.
    pub(super) async fn build_told(control: &Control) -> Option<(String, bool)> {
        for _ in 0..20 {
            if let Some(told) = control.native_build.lock().unwrap().clone() {
                return Some(told);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        None
    }

    /// The tenant the work session has at the site: a read that does not name one is about this one.
    pub(crate) async fn native_tenant(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
    ) -> Option<String> {
        self.pin_native(scope, site).await?.tenant()
    }

    /// A native read never falls through to the public context. The exact
    /// registered record, live worker allocation and lease must still agree.
    pub(super) async fn native_route(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
    ) -> Option<(Arc<WorkerHandle>, Arc<Control>, Lease, Site)> {
        if !self
            .settings
            .auth
            .allows(&scope.member, reach_gateway::member::team::Engine::Api)
            || !self.settings.native_reads
            || !self.connection_current(&scope.member)
            || !self.settings.works.current(scope)
        {
            return None;
        }
        let (worker, control, lease, record) = {
            let live = self.live.lock().await;
            let entry = live.get(&(scope.member.clone(), scope.work.clone(), site.to_owned()))?;
            if !crate::native::eligible(&entry.site) {
                return None;
            }
            (
                entry.worker.clone(),
                entry.control.clone(),
                entry.lease.clone(),
                entry.site.clone(),
            )
        };
        if lease.member != scope.member
            || lease.site != site
            || !control.ready.load(Ordering::Acquire)
            || control.closed.load(Ordering::Acquire)
            || worker.ended().is_some()
            || self
                .settings
                .leases
                .scoped_native_ledger(&lease, &self.settings.works, scope)
                .and_then(|l| l.native_lease_current())
                .is_err()
            || !self
                .settings
                .registry
                .list(&scope.member)
                .ok()?
                .contains(&record)
        {
            return None;
        }
        Some((worker, control, lease, record))
    }

    /// Private explicit roster verification. Not a public operation, credential
    /// change, tenant selection UI mutation or additional upstream authority.
    #[allow(dead_code)]
    pub(crate) async fn verify_native_tenant(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        bounds: crate::pages::Bounds,
    ) -> Value {
        if !crate::native::valid_selected_tenant(tenant) {
            return crate::tools::status("INVALID_INPUT");
        }
        self.read_native_candidate(
            scope,
            site,
            page,
            json!({"operation":TENANT_VERIFY,"parameters":{"selected_tenant_id":tenant}}),
            bounds,
        )
        .await
    }

    /// Private typed ATH inventory using the same registered page and
    /// original allocation fences as every native read. No write or login.
    #[allow(dead_code)]
    pub(crate) async fn read_native_ath(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        read: crate::native::AthRead<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(input) = read.input() else {
            return crate::tools::status("INVALID_INPUT");
        };
        self.read_native_candidate(scope, site, page, input, bounds)
            .await
    }

    pub(super) async fn read_pinned_native_observation(
        transport: &PinnedNative<'_>,
        page: &str,
        tenant: Option<&str>,
        input: Value,
        bounds: &crate::pages::Bounds,
    ) -> Result<Value, &'static str> {
        if tenant.is_some_and(|tenant| !transport.tenant_current(page, tenant))
            || !transport.current().await
        {
            return Err("ROUTE_UNAVAILABLE");
        }
        if bounds.cancellation.is_cancelled() {
            return Err("DEADLINE_REACHED");
        }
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
        if !transport.current().await {
            return Err("ROUTE_UNAVAILABLE");
        }
        if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
            return Err("DEADLINE_REACHED");
        }
        match crate::native::validate_inspection(&transport.record, page, &input, outcome) {
            PageOutcome::Done { body, pages }
                if pages.iter().any(|p| p == page) && body["status"] == "OK" =>
            {
                Ok(body)
            }
            PageOutcome::Done { body, .. } | PageOutcome::Bare(body) if body["status"] != "OK" => {
                Err(match body["status"].as_str() {
                    Some("NOT_OBSERVED") => "NOT_OBSERVED",
                    Some("REVISION_CHANGED") => "REVISION_CHANGED",
                    Some("LIMIT_EXCEEDED") => "LIMIT_EXCEEDED",
                    Some("FORBIDDEN") => "FORBIDDEN",
                    Some("AUTH_REQUIRED") => "AUTH_REQUIRED",
                    Some("UNSUPPORTED_BUILD") => "UNSUPPORTED_BUILD",
                    Some("READING_UNFINISHED") => "READING_UNFINISHED",
                    Some("OPERATION_UNAVAILABLE_ON_BUILD") => "OPERATION_UNAVAILABLE_ON_BUILD",
                    Some("DEADLINE_REACHED") => "DEADLINE_REACHED",
                    Some("BROWSER_BUSY") => "BROWSER_BUSY",
                    Some("ROUTE_UNAVAILABLE") => "ROUTE_UNAVAILABLE",
                    Some("DEFINITION_UNSUPPORTED") => "DEFINITION_UNSUPPORTED",
                    _ => "UPSTREAM_ERROR",
                })
            }
            PageOutcome::Timeout | PageOutcome::Cancelled => Err("DEADLINE_REACHED"),
            PageOutcome::Busy => Err("BROWSER_BUSY"),
            _ => Err("ROUTE_UNAVAILABLE"),
        }
    }

    /// Batch the existing fixed-account non-effecting historical preview.
    /// Every leaf is independently validated; no partial artifact on failure.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_ath_historical_preview(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        revision: crate::native::PreviewRevision<'_>,
        windows: &[(u64, u64)],
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.native_ath_historical_review(
            scope,
            site,
            page,
            revision,
            HistoricalReviewMode::Preview,
            windows,
            bounds,
        )
        .await
    }

    /// Side-by-side historical evidence for two saved subjects of the same
    /// kind. No writes, changed definitions, or inferred match set overlap.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_ath_historical_compare(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        baseline: crate::native::PreviewRevision<'_>,
        candidate: crate::native::PreviewRevision<'_>,
        windows: &[(u64, u64)],
        bounds: crate::pages::Bounds,
    ) -> Value {
        if baseline.id == candidate.id
            || baseline.definition.is_some() != candidate.definition.is_some()
        {
            return crate::tools::status("INVALID_INPUT");
        }
        self.native_ath_historical_review(
            scope,
            site,
            page,
            baseline,
            HistoricalReviewMode::Compare(candidate),
            windows,
            bounds,
        )
        .await
    }

    /// Evaluate proposed minimum hits with the same observed totals, not
    /// by changing the watcher or dispatching an ATH job.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_ath_historical_threshold_study(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        exact: crate::native::PreviewRevision<'_>,
        windows: &[(u64, u64)],
        proposed: &[u64],
        bounds: crate::pages::Bounds,
    ) -> Value {
        if exact.definition.is_none() || !crate::native::valid_hypothetical_thresholds(proposed) {
            return crate::tools::status("INVALID_INPUT");
        }
        self.native_ath_historical_review(
            scope,
            site,
            page,
            exact,
            HistoricalReviewMode::ThresholdStudy(proposed),
            windows,
            bounds,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn native_ath_historical_review(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        revision: crate::native::PreviewRevision<'_>,
        mode: HistoricalReviewMode<'_>,
        windows: &[(u64, u64)],
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(mut plan) = crate::native::HistoricalPreview::new(revision, windows) else {
            return crate::tools::status("INVALID_INPUT");
        };
        let (mut candidate, thresholds) = match mode {
            HistoricalReviewMode::Compare(value) => {
                match crate::native::HistoricalPreview::new(value, windows) {
                    Some(plan) => (Some(plan), None),
                    None => return crate::tools::status("INVALID_INPUT"),
                }
            }
            HistoricalReviewMode::ThresholdStudy(values) => (None, Some(values)),
            HistoricalReviewMode::Preview => (None, None),
        };
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let Some(artifacts) = transport.artifacts().await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let check = || {
            if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
                return Err("DEADLINE_REACHED");
            }
            if !transport.ready() {
                return Err("ROUTE_UNAVAILABLE");
            }
            Ok(())
        };
        let response = async {
            for index in 0..plan.inputs.len() {
                let body = Self::read_pinned_native_observation(
                    &transport,
                    page,
                    None,
                    plan.inputs[index].clone(),
                    &bounds,
                )
                .await?;
                plan.admit(body["data"].clone())?;
                if let Some(candidate) = candidate.as_mut() {
                    let body = Self::read_pinned_native_observation(
                        &transport,
                        page,
                        None,
                        candidate.inputs[index].clone(),
                        &bounds,
                    )
                    .await?;
                    candidate.admit(body["data"].clone())?;
                }
            }
            check()?;
            if !transport.current().await {
                return Err("ROUTE_UNAVAILABLE");
            }
            let baseline = plan.finish()?;
            let mut evidence = match (candidate, thresholds) {
                (Some(plan), _) => {
                    crate::native::compare_historical_previews(baseline, plan.finish()?)?
                }
                (None, Some(proposed)) => crate::native::ath_threshold_study(baseline, proposed)?,
                (None, None) => baseline,
            };
            evidence["site_id"] = json!(site);
            evidence["page_id"] = json!(page);
            evidence["observed_at_ms"] = json!(now());
            evidence["allocation_sha256"] = json!(soc_analysis::allocation_digest(
                scope,
                &transport.lease,
                &transport.record
            ));
            let reply = tokio::task::block_in_place(|| {
                artifacts
                    .lock()
                    .unwrap()
                    .store_generated_json(&evidence, check)
            });
            let data = reply
                .data
                .filter(|_| reply.status == "OK")
                .ok_or(reply.status)?;
            Ok(crate::pages::annotate(
                json!({"status":"OK","data":data}),
                site,
                Some(page),
            ))
        }
        .await;
        self.finish_native_artifact(scope, response.unwrap_or_else(crate::tools::status))
    }

    /// Capture or compare a selected watcher's lifecycle observations using
    /// one exact work allocation and the existing validated read endpoint.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_ath_lifecycle_observation(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        subject: Result<&str, &crate::native::AnalysisSource<'_>>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        use crate::native::{AthObservation, AthRead};
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        if !transport.tenant_current(page, tenant) {
            return crate::tools::status("FORBIDDEN");
        }
        let Some(artifacts) = transport.artifacts().await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let allocation =
            soc_analysis::allocation_digest(scope, &transport.lease, &transport.record);
        let check = || {
            if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
                return Err("DEADLINE_REACHED");
            }
            if !transport.tenant_current(page, tenant) {
                return Err("ROUTE_UNAVAILABLE");
            }
            Ok(())
        };
        let response = async {
            check()?;
            let (input, baseline) = match subject {
                Ok(id) => (
                    AthRead::SelectedLifecycle {
                        tenant,
                        id,
                        desired_active: false,
                        expected_revision: None,
                    }
                    .input()
                    .ok_or("INVALID_INPUT")?,
                    None,
                ),
                Err(source) => {
                    let record = tokio::task::block_in_place(|| {
                        AthObservation::load(
                            &mut artifacts.lock().unwrap(),
                            source,
                            tenant,
                            site,
                            page,
                            &allocation,
                            now(),
                        )
                    })?;
                    (record.input().clone(), Some((record, source)))
                }
            };
            let result = Self::read_pinned_native_observation(
                &transport,
                page,
                Some(tenant),
                input.clone(),
                &bounds,
            )
            .await?;
            check()?;
            if !transport.current().await {
                return Err("ROUTE_UNAVAILABLE");
            }
            let data = if let Some((record, source)) = baseline {
                let mut data = record.compare(&result, now())?;
                data["baseline_receipt"] = json!({"id":source.id,"sha256":source.sha256});
                data
            } else {
                let record =
                    AthObservation::capture(&input, result, site, page, &allocation, now())?;
                let reply = tokio::task::block_in_place(|| {
                    artifacts
                        .lock()
                        .unwrap()
                        .store_generated_json(&record.into_envelope(), check)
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
        self.finish_native_artifact(scope, response.unwrap_or_else(crate::tools::status))
    }

    /// Inspect a bounded list of selected ATH watchers and publish a redacted
    /// readiness handoff using only the existing lifecycle observation.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_ath_readiness_observation(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        ids: &[&str],
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(mut review) = crate::native::AthReadiness::new(tenant, ids) else {
            return crate::tools::status("INVALID_INPUT");
        };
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
        let outcome = async {
            for input in review.inputs.clone() {
                let result = Self::read_pinned_native_observation(
                    &transport,
                    page,
                    Some(tenant),
                    input,
                    &bounds,
                )
                .await;
                match result {
                    Ok(value) => review.admit(Some(&value))?,
                    Err("NOT_OBSERVED") => review.admit(None)?,
                    Err(code) => return Err(code),
                }
            }
            check()?;
            if !transport.current().await {
                return Err("ROUTE_UNAVAILABLE");
            }
            let mut report = review.finish(tenant)?;
            report["site_id"] = json!(site);
            report["page_id"] = json!(page);
            report["allocation_sha256"] = json!(soc_analysis::allocation_digest(
                scope,
                &transport.lease,
                &transport.record
            ));
            report["observed_at_ms"] = json!(now());
            let reply = tokio::task::block_in_place(|| {
                artifacts
                    .lock()
                    .unwrap()
                    .store_generated_json(&report, check)
            });
            let data = reply
                .data
                .filter(|_| reply.status == "OK")
                .ok_or(reply.status)?;
            Ok(crate::pages::annotate(
                json!({"status":"OK","data":data}),
                site,
                Some(page),
            ))
        }
        .await;
        self.finish_native_artifact(scope, outcome.unwrap_or_else(crate::tools::status))
    }

    /// Compose recorded ATH lifecycle continuity without an upstream read.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_ath_lifecycle_continuity(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        sources: &[crate::native::AnalysisSource<'_>],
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
        let result = tokio::task::block_in_place(|| {
            crate::native::load_ath_continuity(
                &mut artifacts.lock().unwrap(),
                sources,
                tenant,
                site,
                page,
                &soc_analysis::allocation_digest(scope, &transport.lease, &transport.record),
                now(),
                check,
            )
        });
        let answer = match result {
            Ok(report) if transport.current().await => {
                let reply = tokio::task::block_in_place(|| {
                    artifacts
                        .lock()
                        .unwrap()
                        .store_generated_json(&report, check)
                });
                match reply.data {
                    Some(data) if reply.status == "OK" => {
                        crate::pages::annotate(json!({"status":"OK","data":data}), site, Some(page))
                    }
                    _ => crate::tools::status(reply.status),
                }
            }
            Ok(_) => crate::tools::status("ROUTE_UNAVAILABLE"),
            Err(code) => crate::tools::status(code),
        };
        self.finish_native_artifact(scope, answer)
    }

    #[allow(dead_code)]
    pub(crate) async fn read_native_soc(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        read: crate::native::SocRead<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(input) = read.input() else {
            return crate::tools::status("INVALID_INPUT");
        };
        self.read_native_candidate(scope, site, page, input, bounds)
            .await
    }

    /// Explicit private evidence-file request. Never accepts caller-supplied
    /// evidence bytes or a result from a different browser allocation.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_report_artifact(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        start: u64,
        end_exclusive: u64,
        min_score: Option<f64>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.native_soc_artifact(
            scope,
            site,
            page,
            crate::native::SocRead::Report {
                start,
                end_exclusive,
                min_score,
            },
            bounds,
        )
        .await
    }

    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_selected_report_artifact(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        start: u64,
        end_exclusive: u64,
        min_score: Option<f64>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.native_soc_artifact(
            scope,
            site,
            page,
            crate::native::SocRead::SelectedReport {
                tenant,
                start,
                end_exclusive,
                min_score,
            },
            bounds,
        )
        .await
    }

    /// Produce a redacted reviewer handoff from retained selected reports,
    /// with no new upstream query or raw evidence disclosure.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_selected_report_period(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        inputs: &[crate::native::AnalysisSource<'_>],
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
        let result = tokio::task::block_in_place(|| {
            crate::native::load_selected_report_period(
                &mut artifacts.lock().unwrap(),
                inputs,
                tenant,
                site,
                page,
                &soc_analysis::allocation_digest(scope, &transport.lease, &transport.record),
                now(),
                check,
            )
        });
        let answer = match result {
            Ok(report) if transport.current().await => {
                let reply = tokio::task::block_in_place(|| {
                    artifacts
                        .lock()
                        .unwrap()
                        .store_generated_json(&report, check)
                });
                match reply.data {
                    Some(data) if reply.status == "OK" => {
                        crate::pages::annotate(json!({"status":"OK","data":data}), site, Some(page))
                    }
                    _ => crate::tools::status(reply.status),
                }
            }
            Ok(_) => crate::tools::status("ROUTE_UNAVAILABLE"),
            Err(code) => crate::tools::status(code),
        };
        self.finish_native_artifact(scope, answer)
    }

    /// Collect one standalone Alert and independently scoped temporal
    /// context. Neighbouring rows are not relations. Both ordinary receipts
    /// remain consumable by the existing external analysis workflow.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_standalone_evidence(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        alert: (&str, &str),
        start: u64,
        end: u64,
        min_score: Option<f64>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        use crate::native::SocRead;
        let Some(target_input) = (SocRead::SelectedAlertSource {
            tenant,
            id: alert.0,
            index: alert.1,
        })
        .input() else {
            return crate::tools::status("INVALID_INPUT");
        };
        let Some(context_input) = (SocRead::SelectedCollection {
            tenant,
            start,
            end,
            min_score,
        })
        .input() else {
            return crate::tools::status("INVALID_INPUT");
        };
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
        let result=async {
            let before=Self::read_pinned_native_observation(&transport,page,Some(tenant),
                target_input.clone(),&bounds).await?;
            let before_at=now();
            let timestamp=before["data"]["timestamp"].as_u64().ok_or("UPSTREAM_ERROR")?;
            if !(start..=end).contains(&timestamp) {return Err("INVALID_INPUT");}
            let context=Self::read_pinned_native_observation(&transport,page,Some(tenant),
                context_input.clone(),&bounds).await?;
            let context_at=now();
            let confirmed=Self::read_pinned_native_observation(&transport,page,Some(tenant),
                target_input.clone(),&bounds).await.map_err(|code|if code=="NOT_OBSERVED" {
                    "REVISION_CHANGED"
                } else {code})?;
            if before!=confirmed {return Err("REVISION_CHANGED");}
            check()?;
            if !transport.current().await { return Err("ROUTE_UNAVAILABLE"); }
            let count=context["data"]["collected"].clone();
            let coverage=context["data"]["coverage"].clone();
            let target_doc=Self::soc_single_evidence(&transport,page,&target_input,before,before_at);
            let context_doc=Self::soc_single_evidence(&transport,page,&context_input,context,context_at);
            let (target,context)=tokio::task::block_in_place(|| {
                let mut store=artifacts.lock().unwrap();
                let mut target_reply=store.store_generated_json(&target_doc,check);
                if target_reply.status!="OK" {return Err(target_reply.status);}
                let target=target_reply.data.take().ok_or("UPSTREAM_ERROR")?;
                let mut context_reply=store.store_generated_json(&context_doc,check);
                if context_reply.status!="OK" {
                    if let Some(id)=target["id"].as_str(){store.discard(id);}
                    return Err(context_reply.status);
                }
                let context=context_reply.data.take().ok_or("UPSTREAM_ERROR")?;
                Ok((target,context))
            })?;
            Ok(crate::pages::annotate(json!({"status":"OK","data":{
                "selected_tenant_id":tenant,"alert":{"id":alert.0,"index":alert.1},
                "target_receipt":target,"context_receipt":context,"target_timestamp_ms":timestamp,
                "window_start":start,"window_end":end,"observed_context_count":count,
                "context_coverage":coverage,"context_relationship":"unverified",
                "target_source_record_family":"ser","original_event_coverage":"unverified",
                "snapshot":"non_atomic","completeness":"unverified",
                "execution_authority":"unverified","effect":"none"
            }}),site,Some(page)))
        }.await;
        self.finish_native_artifact(scope, result.unwrap_or_else(crate::tools::status))
    }

    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_selected_investigation_artifact(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        case_id: &str,
        alert: (&str, &str),
        start: u64,
        end: u64,
        min_score: Option<f64>,
        include_source: bool,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.native_soc_artifact(
            scope,
            site,
            page,
            crate::native::SocRead::SelectedInvestigation {
                tenant,
                case_id,
                alert,
                start,
                end,
                min_score,
                include_source,
            },
            bounds,
        )
        .await
    }

    #[allow(dead_code)]
    pub(crate) async fn native_soc_case_inventory_artifact(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        id: &str,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.native_soc_artifact(
            scope,
            site,
            page,
            crate::native::SocRead::SelectedCaseInventory { tenant, id },
            bounds,
        )
        .await
    }

    pub(crate) async fn native_soc_artifact(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        read: crate::native::SocRead<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.native_soc_artifact_inner(scope, site, page, read, bounds, 1, None)
            .await
    }

    /// Derive original-event locators from an existing verified SER receipt.
    /// No upstream lookup, new route or caller-provided locator is accepted.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_original_references(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        source: &crate::native::AnalysisSource<'_>,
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
        let data = tokio::task::block_in_place(|| {
            crate::native::load_original_reference_projection(
                &mut artifacts.lock().unwrap(),
                source,
                tenant,
                site,
                page,
                &soc_analysis::allocation_digest(scope, &transport.lease, &transport.record),
                now(),
            )
        });
        if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
            return crate::tools::status("DEADLINE_REACHED");
        }
        if !transport.tenant_current(page, tenant) || !transport.current().await {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        }
        let answer = match data {
            Ok(mut data) => {
                data["source_artifact_sha256"] = json!(source.sha256);
                crate::pages::annotate(json!({"status":"OK","data":data}), site, Some(page))
            }
            Err(code) => crate::tools::status(code),
        };
        self.finish_native_artifact(scope, answer)
    }

    /// Collect several exact source pages into one bounded existing Artifact.
    /// Every page uses the same route/lease and original relation revision.
    #[allow(dead_code)]
    pub(crate) async fn native_soc_case_source_bundle_artifact(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        read: crate::native::SocRead<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        if !matches!(read, crate::native::SocRead::SelectedCaseSourcePage { .. }) {
            return crate::tools::status("INVALID_INPUT");
        }
        self.native_soc_artifact_inner(scope, site, page, read, bounds, 32, None)
            .await
    }

    /// Collect an explicit bounded set of exact, tenant-scoped SER sources
    /// through the existing private reader. Analysis admission separately
    /// requires original Case membership or a preceding scoped search.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_ser_source_batch_artifact(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        references: &[(&str, &str)],
        bounds: crate::pages::Bounds,
    ) -> Value {
        if references.is_empty() || references.len() > crate::native::MAX_SER_SOURCE_BATCH {
            return crate::tools::status("INVALID_INPUT");
        }
        let mut seen = std::collections::HashSet::new();
        let mut inputs = Vec::with_capacity(references.len());
        for &(id, index) in references {
            let Some(input) =
                (crate::native::SocRead::SelectedAlertSource { tenant, id, index }).input()
            else {
                return crate::tools::status("INVALID_INPUT");
            };
            if !seen.insert((id, index)) {
                return crate::tools::status("INVALID_INPUT");
            }
            inputs.push(input);
        }
        let (id, index) = references[0];
        self.native_soc_artifact_inner(
            scope,
            site,
            page,
            crate::native::SocRead::SelectedAlertSource { tenant, id, index },
            bounds,
            inputs.len(),
            Some(inputs),
        )
        .await
    }

    /// Continue Case source pagination or resolve exact search rows from
    /// immutable Core receipts. Caller never constructs a continuation token.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_receipt_followup(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        origin: &crate::native::AnalysisSource<'_>,
        previous: Option<&crate::native::AnalysisSource<'_>>,
        refs: &[(&str, &str)],
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        if !transport.tenant_current(page, tenant) {
            return crate::tools::status("FORBIDDEN");
        }
        let answer = self
            .native_soc_receipt_followup_pinned(
                &transport, page, tenant, origin, previous, refs, bounds,
            )
            .await;
        self.finish_native_artifact(scope, answer)
    }

    /// Follow exact retained references across one verified period report.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_period_source_batch(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        period: &crate::native::AnalysisSource<'_>,
        refs: &[(&str, &str)],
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
            crate::native::load_period_source_followup(
                &mut artifacts.lock().unwrap(),
                period,
                tenant,
                refs,
                site,
                page,
                &soc_analysis::allocation_digest(scope, &transport.lease, &transport.record),
                now(),
                check,
            )
        });
        let plan = match plan {
            Ok(plan) => plan,
            Err(code) => return self.finish_native_scope(scope, crate::tools::status(code)),
        };
        let mut answer = self
            .native_soc_artifact_pinned(
                &transport,
                page,
                plan.inputs[0].clone(),
                bounds,
                plan.inputs.len(),
                Some(plan.inputs.clone()),
                Some(&plan),
            )
            .await;
        if answer["status"] == "OK" {
            answer["data"]["period_receipt"] = json!({"id":period.id,"sha256":period.sha256});
            answer["data"]["source_record_family"] = json!("ser");
            answer["data"]["original_event_coverage"] = json!("unverified");
        }
        self.finish_native_artifact(scope, answer)
    }

    /// Same admitted allocation for the entire receipt-driven workflow.
    #[allow(clippy::too_many_arguments)]
    async fn native_soc_receipt_followup_pinned(
        &self,
        transport: &PinnedNative<'_>,
        page: &str,
        tenant: &str,
        origin: &crate::native::AnalysisSource<'_>,
        previous: Option<&crate::native::AnalysisSource<'_>>,
        refs: &[(&str, &str)],
        bounds: crate::pages::Bounds,
    ) -> Value {
        let allocation =
            soc_analysis::allocation_digest(transport.scope, &transport.lease, &transport.record);
        if !transport.tenant_current(page, tenant) {
            return crate::tools::status("FORBIDDEN");
        }
        let Some(artifacts) = transport.artifacts().await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
            return crate::tools::status("DEADLINE_REACHED");
        }
        let plan = tokio::task::block_in_place(|| {
            let mut store = artifacts.lock().unwrap();
            if !transport.tenant_current(page, tenant) {
                return Err("ROUTE_UNAVAILABLE");
            }
            crate::native::load_source_followup(
                &mut store,
                origin,
                previous,
                tenant,
                refs,
                transport.site,
                page,
                &allocation,
                now(),
            )
        });
        let plan = match plan {
            Ok(v) => v,
            Err(code) => return crate::tools::status(code),
        };
        let p = &plan.inputs[0]["parameters"];
        let (read, max_pages, ser_batch) = if plan.is_case() {
            (
                crate::native::SocRead::SelectedCaseSourcePage {
                    tenant,
                    id: p["id"].as_str().unwrap(),
                    offset: p["offset"].as_u64().unwrap(),
                    revision: p["expected_revision"].as_str().unwrap(),
                },
                32,
                None,
            )
        } else {
            (
                crate::native::SocRead::SelectedAlertSource {
                    tenant,
                    id: p["id"].as_str().unwrap(),
                    index: p["index"].as_str().unwrap(),
                },
                plan.inputs.len(),
                Some(plan.inputs.clone()),
            )
        };
        let Some(input) = read.input() else {
            return crate::tools::status("INVALID_INPUT");
        };
        self.native_soc_artifact_pinned(
            transport,
            page,
            input,
            bounds,
            max_pages,
            ser_batch,
            Some(&plan),
        )
        .await
    }

    /// Collect the exact Case association inventory and its bounded native
    /// Alert sources in one read-only workflow. Receipts remain compatible
    /// with external analysis admission and existing receipt continuation.
    /// No caller-supplied revision, offset or arbitrary source references.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_case_evidence(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        id: &str,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(input) = (crate::native::SocRead::SelectedCaseInventory { tenant, id }).input()
        else {
            return crate::tools::status("INVALID_INPUT");
        };
        let Some(mut transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        transport.scoped_alert_read = Some("soc.case.evidence");
        if !transport.tenant_current(page, tenant) {
            return crate::tools::status("FORBIDDEN");
        }
        let inventory = self
            .native_soc_artifact_pinned(&transport, page, input, bounds.clone(), 1, None, None)
            .await;
        if inventory["status"] != "OK" {
            return self.finish_native_scope(scope, inventory);
        }
        let receipt = &inventory["data"];
        let (Some(receipt_id), Some(sha256), Some(reported), Some(observed)) = (
            receipt["id"].as_str(),
            receipt["sha256"].as_str(),
            receipt["reported_alert_count"].as_u64(),
            receipt["observed_alert_count"].as_u64(),
        ) else {
            return crate::tools::status("UPSTREAM_ERROR");
        };
        let origin = crate::native::AnalysisSource {
            id: receipt_id,
            sha256,
        };
        self.native_soc_collect_case_receipts(
            &transport, page, tenant, id, receipt, &origin, None, reported, observed, 0, bounds,
        )
        .await
    }

    /// Recover an existing evidence prefix with no upstream request. The
    /// exact retained files, not caller-supplied offsets, establish coverage.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_case_evidence_prefix(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        origin: &crate::native::AnalysisSource<'_>,
        prefix: &[crate::native::AnalysisSource<'_>],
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
        let allocation =
            soc_analysis::allocation_digest(scope, &transport.lease, &transport.record);
        let check = || {
            if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
                Err("DEADLINE_REACHED")
            } else if !transport.tenant_current(page, tenant) {
                Err("ROUTE_UNAVAILABLE")
            } else {
                Ok(())
            }
        };
        let result = tokio::task::block_in_place(|| {
            crate::native::load_case_evidence_prefix(
                &mut artifacts.lock().unwrap(),
                origin,
                prefix,
                tenant,
                site,
                page,
                &allocation,
                now(),
                check,
            )
        });
        if let Err(code) = check() {
            return self.finish_native_scope(scope, crate::tools::status(code));
        }
        if !transport.current().await {
            return self.finish_native_scope(scope, crate::tools::status("ROUTE_UNAVAILABLE"));
        }
        let answer = match result {
            Ok(data) => {
                crate::pages::annotate(json!({"status":"OK","data":data}), site, Some(page))
            }
            Err(code) => crate::tools::status(code),
        };
        self.finish_native_artifact(scope, answer)
    }

    /// Resume a bounded Case evidence segment using only the original inventory
    /// and the last retained source-bundle receipt. No offset is caller-authoritative.
    #[allow(dead_code, clippy::too_many_arguments)]
    pub(crate) async fn native_soc_resume_case_evidence(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        tenant: &str,
        origin: &crate::native::AnalysisSource<'_>,
        previous: &crate::native::AnalysisSource<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(mut transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        transport.scoped_alert_read = Some("soc.case.evidence");
        if !transport.tenant_current(page, tenant) {
            return crate::tools::status("FORBIDDEN");
        }
        if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
            return self.finish_native_scope(scope, crate::tools::status("DEADLINE_REACHED"));
        }
        let Some(artifacts) = transport.artifacts().await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let allocation =
            soc_analysis::allocation_digest(scope, &transport.lease, &transport.record);
        let plan = tokio::task::block_in_place(|| {
            crate::native::load_source_followup(
                &mut artifacts.lock().unwrap(),
                origin,
                Some(previous),
                tenant,
                &[],
                site,
                page,
                &allocation,
                now(),
            )
        });
        let plan = match plan {
            Ok(plan) => plan,
            Err(code) => return self.finish_native_scope(scope, crate::tools::status(code)),
        };
        let Some((id, reported, observed, start_offset)) = plan.case_resume_context() else {
            return crate::tools::status("INVALID_INPUT");
        };
        // Only this invocation's newly verified segment is reported as
        // collected. A starting cursor does not prove earlier bytes remain.
        let receipt = json!({"id":origin.id,"sha256":origin.sha256,
            "association_coverage":if reported == observed {"count_matched"} else {"partial"}});
        self.native_soc_collect_case_receipts(
            &transport,
            page,
            tenant,
            id,
            &receipt,
            origin,
            Some(previous),
            reported,
            observed,
            start_offset,
            bounds,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn native_soc_collect_case_receipts(
        &self,
        transport: &PinnedNative<'_>,
        page: &str,
        tenant: &str,
        id: &str,
        receipt: &Value,
        origin: &crate::native::AnalysisSource<'_>,
        previous: Option<&crate::native::AnalysisSource<'_>>,
        reported: u64,
        observed: u64,
        start_offset: u64,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let scope = transport.scope;
        // A Case may exceed one file even though every individual source
        // fits. Chain existing SHA-bound receipts without changing the
        // allocation, byte ceiling, or any upstream request contract.
        const MAX_CASE_BUNDLES_PER_CALL: usize = 4;
        let mut sources: Vec<Value> = Vec::new();
        let mut source_count = 0u64;
        let mut next_offset = Value::Null;
        let mut last_bundle_ms = 0u64;
        while start_offset + source_count < observed && sources.len() < MAX_CASE_BUNDLES_PER_CALL {
            let remaining = bounds
                .deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as u64;
            // Leave room for the existing final fence. A completed prefix
            // is explicitly resumable, not a successful complete snapshot.
            if !sources.is_empty()
                && remaining <= last_bundle_ms.saturating_mul(2).saturating_add(2500)
            {
                break;
            }
            if bounds.cancellation.is_cancelled() || remaining <= 1100 {
                return self.finish_native_scope(scope, crate::tools::status("DEADLINE_REACHED"));
            }
            let previous = match sources.last() {
                Some(last) => {
                    let (Some(id), Some(sha256)) = (last["id"].as_str(), last["sha256"].as_str())
                    else {
                        return crate::tools::status("UPSTREAM_ERROR");
                    };
                    Some(crate::native::AnalysisSource { id, sha256 })
                }
                None => previous.cloned(),
            };
            let started = Instant::now();
            let source = self
                .native_soc_receipt_followup_pinned(
                    transport,
                    page,
                    tenant,
                    origin,
                    previous.as_ref(),
                    &[],
                    bounds.clone(),
                )
                .await;
            if source["status"] != "OK" {
                // Never publish a successful package on an upstream error.
                // Existing individually verified files retain normal lifetime.
                return self.finish_native_scope(scope, source);
            }
            last_bundle_ms = started.elapsed().as_millis() as u64;
            let data = &source["data"];
            let Some(count) = data["source_document_count"].as_u64() else {
                return crate::tools::status("UPSTREAM_ERROR");
            };
            let Some(total) = source_count.checked_add(count) else {
                return crate::tools::status("UPSTREAM_ERROR");
            };
            let Some(end_offset) = start_offset.checked_add(total) else {
                return crate::tools::status("UPSTREAM_ERROR");
            };
            let next = data["next_offset"].clone();
            if count == 0
                || end_offset > observed
                || (next.is_null() && end_offset != observed)
                || (!next.is_null()
                    && (next.as_u64() != Some(end_offset) || end_offset >= observed))
            {
                return crate::tools::status("REVISION_CHANGED");
            }
            source_count = total;
            next_offset = next;
            sources.push(data.clone());
            if next_offset.is_null() {
                break;
            }
        }
        if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
            return self.finish_native_scope(scope, crate::tools::status("DEADLINE_REACHED"));
        }
        if !transport.tenant_current(page, tenant) || !transport.current().await {
            return self.finish_native_scope(scope, crate::tools::status("ROUTE_UNAVAILABLE"));
        }
        // Counts describe the observed set, never authoritative completeness.
        let collection_state = if observed == 0 {
            "no_observed_associations"
        } else if next_offset.is_null() && start_offset != 0 {
            "remaining_observed_set_collected"
        } else if next_offset.is_null() {
            "observed_set_collected"
        } else {
            "continuation_required"
        };
        // What the files hold of the events the Alerts were made from, over all files of this call.
        let mut originals =
            json!({"read":0,"read_by_family":{},"not_read":0,"not_read_reasons":{}});
        for file in &sources {
            let part = &file["original_events"];
            for total in ["read", "not_read"] {
                originals[total] = json!(
                    originals[total].as_u64().unwrap_or(0) + part[total].as_u64().unwrap_or(0)
                );
            }
            for group in ["read_by_family", "not_read_reasons"] {
                for (word, count) in part[group].as_object().into_iter().flatten() {
                    originals[group][word] = json!(
                        originals[group][word].as_u64().unwrap_or(0) + count.as_u64().unwrap_or(0)
                    );
                }
            }
        }
        let answer = crate::pages::annotate(
            json!({"status":"OK","data":{
                "original_events":originals,
                "case_id":id,"selected_tenant_id":tenant,"target_receipt":receipt,
                "source_receipts":sources,"source_start_offset":start_offset,"reported_alert_count":reported,
                "observed_alert_count":observed,"source_document_count":source_count,
                "association_coverage":receipt["association_coverage"],
                "native_source_coverage":if source_count == 0 {"not_observed"} else if source_count == reported {"count_matched"} else {"partial"},
                "native_source_record_family":"ser","original_event_coverage":"unverified",
                "collection_state":collection_state,"next_offset":next_offset,
                "completeness":"unverified","snapshot":"non_atomic","execution_authority":"unverified","effect":"none"
            }}),
            transport.site,
            Some(page),
        );
        self.finish_native_artifact(scope, answer)
    }

    #[allow(clippy::too_many_arguments)]
    async fn native_soc_artifact_inner(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        read: crate::native::SocRead<'_>,
        bounds: crate::pages::Bounds,
        max_pages: usize,
        ser_batch: Option<Vec<Value>>,
    ) -> Value {
        let Some(input) = read.input() else {
            return crate::tools::status("INVALID_INPUT");
        };
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let answer = self
            .native_soc_artifact_pinned(&transport, page, input, bounds, max_pages, ser_batch, None)
            .await;
        self.finish_native_artifact(scope, answer)
    }

    fn soc_single_evidence(
        transport: &PinnedNative<'_>,
        page: &str,
        input: &Value,
        result: Value,
        observed_at: u64,
    ) -> Value {
        let mut value = json!({"format":"reach-native-soc-report-v1","operation":input["operation"],
            "site_id":transport.site,"page_id":page,"observed_at_ms":observed_at,
            "parameters":input["parameters"],"result":result,
            "allocation_sha256":soc_analysis::allocation_digest(transport.scope,&transport.lease,&transport.record)});
        Self::stamp_soc_evidence(&mut value, transport.scope);
        value
    }

    fn stamp_soc_evidence(evidence: &mut Value, scope: &reach_lease::work::Scope) {
        evidence["work_session"] = json!(scope.work);
        evidence["work_generation"] = json!(scope.generation);
        use sha2::{Digest, Sha256};
        evidence["request_sha256"] =
            json!(format!("{:x}",Sha256::digest(serde_json::to_vec(
            &json!({"operation":evidence["operation"],"parameters":evidence["parameters"]})
        ).expect("JSON value"))));
    }

    /// Collect on the exact pin used to admit the operation. In particular a
    /// receipt-derived continuation must not re-pin after reading its source.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn native_soc_artifact_pinned(
        &self,
        transport: &PinnedNative<'_>,
        page: &str,
        input: Value,
        bounds: crate::pages::Bounds,
        max_pages: usize,
        ser_batch: Option<Vec<Value>>,
        followup: Option<&crate::native::SourceFollowup>,
    ) -> Value {
        self.collect_soc(
            transport, page, input, bounds, max_pages, ser_batch, followup, false,
        )
        .await
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn collect_soc(
        &self,
        transport: &PinnedNative<'_>,
        page: &str,
        input: Value,
        bounds: crate::pages::Bounds,
        max_pages: usize,
        ser_batch: Option<Vec<Value>>,
        followup: Option<&crate::native::SourceFollowup>,
        inline: bool,
    ) -> Value {
        let scope = transport.scope;
        let site = transport.site;
        let lease = &transport.lease;
        let record = &transport.record;
        if !transport.ready() {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        }
        let selected = input["parameters"]["selected_tenant_id"].as_str();
        let current =
            || selected.map_or_else(|| transport.ready(), |t| transport.tenant_current(page, t));
        if selected.is_some() && !current() {
            return crate::tools::status("FORBIDDEN");
        }
        let mut next = input.clone();
        let mut pages = Vec::new();
        let mut encoded_bytes = 0usize;
        let mut continuation = Value::Null;
        let mut observed_at = 0u64;
        let mut last_page_ms = 0u64;
        for i in 0..max_pages {
            if let Some(inputs) = &ser_batch {
                next = inputs[i].clone();
            }
            let remaining = bounds
                .deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as u64;
            if remaining <= 1100 || bounds.cancellation.is_cancelled() {
                return crate::tools::status("DEADLINE_REACHED");
            }
            if !current() {
                return crate::tools::status("ROUTE_UNAVAILABLE");
            }
            // Return the already observed prefix before starting another
            // page when its measured cost would threaten the store budget.
            if ser_batch.is_none()
                && max_pages > 1
                && !pages.is_empty()
                && remaining <= last_page_ms.saturating_mul(2).saturating_add(2100)
            {
                break;
            }
            // Private IPC provenance only. Keep the original SocRead for result
            // validation, continuation and persisted evidence.
            let mut wire = next.clone();
            if let Some(operation) = transport.scoped_alert_read {
                wire["scoped_alert_read"] = json!(operation);
            }
            let page_started = Instant::now();
            let outcome = transport
                .call(PageCall {
                    operation: "native_read".into(),
                    page: page.into(),
                    input: wire,
                    deadline_ms: remaining - 1100,
                    cancellation: bounds.cancellation.clone(),
                })
                .await;
            if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
                return crate::tools::status("DEADLINE_REACHED");
            }
            if !current() {
                return crate::tools::status("ROUTE_UNAVAILABLE");
            }
            let body = match crate::native::validate_inspection(record, page, &next, outcome) {
                PageOutcome::Done { body, pages } if pages.iter().any(|p| p == page) => body,
                PageOutcome::Bare(body) if body["status"] != "OK" => {
                    return crate::tools::status(
                        body["status"].as_str().unwrap_or("UPSTREAM_ERROR"),
                    )
                }
                PageOutcome::Timeout | PageOutcome::Cancelled => {
                    return crate::tools::status("DEADLINE_REACHED")
                }
                PageOutcome::Busy => return crate::tools::status("BROWSER_BUSY"),
                _ => return crate::tools::status("ROUTE_UNAVAILABLE"),
            };
            if body["status"] != "OK" {
                return crate::tools::status(body["status"].as_str().unwrap_or("UPSTREAM_ERROR"));
            }
            if inline && serde_json::to_vec(&body).is_ok_and(|b| b.len() <= 16384) {
                return crate::pages::annotate(body, site, Some(page));
            }
            if followup.is_some_and(|plan| !plan.matches(&next["parameters"], &body)) {
                return crate::tools::status("REVISION_CHANGED");
            }
            last_page_ms = page_started.elapsed().as_millis() as u64;
            let entry =
                json!({"parameters":next["parameters"],"result":body,"observed_at_ms":now()});
            let size = serde_json::to_vec(&entry).map_or(usize::MAX, |v| v.len());
            // Reserve envelope overhead, and do not include a page that
            // would overflow the existing generated-JSON file limit.
            if (max_pages > 1 || ser_batch.is_some())
                && encoded_bytes.saturating_add(size).saturating_add(4096) > 4 * 1024 * 1024
            {
                if pages.is_empty() || ser_batch.is_some() {
                    return crate::tools::status("FILE_TOO_LARGE");
                }
                break;
            }
            encoded_bytes += size + 1;
            observed_at = entry["observed_at_ms"].as_u64().unwrap_or(0);
            continuation = entry["result"]["data"]["next_offset"].clone();
            pages.push(entry);
            if ser_batch.is_some() {
                continue;
            }
            if max_pages == 1 || continuation.is_null() {
                break;
            }
            let Some(offset) = continuation.as_u64() else {
                return crate::tools::status("UPSTREAM_ERROR");
            };
            if followup.is_some_and(|plan| plan.is_case() && !plan.has_offset(offset)) {
                break;
            }
            next["parameters"]["offset"] = json!(offset);
        }
        if pages.is_empty() {
            return crate::tools::status("NOT_OBSERVED");
        }
        let Some(artifacts) = transport.artifacts().await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let mut evidence = if let Some(inputs) = &ser_batch {
            let references = inputs
                .iter()
                .map(|p| json!({"id":p["parameters"]["id"],"index":p["parameters"]["index"]}))
                .collect::<Vec<_>>();
            json!({"format":"reach-native-soc-ser-source-batch-v1","operation":"internal.soc.selected_alert",
                "site_id":site,"page_id":page,"observed_at_ms":observed_at,
                "parameters":{"selected_tenant_id":input["parameters"]["selected_tenant_id"],"references":references},
                "allocation_sha256":soc_analysis::allocation_digest(scope,lease,record),"pages":pages})
        } else if max_pages == 1 {
            let entry = pages.pop().expect("nonempty");
            Self::soc_single_evidence(
                transport,
                page,
                &input,
                entry["result"].clone(),
                observed_at,
            )
        } else {
            json!({"format":"reach-native-soc-source-bundle-v1","operation":input["operation"],
                "site_id":site,"page_id":page,"observed_at_ms":observed_at,"parameters":input["parameters"],
                "allocation_sha256":soc_analysis::allocation_digest(scope,lease,record),"pages":pages,"next_offset":continuation})
        };
        if max_pages != 1 || ser_batch.is_some() {
            Self::stamp_soc_evidence(&mut evidence, scope);
        }
        // Independently validate the assembled bundle before storing it,
        // including cross-page Case drift and repeated SER references.
        if (ser_batch.is_some() && !crate::native::valid_ser_source_batch(&evidence))
            || (ser_batch.is_none()
                && max_pages > 1
                && !crate::native::valid_source_bundle(&evidence))
        {
            return crate::tools::status("REVISION_CHANGED");
        }
        let reply = tokio::task::block_in_place(|| {
            let mut store = artifacts.lock().unwrap();
            let check = || {
                if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
                    return Err("DEADLINE_REACHED");
                }
                if !current() {
                    return Err("ROUTE_UNAVAILABLE");
                }
                Ok(())
            };
            if let Err(code) = check() {
                return reach_artifact::Reply::refused(code);
            }
            store.store_generated_json(&evidence, check)
        });
        match reply.data {
            Some(mut data) if reply.status == "OK" => {
                if ser_batch.is_some() {
                    data["source_document_count"] = json!(max_pages);
                } else if max_pages > 1 {
                    data["next_offset"] = continuation;
                    data["source_page_count"] =
                        json!(evidence["pages"].as_array().map_or(0, Vec::len));
                    data["source_document_count"] = json!(evidence["pages"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|p| p["result"]["data"]["associated_alerts"]
                            .as_array()
                            .map_or(0, Vec::len))
                        .sum::<usize>());
                    data["original_events"] = crate::native::original_events_of(&evidence);
                } else if evidence["operation"] == "internal.soc.selected_case_inventory" {
                    let inventory = &evidence["result"]["data"];
                    data["reported_alert_count"] = inventory["reported_alert_count"].clone();
                    data["observed_alert_count"] = inventory["verified_alert_count"].clone();
                    data["association_coverage"] = inventory["association_coverage"].clone();
                }
                crate::pages::annotate(json!({"status":"OK","data":data}), site, Some(page))
            }
            _ => crate::tools::status(reply.status),
        }
    }

    async fn read_native_candidate(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        input: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let remaining = bounds
            .deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u64;
        if remaining <= 1100 || bounds.cancellation.is_cancelled() {
            return crate::tools::status("DEADLINE_REACHED");
        }
        let outcome = self
            .native_page_read(
                scope,
                site,
                PageCall {
                    operation: "native_read".into(),
                    page: page.into(),
                    input,
                    deadline_ms: remaining - 1100,
                    cancellation: bounds.cancellation.clone(),
                },
            )
            .await;
        if !self.settings.works.current(scope) {
            return crate::work::ended(&scope.work);
        }
        if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
            return crate::tools::status("DEADLINE_REACHED");
        }
        match outcome {
            PageOutcome::Done { body, pages } if pages.iter().any(|id| id == page) => body,
            PageOutcome::Bare(body) if body["status"] != "OK" => {
                crate::tools::status(body["status"].as_str().unwrap_or("UPSTREAM_ERROR"))
            }
            PageOutcome::Timeout | PageOutcome::Cancelled => {
                crate::tools::status("DEADLINE_REACHED")
            }
            PageOutcome::Busy => crate::tools::status("BROWSER_BUSY"),
            _ => crate::tools::status("ROUTE_UNAVAILABLE"),
        }
    }

    /// Private execution candidate. Public Native API write registration stays
    /// disabled until the integrated recovery and real-DP gates are met.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_schedule(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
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
        .definition_step(&transport, false)
        .await;
        self.finish_native_scope(scope, answer)
    }

    /// Private durable ATH condition workflow.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_condition_workflow(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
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
        .run_condition_workflow(&transport)
        .await;
        self.finish_native_scope(scope, answer)
    }

    #[allow(dead_code)]
    pub(crate) async fn native_watchlist_revision(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        id: &str,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.read_native_candidate(
            scope,
            site,
            page,
            json!({"operation":"internal.config.watchlist.inspect","parameters":{"id":id}}),
            bounds,
        )
        .await
    }

    /// Private revision-pinned Watchlist update candidate; no public operation is registered.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_watchlist_update(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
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
        .run_watchlist(&transport)
        .await;
        self.finish_native_scope(scope, answer)
    }

    /// Existing revision inspectors, one pinned allocation, no new wire.
    #[allow(dead_code)]
    pub(crate) async fn native_ingestion_configuration_review(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        review: &crate::native::ConfigReview<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        if !review.valid() {
            return crate::tools::status("INVALID_INPUT");
        }
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        if review.selected && !transport.tenant_current(page, review.tenant) {
            return crate::tools::status("FORBIDDEN");
        }
        let answer = review
            .observe(&transport, &transport.record, page, &bounds)
            .await;
        if !transport.current().await {
            return self.finish_native_scope(scope, crate::tools::status("ROUTE_UNAVAILABLE"));
        }
        if review.selected && !transport.tenant_current(page, review.tenant) {
            return self.finish_native_scope(scope, crate::tools::status("FORBIDDEN"));
        }
        if answer["status"] != "OK" {
            return self.finish_native_scope(scope, answer);
        }
        self.finish_native_artifact(scope, crate::pages::annotate(answer, site, Some(page)))
    }

    #[allow(dead_code)]
    pub(crate) async fn native_ingestion_install_review(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        review: &crate::native::ConfigReview<'_>,
        evidence: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let result = review
            .installation(&transport, &transport.record, page, &bounds, evidence)
            .await;
        if !transport.current().await {
            return self.finish_native_scope(scope, crate::tools::status("ROUTE_UNAVAILABLE"));
        }
        if result["status"] != "OK" {
            return self.finish_native_scope(scope, result);
        }
        self.finish_native_artifact(scope, crate::pages::annotate(result, site, Some(page)))
    }

    #[allow(dead_code)]
    pub(crate) async fn native_log_source_revision(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        id: &str,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.read_native_candidate(
            scope,
            site,
            page,
            json!({"operation":"internal.config.log_source.inspect","parameters":{"id":id}}),
            bounds,
        )
        .await
    }

    /// Private revision-pinned Log Source routing update candidate; no public operation is registered.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_log_source_update(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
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
        .run_log_source_update(&transport)
        .await;
        self.finish_native_scope(scope, answer)
    }

    /// Private revision-pinned Sensor Profile assignment candidate; no public operation is registered.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_sensor_assignment(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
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
        .run_sensor_assignment(&transport)
        .await;
        self.finish_native_scope(scope, answer)
    }

    #[allow(dead_code)]
    pub(crate) async fn native_sensor_config_revision(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        id: &str,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.read_native_candidate(
            scope,
            site,
            page,
            json!({"operation":"internal.config.sensor_profile.inspect","parameters":{"id":id}}),
            bounds,
        )
        .await
    }

    /// Private revision-pinned Sensor Profile configuration candidate; no public operation is registered.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_sensor_config(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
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
        .run_sensor_config(&transport)
        .await;
        self.finish_native_scope(scope, answer)
    }

    #[allow(dead_code)]
    pub(crate) async fn native_connector_config_revision(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        id: &str,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.read_native_candidate(
            scope,
            site,
            page,
            json!({"operation":"internal.config.connector.inspect","parameters":{"id":id}}),
            bounds,
        )
        .await
    }

    /// Private revision-pinned Connector configuration candidate; no public operation is registered.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_connector_config(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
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
        .run_connector_config(&transport)
        .await;
        self.finish_native_scope(scope, answer)
    }

    #[allow(dead_code)]
    pub(crate) async fn native_detection_config_revision(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        id: &str,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.read_native_candidate(
            scope,
            site,
            page,
            json!({"operation":"internal.config.detection.inspect","parameters":{"id":id}}),
            bounds,
        )
        .await
    }

    /// Private revision-pinned Detection Profile configuration candidate; no public operation is registered.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_detection_config(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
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
        .run_detection_config(&transport)
        .await;
        self.finish_native_scope(scope, answer)
    }

    #[allow(dead_code)]
    pub(crate) async fn native_enrichment_config_revision(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        id: &str,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.read_native_candidate(
            scope,
            site,
            page,
            json!({"operation":"internal.config.enrichment.inspect","parameters":{"id":id}}),
            bounds,
        )
        .await
    }

    /// Private revision-pinned Enrichment configuration candidate; no public operation is registered.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_enrichment_config(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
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
        .run_enrichment_config(&transport)
        .await;
        self.finish_native_scope(scope, answer)
    }

    #[allow(dead_code)]
    pub(crate) async fn native_traffic_config_revision(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        target: crate::native::TrafficConfigTarget<'_>,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.read_native_candidate(
            scope, site,
            page,
            json!({"operation":"internal.config.traffic.inspect","parameters":{"id":target.id,"kind":target.kind,"cust_id":target.cust_id}}),
            bounds,
        )
        .await
    }

    /// Private revision-pinned Traffic configuration candidate; no public operation is registered.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_traffic_config(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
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
        .run_traffic_config(&transport)
        .await;
        self.finish_native_scope(scope, answer)
    }

    #[allow(dead_code)]
    pub(crate) async fn native_receiver_config_revision(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        id: &str,
        selected_tenant_id: &str,
        bounds: crate::pages::Bounds,
    ) -> Value {
        self.read_native_candidate(
            scope, site,
            page,
            json!({"operation":"internal.config.receiver.inspect","parameters":{"id":id,"selected_tenant_id":selected_tenant_id}}),
            bounds,
        )
        .await
    }

    /// Private revision-pinned Receiver configuration candidate; no public operation is registered.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_receiver_config(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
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
        .run_receiver_config(&transport)
        .await;
        self.finish_native_scope(scope, answer)
    }

    /// Private revision-pinned saved-query rename candidate; no public operation is registered.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_query_rename(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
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
        .run_query_rename(&transport)
        .await;
        self.finish_native_scope(scope, answer)
    }

    /// Private manual execution candidate; no public operation is registered.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_manual(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        request: Uuid,
        parameters: Value,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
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
        .run_manual(&transport)
        .await;
        self.finish_native_scope(scope, answer)
    }

    /// Private creation execution, fenced by the same current allocation.
    #[allow(dead_code)]
    pub(crate) async fn execute_native_creation(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        request: Uuid,
        creation: (&str, Value),
        bounds: crate::pages::Bounds,
    ) -> Value {
        let (operation, parameters) = creation;
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        let step = crate::native::ScheduleExecution {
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
        let answer = if operation == "ath.definition.create" {
            step.definition_step(&transport, true).await
        } else {
            step.run_creation(&transport, operation).await
        };
        self.finish_native_scope(scope, answer)
    }

    /// Private, owner-scoped recovery inventory; never a public MCP tool.
    #[allow(dead_code)]
    pub(crate) async fn discover_native_pending(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
    ) -> Option<Vec<reach_state::native_intent::PendingIntent>> {
        let transport = self.pin_native(scope, site).await?;
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        let pending = transport.ledger().discover_native(&key).ok()?;
        transport.current().await.then_some(pending)
    }

    /// Historical receipt; this cannot establish the current upstream state.
    #[allow(dead_code)]
    pub(crate) async fn native_schedule_receipt(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        request: Uuid,
    ) -> Option<reach_state::native_intent::TerminalReceipt> {
        let transport = self.pin_native(scope, site).await?;
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        let receipt = transport.ledger().native_receipt(&key, request).ok()??;
        transport.current().await.then_some(receipt)
    }

    /// No plan or effect IPC: recover the original durable plan and verify
    /// its positive readback only after persisted local quiescence.
    #[allow(dead_code)]
    pub(crate) async fn reconcile_native_schedule(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        page: &str,
        request: Uuid,
        bounds: crate::pages::Bounds,
    ) -> Value {
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        let answer = crate::native::ScheduleExecution {
            store: &self.settings.store,
            ledger: transport.ledger(),
            key: &key,
            lease: &transport.lease,
            site: &transport.record,
            page,
            request,
            parameters: Value::Null,
            bounds,
        }
        .recover(&transport)
        .await;
        self.finish_native_scope(scope, answer)
    }
}

#[cfg(test)]
mod tenant_binding_tests {
    use super::*;
    #[test]
    fn proof_is_bound_to_work_worker_page_tenant_and_control_epoch() {
        let control = Control::new(true);
        let proof = NativeTenantBinding {
            work_generation: 3,
            worker_generation: 7,
            control_epoch: 0,
            verified: true,
            page: "p".into(),
            tenant: "tenant-a".into(),
        };
        // What the member sees as "tenant verified" is the same record, never a different page or tenant.
        assert!(proof.current(3, 7, 0));
        assert!(!proof.current(4, 7, 0));
        assert!(!proof.current(3, 8, 0));
        assert!(!proof.current(3, 7, 1));
        let unconfirmed = NativeTenantBinding {
            work_generation: 3,
            worker_generation: 7,
            control_epoch: 0,
            verified: false,
            page: "p".into(),
            tenant: "tenant-a".into(),
        };
        assert!(!unconfirmed.current(3, 7, 0));
        assert!(proof.matches(3, 7, 0, "p", "tenant-a"));
        assert!(!proof.matches(4, 7, 0, "p", "tenant-a"));
        assert!(!proof.matches(3, 8, 0, "p", "tenant-a"));
        assert!(!proof.matches(3, 7, 0, "q", "tenant-a"));
        assert!(!proof.matches(3, 7, 0, "p", "tenant-b"));
        assert!(control.claim_for_person());
        control.returned_to_ai();
        assert!(!proof.matches(
            3,
            7,
            control.native_epoch.load(Ordering::Acquire),
            "p",
            "tenant-a"
        ));
    }
}

#[cfg(test)]
mod reviewed_read_tests {
    use super::*;

    #[test]
    fn only_the_reads_of_one_alert_or_one_case_are_named() {
        let read = |operation: &str| json!({"operation": operation, "parameters": {}});
        for (operation, name) in [
            ("internal.soc.selected_alert", Some("soc.alert.detail")),
            (
                "internal.soc.selected_alert_sources",
                Some("soc.alert.detail"),
            ),
            (
                "internal.soc.selected_case_inventory",
                Some("soc.case.inventory"),
            ),
            ("internal.soc.selected_case_alerts", None),
            ("internal.soc.admission.verify", None),
            ("internal.soc.case_comment.plan", None),
        ] {
            assert_eq!(reviewed_read(&read(operation)), name, "{operation}");
        }
        // A read that already says what it is for keeps that.
        let mut named = read("internal.soc.selected_case_inventory");
        named["scoped_alert_read"] = json!("soc.case.evidence");
        assert_eq!(reviewed_read(&named), None);
    }
}
