//! Native plugin transport adapter. One registered allocation per operation.
//! The shared WorkRegistry supplies the admitted scope.
use super::*;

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
    _operation: Operation,
}

impl crate::native::NativeScheduleTransport for PinnedNative<'_> {
    fn current(&self) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            self.workers
                .native_route(self.scope, self.site)
                .await
                .is_some_and(|(worker, control, lease, record)| {
                    Arc::ptr_eq(&worker, &self.worker)
                        && Arc::ptr_eq(&control, &self.control)
                        && worker.generation() == self.generation
                        && lease == self.lease
                        && record == self.record
                })
        })
    }

    fn call(&self, call: PageCall) -> BoxFuture<'_, PageOutcome> {
        Box::pin(async move {
            if !self.ready() {
                return PageOutcome::Gone;
            }
            Workers::call_on_worker(self.worker.clone(), self.control.clone(), call).await
        })
    }
}

impl PinnedNative<'_> {
    pub(super) fn ledger(&self) -> reach_lease::NativeLedger<'_> {
        // pin_native validates the authenticated member and work ID before construction.
        self.workers
            .settings
            .leases
            .scoped_native_ledger(&self.lease, &self.workers.settings.works, self.scope)
            .expect("validated native scope")
    }
    pub(super) fn ready(&self) -> bool {
        self.workers.settings.works.current(self.scope)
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
    pub(super) async fn pin_native<'a>(
        &'a self,
        scope: &'a reach_lease::work::Scope,
        site: &'a str,
    ) -> Option<PinnedNative<'a>> {
        let (worker, control, lease, record) = self.native_route(scope, site).await?;
        let generation = worker.generation();
        let operation = Operation::begin(&control);
        Some(PinnedNative {
            _operation: operation,
            workers: self,
            scope,
            site,
            worker,
            control,
            lease,
            record,
            generation,
        })
    }

    pub(crate) async fn native_page_read(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
        call: PageCall,
    ) -> PageOutcome {
        use crate::native::NativeScheduleTransport;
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
        crate::native::validate_inspection(&transport.record, &page, &input, outcome)
    }

    /// A native read never falls through to the public context. The exact
    /// registered record, live worker allocation and lease must still agree.
    pub(super) async fn native_route(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
    ) -> Option<(Arc<WorkerHandle>, Arc<Control>, Lease, Site)> {
        if !self.settings.native_reads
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
        self.native_soc_artifact_inner(scope, site, page, read, bounds, 1, None, None)
            .await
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
        self.native_soc_artifact_inner(scope, site, page, read, bounds, 32, None, None)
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
            None,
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
        let generation = transport.generation;
        let allocation =
            soc_analysis::allocation_digest(scope, &transport.lease, &transport.record);
        let Some(artifacts) = transport.artifacts().await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        if bounds.cancellation.is_cancelled() || Instant::now() >= bounds.deadline {
            return crate::tools::status("DEADLINE_REACHED");
        }
        let plan = tokio::task::block_in_place(|| {
            crate::native::load_source_followup(
                &mut artifacts.lock().unwrap(),
                origin,
                previous,
                tenant,
                refs,
                site,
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
        self.native_soc_artifact_inner(
            scope,
            site,
            page,
            read,
            bounds,
            max_pages,
            ser_batch,
            Some((&plan, &allocation, generation)),
        )
        .await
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
        followup: Option<(&crate::native::SourceFollowup, &str, u64)>,
    ) -> Value {
        let Some(input) = read.input() else {
            return crate::tools::status("INVALID_INPUT");
        };
        let Some(transport) = self.pin_native(scope, site).await else {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        };
        let generation = transport.generation;
        let lease = &transport.lease;
        let record = &transport.record;
        let worker = &transport.worker;
        let control = &transport.control;
        if followup.is_some_and(|(_, allocation, g)| {
            g != generation || soc_analysis::allocation_digest(scope, lease, record) != allocation
        }) {
            return crate::tools::status("ROUTE_UNAVAILABLE");
        }
        let current = || transport.ready();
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
            let page_started = Instant::now();
            let outcome = Self::call_on_worker(
                worker.clone(),
                control.clone(),
                PageCall {
                    operation: "native_read".into(),
                    page: page.into(),
                    input: next.clone(),
                    deadline_ms: remaining - 1100,
                    cancellation: bounds.cancellation.clone(),
                },
            )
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
            if followup.is_some_and(|(plan, _, _)| !plan.matches(&next["parameters"], &body)) {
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
            if followup.is_some_and(|(plan, _, _)| plan.is_case() && !plan.has_offset(offset)) {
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
            json!({"format":"reach-native-soc-report-v1","operation":input["operation"],
                "site_id":site,"page_id":page,"observed_at_ms":observed_at,"parameters":input["parameters"],
                "allocation_sha256":soc_analysis::allocation_digest(scope,lease,record),"result":entry["result"]})
        } else {
            json!({"format":"reach-native-soc-source-bundle-v1","operation":input["operation"],
                "site_id":site,"page_id":page,"observed_at_ms":observed_at,"parameters":input["parameters"],
                "allocation_sha256":soc_analysis::allocation_digest(scope,lease,record),"pages":pages,"next_offset":continuation})
        };
        evidence["work_session"] = json!(scope.work);
        evidence["work_generation"] = json!(scope.generation);
        use sha2::{Digest, Sha256};
        evidence["request_sha256"] = json!(format!(
            "{:x}",
            Sha256::digest(
                serde_json::to_vec(
                    &json!({"operation":evidence["operation"],"parameters":evidence["parameters"]})
                )
                .expect("JSON value")
            )
        ));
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
        crate::native::ScheduleExecution {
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
        .run(&transport)
        .await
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
        crate::native::ScheduleExecution {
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
        .await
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
        crate::native::ScheduleExecution {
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
        .await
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
        crate::native::ScheduleExecution {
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
        .await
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
        crate::native::ScheduleExecution {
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
        .await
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
        crate::native::ScheduleExecution {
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
        .await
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
        crate::native::ScheduleExecution {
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
        .await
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
        crate::native::ScheduleExecution {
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
        .await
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
        crate::native::ScheduleExecution {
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
        .await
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
        crate::native::ScheduleExecution {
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
        .await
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
        crate::native::ScheduleExecution {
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
        .await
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
        crate::native::ScheduleExecution {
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
        .await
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
        crate::native::ScheduleExecution {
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
        .await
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
        crate::native::ScheduleExecution {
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
        .run_creation(&transport, operation)
        .await
    }

    /// Private, owner-scoped recovery inventory; never a public MCP tool.
    #[allow(dead_code)]
    pub(crate) async fn discover_native_pending(
        &self,
        scope: &reach_lease::work::Scope,
        site: &str,
    ) -> Option<Vec<reach_state::native_intent::PendingIntent>> {
        use crate::native::NativeScheduleTransport;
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
        use crate::native::NativeScheduleTransport;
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
        crate::native::ScheduleExecution {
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
        .await
    }
}
