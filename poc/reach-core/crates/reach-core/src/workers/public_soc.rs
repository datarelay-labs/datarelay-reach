//! Public Work operations. Only validated SocRead inputs cross the Worker boundary.
use super::{native_worker::TENANT_VERIFY, *};
use crate::{
    native::{lookup, source, NativeScheduleTransport},
    native_writes::{self, Gate},
    pages::Bounds,
    tools::status,
};
use reach_lease::{
    openings::{self, Refusal, Wanted},
    origins::{self, Origin, Outcome, Recorded, Trail},
    work::Scope,
    Settled,
};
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

fn unfinished() -> Value {
    json!({"status": "DEADLINE_REACHED",
        "data": {"reason": "reading_unfinished", "effect": "none", "next": "repeat_the_same_call"}})
}

/// A request that has something of its own to say about not being let through.
fn told(answer: Value) -> Result<Value, &'static str> {
    Ok(answer)
}

/// The write a public operation makes, when its plan does not say more.
fn write_of(op: &str) -> &'static str {
    match op {
        "soc.case.comment.write" | "soc.case.comment.plan" => native_writes::COMMENT,
        "ath.create" | "ath.create.plan" => native_writes::ATH_CREATE,
        _ => "change",
    }
}

/// The request, the operation and the object a stored plan is about.
fn planned(doc: &Value) -> Option<(Option<Uuid>, String, String)> {
    let (operation, object) = match doc["format"].as_str()? {
        PLAN => (
            native_writes::COMMENT.to_owned(),
            native_writes::object(native_writes::COMMENT, &json!({"id":doc["case_id"]}))?,
        ),
        ATH_PLAN => (
            native_writes::ATH_CREATE.to_owned(),
            native_writes::object(native_writes::ATH_CREATE, &doc["parameters"])?,
        ),
        CHANGE_PLAN => {
            let operation = native_writes::change(&doc["parameters"]);
            let object = native_writes::object(&operation, &doc["parameters"])?;
            (operation, object)
        }
        _ => return None,
    };
    let request = crate::native::request_id(&doc["request_id"]);
    Some((request, operation, object))
}

use crate::native::analysis_segments;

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
        // What the tenant's rules are and what they would find. Nothing of it is about a Case or an Alert to write to.
        let rules = matches!(
            op,
            "ath.inventory"
                | "ath.detail"
                | "ath.lifecycle"
                | "query.inventory"
                | "query.detail"
                | "alert_type.inventory"
                | lookup::PREVIEW
        );
        let write = matches!(op, "soc.case.comment.write" | "ath.create" | "change.apply");
        // Learning what became of a request only reads the product. It needs no permission to write.
        let recover = write && p["recover_only"] == true;
        if !self.settings.native_reads {
            return status("ROUTE_UNAVAILABLE");
        }
        if !self.settings.works.current(scope) {
            return crate::work::ended(&scope.work);
        }
        if recover && page.is_empty() && p.get("request_id").is_some() {
            let result =
                tokio::task::block_in_place(|| self.recorded_result(scope, site, tenant, op, p));
            return self.finish_native_scope(scope, result.unwrap_or_else(status));
        }
        let policy = &self.settings.native_writes;
        let connection = self.settings.works.connection_of(scope).unwrap_or_default();
        let wanted = |operation: &str, object: String| Wanted {
            member: scope.member.clone(),
            connection: connection.clone(),
            work: scope.work.clone(),
            site: site.to_owned(),
            tenant: tenant.to_owned(),
            operation: operation.to_owned(),
            object,
        };
        let openings = tokio::task::block_in_place(|| {
            openings::of_work(&self.settings.store, &scope.member, &scope.work, now())
        });
        let mut unknown = openings.is_err();
        let mut opened = openings.unwrap_or_default();
        opened.retain(|o| o.site == site && o.tenant == tenant && o.connection == connection);
        let enabled = policy.tenant(tenant) || !opened.is_empty();
        if unknown && write && !recover {
            return status("OUTCOME_UNKNOWN");
        }
        if write && !recover && !enabled {
            let plan = self.stored_plan(scope, site, tenant, p).await;
            let known = plan.is_some();
            let (request, operation, object) =
                plan.unwrap_or_else(|| (None, write_of(op).to_owned(), "unknown".to_owned()));
            let wanted = wanted(&operation, object);
            let Ok(decision) = policy.decide(&self.settings.store, &wanted) else {
                return status("OUTCOME_UNKNOWN");
            };
            let why = decision.err();
            return self.turn_away(request, &wanted, known, why.unwrap_or(Refusal::NotOpen));
        }
        // A write is sent only after its intent is recorded. Without any provisioned history nothing can be sent, so
        // say that instead of an unknown outcome. Recovery keeps the unknown answer: a lost history proves nothing.
        let history = tokio::task::block_in_place(|| -> std::io::Result<bool> {
            use reach_state::native_intent::NativeIntentKey;
            let txn = self.settings.store.begin_read()?;
            if !NativeIntentKey::provisioned(&txn) {
                return Ok(false);
            }
            NativeIntentKey::from_state_key(&self.settings.state_key).verify(&txn)?;
            Ok(true)
        });
        unknown |= history.is_err();
        if history.is_err() && write {
            return status("OUTCOME_UNKNOWN");
        }
        let provisioned = history.unwrap_or(false);
        if write && !provisioned {
            return if recover {
                status("OUTCOME_UNKNOWN")
            } else {
                json!({"status":"WRITE_NOT_ENABLED","data":{"reason":"write_history_missing","effect":"none"}})
            };
        }
        let enabled = enabled && provisioned;
        let Some(mut pin) = self.pin_native(scope, site).await else {
            return self.finish_native_scope(scope, status("ROUTE_UNAVAILABLE"));
        };
        pin.scoped_alert_read = match op {
            "soc.alert.list" => Some("soc.alert.list"),
            "soc.alert.detail" => Some("soc.alert.detail"),
            "soc.case.inventory" => Some("soc.case.inventory"),
            _ => None,
        };
        let current = || pin.tenant_current(page, tenant);
        if !current() {
            if let Some(refusal) = Self::bind_tenant(&pin, page, tenant, &bounds).await {
                return self.finish_native_scope(scope, refusal);
            }
            if !current() {
                return self.finish_native_scope(scope, status("ROUTE_UNAVAILABLE"));
            }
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
        let request = Mutex::new(None);
        let result = if recover && p.get("request_id").is_some() {
            Box::pin(self.recover_request(&pin, op, p, page, tenant, &bounds, &request)).await
        } else if rules || op == "soc.original_reference" {
            Box::pin(Self::dispatch_rules(&pin, args, input, &bounds)).await
        } else if ath {
            Box::pin(self.dispatch_ath(&pin, args, &bounds, check, &wanted, &request)).await
        } else {
            Box::pin(self.dispatch_soc(&pin, args, input, &bounds, check, &wanted, &request)).await
        };
        let mut answer = result.unwrap_or_else(status);
        if write {
            // The history decides what a write is told, not the state the call ends in: a confirmed write stays
            // confirmed when the time ran out meanwhile, and a refusal before the send stays a refusal.
            let request = *request.lock().unwrap();
            if answer["status"] == "PENDING" {
                answer = status("OUTCOME_UNKNOWN");
            }
            // A request that is asked for by its ID alone may belong to a Work that has ended, and was noted there.
            if let Some(request) = request.filter(|_| !(recover && p.get("request_id").is_some())) {
                let key = reach_state::native_intent::NativeIntentKey::from_state_key(
                    &self.settings.state_key,
                );
                self.conclude(&pin.ledger(), &key, request, &answer, recover);
                if answer["status"] == "WRITE_NOT_ENABLED" && answer.get("data").is_none() {
                    // It was let through, and closed while it waited to leave.
                    answer["data"] =
                        json!({"reason":"write_closed_before_sending","effect":"none"});
                }
            }
            if let (Some(request), "OUTCOME_UNKNOWN") =
                (request, answer["status"].as_str().unwrap_or_default())
            {
                answer["data"]["request_id"] = json!(request);
                answer["data"]["effect"] = json!("unknown");
            }
        } else if !pin.current().await || check().is_err() {
            return self.finish_native_scope(
                scope,
                status(interrupted(
                    check().err().unwrap_or("ROUTE_UNAVAILABLE"),
                    bounds.deadline,
                )),
            );
        }
        if write && answer["status"] == "VERIFIED" {
            answer["status"] = json!("OK");
            answer["data"]["readback"] = json!("VERIFIED");
        }
        // A Case too large for the time of one call: what was read of it is kept in its browser, and the same call goes on
        // from there.
        if answer["status"] == "READING_UNFINISHED" {
            answer = unfinished();
        }
        if let Some((build, candidate)) = pin.control.native_build.lock().unwrap().clone() {
            if answer["status"] == "OK" && candidate {
                // The trial of a candidate is made of the reads themselves.
                let noted = tokio::task::block_in_place(|| {
                    crate::native_builds::note(
                        &self.settings.store,
                        &build,
                        &pin.record.origin,
                        op,
                        crate::now(),
                    )
                });
                if noted.is_err() {
                    crate::observe::event("native_build_trial_not_written", &[]);
                }
            }
        }
        if answer["status"] == "OK"
            && matches!(
                op,
                "soc.case.list"
                    | "soc.case.inventory"
                    | "soc.case.evidence"
                    | "soc.alert.list"
                    | "soc.alert.detail"
            )
        {
            // The DP adds Alerts to a Case at any time. When this was read is a part of what it says.
            answer["data"]["observed_at"] = json!(crate::now());
            if op == "soc.case.inventory" {
                answer["data"]["completeness_reason"] = json!(match answer["data"]["association_coverage"].as_str() {
                    Some("count_matched") => "every_alert_the_case_counted_at_observed_at_was_read_twice_alike; a later one can be added at any time: compare relation_revision",
                    _ if answer["data"].get("unread_alert_count").is_some() => "some_alerts_of_the_case_could_not_be_read; unread_alerts of each page names them with the reason, and verified_alert_count leaves them out",
                    _ => "the_case_counts_other_alerts_than_its_list_gives",
                });
            }
        }
        if answer["status"] == "OK" && op == "soc.alert.list" {
            answer["data"]["window"]["defaulted"] = json!(p.get("start").is_none());
        }
        if answer["status"] == "OK" {
            // What a plan would write, and whether it is open here. The operator opens exactly this when it is not.
            let target = match op {
                "soc.case.comment.plan" => {
                    let case = json!({"id":answer["data"]["preview"]["parameters"]["id"]});
                    native_writes::object(native_writes::COMMENT, &case)
                        .map(|object| wanted(native_writes::COMMENT, object))
                }
                "ath.create.plan" => native_writes::object(native_writes::ATH_CREATE, p)
                    .map(|object| wanted(native_writes::ATH_CREATE, object)),
                "change.plan" => {
                    let operation = native_writes::change(p);
                    native_writes::object(&operation, p).map(|object| wanted(&operation, object))
                }
                _ => None,
            };
            let build = Self::build_told(&pin.control).await;
            let evaluate = |target: &Wanted| -> Option<bool> {
                if unknown {
                    return None;
                }
                if !enabled {
                    return Some(false);
                }
                // What nobody opened is closed on every build.
                if policy.decide(&self.settings.store, target).ok()?.is_err() {
                    return Some(false);
                }
                let (hash, candidate) = build.as_ref()?;
                Some(
                    !*candidate
                        && self.settings.native_builds.admits(
                            &pin.record.origin,
                            hash,
                            &target.operation,
                        ),
                )
            };
            if let Some(target) = &target {
                let open = if answer["data"]["build_admits_change"] == false {
                    Some(false)
                } else {
                    evaluate(target)
                };
                answer["data"]["write_enabled"] = json!(open);
                answer["data"]["write_target"] = native_writes::target(target);
            }
            if !ath && !rules && op != "soc.original_reference" {
                let about = match op {
                    "soc.case.inventory" | "soc.case.evidence" => {
                        native_writes::object(native_writes::COMMENT, p)
                    }
                    "soc.alert.detail" => native_writes::object("alert.tag", p),
                    _ => target.map(|t| t.object),
                };
                let mut words = policy.operations(tenant);
                words.extend(
                    opened
                        .iter()
                        .filter(|o| Some(&o.object) == about.as_ref())
                        .map(|o| o.operation.clone()),
                );
                words.sort();
                words.dedup();
                let mut uncertain = unknown;
                words.retain(|word| {
                    match evaluate(&wanted(word, about.clone().unwrap_or_default())) {
                        Some(open) => open,
                        None => {
                            uncertain = true;
                            false
                        }
                    }
                });
                answer["data"]["writeback"] = crate::native::writeback_capabilities(&words);
                if uncertain {
                    answer["data"]["writeback"]["state"] = json!("unknown");
                }
            }
            answer["data"]["provenance_scope"] = json!({"work_session":scope.work,"selected_tenant_id":tenant,"operation":op,
                "request_sha256":format!("{:x}",Sha256::digest(serde_json::to_vec(args).expect("JSON request")))});
            answer["site_id"] = json!(site);
            answer["page_id"] = json!(page);
        }
        self.finish_native_artifact(scope, answer)
    }

    /// Binds the Work and the page to the tenant that was asked for, as `work.tenant.verify` does, before the first read: the DP
    /// is asked whether this account has that tenant. What it says no to stays refused, and a Work keeps the one tenant it has.
    async fn bind_tenant(
        pin: &PinnedNative<'_>,
        page: &str,
        tenant: &str,
        bounds: &Bounds,
    ) -> Option<Value> {
        let refused = |reason: &str, next: &str| json!({"status":"FORBIDDEN","data":{"reason":reason,"effect":"none","next":next}});
        if pin.other_tenant(tenant) {
            return Some(refused(
                "work_has_another_tenant",
                "open_another_work_for_this_tenant",
            ));
        }
        let verify = json!({"operation":TENANT_VERIFY,"parameters":{"selected_tenant_id":tenant}});
        match Self::read_pinned_native_observation(pin, page, None, verify, bounds).await {
            Ok(_) => None,
            Err("FORBIDDEN" | "NOT_OBSERVED") => Some(refused(
                "tenant_not_available_to_this_dp_account",
                "check_the_tenant_id_or_sign_in_with_another_dp_account",
            )),
            Err(code) => Some(status(code)),
        }
    }

    /// Settle a request of this member by its ID, from the Work that sent it or, once that one has ended, from another.
    /// The current Work supplies all authority; the history supplies what was sent.
    fn recorded_result(
        &self,
        scope: &Scope,
        site: &str,
        tenant: &str,
        op: &str,
        p: &Value,
    ) -> Result<Value, &'static str> {
        use reach_state::native_intent::{NativeIntentKey, NativeLedgerOwner, SettlementSnapshot};
        let request = crate::native::request_id(&p["request_id"]).ok_or("INVALID_INPUT")?;
        let store = &self.settings.store;
        let key = NativeIntentKey::from_state_key(&self.settings.state_key);
        key.check_request(store, request)
            .map_err(|_| "NOT_OBSERVED")?;
        let row = origins::find(store, &scope.member, site, request)
            .map_err(|_| "OUTCOME_UNKNOWN")?
            .ok_or("NOT_OBSERVED")?;
        let operation = row.trail.operation.as_deref().ok_or("OUTCOME_UNKNOWN")?;
        if row.trail.tenant.as_deref() != Some(tenant)
            || match op {
                "change.apply" => matches!(
                    operation,
                    native_writes::COMMENT | native_writes::ATH_CREATE
                ),
                _ => operation != write_of(op),
            }
            || row.work != scope.work
                && self
                    .settings
                    .works
                    .is_open(&scope.member, &row.work)
                    .map_err(|_| "OUTCOME_UNKNOWN")?
        {
            return Err("FORBIDDEN");
        }
        let owner = NativeLedgerOwner::work(&scope.member, site, &row.work)
            .map_err(|_| "OUTCOME_UNKNOWN")?;
        let mut data = json!({"request_id":request,"confirmed":"earlier","readback":"VERIFIED"});
        match key
            .settlement_snapshot(store, request, owner)
            .map_err(|_| "OUTCOME_UNKNOWN")?
        {
            SettlementSnapshot::Verified(id) => {
                if let Some(id) = id {
                    data[if operation == "ath.run" {
                        "run_id_sha256"
                    } else {
                        "id"
                    }] = json!(id);
                }
                Ok(json!({"status":"OK","data":data}))
            }
            SettlementSnapshot::Cancelled => Err("CANCELLED"),
            _ => Ok(
                json!({"status":"OUTCOME_UNKNOWN","data":{"request_id":request,"effect":"unknown"}}),
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn recover_request(
        &self,
        pin: &PinnedNative<'_>,
        op: &str,
        p: &Value,
        page: &str,
        tenant: &str,
        bounds: &Bounds,
        seen: &Mutex<Option<Uuid>>,
    ) -> Result<Value, &'static str> {
        let request = crate::native::request_id(&p["request_id"]).ok_or("INVALID_INPUT")?;
        let (scope, store) = (pin.scope, &self.settings.store);
        let works = &self.settings.works;
        let key =
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key);
        // One this server never gave out, or so old that its record is sealed: there is nothing to tell of it.
        tokio::task::block_in_place(|| key.check_request(store, request))
            .map_err(|_| "NOT_OBSERVED")?;
        let known =
            tokio::task::block_in_place(|| origins::find(store, &scope.member, pin.site, request))
                .map_err(|_| "OUTCOME_UNKNOWN")?;
        // A request from before origins were kept is looked for in the Works that are still remembered.
        let candidates = match known {
            Some(origin) => vec![origin.work],
            None => std::iter::once(scope.work.clone())
                .chain(
                    works
                        .closed_of(&scope.member)
                        .map_err(|_| "OUTCOME_UNKNOWN")?,
                )
                .collect(),
        };
        for work in &candidates {
            let ledger = if *work == scope.work {
                pin.ledger()
            } else {
                // A Work that is still open settles its own requests.
                if works
                    .is_open(&scope.member, work)
                    .map_err(|_| "OUTCOME_UNKNOWN")?
                {
                    return Err("FORBIDDEN");
                }
                pin.ledger()
                    .of_ended_work(work)
                    .map_err(|_| "OUTCOME_UNKNOWN")?
            };
            let held = match ledger.native_receipt(&key, request) {
                Ok(Some(_)) => true,
                Ok(None) => matches!(ledger.recover_native(&key, request), Ok(Some(_))),
                Err(_) => return Err("OUTCOME_UNKNOWN"),
            };
            if !held {
                continue;
            }
            *seen.lock().unwrap() = Some(request);
            let answer = crate::native::ScheduleExecution {
                store,
                ledger: ledger.clone(),
                key: &key,
                lease: &pin.lease,
                site: &pin.record,
                page,
                request,
                parameters: Value::Null,
                bounds: bounds.clone(),
            }
            .recover_request(pin, op, tenant)
            .await;
            self.conclude(&ledger, &key, request, &answer, true);
            return Ok(answer);
        }
        Err("NOT_OBSERVED")
    }

    /// The plan a write names, when this Work still holds it. Only to say what was refused.
    async fn stored_plan(
        &self,
        scope: &Scope,
        site: &str,
        tenant: &str,
        p: &Value,
    ) -> Option<(Option<Uuid>, String, String)> {
        let receipt = source(&p["plan"])?;
        let pin = self.pin_native(scope, site).await?;
        let artifacts = pin.artifacts().await?;
        let doc = tokio::task::block_in_place(|| {
            crate::native::read_admitted_analysis(&mut artifacts.lock().unwrap(), &receipt)
        })
        .ok()?;
        (doc["work_session"] == scope.work && doc["tenant"] == tenant)
            .then(|| planned(&doc))
            .flatten()
    }

    /// Nothing is sent, and the journal says what was asked for and why it was refused.
    fn turn_away(
        &self,
        request: Option<Uuid>,
        wanted: &Wanted,
        known: bool,
        why: Refusal,
    ) -> Value {
        native_writes::note(
            "native_write_refused",
            request,
            wanted,
            &[("reason", why.word())],
        );
        native_writes::refused(why, known.then_some(wanted))
    }

    /// The identifier a plan carries. A server without a record of changes writes nothing: there a plan is for reading, and
    /// the identifier is one that is never let through.
    fn request_of_a_plan(&self) -> Result<Uuid, &'static str> {
        use reach_state::native_intent::NativeIntentKey;
        tokio::task::block_in_place(|| {
            let store = &self.settings.store;
            if !NativeIntentKey::provisioned(&*store.begin_read()?) {
                return Ok(Uuid::new_v4());
            }
            NativeIntentKey::from_state_key(&self.settings.state_key).mint_request(store)
        })
        .map_err(|_: io::Error| "WRITE_NOT_ENABLED")
    }

    /// Before a request can be sent: whether it may be, and where it comes from. Without that it could not be found again.
    /// From here on the request leaves only while what let it through still holds.
    fn let_through(
        &self,
        pin: &PinnedNative<'_>,
        request: Uuid,
        wanted: Wanted,
        seen: &Mutex<Option<Uuid>>,
    ) -> Result<(), Value> {
        let store = &self.settings.store;
        let policy = &self.settings.native_writes;
        let turned = |why| Err(self.turn_away(Some(request), &wanted, true, why));
        let opening = match policy.decide(store, &wanted) {
            Ok(Ok(opening)) => opening,
            Ok(Err(why)) => return turned(why),
            Err(_) => return Err(status("OUTCOME_UNKNOWN")),
        };
        let underway = policy.begin(request);
        let origin = Origin {
            request,
            member: wanted.member.clone(),
            site: wanted.site.clone(),
            work: wanted.work.clone(),
            object: Some(wanted.object.clone()),
            settled: false,
            trail: Trail {
                connection: Some(wanted.connection.clone()),
                tenant: Some(wanted.tenant.clone()),
                operation: Some(wanted.operation.clone()),
                opening: opening.as_ref().map(|o| o.id),
                opening_until_ms: opening.as_ref().map(|o| o.until_ms),
                asked_ms: Some(now()),
                ..Trail::default()
            },
        };
        match tokio::task::block_in_place(|| {
            origins::record_with_limit(
                store,
                &origin,
                now(),
                self.settings
                    .operating
                    .get()
                    .work("native_uncertain_per_person") as usize,
            )
        }) {
            Ok(Recorded::Kept) => {}
            Ok(Recorded::NoRoom) => {
                return Err(
                    json!({"status":"CAPACITY","data":{"reason":"native open request capacity","effect":"none"}}),
                )
            }
            Ok(Recorded::Refused(why)) => return turned(why),
            Err(_) => return Err(status("ROUTE_UNAVAILABLE")),
        }
        *seen.lock().unwrap() = Some(request);
        let gate = Gate::new(
            policy.clone(),
            store.clone(),
            request,
            wanted,
            opening.map(|o| o.id),
            underway,
        );
        // One call sends one request, so there is one gate.
        pin.gate
            .set(Arc::new(gate))
            .map_err(|_| status("ROUTE_UNAVAILABLE"))
    }

    /// Notes what became of a request, by the sealed history and not by the answer: the answer of a call whose Work ended
    /// meanwhile says less than what is known. A failure costs one open row.
    fn conclude(
        &self,
        ledger: &reach_lease::NativeLedger<'_>,
        key: &reach_state::native_intent::NativeIntentKey,
        request: Uuid,
        answer: &Value,
        recover: bool,
    ) {
        let store = &self.settings.store;
        let code = answer["status"].as_str().unwrap_or("OUTCOME_UNKNOWN");
        let row = tokio::task::block_in_place(|| {
            let (outcome, reason, id) = match ledger.how_far(key, request).ok()? {
                Settled::Confirmed(id) => (Outcome::Confirmed, None, id),
                Settled::Cancelled if code == "UPSTREAM_REFUSED" => {
                    (Outcome::RefusedByProduct, Some(code), None)
                }
                Settled::Cancelled => (Outcome::NotSent, Some(code), None),
                // A request leaves only after it is in the history. One that is not there was never sent, when nobody can
                // send it any more and it is not so old that the history has let go of it.
                Settled::Absent
                    if (!recover || !self.settings.native_writes.underway(request))
                        && key.check_request(store, request).is_ok() =>
                {
                    (Outcome::NotSent, Some(code), None)
                }
                Settled::Absent | Settled::Open => {
                    (Outcome::Unknown, Some("OUTCOME_UNKNOWN"), None)
                }
            };
            if recover {
                origins::checked(store, request, now()).ok()?;
            }
            origins::conclude(store, request, outcome, reason, id.as_deref(), now()).ok()?
        });
        if let Some(row) = row {
            let kind = if recover {
                "native_write_checked"
            } else {
                "native_write_settled"
            };
            native_writes::note_row(kind, &row);
        }
    }

    /// One read of the tenant's rules, or what an ATH is with everything that belongs to it.
    async fn dispatch_rules(
        pin: &PinnedNative<'_>,
        args: &Value,
        input: Value,
        bounds: &Bounds,
    ) -> Result<Value, &'static str> {
        let page = args["page_id"].as_str().ok_or("INVALID_INPUT")?;
        let tenant = args["parameters"]["selected_tenant_id"].as_str();
        let op = args["operation_id"].as_str().unwrap_or_default();
        if input["operation"] == lookup::OPERATION {
            let mut body = Self::look_up(pin, page, input, bounds).await?;
            if let Some(data) = body["data"].as_object_mut() {
                data.remove("view");
            }
            return Ok(body);
        }
        let parameters = input["parameters"].clone();
        let mut body =
            Self::read_pinned_native_observation(pin, page, tenant, input, bounds).await?;
        match op {
            "ath.lifecycle" => {
                body["data"]["assessment"] = crate::native::ath_assessment(&body["data"]);
            }
            "soc.original_reference" => {
                body["data"] = crate::native::original_evidence(&parameters, &body)?;
            }
            "ath.detail" => {
                let more = lookup::input("ath", &parameters).ok_or("INVALID_INPUT")?;
                let more = Self::look_up(pin, page, more, bounds).await?;
                if more["status"] != "OK" {
                    return Ok(more);
                }
                let (row, mut definition) = (
                    &body["data"]["items"][0],
                    more["data"]["definition"].clone(),
                );
                if ["logical_id", "active"]
                    .iter()
                    .any(|key| row[*key] != definition[*key])
                {
                    return Err("REVISION_CHANGED");
                }
                // One revision is told, the one `ath.lifecycle` takes.
                if let Some(object) = definition.as_object_mut() {
                    object.remove("definition_revision");
                }
                body["data"]["definition"] = definition;
                body["data"]["queries"] = more["data"]["queries"].clone();
                body["data"]["history"] = more["data"]["history"].clone();
            }
            _ => {}
        }
        Ok(body)
    }

    /// A lookup in the page. What it says no to comes with its reason.
    async fn look_up(
        pin: &PinnedNative<'_>,
        page: &str,
        input: Value,
        bounds: &Bounds,
    ) -> Result<Value, &'static str> {
        if !pin.current().await {
            return Err("ROUTE_UNAVAILABLE");
        }
        let left = bounds
            .deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u64;
        if left <= 1100 || bounds.cancellation.is_cancelled() {
            return Err("DEADLINE_REACHED");
        }
        let outcome = pin
            .call(PageCall {
                operation: "native_read".into(),
                page: page.into(),
                input: input.clone(),
                deadline_ms: left - 1100,
                cancellation: bounds.cancellation.clone(),
            })
            .await;
        if !pin.current().await {
            return Err("ROUTE_UNAVAILABLE");
        }
        match crate::native::validate_inspection(&pin.record, page, &input, outcome) {
            PageOutcome::Done { body, .. } if body["status"] == "OK" => Ok(body),
            PageOutcome::Done { body, .. } | PageOutcome::Bare(body) => Ok(lookup::refusal(&body)),
            PageOutcome::Timeout | PageOutcome::Cancelled => Err("DEADLINE_REACHED"),
            PageOutcome::Busy => Err("BROWSER_BUSY"),
            _ => Err("ROUTE_UNAVAILABLE"),
        }
    }

    /// The rule a plan would create, against what is there: its Alert Type has to exist, and it looks where its query looks
    /// unless the caller says otherwise. `Err` is the answer that ends the plan.
    async fn grounded_ath(
        pin: &PinnedNative<'_>,
        page: &str,
        p: &Value,
        bounds: &Bounds,
    ) -> Result<(Value, Value), Value> {
        let refused = |code: &str, reason: &str| json!({"status":code,"data":{"reason":reason,"effect":"none"}});
        let asked = json!({"selected_tenant_id":p["selected_tenant_id"],"query_id":p["query_id"],"alert_type":p["alert"]["type"]});
        let input = lookup::input("plan", &asked).ok_or_else(|| status("INVALID_INPUT"))?;
        let found = Self::look_up(pin, page, input, bounds)
            .await
            .map_err(status)?;
        if found["status"] != "OK" {
            return Err(found);
        }
        let (query, alert_type) = (&found["data"]["query"], &found["data"]["alert_type"]);
        if alert_type["state"] == "not_found" {
            return Err(refused(
                "NOT_OBSERVED",
                "alert_type_not_found_in_this_tenant",
            ));
        }
        let mut parameters = p.clone();
        let sources = &query["data_source"];
        if p.get("data_source").is_none() && *sources != json!(["aella-ser-*"]) {
            if !lookup::data_source(sources) {
                return Err(refused(
                    "DEFINITION_UNSUPPORTED",
                    "query_data_source_unknown_name_data_source",
                ));
            }
            parameters["data_source"] = sources.clone();
        }
        Ok((parameters, found["data"].clone()))
    }

    /// Plan first, then at most one request from that exact plan.
    #[allow(clippy::too_many_arguments)]
    async fn dispatch_ath(
        &self,
        pin: &PinnedNative<'_>,
        args: &Value,
        bounds: &Bounds,
        check: impl Fn() -> Result<(), &'static str> + Copy,
        wanted: &(impl Fn(&str, String) -> Wanted + Sync),
        seen: &Mutex<Option<Uuid>>,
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
            let request = self.request_of_a_plan()?;
            let mut grounds = Value::Null;
            let grounded;
            let p = if change {
                p
            } else {
                match Self::grounded_ath(pin, page, p, bounds).await {
                    Ok((parameters, found)) => {
                        (grounded, grounds) = (parameters, found);
                        &grounded
                    }
                    Err(answer) => return Ok(answer),
                }
            };
            check()?;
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
                    "build_admits_change":plan["data"]["context"]["build_admits_change"],
                    "preview":crate::native::change_preview(p,&plan["data"])}}),
                );
            }
            return Ok(
                json!({"status":"OK","data":{"plan":receipt,"request_id":request,"effect":"none",
                "preview":{"name":p["name"],"query_id":p["query_id"],"query_revision":plan["data"]["query_revision"],
                    "interval_minutes":p["interval_minutes"],"minimum_hits":p["minimum_hits"],"alert":p["alert"],
                    "data_source":p.get("data_source").cloned().unwrap_or(json!(["aella-ser-*"])),
                    "query":grounds["query"],"alert_type":grounds["alert_type"],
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
        let request = crate::native::request_id(&doc["request_id"]).ok_or("INVALID_INPUT")?;
        tokio::task::block_in_place(|| {
            reach_state::native_intent::NativeIntentKey::from_state_key(&self.settings.state_key)
                .check_request(&self.settings.store, request)
        })
        .map_err(|_| "INVALID_INPUT")?;
        check()?;
        let execution = execution(request, doc["parameters"].clone());
        let mut answer = if p["recover_only"] == true {
            *seen.lock().unwrap() = Some(request);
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
            match pin.ledger().native_receipt(&key, request) {
                Ok(Some(_)) => return Err("REQUEST_ID_IN_USE"),
                Ok(None) => {}
                Err(_) => return Err("OUTCOME_UNKNOWN"),
            }
            if !matches!(pin.ledger().recover_native(&key, request), Ok(None)) {
                return Err("OUTCOME_UNKNOWN");
            }
            let (_, operation, object) = planned(&doc).ok_or("INVALID_INPUT")?;
            if let Err(answer) = self.let_through(pin, request, wanted(&operation, object), seen) {
                return told(answer);
            }
            // The ledger of the execution was made before the gate was set.
            let execution = crate::native::ScheduleExecution {
                ledger: pin.ledger(),
                ..execution
            };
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
            if !run.is_null() {
                answer["data"]["observed_run"] = run;
            }
        } else if answer["status"] == "VERIFIED" {
            answer["data"]["name"] = doc["parameters"]["name"].clone();
            answer["data"]["active"] = json!(false);
        }
        Ok(answer)
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_soc(
        &self,
        pin: &PinnedNative<'_>,
        args: &Value,
        input: Value,
        bounds: &Bounds,
        check: impl Fn() -> Result<(), &'static str> + Copy,
        wanted: &(impl Fn(&str, String) -> Wanted + Sync),
        seen: &Mutex<Option<Uuid>>,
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
            "soc.case.list" | "soc.alert.list" | "soc.case.inventory" | "soc.alert.detail" => {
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
                let collections = sources()?;
                let parts = analysis_segments(&p["analysis"])?;
                let total = parts.len();
                let mut completed = Vec::new();
                for (index, part) in parts.iter().enumerate() {
                    let mut receipts = json!({"number":index+1,"count":part["alerts"].as_array().map_or(0,Vec::len)});
                    let result: Result<(), Value> = async {
                        check().map_err(status)?;
                        let analysis = self
                            .native_soc_analysis_artifact(
                                scope,
                                site,
                                page,
                                tenant,
                                &target,
                                &collections,
                                &serde_json::to_vec(part).map_err(|_| status("INVALID_INPUT"))?,
                                bounds.clone(),
                            )
                            .await;
                        if analysis["status"] != "OK" {
                            return Err(analysis);
                        }
                        receipts["analysis"] = analysis["data"].clone();
                        check().map_err(status)?;
                        let a = source(&analysis["data"])
                            .ok_or_else(|| status("ARTIFACT_UNAVAILABLE"))?;
                        let review = self
                            .native_soc_analysis_review_resumed(
                                scope,
                                site,
                                page,
                                tenant,
                                &a,
                                bounds.clone(),
                            )
                            .await;
                        if review["status"] != "OK" {
                            return Err(review);
                        }
                        receipts["review"] = review["data"].clone();
                        check().map_err(status)?;
                        let r = source(&review["data"])
                            .ok_or_else(|| status("ARTIFACT_UNAVAILABLE"))?;
                        let handoff = self
                            .native_soc_reviewed_handoff(
                                scope,
                                site,
                                page,
                                tenant,
                                &a,
                                &r,
                                bounds.clone(),
                            )
                            .await;
                        if handoff["status"] != "OK" {
                            return Err(handoff);
                        }
                        receipts["handoff"] = handoff["data"].clone();
                        Ok(())
                    }
                    .await;
                    if let Err(mut failure) = result {
                        if receipts.get("analysis").is_some() || !completed.is_empty() {
                            failure["data"]["completed_segments"] = json!(completed);
                            failure["data"]["current_segment"] = receipts;
                            failure["data"]["segment_count"] = json!(total);
                            failure["data"]["alert_count"] =
                                json!(p["analysis"]["alerts"].as_array().map_or(0, Vec::len));
                        }
                        return Ok(failure);
                    }
                    completed.push(receipts);
                }
                let mut data = if total == 1 {
                    completed.remove(0)
                } else {
                    json!({"segments":completed,"segment_count":total,
                    "alert_count":p["analysis"]["alerts"].as_array().map_or(0,Vec::len)})
                };
                data["provenance"] = json!("external_analysis");
                data["native_verdict"] = json!(false);
                data["effect"] = json!("none");
                json!({"status":"OK","data":data})
            }
            "soc.case.comment.plan" => {
                let a = source(&p["analysis"]).ok_or("INVALID_INPUT")?;
                let plan = self
                    .case_comment_pinned(pin, page, tenant, &a, bounds.clone(), true, None)
                    .await;
                if plan["status"] != "OK" {
                    return Ok(plan);
                }
                let request = self.request_of_a_plan()?;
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
                let request =
                    crate::native::request_id(&doc["request_id"]).ok_or("INVALID_INPUT")?;
                tokio::task::block_in_place(|| {
                    reach_state::native_intent::NativeIntentKey::from_state_key(
                        &self.settings.state_key,
                    )
                    .check_request(&self.settings.store, request)
                })
                .map_err(|_| "INVALID_INPUT")?;
                let a = source(&doc["analysis"]).ok_or("INVALID_INPUT")?;
                let id = doc["case_id"].as_str().ok_or("INVALID_INPUT")?;
                check()?;
                if p["recover_only"] == true {
                    *seen.lock().unwrap() = Some(request);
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
                    let (_, operation, object) = planned(&doc).ok_or("INVALID_INPUT")?;
                    let asked = wanted(&operation, object.clone());
                    if let Err(answer) = self.let_through(pin, request, asked, seen) {
                        return told(answer);
                    }
                    let mut answer = self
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
                    if answer["status"] == "TARGET_BUSY" {
                        // Name the member's own request that holds the Case, so that it can be settled first.
                        let open =
                            origins::about(&self.settings.store, &scope.member, site, &object)
                                .unwrap_or_default();
                        if !open.is_empty() {
                            answer["data"]["unsettled_request_ids"] = json!(open);
                        }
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
    fn analysis_segments_cover_the_inventory_once() {
        for count in [65, 257, 1000] {
            let rows = (0..count)
                .map(|id| json!({"alert":{"id":id.to_string(),"index":"aella-ser-test"}}))
                .collect::<Vec<_>>();
            let parts = analysis_segments(&json!({"alerts":rows})).unwrap();
            assert!(parts
                .iter()
                .all(|p| p["alerts"].as_array().unwrap().len() <= 64));
            assert_eq!(
                parts
                    .iter()
                    .flat_map(|p| p["alerts"].as_array().unwrap().iter().cloned())
                    .collect::<Vec<_>>(),
                rows
            );
        }
    }
    #[test]
    fn a_browser_lost_to_the_deadline_is_reported_as_the_deadline() {
        let soon = Instant::now() + Duration::from_millis(900);
        let later = Instant::now() + Duration::from_secs(20);
        assert_eq!(interrupted("ROUTE_UNAVAILABLE", soon), "DEADLINE_REACHED");
        assert_eq!(interrupted("ROUTE_UNAVAILABLE", later), "ROUTE_UNAVAILABLE");
        assert_eq!(interrupted("FORBIDDEN", soon), "FORBIDDEN");
    }
}
