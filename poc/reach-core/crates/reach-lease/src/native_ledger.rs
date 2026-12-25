//! Native ledger transaction adapter. The platform owns work authority;
//! this module only binds a previously authenticated work to its exact lease.
use super::*;
use reach_state::native_intent::NativeLedgerOwner;

type ScopeCheck<'a> = std::sync::Arc<dyn Fn(&Txn) -> io::Result<()> + Send + Sync + 'a>;

/// Whether a request may still leave, asked in the transaction that marks it as sent, and told once it was marked.
pub trait SendGate: Send + Sync {
    /// An error keeps the request here.
    fn admits(&self, txn: &Txn) -> io::Result<()>;
    /// Whether `admits` was what kept it.
    fn refused(&self) -> bool;
    fn sent(&self);
}

/// How far a request has come, by the sealed history alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Settled {
    Confirmed(Option<String>),
    Cancelled,
    Open,
    /// It was never put on record.
    Absent,
}

/// Trusted internal adapter, never a wire credential or dispatch permit.
/// Scoped calls require an external current-generation check on the SAME
/// transaction; no nested StateStore locks or member-only fallback.
#[derive(Clone)]
pub struct NativeLedger<'a> {
    manager: &'a LeaseManager,
    lease: &'a Lease,
    owner: NativeLedgerOwner<'a>,
    work: Option<(&'a str, ScopeCheck<'a>)>,
    gate: Option<std::sync::Arc<dyn SendGate>>,
}
impl LeaseManager {
    pub fn native_ledger<'a>(&'a self, lease: &'a Lease) -> NativeLedger<'a> {
        NativeLedger {
            manager: self,
            lease,
            owner: (&lease.member, &lease.site).into(),
            work: None,
            gate: None,
        }
    }
    /// Future platform adoption must supply the check from the actual shared
    /// WorkRegistry and derive member/work from authenticated Scope.
    /// This does not validate tenant or authorize an effect on its own.
    pub fn work_native_ledger<'a>(
        &'a self,
        lease: &'a Lease,
        member: &str,
        work: &'a str,
        check: impl Fn(&Txn) -> io::Result<()> + Send + Sync + 'a,
    ) -> Result<NativeLedger<'a>, Error> {
        if member != lease.member {
            return Err(Error::IllegalTransition("native work member mismatch"));
        }
        let owner = NativeLedgerOwner::work(&lease.member, &lease.site, work)?;
        Ok(NativeLedger {
            manager: self,
            lease,
            owner,
            work: Some((work, std::sync::Arc::new(check))),
            gate: None,
        })
    }
}
impl LeaseManager {
    pub fn scoped_native_ledger<'a>(
        &'a self,
        lease: &'a Lease,
        works: &'a work::WorkRegistry,
        scope: &'a work::Scope,
    ) -> Result<NativeLedger<'a>, Error> {
        self.work_native_ledger(lease, &scope.member, &scope.work, move |txn| {
            works.check_current_in(txn, scope)
        })
    }
    /// Caller has proved original allocation process and proxy closure.
    /// Scoped records never use the member/site fallback.
    pub fn retire_work_native_allocation(
        &self,
        key: &NativeIntentKey,
        lease: &Lease,
        work: &str,
    ) -> Result<usize, Error> {
        let owner = NativeLedgerOwner::work(&lease.member, &lease.site, work)?;
        Ok(key.retire_allocation(&self.store, owner, &lease.id, |txn| {
            let state = LeaseManager::decode(txn.get(NAMESPACE, KEY)?).map_err(io::Error::other)?;
            if state.leases.contains_key(&lease.id) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "native allocation lease still present",
                ));
            }
            Ok(())
        })?)
    }
}
impl<'a> NativeLedger<'a> {
    /// The same member's history of another, ended Work. Whether that Work has ended is the caller's check. Authority still
    /// comes from the current Work and its lease alone: every call checks those, and nothing can be reserved or sent.
    pub fn of_ended_work(&self, work: &'a str) -> Result<NativeLedger<'a>, Error> {
        Ok(NativeLedger {
            manager: self.manager,
            lease: self.lease,
            owner: NativeLedgerOwner::work(&self.lease.member, &self.lease.site, work)?,
            work: self.work.clone(),
            // Nothing is sent from here.
            gate: None,
        })
    }

    /// The same ledger, whose requests leave only while `gate` lets them.
    pub fn gated(mut self, gate: std::sync::Arc<dyn SendGate>) -> Self {
        self.gate = Some(gate);
        self
    }

    /// Whether the gate, and nothing else, kept the last request from being sent.
    pub fn turned_away(&self) -> bool {
        self.gate.as_ref().is_some_and(|gate| gate.refused())
    }
}
impl NativeLedger<'_> {
    fn check(&self, txn: &Txn) -> io::Result<()> {
        self.manager.check_native_lease(txn, self.lease)?;
        if let Some((work, check)) = &self.work {
            let state = LeaseManager::decode(txn.get(NAMESPACE, KEY)?).map_err(io::Error::other)?;
            if !state
                .sessions
                .get(&self.lease.session)
                .is_some_and(|s| s.connection == *work)
                || state.connections.get(*work) != Some(&self.lease.member)
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "native work lease mismatch",
                ));
            }
            check(txn)?;
        }
        Ok(())
    }
    pub fn evidence_digest(
        &self,
        key: &NativeIntentKey,
        intent: &KeyedNativeIntent,
        witness: &serde_json::Value,
    ) -> Result<String, Error> {
        self.native_lease_current()?;
        Ok(key.evidence_digest(intent, self.owner, witness)?)
    }
    pub fn native_lease_current(&self) -> Result<(), Error> {
        let txn = self.manager.store.begin_read()?;
        self.check(&txn)?;
        Ok(())
    }

    pub fn reserve_native(
        &self,
        key: &NativeIntentKey,
        intent: &KeyedNativeIntent,
    ) -> Result<native_intent::Admission, Error> {
        Ok(key.reserve(
            &self.manager.store,
            intent,
            self.owner,
            &self.lease.id,
            |txn| self.check(txn),
        )?)
    }

    pub fn bind_native_workflow(
        &self,
        key: &NativeIntentKey,
        request: Uuid,
        input: &serde_json::Value,
    ) -> Result<native_intent::WorkflowCheckpoint, Error> {
        Ok(
            key.bind_workflow(&self.manager.store, request, self.owner, input, |txn| {
                self.check(txn)
            })?,
        )
    }

    pub fn recover_native_workflow(
        &self,
        key: &NativeIntentKey,
        request: Uuid,
    ) -> Result<Option<native_intent::WorkflowCheckpoint>, Error> {
        Ok(
            key.recover_workflow(&self.manager.store, request, self.owner, |txn| {
                self.check(txn)
            })?,
        )
    }

    pub fn checkpoint_native_workflow_preview(
        &self,
        key: &NativeIntentKey,
        request: Uuid,
        expected: &native_intent::WorkflowCheckpoint,
        preview: &serde_json::Value,
    ) -> Result<native_intent::WorkflowCheckpoint, Error> {
        Ok(key.checkpoint_workflow_preview(
            &self.manager.store,
            request,
            self.owner,
            expected,
            preview,
            |txn| self.check(txn),
        )?)
    }

    pub fn reserve_native_workflow_child(
        &self,
        key: &NativeIntentKey,
        intent: &KeyedNativeIntent,
        parent: Uuid,
    ) -> Result<native_intent::Admission, Error> {
        Ok(key.reserve_workflow_child(
            &self.manager.store,
            intent,
            self.owner,
            &self.lease.id,
            parent,
            |txn| self.check(txn),
        )?)
    }

    pub fn recover_native(
        &self,
        key: &NativeIntentKey,
        request: Uuid,
    ) -> Result<Option<native_intent::RecoveredIntent>, Error> {
        Ok(
            key.recover(&self.manager.store, request, self.owner, |txn| {
                self.check(txn)
            })?,
        )
    }

    /// What the history says of the request. This reveals nothing of the product, so it asks for no live lease: the
    /// browser of the request may be gone by now.
    pub fn how_far(&self, key: &NativeIntentKey, request: Uuid) -> Result<Settled, Error> {
        let store = &self.manager.store;
        Ok(
            match key.terminal_receipt(store, request, self.owner, |_| Ok(()))? {
                Some(native_intent::TerminalReceipt::Verified) => Settled::Confirmed(
                    key.creation_receipt(store, request, self.owner, |_| Ok(()))?,
                ),
                Some(native_intent::TerminalReceipt::Cancelled) => Settled::Cancelled,
                None => {
                    let open = key.discover(store, self.owner, |_| Ok(()))?;
                    match open.iter().any(|open| open.request == request) {
                        true => Settled::Open,
                        false => Settled::Absent,
                    }
                }
            },
        )
    }

    pub fn discover_native(
        &self,
        key: &NativeIntentKey,
    ) -> Result<Vec<native_intent::PendingIntent>, Error> {
        Ok(key.discover(&self.manager.store, self.owner, |txn| self.check(txn))?)
    }

    pub fn native_receipt(
        &self,
        key: &NativeIntentKey,
        request: Uuid,
    ) -> Result<Option<native_intent::TerminalReceipt>, Error> {
        Ok(
            key.terminal_receipt(&self.manager.store, request, self.owner, |txn| {
                self.check(txn)
            })?,
        )
    }

    pub fn mark_native_quiesced(
        &self,
        key: &NativeIntentKey,
        intent: &KeyedNativeIntent,
    ) -> Result<bool, Error> {
        Ok(key.mark_quiesced(
            &self.manager.store,
            intent,
            self.owner,
            &self.lease.id,
            |txn| self.check(txn),
        )?)
    }

    pub fn mark_native_creation_receipt(
        &self,
        key: &NativeIntentKey,
        intent: &KeyedNativeIntent,
        id: &str,
    ) -> Result<bool, Error> {
        Ok(key.mark_creation_receipt(
            &self.manager.store,
            intent,
            self.owner,
            &self.lease.id,
            id,
            |txn| self.check(txn),
        )?)
    }

    /// The product's own record names the object a lost answer would have named.
    pub fn mark_native_creation_found(
        &self,
        key: &NativeIntentKey,
        intent: &KeyedNativeIntent,
        id: &str,
    ) -> Result<bool, Error> {
        Ok(
            key.mark_creation_found(&self.manager.store, intent, self.owner, id, |txn| {
                self.check(txn)?;
                self.site_leases(txn)
            })?,
        )
    }

    /// Every lease this member holds on the site now.
    fn site_leases(&self, txn: &Txn) -> io::Result<Vec<String>> {
        let state = LeaseManager::decode(txn.get(NAMESPACE, KEY)?).map_err(io::Error::other)?;
        Ok(state
            .leases
            .values()
            .filter(|old| old.member == self.lease.member && old.site == self.lease.site)
            .map(|old| old.id.clone())
            .collect())
    }

    pub fn mark_native_manual_ack(
        &self,
        key: &NativeIntentKey,
        intent: &KeyedNativeIntent,
        code: u16,
    ) -> Result<bool, Error> {
        Ok(key.mark_manual_ack(
            &self.manager.store,
            intent,
            self.owner,
            &self.lease.id,
            code,
            |txn| self.check(txn),
        )?)
    }

    pub fn native_creation_receipt(
        &self,
        key: &NativeIntentKey,
        request: Uuid,
    ) -> Result<Option<String>, Error> {
        Ok(
            key.creation_receipt(&self.manager.store, request, self.owner, |txn| {
                self.check(txn)
            })?,
        )
    }

    pub fn begin_native_dispatch(
        &self,
        key: &NativeIntentKey,
        permit: DispatchPermit,
    ) -> Result<bool, Error> {
        let check = |txn: &Txn| {
            self.check(txn)?;
            self.gate.as_ref().map_or(Ok(()), |gate| gate.admits(txn))
        };
        let store = &self.manager.store;
        let begun = if self.work.is_some() {
            key.begin_dispatch_owned(store, permit, self.owner, &self.lease.id, check)?
        } else {
            key.begin_dispatch(store, permit, &self.lease.id, check)?
        };
        if let Some(gate) = self.gate.as_ref().filter(|_| begun) {
            gate.sent();
        }
        Ok(begun)
    }

    pub fn cancel_native_unsent(
        &self,
        key: &NativeIntentKey,
        intent: &KeyedNativeIntent,
    ) -> Result<bool, Error> {
        Ok(key.cancel_unsent(
            &self.manager.store,
            intent,
            self.owner,
            &self.lease.id,
            |txn| self.check(txn),
        )?)
    }

    pub fn cancel_abandoned_native(
        &self,
        key: &NativeIntentKey,
        intent: &KeyedNativeIntent,
    ) -> Result<native_intent::Cancellation, Error> {
        Ok(
            key.cancel_abandoned(&self.manager.store, intent, self.owner, |txn| {
                self.check(txn)?;
                self.site_leases(txn)
            })?,
        )
    }

    pub fn cancel_native_before_dispatch(
        &self,
        key: &NativeIntentKey,
        intent: &KeyedNativeIntent,
    ) -> Result<native_intent::Cancellation, Error> {
        Ok(
            key.cancel_before_dispatch(&self.manager.store, intent, self.owner, |txn| {
                self.check(txn)
            })?,
        )
    }

    pub fn confirm_native(
        &self,
        key: &NativeIntentKey,
        intent: &KeyedNativeIntent,
        evidence: &str,
    ) -> Result<native_intent::Settlement, Error> {
        Ok(
            key.confirm(&self.manager.store, intent, self.owner, evidence, |txn| {
                self.check(txn)
            })?,
        )
    }
}
