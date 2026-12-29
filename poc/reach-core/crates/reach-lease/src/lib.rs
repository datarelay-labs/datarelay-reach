//! Durable connection, session and site ownership.
//!
//! | Entity | From | Event | To |
//! | --- | --- | --- | --- |
//! | Connection | absent | open session for member | bound |
//! | Connection | bound | open session for same member | bound |
//! | Connection | bound | last session closes, expires or is revoked | absent |
//! | Session | absent | admit | idle |
//! | Session | idle/busy | begin or finish work | busy while either counter is nonzero, idle otherwise (in memory) |
//! | Session | idle | selected for eviction, close or expired | absent |
//! | Session | idle/busy | revoke member | absent |
//! | Site | available | acquire for a live session | held by that session and member |
//! | Site | held | same member acquires in another session | held by both sessions |
//! | Site | held | release or remove owning session | available after the last claim |
//!
//! Ending work without a matching beginning and changing a connection's member
//! are errors. Releasing a previously released lease is a no-op. The caller
//! must vouch for authenticated member/connection identities and may request
//! revocation independently of work completion. Worker cleanup is owned by
//! the supervisor, independently of logical lease invalidation.
//!
//! What a session is doing at the moment is the serving process's own: its work ends with the process, so the counters, the last
//! use and the idle deadline live in memory, and a call costs the durable store nothing. The document keeps the fields with
//! the values of the last durable change, so an earlier Core reads it; a count that such a Core left behind when it ended
//! during a call means nothing any more and is dropped when the store is opened for serving.

mod native_ledger;
pub mod openings;
pub mod origins;
pub mod work;
pub use native_ledger::{NativeLedger, SendGate, Settled};

use reach_state::{
    native_intent::{self, DispatchPermit, KeyedNativeIntent, NativeIntentKey},
    StateStore, Txn,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    time::{SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

const NAMESPACE: &str = "reach-lease";
const KEY: &str = "sessions.json";

pub type SessionId = String;
pub type LeaseId = String;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub id: LeaseId,
    pub session: SessionId,
    pub member: String,
    pub site: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Idle,
    Busy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Work {
    Pending,
    Running,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admission {
    pub reason: &'static str,
    pub retry_after_seconds: Option<u64>,
}

#[derive(Debug)]
pub enum Error {
    State(io::Error),
    Refused(Admission),
    IllegalTransition(&'static str),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::State(error)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::State(error) => write!(f, "lease state: {error}"),
            Self::Refused(admission) => write!(f, "{}", admission.reason),
            Self::IllegalTransition(reason) => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for Error {}

fn refusal(reason: &'static str, retry_after_seconds: Option<u64>) -> Error {
    Error::Refused(Admission {
        reason,
        retry_after_seconds,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Session {
    connection: String,
    last_used: u64,
    expires_at: u64,
    pending: u32,
    running: u32,
}

impl Session {
    fn busy(&self) -> bool {
        self.pending != 0 || self.running != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Snapshot {
    sequence: u64,
    connections: BTreeMap<String, String>,
    sessions: BTreeMap<SessionId, Session>,
    leases: BTreeMap<String, Lease>,
}

impl Snapshot {
    pub fn leases(&self) -> impl Iterator<Item = &Lease> {
        self.leases.values()
    }

    pub fn session_ids(&self) -> impl Iterator<Item = &SessionId> {
        self.sessions.keys()
    }

    pub fn session_state(&self, id: &str) -> Option<SessionState> {
        self.sessions.get(id).map(|session| {
            if session.busy() {
                SessionState::Busy
            } else {
                SessionState::Idle
            }
        })
    }

    fn tick(&mut self) -> Result<u64, Error> {
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or(Error::IllegalTransition("session sequence exhausted"))?;
        Ok(self.sequence)
    }

    fn remove(&mut self, id: &str) {
        if let Some(session) = self.sessions.remove(id) {
            self.leases.retain(|_, lease| lease.session != id);
            if self
                .sessions
                .values()
                .all(|live| live.connection != session.connection)
            {
                self.connections.remove(&session.connection);
            }
        }
    }

    fn valid(&self) -> bool {
        let mut site_members = BTreeMap::new();
        let mut session_sites = BTreeSet::new();
        self.connections.iter().all(|(connection, member)| {
            !connection.is_empty()
                && !member.is_empty()
                && self
                    .sessions
                    .values()
                    .any(|session| &session.connection == connection)
        }) && self.sessions.iter().all(|(id, session)| {
            !id.is_empty()
                && session.last_used > 0
                && session.last_used <= self.sequence
                && self.connections.contains_key(&session.connection)
        }) && self.leases.iter().all(|(id, lease)| {
            !lease.site.is_empty()
                && !id.is_empty()
                && id == &lease.id
                && session_sites.insert((&lease.session, &lease.site))
                && *site_members.entry(&lease.site).or_insert(&lease.member) == &lease.member
                && self
                    .sessions
                    .get(&lease.session)
                    .and_then(|session| self.connections.get(&session.connection))
                    == Some(&lease.member)
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionOpened {
    pub id: SessionId,
    pub evicted: Option<SessionId>,
}

impl SessionOpened {
    pub fn diagnostic(&self) -> Option<&'static str> {
        self.evicted.as_ref().map(|_| "evicted")
    }
}

/// What the serving process knows of a session beyond its durable record.
#[derive(Debug, Clone, Copy, Default)]
struct Activity {
    pending: u32,
    running: u32,
    last_used: u64,
    expires_at: u64,
}

pub struct LeaseManager {
    store: StateStore,
    /// Every session of the document, except one that is being removed. Taken after the store's lock where both are.
    publishing: std::sync::Mutex<()>,
    activity: std::sync::Mutex<BTreeMap<SessionId, Activity>>,
    max_connections: usize,
    per_connection: usize,
    ttl_ms: Option<u64>,
    clock: fn() -> u64,
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

impl LeaseManager {
    pub fn new(
        store: StateStore,
        max_connections: usize,
        per_connection: usize,
        ttl_ms: Option<u64>,
    ) -> Result<Self, Error> {
        Self::with_clock(store, max_connections, per_connection, ttl_ms, unix_ms)
    }

    pub fn with_clock(
        store: StateStore,
        max_connections: usize,
        per_connection: usize,
        ttl_ms: Option<u64>,
        clock: fn() -> u64,
    ) -> Result<Self, Error> {
        if !(1..=512).contains(&max_connections)
            || !(1..=20).contains(&per_connection)
            || ttl_ms == Some(0)
        {
            return Err(Error::IllegalTransition("invalid session limits"));
        }
        let manager = Self {
            store,
            publishing: Default::default(),
            activity: Default::default(),
            max_connections,
            per_connection,
            ttl_ms,
            clock,
        };
        manager.settle_unfinished()?;
        Ok(manager)
    }

    fn decode(bytes: Option<&[u8]>) -> Result<Snapshot, Error> {
        let snapshot: Snapshot = match bytes {
            Some(bytes) => serde_json::from_slice(bytes).map_err(io::Error::from)?,
            None => Snapshot::default(),
        };
        if !snapshot.valid() {
            return Err(
                io::Error::new(io::ErrorKind::InvalidData, "inconsistent lease state").into(),
            );
        }
        Ok(snapshot)
    }

    /// No work of an earlier process is still running, whatever it left written.
    fn settle_unfinished(&self) -> Result<(), Error> {
        let state = {
            let txn = self.store.begin_read()?;
            Self::decode(txn.get(NAMESPACE, KEY)?)?
        };
        let left = state.sessions.values().any(Session::busy);
        *self.active() = state
            .sessions
            .iter()
            .map(|(id, session)| {
                (
                    id.clone(),
                    Activity {
                        last_used: session.last_used,
                        expires_at: session.expires_at,
                        ..Default::default()
                    },
                )
            })
            .collect();
        if left {
            self.transition(|_| Ok(()))?;
        }
        Ok(())
    }

    fn active(&self) -> std::sync::MutexGuard<'_, BTreeMap<SessionId, Activity>> {
        // Every change below is a single step, so the map is whole also after a panic elsewhere.
        self.activity
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The durable record with what the sessions are doing now.
    fn overlay(state: &mut Snapshot, active: &BTreeMap<SessionId, Activity>) {
        for (id, session) in &mut state.sessions {
            let now = active.get(id).copied().unwrap_or(Activity {
                last_used: session.last_used,
                expires_at: session.expires_at,
                ..Default::default()
            });
            session.pending = now.pending;
            session.running = now.running;
            session.last_used = now.last_used.max(session.last_used);
            session.expires_at = now.expires_at.max(session.expires_at);
            state.sequence = state.sequence.max(session.last_used);
        }
    }

    pub fn snapshot(&self) -> Result<Snapshot, Error> {
        let txn = self.store.begin_read()?;
        let mut state = Self::decode(txn.get(NAMESPACE, KEY)?)?;
        Self::overlay(&mut state, &self.active());
        Ok(state)
    }

    fn transition<T>(
        &self,
        change: impl FnOnce(&mut Snapshot) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.transition_with(change, || {})
    }

    fn transition_with<T>(
        &self,
        change: impl FnOnce(&mut Snapshot) -> Result<T, Error>,
        before_publication: impl FnOnce(),
    ) -> Result<T, Error> {
        // commit releases the store before activity publication. Keep transitions ordered across that gap.
        let _publication = self.publishing.lock().unwrap();
        let mut txn = self.store.begin()?;
        let mut snapshot = Self::decode(txn.get(NAMESPACE, KEY)?)?;
        // The decision and the end of a session's work are one step: from here on no work begins on a session that goes.
        let (outcome, gone) = {
            let mut active = self.active();
            Self::overlay(&mut snapshot, &active);
            let outcome = change(&mut snapshot)?;
            let mut gone = Vec::new();
            active.retain(|id, activity| {
                let stays = snapshot.sessions.contains_key(id);
                if !stays {
                    gone.push((id.clone(), *activity));
                }
                stays
            });
            (outcome, gone)
        };
        for session in snapshot.sessions.values_mut() {
            session.pending = 0;
            session.running = 0;
        }
        let written = serde_json::to_vec(&snapshot)
            .map_err(io::Error::from)
            .and_then(|bytes| {
                if txn.get(NAMESPACE, KEY)? != Some(&bytes) {
                    txn.put(NAMESPACE, KEY, bytes)?;
                }
                txn.commit()
            });
        before_publication();
        let mut active = self.active();
        if let Err(error) = written {
            // Nothing was removed: the sessions go on.
            active.extend(gone);
            return Err(error.into());
        }
        for (id, session) in &snapshot.sessions {
            active.entry(id.clone()).or_insert(Activity {
                last_used: session.last_used,
                expires_at: session.expires_at,
                ..Default::default()
            });
        }
        Ok(outcome)
    }

    fn deadline(&self) -> u64 {
        self.ttl_ms
            .map_or(u64::MAX, |ttl| (self.clock)().saturating_add(ttl))
    }

    pub fn open_session(&self, member: &str, connection: &str) -> Result<SessionId, Error> {
        Ok(self.open_session_with_diagnostic(member, connection)?.id)
    }

    pub fn open_session_with_diagnostic(
        &self,
        member: &str,
        connection: &str,
    ) -> Result<SessionOpened, Error> {
        if member.is_empty() || connection.is_empty() {
            return Err(Error::IllegalTransition("missing member or connection"));
        }
        self.transition(|state| {
            let mut evicted = None;
            if let Some(bound) = state.connections.get(connection) {
                if bound != member {
                    return Err(Error::IllegalTransition(
                        "connection bound to another member",
                    ));
                }
                let mut count = 0;
                let mut oldest = None;
                for (id, session) in state
                    .sessions
                    .iter()
                    .filter(|(_, session)| session.connection == connection)
                {
                    count += 1;
                    if !session.busy()
                        && oldest
                            .as_ref()
                            .is_none_or(|&(_, age)| session.last_used < age)
                    {
                        oldest = Some((id, session.last_used));
                    }
                }
                if count >= self.per_connection {
                    let (victim, _) = oldest.ok_or_else(|| refusal("session_capacity", Some(5)))?;
                    let victim = victim.clone();
                    state.remove(&victim);
                    evicted = Some(victim);
                }
            } else {
                if state.connections.len() >= self.max_connections {
                    return Err(refusal("capacity", None));
                }
            }
            let id = Uuid::new_v4().to_string();
            let session = Session {
                connection: connection.into(),
                last_used: state.tick()?,
                expires_at: self.deadline(),
                pending: 0,
                running: 0,
            };
            state.connections.insert(connection.into(), member.into());
            state.sessions.insert(id.clone(), session);
            Ok(SessionOpened { id, evicted })
        })
    }

    pub fn touch(&self, id: &str) -> Result<(), Error> {
        self.update_work(id, None)
    }

    pub fn begin_work(&self, id: &str, work: Work) -> Result<(), Error> {
        self.update_work(id, Some((work, true)))
    }

    pub fn finish_work(&self, id: &str, work: Work) -> Result<(), Error> {
        self.update_work(id, Some((work, false)))
    }

    fn update_work(&self, id: &str, change: Option<(Work, bool)>) -> Result<(), Error> {
        if !self.active().contains_key(id) {
            // Opened through another manager of the same store. A session that is being removed is not found here: its
            // removal holds the store's lock until it is written.
            let txn = self.store.begin_read()?;
            let state = Self::decode(txn.get(NAMESPACE, KEY)?)?;
            if let Some(session) = state.sessions.get(id) {
                self.active().entry(id.to_owned()).or_insert(Activity {
                    last_used: session.last_used,
                    expires_at: session.expires_at,
                    ..Default::default()
                });
            }
        }
        let mut active = self.active();
        let used = change.is_none_or(|(_, begin)| begin).then(|| {
            // Later than every session's last use, which is all the order is for.
            active
                .values()
                .map(|activity| activity.last_used)
                .max()
                .unwrap_or_default()
                .checked_add(1)
        });
        let session = active
            .get_mut(id)
            .ok_or(Error::IllegalTransition("unknown session"))?;
        if let Some((work, start)) = change {
            let count = match work {
                Work::Pending => &mut session.pending,
                Work::Running => &mut session.running,
            };
            *count = if start {
                count.checked_add(1)
            } else {
                count.checked_sub(1)
            }
            .ok_or(Error::IllegalTransition("unbalanced work transition"))?;
        }
        if let Some(used) = used {
            session.last_used =
                used.ok_or(Error::IllegalTransition("session sequence exhausted"))?;
            session.expires_at = self.deadline();
        }
        Ok(())
    }

    /// Read the existing lease state under the native intent transaction's
    /// lock. Revocation and the durable dispatch marker are serialized.
    /// This is only logical lease validity; worker generation, AI control,
    /// native identity, tenant and effect checks still belong to the caller.
    fn check_native_lease(&self, txn: &Txn, lease: &Lease) -> io::Result<()> {
        let mut state = Self::decode(txn.get(NAMESPACE, KEY)?).map_err(io::Error::other)?;
        Self::overlay(&mut state, &self.active());
        let live = state.sessions.get(&lease.session).is_some_and(|session| {
            self.ttl_ms.is_none() || session.busy() || (self.clock)() < session.expires_at
        });
        if !live || state.leases.get(&lease.id) != Some(lease) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "native intent lease no longer current",
            ));
        }
        Ok(())
    }

    /// Exact current logical lease, including expiry, for a native read fence.
    pub fn native_lease_current(&self, lease: &Lease) -> Result<(), Error> {
        self.native_ledger(lease).native_lease_current()
    }

    /// Internal native write admission. Only an opaque keyed intent derived
    /// from verified native context can enter the lease/ledger transaction.
    pub fn reserve_native(
        &self,
        key: &NativeIntentKey,
        lease: &Lease,
        intent: &KeyedNativeIntent,
    ) -> Result<native_intent::Admission, Error> {
        self.native_ledger(lease).reserve_native(key, intent)
    }

    pub fn bind_native_workflow(
        &self,
        key: &NativeIntentKey,
        lease: &Lease,
        request: Uuid,
        input: &serde_json::Value,
    ) -> Result<native_intent::WorkflowCheckpoint, Error> {
        self.native_ledger(lease)
            .bind_native_workflow(key, request, input)
    }

    pub fn recover_native_workflow(
        &self,
        key: &NativeIntentKey,
        lease: &Lease,
        request: Uuid,
    ) -> Result<Option<native_intent::WorkflowCheckpoint>, Error> {
        self.native_ledger(lease)
            .recover_native_workflow(key, request)
    }

    pub fn checkpoint_native_workflow_preview(
        &self,
        key: &NativeIntentKey,
        lease: &Lease,
        request: Uuid,
        expected: &native_intent::WorkflowCheckpoint,
        preview: &serde_json::Value,
    ) -> Result<native_intent::WorkflowCheckpoint, Error> {
        self.native_ledger(lease)
            .checkpoint_native_workflow_preview(key, request, expected, preview)
    }

    pub fn reserve_native_workflow_child(
        &self,
        key: &NativeIntentKey,
        lease: &Lease,
        intent: &KeyedNativeIntent,
        parent: Uuid,
    ) -> Result<native_intent::Admission, Error> {
        self.native_ledger(lease)
            .reserve_native_workflow_child(key, intent, parent)
    }

    /// Recover original authenticated intent material for the current owner,
    /// without issuing a new dispatch permit. A replacement lease for the
    /// same member/site may reconcile; foreign or revoked leases cannot.
    pub fn recover_native(
        &self,
        key: &NativeIntentKey,
        lease: &Lease,
        request: Uuid,
    ) -> Result<Option<native_intent::RecoveredIntent>, Error> {
        self.native_ledger(lease).recover_native(key, request)
    }

    /// Owner-scoped discovery, with no permission to dispatch or settle.
    pub fn discover_native(
        &self,
        key: &NativeIntentKey,
        lease: &Lease,
    ) -> Result<Vec<native_intent::PendingIntent>, Error> {
        self.native_ledger(lease).discover_native(key)
    }

    /// Historical terminal status, scoped to the current original owner.
    pub fn native_receipt(
        &self,
        key: &NativeIntentKey,
        lease: &Lease,
        request: Uuid,
    ) -> Result<Option<native_intent::TerminalReceipt>, Error> {
        self.native_ledger(lease).native_receipt(key, request)
    }

    /// Record trusted local completion evidence on the original current lease.
    pub fn mark_native_quiesced(
        &self,
        key: &NativeIntentKey,
        lease: &Lease,
        intent: &KeyedNativeIntent,
    ) -> Result<bool, Error> {
        self.native_ledger(lease).mark_native_quiesced(key, intent)
    }

    /// Persist the trusted create response ID and local quiescence together.
    pub fn mark_native_creation_receipt(
        &self,
        key: &NativeIntentKey,
        lease: &Lease,
        intent: &KeyedNativeIntent,
        id: &str,
    ) -> Result<bool, Error> {
        self.native_ledger(lease)
            .mark_native_creation_receipt(key, intent, id)
    }

    /// Record an acknowledged manual request without claiming execution.
    pub fn mark_native_manual_ack(
        &self,
        key: &NativeIntentKey,
        lease: &Lease,
        intent: &KeyedNativeIntent,
        code: u16,
    ) -> Result<bool, Error> {
        self.native_ledger(lease)
            .mark_native_manual_ack(key, intent, code)
    }

    pub fn native_creation_receipt(
        &self,
        key: &NativeIntentKey,
        lease: &Lease,
        request: Uuid,
    ) -> Result<Option<String>, Error> {
        self.native_ledger(lease)
            .native_creation_receipt(key, request)
    }

    /// Commit the dispatch marker only on the original current lease.
    /// Revocation AFTER this marker remains an ambiguous effect boundary;
    /// the worker must validate its current generation/authority at dispatch.
    pub fn begin_native_dispatch(
        &self,
        key: &NativeIntentKey,
        lease: &Lease,
        permit: DispatchPermit,
    ) -> Result<bool, Error> {
        self.native_ledger(lease).begin_native_dispatch(key, permit)
    }

    /// Only the trusted allocation owner calls this after the supervisor and
    /// network closure proof. Absence of the lease is necessary, not proof.
    pub fn retire_native_allocation(
        &self,
        key: &NativeIntentKey,
        lease: &Lease,
    ) -> Result<usize, Error> {
        Ok(key.retire_allocation(
            &self.store,
            (&lease.member, &lease.site),
            &lease.id,
            |txn| {
                let state = Self::decode(txn.get(NAMESPACE, KEY)?).map_err(io::Error::other)?;
                if state.leases.contains_key(&lease.id) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "native allocation lease still present",
                    ));
                }
                Ok(())
            },
        )?)
    }

    /// Recover a pre-dispatch reservation only after the original lease is
    /// retired. Even an expired lease still in the table prevents this path.
    pub fn cancel_abandoned_native(
        &self,
        key: &NativeIntentKey,
        lease: &Lease,
        intent: &KeyedNativeIntent,
    ) -> Result<native_intent::Cancellation, Error> {
        self.native_ledger(lease)
            .cancel_abandoned_native(key, intent)
    }

    /// Recovery of a known pre-dispatch abandonment. A new lease is allowed
    /// only for the original member/site and the exact native intent.
    pub fn cancel_native_before_dispatch(
        &self,
        key: &NativeIntentKey,
        lease: &Lease,
        intent: &KeyedNativeIntent,
    ) -> Result<native_intent::Cancellation, Error> {
        self.native_ledger(lease)
            .cancel_native_before_dispatch(key, intent)
    }

    /// Only trusted Core code may call after the effect has quiesced and an
    /// exact, positive native witness has been validated. The ledger does not
    /// treat a caller-supplied digest as a readback or authorization.
    /// A revoked lease cannot publish success; a new same-owner lease may
    /// reconcile the identical intent without ever obtaining a new permit.
    pub fn confirm_native(
        &self,
        key: &NativeIntentKey,
        lease: &Lease,
        intent: &KeyedNativeIntent,
        evidence: &str,
    ) -> Result<native_intent::Settlement, Error> {
        self.native_ledger(lease)
            .confirm_native(key, intent, evidence)
    }

    pub fn acquire_site(&self, session: &str, site: &str) -> Result<Lease, Error> {
        if site.is_empty() {
            return Err(Error::IllegalTransition("missing site"));
        }
        self.transition(|state| {
            let live = state
                .sessions
                .get(session)
                .ok_or(Error::IllegalTransition("unknown session"))?;
            let member = &state.connections[&live.connection];
            for held in state.leases.values().filter(|lease| lease.site == site) {
                if held.session == session {
                    return Ok(held.clone());
                }
                if &held.member != member {
                    return Err(Error::IllegalTransition("site held by another member"));
                }
            }
            let lease = Lease {
                id: Uuid::new_v4().to_string(),
                session: session.into(),
                member: member.clone(),
                site: site.into(),
            };
            state.leases.insert(lease.id.clone(), lease.clone());
            Ok(lease)
        })
    }

    pub fn release(&self, lease: &Lease) -> Result<(), Error> {
        self.transition(|state| {
            if state.leases.get(&lease.id) == Some(lease) {
                state.leases.remove(&lease.id);
            }
            Ok(())
        })
    }

    pub fn close_session(&self, id: &str) -> Result<(), Error> {
        self.transition(|state| {
            match state.sessions.get(id) {
                Some(session) if !session.busy() => state.remove(id),
                _ => return Err(Error::IllegalTransition("session is busy or absent")),
            }
            Ok(())
        })
    }

    pub fn revoke(&self, member: &str) -> Result<usize, Error> {
        self.transition(|state| {
            let ids: Vec<_> = state
                .sessions
                .iter()
                .filter(|(_, session)| state.connections[&session.connection] == member)
                .map(|(id, _)| id.clone())
                .collect();
            for id in &ids {
                state.remove(id);
            }
            Ok(ids.len())
        })
    }

    /// Remove expired idle sessions. The caller supplies Unix epoch milliseconds.
    pub fn expire(&self, now: u64) -> Result<Vec<SessionId>, Error> {
        // Asked every moment, and nearly always there is nothing to end.
        if self.ttl_ms.is_none()
            || !self.active().values().any(|session| {
                session.pending == 0 && session.running == 0 && now >= session.expires_at
            })
        {
            return Ok(Vec::new());
        }
        self.transition(|state| {
            let ids: Vec<_> = state
                .sessions
                .iter()
                .filter(|(_, session)| {
                    !session.busy() && self.ttl_ms.is_some() && now >= session.expires_at
                })
                .map(|(id, _)| id.clone())
                .collect();
            for id in &ids {
                state.remove(id);
            }
            Ok(ids)
        })
    }
}

#[cfg(test)]
mod native_intent_tests {
    use super::*;
    use std::{fs, path::PathBuf};

    struct Lab(PathBuf);

    impl Lab {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("reach-native-lease-{}", Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn manager(&self) -> LeaseManager {
            let store = StateStore::open(self.0.join("state")).unwrap();
            key().provision_new(&store).unwrap();
            LeaseManager::new(store, 5, 5, None).unwrap()
        }
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn key() -> NativeIntentKey {
        NativeIntentKey::from_state_key(&[42; 32])
    }

    fn intent(manager: &LeaseManager) -> KeyedNativeIntent {
        key()
            .derive(
                &manager.store.begin().unwrap(),
                Uuid::new_v4(),
                &native_intent::IntentMaterial {
                    origin: "https://dp.example",
                    actor: "fixture-account",
                    partition: &["tenant", "organization"],
                    resource_kind: "ath-definition",
                    resource_id: "watcher",
                    operation: "ath.definition.schedule",
                    revisions: &["build", "registry", "query"],
                    canonical_input: b"fixture-input",
                },
            )
            .unwrap()
    }

    fn permit(manager: &LeaseManager, lease: &Lease, intent: &KeyedNativeIntent) -> DispatchPermit {
        match manager.reserve_native(&key(), lease, intent).unwrap() {
            native_intent::Admission::Reserved(permit) => permit,
            _ => panic!("expected native admission"),
        }
    }

    #[test]
    fn work_ledger_requires_exact_lease_and_transaction_generation_at_dispatch() {
        let lab = Lab::new();
        let manager = lab.manager();
        let wa = "ws_11111111111111111111111111111111";
        let wb = "ws_22222222222222222222222222222222";
        let sa = manager.open_session("member", wa).unwrap();
        let sb = manager.open_session("member", wb).unwrap();
        let la = manager.acquire_site(&sa, "site").unwrap();
        let lb = manager.acquire_site(&sb, "site").unwrap();
        // Fixture for the future WorkRegistry transaction guard, not an
        // alternate registry or claim of platform integration.
        let set_generation = |value: u8| {
            let mut t = manager.store.begin().unwrap();
            t.put("fixture-work", "generation", vec![value]).unwrap();
            t.commit().unwrap();
        };
        set_generation(1);
        let generation_one = |t: &Txn| {
            if t.get("fixture-work", "generation")? == Some(&[1][..]) {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "stale fixture generation",
                ))
            }
        };
        let generation_two = |t: &Txn| {
            if t.get("fixture-work", "generation")? == Some(&[2][..]) {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "stale fixture generation",
                ))
            }
        };
        assert!(manager
            .work_native_ledger(&la, "other", wa, generation_one)
            .is_err());
        let wrong = manager
            .work_native_ledger(&la, "member", wb, generation_one)
            .unwrap();
        assert!(wrong.native_lease_current().is_err());
        let a = manager
            .work_native_ledger(&la, "member", wa, generation_one)
            .unwrap();
        let b = manager
            .work_native_ledger(&lb, "member", wb, generation_one)
            .unwrap();
        let key = key();
        let first = intent(&manager);
        let p = match a.reserve_native(&key, &first).unwrap() {
            native_intent::Admission::Reserved(p) => p,
            other => panic!("{other:?}"),
        };
        assert!(b.discover_native(&key).unwrap().is_empty());
        assert!(manager.discover_native(&key, &la).unwrap().is_empty());
        let request = a.discover_native(&key).unwrap()[0].request;
        assert!(b.recover_native(&key, request).is_err());
        let second = intent(&manager);
        assert_eq!(
            b.reserve_native(&key, &second).unwrap(),
            native_intent::Admission::TargetBusy
        );
        // Old member/site dispatch cannot consume a scoped permit even
        // when the lease itself is identical.
        assert!(!manager.begin_native_dispatch(&key, &la, p).unwrap());
        assert!(!a.recover_native(&key, request).unwrap().unwrap().dispatched);
        assert_eq!(
            a.cancel_native_before_dispatch(&key, &first).unwrap(),
            native_intent::Cancellation::Cancelled
        );
        let p = match a.reserve_native(&key, &second).unwrap() {
            native_intent::Admission::Reserved(p) => p,
            other => panic!("{other:?}"),
        };
        let request = a.discover_native(&key).unwrap()[0].request;
        set_generation(2);
        assert!(a.begin_native_dispatch(&key, p).is_err());
        assert!(a.discover_native(&key).is_err());
        assert!(a
            .evidence_digest(&key, &second, &serde_json::json!({}))
            .is_err());
        let renewed = manager
            .work_native_ledger(&la, "member", wa, generation_two)
            .unwrap();
        assert!(
            !renewed
                .recover_native(&key, request)
                .unwrap()
                .unwrap()
                .dispatched
        );
        assert_eq!(
            renewed.reserve_native(&key, &second).unwrap(),
            native_intent::Admission::Pending
        );
        assert_eq!(
            renewed
                .cancel_native_before_dispatch(&key, &second)
                .unwrap(),
            native_intent::Cancellation::Cancelled
        );
        let third = intent(&manager);
        let p = match renewed.reserve_native(&key, &third).unwrap() {
            native_intent::Admission::Reserved(p) => p,
            other => panic!("{other:?}"),
        };
        assert!(renewed.begin_native_dispatch(&key, p).unwrap());
        assert!(renewed.mark_native_quiesced(&key, &third).unwrap());
        let digest = renewed
            .evidence_digest(&key, &third, &serde_json::json!({"verified":true}))
            .unwrap();
        assert_eq!(
            renewed.confirm_native(&key, &third, &digest).unwrap(),
            native_intent::Settlement::Verified
        );
        manager.close_session(&sa).unwrap();
        assert!(renewed.discover_native(&key).is_err());
    }

    #[test]
    fn shared_work_registry_fences_native_dispatch_and_keeps_global_exclusion() {
        let lab = Lab::new();
        let manager = lab.manager();
        let works = work::WorkRegistry::new(manager.store.clone(), 4, None).unwrap();
        let a = work::Scope::from(&works.open("member", "c1", "reach").unwrap());
        let b = work::Scope::from(&works.open("member", "c2", "soc").unwrap());
        let sa = manager.open_session("member", &a.work).unwrap();
        let sb = manager.open_session("member", &b.work).unwrap();
        let la = manager.acquire_site(&sa, "site").unwrap();
        let lb = manager.acquire_site(&sb, "site").unwrap();
        let key = key();
        let first = intent(&manager);
        let ledger_a = manager.scoped_native_ledger(&la, &works, &a).unwrap();
        let ledger_b = manager.scoped_native_ledger(&lb, &works, &b).unwrap();
        let p = match ledger_a.reserve_native(&key, &first).unwrap() {
            native_intent::Admission::Reserved(p) => p,
            other => panic!("{other:?}"),
        };
        let request = ledger_a.discover_native(&key).unwrap()[0].request;
        assert!(ledger_b.discover_native(&key).unwrap().is_empty());
        assert!(ledger_b.recover_native(&key, request).is_err());
        assert_eq!(
            ledger_b.reserve_native(&key, &intent(&manager)).unwrap(),
            native_intent::Admission::TargetBusy
        );
        assert!(manager
            .scoped_native_ledger(&la, &works, &b)
            .unwrap()
            .native_lease_current()
            .is_err());
        works.renew_all().unwrap();
        assert!(ledger_a.begin_native_dispatch(&key, p).is_err());
        let renewed = works.scope("member", "c1", Some(&a.work)).unwrap();
        let renewed_ledger = manager.scoped_native_ledger(&la, &works, &renewed).unwrap();
        assert!(
            !renewed_ledger
                .recover_native(&key, request)
                .unwrap()
                .unwrap()
                .dispatched
        );
        assert_eq!(
            renewed_ledger.reserve_native(&key, &first).unwrap(),
            native_intent::Admission::Pending
        );
        works.close("member", "c1", &a.work).unwrap();
        assert!(renewed_ledger.discover_native(&key).is_err());
    }

    #[test]
    fn actual_registry_fences_native_dispatch_and_recovery() {
        let lab = Lab::new();
        let manager = lab.manager();
        let works = work::WorkRegistry::new(manager.store.clone(), 5, None).unwrap();
        let a = work::Scope::from(&works.open("member", "principal-a", "ath").unwrap());
        let b = work::Scope::from(&works.open("member", "principal-b", "soc").unwrap());
        assert!(works.scope("member", "principal-b", Some(&a.work)).is_err());
        let sa = manager.open_session("member", &a.work).unwrap();
        let sb = manager.open_session("member", &b.work).unwrap();
        let la = manager.acquire_site(&sa, "site").unwrap();
        let lb = manager.acquire_site(&sb, "site").unwrap();
        let ledger_a = manager.scoped_native_ledger(&la, &works, &a).unwrap();
        let ledger_b = manager.scoped_native_ledger(&lb, &works, &b).unwrap();
        assert!(manager
            .scoped_native_ledger(&la, &works, &b)
            .unwrap()
            .native_lease_current()
            .is_err());
        let mut foreign = a.clone();
        foreign.member = "other".into();
        assert!(!works.current(&foreign));
        assert!(manager.scoped_native_ledger(&la, &works, &foreign).is_err());
        let first = intent(&manager);
        let p = match ledger_a.reserve_native(&key(), &first).unwrap() {
            native_intent::Admission::Reserved(p) => p,
            other => panic!("{other:?}"),
        };
        let request = ledger_a.discover_native(&key()).unwrap()[0].request;
        assert!(ledger_b.discover_native(&key()).unwrap().is_empty());
        assert!(ledger_b.recover_native(&key(), request).is_err());
        assert_eq!(
            ledger_b.reserve_native(&key(), &intent(&manager)).unwrap(),
            native_intent::Admission::TargetBusy
        );
        works.renew_all().unwrap();
        assert!(ledger_a.begin_native_dispatch(&key(), p).is_err());
        assert!(ledger_a.discover_native(&key()).is_err());
        let a2 = works.scope("member", "principal-a", Some(&a.work)).unwrap();
        let b2 = works.scope("member", "principal-b", Some(&b.work)).unwrap();
        let ledger_a2 = manager.scoped_native_ledger(&la, &works, &a2).unwrap();
        let ledger_b2 = manager.scoped_native_ledger(&lb, &works, &b2).unwrap();
        assert!(
            !ledger_a2
                .recover_native(&key(), request)
                .unwrap()
                .unwrap()
                .dispatched
        );
        assert_eq!(
            ledger_a2
                .cancel_native_before_dispatch(&key(), &first)
                .unwrap(),
            native_intent::Cancellation::Cancelled
        );
        let second = intent(&manager);
        let p = match ledger_a2.reserve_native(&key(), &second).unwrap() {
            native_intent::Admission::Reserved(p) => p,
            other => panic!("{other:?}"),
        };
        works.close("member", "principal-a", &a2.work).unwrap();
        assert!(ledger_a2.begin_native_dispatch(&key(), p).is_err());
        assert!(ledger_b2.native_lease_current().is_ok());
        assert!(ledger_b2.discover_native(&key()).unwrap().is_empty());
        assert_eq!(
            ledger_b2.reserve_native(&key(), &intent(&manager)).unwrap(),
            native_intent::Admission::TargetBusy
        );
    }

    #[test]
    fn revoked_lease_cannot_start_reserved_write() {
        let lab = Lab::new();
        let manager = lab.manager();
        let session = manager.open_session("member", "connection").unwrap();
        let lease = manager.acquire_site(&session, "site").unwrap();
        let request = intent(&manager);
        let p = permit(&manager, &lease, &request);
        manager.revoke("member").unwrap();
        assert!(manager.begin_native_dispatch(&key(), &lease, p).is_err());
        assert!(manager.reserve_native(&key(), &lease, &request).is_err());
        let session = manager.open_session("member", "new-connection").unwrap();
        let live = manager.acquire_site(&session, "site").unwrap();
        assert_eq!(
            manager.reserve_native(&key(), &live, &request).unwrap(),
            native_intent::Admission::Pending
        );
    }

    #[test]
    fn another_live_lease_cannot_consume_original_permit() {
        let lab = Lab::new();
        let manager = lab.manager();
        let session = manager.open_session("member", "connection").unwrap();
        let first = manager.acquire_site(&session, "site").unwrap();
        let request = intent(&manager);
        let p = permit(&manager, &first, &request);
        let session = manager.open_session("member", "connection").unwrap();
        let other = manager.acquire_site(&session, "site").unwrap();
        assert!(!manager.begin_native_dispatch(&key(), &other, p).unwrap());
        assert_eq!(
            manager.reserve_native(&key(), &first, &request).unwrap(),
            native_intent::Admission::Pending
        );
    }

    #[test]
    fn revoked_lease_cannot_settle_and_new_same_owner_can_reconcile() {
        let lab = Lab::new();
        let manager = lab.manager();
        let session = manager.open_session("member", "connection").unwrap();
        let lease = manager.acquire_site(&session, "site").unwrap();
        let request = intent(&manager);
        let p = permit(&manager, &lease, &request);
        assert!(manager.begin_native_dispatch(&key(), &lease, p).unwrap());
        assert!(manager
            .mark_native_quiesced(&key(), &lease, &request)
            .unwrap());
        manager.revoke("member").unwrap();
        let evidence = "d".repeat(64);
        assert!(manager
            .confirm_native(&key(), &lease, &request, &evidence)
            .is_err());
        assert!(manager
            .cancel_native_before_dispatch(&key(), &lease, &request)
            .is_err());

        let stranger = manager.open_session("other", "foreign").unwrap();
        let wrong_member = manager.acquire_site(&stranger, "site").unwrap();
        assert_eq!(
            manager
                .reserve_native(&key(), &wrong_member, &request)
                .unwrap(),
            native_intent::Admission::Conflict
        );
        assert_eq!(
            manager
                .confirm_native(&key(), &wrong_member, &request, &evidence)
                .unwrap(),
            native_intent::Settlement::Conflict
        );
        manager.close_session(&stranger).unwrap();

        let session = manager.open_session("member", "replacement").unwrap();
        let wrong_site = manager.acquire_site(&session, "other-site").unwrap();
        assert_eq!(
            manager
                .confirm_native(&key(), &wrong_site, &request, &evidence)
                .unwrap(),
            native_intent::Settlement::Conflict
        );
        let replacement = manager.acquire_site(&session, "site").unwrap();
        assert_eq!(
            manager
                .reserve_native(&key(), &replacement, &request)
                .unwrap(),
            native_intent::Admission::Pending
        );
        assert_eq!(
            manager
                .cancel_native_before_dispatch(&key(), &replacement, &request)
                .unwrap(),
            native_intent::Cancellation::DispatchStarted
        );
        assert_eq!(
            manager
                .confirm_native(&key(), &replacement, &request, &evidence)
                .unwrap(),
            native_intent::Settlement::Verified
        );
        assert_eq!(
            manager
                .reserve_native(&key(), &replacement, &request)
                .unwrap(),
            native_intent::Admission::Verified
        );
    }

    #[test]
    fn fresh_owner_lease_can_cancel_only_an_undispatched_intent() {
        let lab = Lab::new();
        let manager = lab.manager();
        let session = manager.open_session("member", "connection").unwrap();
        let lease = manager.acquire_site(&session, "site").unwrap();
        let request = intent(&manager);
        let p = permit(&manager, &lease, &request);
        manager.revoke("member").unwrap();
        let session = manager.open_session("member", "replacement").unwrap();
        let replacement = manager.acquire_site(&session, "site").unwrap();
        assert_eq!(
            manager
                .cancel_native_before_dispatch(&key(), &replacement, &request)
                .unwrap(),
            native_intent::Cancellation::Cancelled
        );
        assert!(!manager
            .begin_native_dispatch(&key(), &replacement, p)
            .unwrap());
        assert_eq!(
            manager
                .reserve_native(&key(), &replacement, &request)
                .unwrap(),
            native_intent::Admission::Cancelled
        );
    }

    #[test]
    fn key_change_refuses_admission_and_dispatch() {
        let lab = Lab::new();
        let manager = lab.manager();
        let session = manager.open_session("member", "connection").unwrap();
        let lease = manager.acquire_site(&session, "site").unwrap();
        let request = intent(&manager);
        let wrong = NativeIntentKey::from_state_key(&[43; 32]);
        assert!(manager.reserve_native(&wrong, &lease, &request).is_err());
        let p = permit(&manager, &lease, &request);
        assert!(manager.begin_native_dispatch(&wrong, &lease, p).is_err());
        assert_eq!(
            manager.reserve_native(&key(), &lease, &request).unwrap(),
            native_intent::Admission::Pending
        );
    }

    #[test]
    fn discovery_is_owner_scoped_and_replacement_cannot_invent_quiescence() {
        let lab = Lab::new();
        let manager = lab.manager();
        let session = manager.open_session("member", "connection").unwrap();
        let lease = manager.acquire_site(&session, "site").unwrap();
        let request = intent(&manager);
        let p = permit(&manager, &lease, &request);
        let rows = manager.discover_native(&key(), &lease).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].dispatched && !rows[0].quiesced);
        assert!(!manager
            .mark_native_quiesced(&key(), &lease, &request)
            .unwrap());
        assert!(manager.begin_native_dispatch(&key(), &lease, p).unwrap());
        let rows = manager.discover_native(&key(), &lease).unwrap();
        assert!(rows[0].dispatched && !rows[0].quiesced);
        manager.revoke("member").unwrap();
        assert!(manager.discover_native(&key(), &lease).is_err());
        assert!(manager
            .mark_native_quiesced(&key(), &lease, &request)
            .is_err());
        let stranger = manager.open_session("other", "connection").unwrap();
        let foreign = manager.acquire_site(&stranger, "site").unwrap();
        assert!(manager
            .discover_native(&key(), &foreign)
            .unwrap()
            .is_empty());
        manager.close_session(&stranger).unwrap();
        drop(manager);
        let manager =
            LeaseManager::new(StateStore::open(lab.0.join("state")).unwrap(), 5, 5, None).unwrap();
        let session = manager.open_session("member", "replacement").unwrap();
        let wrong_site = manager.acquire_site(&session, "other-site").unwrap();
        assert!(manager
            .discover_native(&key(), &wrong_site)
            .unwrap()
            .is_empty());
        let replacement = manager.acquire_site(&session, "site").unwrap();
        assert_eq!(manager.discover_native(&key(), &replacement).unwrap(), rows);
        assert!(!manager
            .mark_native_quiesced(&key(), &replacement, &request)
            .unwrap());
        assert_eq!(
            manager
                .confirm_native(&key(), &replacement, &request, &"d".repeat(64))
                .unwrap(),
            native_intent::Settlement::NotQuiesced
        );
        assert_eq!(
            manager
                .reserve_native(&key(), &replacement, &request)
                .unwrap(),
            native_intent::Admission::Pending
        );
    }

    #[test]
    fn concurrent_positive_reconciliation_has_one_terminal_transition() {
        use std::sync::Barrier;
        let lab = Lab::new();
        let manager = lab.manager();
        let session = manager.open_session("member", "conn").unwrap();
        let lease = manager.acquire_site(&session, "site").unwrap();
        let request = intent(&manager);
        let p = permit(&manager, &lease, &request);
        assert!(manager.begin_native_dispatch(&key(), &lease, p).unwrap());
        assert!(manager
            .mark_native_quiesced(&key(), &lease, &request)
            .unwrap());
        manager.revoke("member").unwrap();
        let session = manager.open_session("member", "replacement").unwrap();
        let replacement = manager.acquire_site(&session, "site").unwrap();
        let barrier = Barrier::new(8);
        let results = std::thread::scope(|scope| {
            let handles = (0..8)
                .map(|_| {
                    let barrier = &barrier;
                    let manager = &manager;
                    let replacement = &replacement;
                    let request = &request;
                    scope.spawn(move || {
                        barrier.wait();
                        manager
                            .confirm_native(&key(), replacement, request, &"d".repeat(64))
                            .unwrap()
                    })
                })
                .collect::<Vec<_>>();
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(
            results
                .iter()
                .filter(|r| **r == native_intent::Settlement::Verified)
                .count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|r| **r == native_intent::Settlement::AlreadyVerified)
                .count(),
            7
        );
        assert_eq!(
            manager
                .confirm_native(&key(), &replacement, &request, &"e".repeat(64))
                .unwrap(),
            native_intent::Settlement::Conflict
        );
        assert!(manager
            .discover_native(&key(), &replacement)
            .unwrap()
            .is_empty());
        assert_eq!(
            manager
                .reserve_native(&key(), &replacement, &request)
                .unwrap(),
            native_intent::Admission::Verified
        );
    }

    #[test]
    fn retired_allocation_only_unblocks_its_own_requests() {
        let lab = Lab::new();
        let manager = lab.manager();
        let session = manager.open_session("member", "conn").unwrap();
        let first = manager.acquire_site(&session, "site").unwrap();
        let second_session = manager.open_session("member", "replacement").unwrap();
        let second = manager.acquire_site(&second_session, "site").unwrap();
        let request = intent(&manager);
        let p = permit(&manager, &first, &request);
        assert!(manager.retire_native_allocation(&key(), &first).is_err());
        assert_eq!(
            manager
                .cancel_abandoned_native(&key(), &second, &request)
                .unwrap(),
            native_intent::Cancellation::Conflict
        );
        assert!(manager.begin_native_dispatch(&key(), &first, p).unwrap());
        assert_eq!(
            manager
                .cancel_abandoned_native(&key(), &second, &request)
                .unwrap(),
            native_intent::Cancellation::DispatchStarted
        );
        manager.release(&first).unwrap();
        assert_eq!(
            manager
                .confirm_native(&key(), &second, &request, &"d".repeat(64))
                .unwrap(),
            native_intent::Settlement::NotQuiesced
        );
        // Retiring a different, already closed allocation cannot affect this row.
        let third_session = manager.open_session("member", "third").unwrap();
        let third = manager.acquire_site(&third_session, "site").unwrap();
        manager.release(&third).unwrap();
        assert_eq!(manager.retire_native_allocation(&key(), &third).unwrap(), 0);
        assert!(!manager.discover_native(&key(), &second).unwrap()[0].quiesced);
        // The exact allocation's trusted cleanup path can publish a local
        // completion fact, not a terminal success or a new dispatch permit.
        assert_eq!(manager.retire_native_allocation(&key(), &first).unwrap(), 1);
        assert_eq!(manager.retire_native_allocation(&key(), &first).unwrap(), 0);
        let rows = manager.discover_native(&key(), &second).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].dispatched && rows[0].quiesced);
        assert_eq!(
            manager.reserve_native(&key(), &second, &request).unwrap(),
            native_intent::Admission::Pending
        );
        assert_eq!(
            manager
                .confirm_native(&key(), &second, &request, &"d".repeat(64))
                .unwrap(),
            native_intent::Settlement::Verified
        );
    }

    #[test]
    fn abandoned_reservation_requires_old_lease_absent_and_invalidates_permit() {
        let lab = Lab::new();
        let manager = lab.manager();
        let session = manager.open_session("member", "conn").unwrap();
        let first = manager.acquire_site(&session, "site").unwrap();
        let request = intent(&manager);
        let p = permit(&manager, &first, &request);
        let second_session = manager.open_session("member", "replacement").unwrap();
        let second = manager.acquire_site(&second_session, "site").unwrap();
        assert_eq!(
            manager
                .cancel_abandoned_native(&key(), &second, &request)
                .unwrap(),
            native_intent::Cancellation::Conflict
        );
        manager.release(&first).unwrap();
        assert!(manager
            .cancel_abandoned_native(&key(), &first, &request)
            .is_err());
        assert_eq!(
            manager
                .cancel_abandoned_native(&key(), &second, &request)
                .unwrap(),
            native_intent::Cancellation::Cancelled
        );
        assert!(!manager.begin_native_dispatch(&key(), &second, p).unwrap());
        assert_eq!(
            manager.reserve_native(&key(), &second, &request).unwrap(),
            native_intent::Admission::Cancelled
        );
        assert!(manager.discover_native(&key(), &second).unwrap().is_empty());
    }

    #[test]
    fn live_lease_dispatches_once_and_replay_remains_pending() {
        let lab = Lab::new();
        let manager = lab.manager();
        let session = manager.open_session("member", "connection").unwrap();
        let lease = manager.acquire_site(&session, "site").unwrap();
        let request = intent(&manager);
        let p = permit(&manager, &lease, &request);
        assert!(manager.begin_native_dispatch(&key(), &lease, p).unwrap());
        assert_eq!(
            manager.reserve_native(&key(), &lease, &request).unwrap(),
            native_intent::Admission::Pending
        );
    }
}

#[cfg(test)]
mod activity_tests {
    use super::*;

    struct Lab(std::path::PathBuf);

    impl Lab {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("reach-activity-{}", Uuid::new_v4()));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn store(&self) -> StateStore {
            StateStore::open(self.0.join("state")).unwrap()
        }
        fn document(&self) -> Vec<u8> {
            std::fs::read(self.0.join("state/reach-lease/sessions.json")).unwrap()
        }
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn delayed_publication_cannot_restore_a_removed_session() {
        use std::sync::mpsc::channel;
        let lab = Lab::new();
        let leases = LeaseManager::new(lab.store(), 5, 2, Some(60_000)).unwrap();
        let id = leases.open_session("alice", "c").unwrap();
        std::thread::scope(|scope| {
            let (ready, committed) = channel();
            let (resume, wait) = channel();
            let manager = &leases;
            scope.spawn(move || {
                manager
                    .transition_with(
                        |_| Ok(()),
                        || {
                            ready.send(()).unwrap();
                            wait.recv().unwrap();
                        },
                    )
                    .unwrap()
            });
            committed.recv().unwrap();
            let (done, removed) = channel();
            let closing = &id;
            scope.spawn(move || {
                manager.close_session(closing).unwrap();
                done.send(()).unwrap();
            });
            let ordered = leases.publishing.try_lock().is_err();
            resume.send(()).unwrap();
            removed.recv().unwrap();
            assert!(ordered);
        });
        assert!(!leases.active().contains_key(&id));
    }

    #[test]
    fn a_call_writes_nothing_and_is_still_counted() {
        let lab = Lab::new();
        let leases = LeaseManager::new(lab.store(), 5, 2, Some(60_000)).unwrap();
        let first = leases.open_session("alice", "c").unwrap();
        let second = leases.open_session("alice", "c").unwrap();
        let written = lab.document();
        leases.begin_work(&first, Work::Pending).unwrap();
        leases.begin_work(&first, Work::Running).unwrap();
        leases.touch(&second).unwrap();
        assert_eq!(lab.document(), written);
        assert_eq!(
            leases.snapshot().unwrap().session_state(&first),
            Some(SessionState::Busy)
        );
        // It is neither closed, expired nor given up for a new one while it works, however long ago it was used.
        assert!(leases.close_session(&first).is_err());
        assert_eq!(
            leases.expire(u64::MAX).unwrap(),
            std::slice::from_ref(&second)
        );
        let third = leases.open_session("alice", "c").unwrap();
        assert_eq!(
            leases
                .open_session_with_diagnostic("alice", "c")
                .unwrap()
                .evicted,
            Some(third)
        );
        leases.finish_work(&first, Work::Running).unwrap();
        leases.finish_work(&first, Work::Pending).unwrap();
        assert!(leases.finish_work(&first, Work::Pending).is_err());
        leases.close_session(&first).unwrap();
        assert!(leases.begin_work(&first, Work::Running).is_err());
    }

    #[test]
    fn a_core_that_ended_during_a_call_leaves_nothing_that_blocks_the_next_one() {
        let lab = Lab::new();
        let store = lab.store();
        let session = LeaseManager::new(store.clone(), 5, 5, None)
            .unwrap()
            .open_session("alice", "c")
            .unwrap();
        // What a Core that wrote its counters left on disk.
        let mut txn = store.begin().unwrap();
        let mut document: serde_json::Value =
            serde_json::from_slice(txn.get(NAMESPACE, KEY).unwrap().unwrap()).unwrap();
        document["sessions"][&session]["running"] = 1.into();
        document["sessions"][&session]["pending"] = 1.into();
        txn.put(NAMESPACE, KEY, serde_json::to_vec(&document).unwrap())
            .unwrap();
        txn.commit().unwrap();
        let next = LeaseManager::new(store, 5, 5, None).unwrap();
        assert_eq!(
            next.snapshot().unwrap().session_state(&session),
            Some(SessionState::Idle)
        );
        next.close_session(&session).unwrap();
    }

    #[test]
    fn a_session_opened_through_another_manager_of_the_store_is_known() {
        let lab = Lab::new();
        let (one, other) = (
            LeaseManager::new(lab.store(), 5, 5, None).unwrap(),
            LeaseManager::new(lab.store(), 5, 5, None).unwrap(),
        );
        let session = one.open_session("alice", "c").unwrap();
        other.begin_work(&session, Work::Running).unwrap();
        assert!(other.close_session(&session).is_err());
        other.finish_work(&session, Work::Running).unwrap();
        other.close_session(&session).unwrap();
        assert!(other.begin_work(&session, Work::Running).is_err());
    }
}
