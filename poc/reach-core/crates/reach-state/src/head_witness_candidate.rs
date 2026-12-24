//! Test-only monotonic head protocol. The witness is a CAS of commitments,
//! never an execution ledger. No production provider, activation or fallback.
use crate::{
    invalid, manifest, native_intent::NativeIntentKey, validate, verified_backup, StateStore, Tree,
    Txn,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use uuid::Uuid;

const NS: &str = crate::CONTINUITY_NAMESPACE;
mod provider;
const MARKER: &str = "head.json";

// Candidate-only conservative limits: include genesis, current and all
// uncertain stages. No production quota or retention policy is selected.
const STAGE_COUNT_LIMIT: usize = 8;
const STAGE_BYTES_LIMIT: u64 = 512 * 1024 * 1024;

fn add_bytes(a: u64, b: u64) -> io::Result<u64> {
    a.checked_add(b)
        .ok_or_else(|| invalid("stage size overflow"))
}

fn tree_backup_bytes(tree: &Tree) -> io::Result<u64> {
    let bytes = tree.values().try_fold(0u64, |sum, entry| {
        add_bytes(sum, entry.bytes.as_ref().map_or(0, |b| b.len() as u64))
    })?;
    add_bytes(bytes, serde_json::to_vec(&manifest(tree)?)?.len() as u64)
}

fn stage_bytes(path: &Path) -> io::Result<u64> {
    let meta = fs::symlink_metadata(path)?;
    if meta.is_file() {
        Ok(meta.len())
    } else if meta.is_dir() {
        fs::read_dir(path)?.try_fold(0, |sum, entry| add_bytes(sum, stage_bytes(&entry?.path())?))
    } else {
        Err(invalid("invalid recovery stage entry"))
    }
}

fn check_stage_budget(count: usize, bytes: u64, new_bytes: Option<u64>) -> io::Result<()> {
    let count = count
        .checked_add(usize::from(new_bytes.is_some()))
        .ok_or_else(|| invalid("stage count overflow"))?;
    if count > STAGE_COUNT_LIMIT || add_bytes(bytes, new_bytes.unwrap_or(0))? > STAGE_BYTES_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::StorageFull,
            "recovery stage capacity",
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Head {
    store: Uuid,
    seq: u64,
    digest: [u8; 32],
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Transition {
    token: Uuid,
    epoch: u64,
    prior: Head,
    next: Head,
}
impl Transition {
    fn valid(&self) -> bool {
        !self.token.is_nil()
            && self.prior.store == self.next.store
            && self.prior.seq.checked_add(1) == Some(self.next.seq)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Snapshot {
    current: Head,
    epoch: u64,
    pending: Option<Transition>,
}

impl Snapshot {
    // Atomically invalidate only unprepared requests from a prior epoch.
    // No pending successor can ever be cancelled or reset by this operation.
    fn fence(&mut self, head: &Head, epoch: u64) -> io::Result<()> {
        if self.current != *head || self.epoch != epoch || self.pending.is_some() {
            return Err(invalid("witness fence conflict"));
        }
        self.epoch = epoch
            .checked_add(1)
            .ok_or_else(|| invalid("witness epoch exhausted"))?;
        Ok(())
    }

    fn prepare(&mut self, step: &Transition) -> io::Result<()> {
        if !step.valid() || self.current != step.prior || self.epoch != step.epoch {
            return Err(invalid("witness prepare conflict"));
        }
        match &self.pending {
            None => self.pending = Some(step.clone()),
            Some(p) if p == step => (),
            _ => return Err(invalid("witness prepare conflict")),
        }
        Ok(())
    }
    fn finalize(&mut self, step: &Transition) -> io::Result<()> {
        if !step.valid() {
            return Err(invalid("invalid witness transition"));
        }
        if self.pending.as_ref() == Some(step) && self.current == step.prior {
            self.current = step.next.clone();
            self.pending = None;
        } else if self.pending.is_some() || self.current != step.next {
            return Err(invalid("witness finalize conflict"));
        }
        Ok(())
    }
}

// Provider contract: authenticated, linearizable, durably monotonic and
// independent of local rollback. Failure/timeout does not imply no effect.
// Neither a reset nor a cancel of a prepared successor is supported.
trait Witness: Send + Sync {
    // Vacant means an independently authorized, pre-assigned enrollment
    // slot, never an absent/unreachable provider record. No implicit create.
    fn read_slot(&self, store: Uuid) -> io::Result<Option<Snapshot>> {
        self.read(store).map(Some)
    }
    fn enroll(&self, _head: &Head) -> io::Result<()> {
        Err(invalid("witness enrollment not supported"))
    }
    fn read(&self, store: Uuid) -> io::Result<Snapshot>;
    // CAS on the exact current commitment and epoch, only while no
    // transition is pending. Provider must persist the new epoch before
    // acknowledgement and reject any later prepare from older epochs.
    fn fence(&self, head: &Head, epoch: u64) -> io::Result<()>;
    fn prepare(&self, step: &Transition) -> io::Result<()>;
    fn finalize(&self, step: &Transition) -> io::Result<()>;
}

fn head_value(h: &Head) -> Value {
    json!({"id":h.store.to_string(),"seq":h.seq,"digest":h.digest})
}
fn parse_id(v: &Value) -> io::Result<Uuid> {
    let id = Uuid::parse_str(v.as_str().ok_or_else(|| invalid("fixture witness id"))?)
        .map_err(|_| invalid("fixture witness id"))?;
    if id.is_nil() {
        return Err(invalid("fixture witness nil id"));
    }
    Ok(id)
}
fn parse_head(v: &Value) -> io::Result<Head> {
    Ok(Head {
        store: parse_id(&v["id"])?,
        seq: v["seq"]
            .as_u64()
            .ok_or_else(|| invalid("fixture witness sequence"))?,
        digest: serde_json::from_value(v["digest"].clone())?,
    })
}
fn transition_value(p: &Transition) -> Value {
    json!({"token":p.token.to_string(),"epoch":p.epoch,
        "prior":head_value(&p.prior),"next":head_value(&p.next)})
}
fn parse_transition(v: &Value) -> io::Result<Transition> {
    let p = Transition {
        token: parse_id(&v["token"])?,
        epoch: v["epoch"]
            .as_u64()
            .ok_or_else(|| invalid("fixture transition epoch"))?,
        prior: parse_head(&v["prior"])?,
        next: parse_head(&v["next"])?,
    };
    if !p.valid() || transition_value(&p) != *v {
        return Err(invalid("invalid witness transition"));
    }
    Ok(p)
}
fn snapshot_value(s: &Snapshot) -> Value {
    json!({"current":head_value(&s.current),"epoch":s.epoch,
        "pending":s.pending.as_ref().map(transition_value)})
}
fn parse_snapshot(v: &Value) -> io::Result<Snapshot> {
    let current = parse_head(&v["current"])?;
    let epoch = v["epoch"]
        .as_u64()
        .ok_or_else(|| invalid("fixture witness epoch"))?;
    let pending = if v["pending"].is_null() {
        None
    } else {
        Some(parse_transition(&v["pending"])?)
    };
    let s = Snapshot {
        current,
        epoch,
        pending,
    };
    if *v != snapshot_value(&s)
        || s.pending
            .as_ref()
            .is_some_and(|p| !p.valid() || p.prior != s.current || p.epoch != s.epoch)
    {
        return Err(invalid("invalid fixture witness snapshot"));
    }
    Ok(s)
}

fn marker(id: Uuid, seq: u64) -> Vec<u8> {
    serde_json::to_vec(&json!({"store":id.to_string(),"sequence":seq})).unwrap()
}

pub(super) fn has_marker(tree: &Tree) -> bool {
    crate::has_continuity_marker(tree)
}

fn snapshot_txn(store: &StateStore, lock: &File, tree: Tree) -> io::Result<Txn> {
    validate(&tree)?;
    Ok(Txn {
        store: store.clone(),
        _held: crate::lock_stats::Held::within(),
        _lock: lock.try_clone()?,
        tree: std::sync::Arc::new(tree),
        changed: BTreeSet::new(),
        native_json: Mutex::new(BTreeMap::new()),
    })
}

fn commitment(txn: &Txn, key: &NativeIntentKey, id: Uuid) -> io::Result<Head> {
    // The witness binds all files/modes (including current lease state), not
    // only the ledger MAC. The digest is not an authorization credential.
    key.verify(txn)?;
    let raw = txn
        .get(NS, MARKER)?
        .ok_or_else(|| invalid("missing continuity marker"))?;
    let data: Value = serde_json::from_slice(raw)?;
    let seq = data["sequence"]
        .as_u64()
        .ok_or_else(|| invalid("invalid continuity sequence"))?;
    if id.is_nil() || raw != marker(id, seq) {
        return Err(invalid("invalid continuity identity or marker"));
    }
    let mut hash = Sha256::new();
    hash.update(b"reach/head-witness-candidate/v1\0");
    hash.update(id.as_bytes());
    hash.update(seq.to_be_bytes());
    hash.update(serde_json::to_vec(&manifest(&txn.tree)?)?);
    Ok(Head {
        store: id,
        seq,
        digest: hash.finalize().into(),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LocalFault {
    BeforePublish,
    AfterPublish,
}

// Only attached to a freshly provisioned synthetic store by the fixture.
// A durable provider, independent enrollment configuration and privileged
// startup integration are intentionally absent from production.
pub(super) struct Guard {
    id: Uuid,
    key: Arc<NativeIntentKey>,
    witness: Arc<dyn Witness>,
    stages: PathBuf,
    fault: Mutex<Option<LocalFault>>,
    backup_stop: Option<(String, PathBuf)>,
}

impl Guard {
    // Consume the same Core instance admission before exposing any guarded
    // StateStore handle. No automatic genesis or pending-state recovery.
    fn open_bound(self: &Arc<Self>, instance: crate::StateInstance) -> io::Result<StateStore> {
        self.attach_existing(instance.open_metadata(false)?, false)
    }

    fn recover_bound(self: &Arc<Self>, instance: crate::StateInstance) -> io::Result<StateStore> {
        self.attach_existing(instance.open_metadata(false)?, true)
    }

    #[cfg(feature = "sqlite-candidate")]
    fn open_bound_sqlite(
        self: &Arc<Self>,
        instance: crate::StateInstance,
        recover: bool,
    ) -> io::Result<StateStore> {
        // Explicit candidate selection, never format fallback or conversion.
        let mut store = StateStore::open_sqlite_candidate(instance.root.join("metadata"), false)?;
        store._instance = Some(Arc::new(instance));
        self.attach_existing(store, recover)
    }

    fn attach_existing(
        self: &Arc<Self>,
        mut store: StateStore,
        recover: bool,
    ) -> io::Result<StateStore> {
        if recover {
            self.recover(&store)?;
        }
        store.head_witness = Some(self.clone());
        store.begin_read()?;
        Ok(store)
    }

    fn genesis_path(&self) -> PathBuf {
        self.stages.join(format!("genesis-{}", self.id))
    }

    fn genesis_building_name(&self, head: &Head) -> String {
        let digest: String = head.digest.iter().map(|b| format!("{b:02x}")).collect();
        let body = format!("building-genesis.{digest}");
        format!("{body}.{}", self.stage_tag(&body))
    }

    fn backup_stage(
        &self,
        store: &StateStore,
        target: &Path,
        tree: &Tree,
        name: &str,
    ) -> io::Result<()> {
        store.backup_staged(target, tree, name, |point| {
            let phase = match point {
                crate::BackupPoint::Created => "backup-created",
                crate::BackupPoint::Synced => "backup-synced",
                crate::BackupPoint::Renamed => "backup-renamed",
            };
            if let Some((wanted, ready)) = &self.backup_stop {
                if wanted == phase {
                    crate::write_file(ready, 0o600, phase.as_bytes())?;
                    loop {
                        std::thread::park();
                    }
                }
            }
            Ok(())
        })
    }

    fn stage_genesis(&self, txn: Txn) -> io::Result<Txn> {
        if self.id.is_nil() || has_marker(&txn.tree) || txn.store.head_witness.is_some() {
            return Err(invalid("invalid first-use enrollment state"));
        }
        let mut txn = self.key.stage_new(txn)?;
        txn.put(NS, MARKER, marker(self.id, 0))?;
        validate(&txn.tree)?;
        Ok(txn)
    }

    fn enroll_new(&self, store: &StateStore) -> io::Result<()> {
        let txn = self.stage_genesis(store.begin()?)?;
        let directory = self.lock_stages()?;
        let head = commitment(&txn, &self.key, self.id)?;
        if self.witness.read_slot(self.id)?.is_some() {
            return Err(invalid("witness already enrolled"));
        }
        let path = self.genesis_path();
        let building_name = self.genesis_building_name(&head);
        let building = self.stages.join(&building_name);
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.admit_stage(
                    &directory,
                    None,
                    Some(tree_backup_bytes(&txn.tree)?),
                    Some(&building),
                )?;
                self.backup_stage(store, &path, &txn.tree, &building_name)?;
            }
            Err(e) => return Err(e),
            Ok(_) => self.admit_stage(&directory, None, None, Some(&building))?,
        }
        // A previous stage is usable only for the exact same genesis and
        // predecessor. Never replace an uncertain enrollment stage.
        if self.verified_stage(&path)? != *txn.tree {
            return Err(invalid("enrollment stage differs"));
        }
        self.witness.enroll(&head)?;
        self.publish_genesis(txn, &head)
    }

    fn publish_genesis(&self, txn: Txn, head: &Head) -> io::Result<()> {
        let remote = self.get()?;
        if remote.current != *head || remote.pending.is_some() || head.seq != 0 {
            return Err(invalid("genesis enrollment not confirmed"));
        }
        txn.store.publish(&txn.tree, Some(&txn.changed), || {
            self.fault_at(LocalFault::BeforePublish)
        })?;
        self.fault_at(LocalFault::AfterPublish)?;
        let observed = snapshot_txn(&txn.store, &txn._lock, txn.store.read_snapshot()?)?;
        self.require_current(&observed)?;
        Ok(())
    }

    // Explicit recovery only: no call to enroll, no generated identity,
    // no selection of arbitrary backup, no overwrite of partial history.
    fn recover_enrollment(&self, store: &StateStore) -> io::Result<()> {
        let lock = store.lock()?;
        let _directory = self.lock_stages()?;
        let current = snapshot_txn(store, &lock, store.read_snapshot()?)?;
        let remote = self.get()?;
        if remote.current.seq != 0 || remote.pending.is_some() {
            return Err(invalid("not a genesis recovery"));
        }
        if has_marker(&current.tree) {
            self.require_current(&current)?;
            // A prior publication may have exchanged the directory before
            // its parent sync completed. Re-establish exact local durability.
            store.publish(&current.tree, None, || Ok(()))?;
            let observed = snapshot_txn(store, &lock, store.read_snapshot()?)?;
            self.require_current(&observed)?;
            return Ok(());
        }
        let txn = self.stage_genesis(current)?;
        let staged = self.verified_stage(&self.genesis_path())?;
        if staged != *txn.tree || commitment(&txn, &self.key, self.id)? != remote.current {
            return Err(invalid("genesis recovery material differs"));
        }
        self.publish_genesis(txn, &remote.current)
    }

    // Directory flock serializes staging and retirement across cooperating
    // local copies sharing this recovery directory, after StateStore lock.
    // It is not an execution authority or cross-host containment fence.
    fn lock_stages(&self) -> io::Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&self.stages)?;
        let meta = file.metadata()?;
        let current = fs::symlink_metadata(&self.stages)?;
        // SAFETY: geteuid takes no arguments.
        if meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o7777 != 0o700
            || !current.is_dir()
            || (meta.dev(), meta.ino()) != (current.dev(), current.ino())
        {
            return Err(invalid("recovery stage root is not owner-private"));
        }
        // SAFETY: file owns a live descriptor. Its lifetime holds the lock.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let current = fs::symlink_metadata(&self.stages)?;
        if (meta.dev(), meta.ino()) != (current.dev(), current.ino()) {
            return Err(invalid("recovery stage root changed"));
        }
        Ok(file)
    }

    fn verified_stage(&self, path: &Path) -> io::Result<Tree> {
        let metadata = fs::symlink_metadata(path)?;
        // SAFETY: geteuid takes no arguments.
        if path.parent() != Some(self.stages.as_path())
            || !metadata.is_dir()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o7777 != 0o700
        {
            return Err(invalid("invalid recovery stage directory"));
        }
        verified_backup(path)
    }

    fn stage_tag(&self, body: &str) -> String {
        self.key
            .candidate_stage_tag(format!("{}:{body}", self.id).as_bytes())
    }

    fn step_name(&self, step: &Transition, building: bool) -> String {
        let digest: String = step
            .next
            .digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let body = format!(
            "{}.{}.{}.{}.{}",
            if building { "building" } else { "stage" },
            step.next.seq,
            step.epoch,
            step.token,
            digest
        );
        format!("{body}.{}", self.stage_tag(&body))
    }

    fn step_path(&self, step: &Transition) -> PathBuf {
        self.stages.join(self.step_name(step, false))
    }

    fn stage_identity(&self, name: &str) -> io::Result<(u64, u64)> {
        let (body, tag) = name
            .rsplit_once('.')
            .ok_or_else(|| invalid("unknown recovery stage"))?;
        if self.stage_tag(body) != tag {
            return Err(invalid("unauthenticated recovery stage name"));
        }
        let parts: Vec<_> = body.split('.').collect();
        let ["stage" | "building", seq, epoch, token, digest] = parts.as_slice() else {
            return Err(invalid("invalid recovery stage name"));
        };
        let n: u64 = seq.parse().map_err(|_| invalid("invalid stage sequence"))?;
        let generation: u64 = epoch.parse().map_err(|_| invalid("invalid stage epoch"))?;
        let id = Uuid::parse_str(token).map_err(|_| invalid("invalid stage token"))?;
        if n == 0
            || n.to_string() != *seq
            || generation.to_string() != *epoch
            || id.is_nil()
            || id.to_string() != *token
            || digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(invalid("invalid recovery stage identity"));
        }
        Ok((n, generation))
    }

    // Caller holds the stage directory lock. The current head must have
    // just been matched against the canonical store and authenticated
    // provider, with no pending transition. Strictly older sequence names
    // cannot become current/pending again under that monotonic contract.
    // Authenticated names bind identity, sequence, token and commitment, so
    // interrupted deletion can be resumed without trusting partial bytes.
    // Unknown names and current/far-future stages never prune. An immediate
    // successor from an older fenced epoch is also permanently inadmissible:
    // its delayed prepare cannot succeed, even on a different host.
    fn admit_stage(
        &self,
        directory: &File,
        current: Option<&Snapshot>,
        new_bytes: Option<u64>,
        vacant_genesis_build: Option<&Path>,
    ) -> io::Result<()> {
        let mut obsolete = Vec::new();
        let mut count = 0usize;
        let mut bytes = 0u64;
        for entry in fs::read_dir(&self.stages)? {
            let entry = entry?;
            let path = entry.path();
            if !entry.file_type()?.is_dir() {
                return Err(invalid("invalid recovery stage layout"));
            }
            // Enrollment may retire only the exact authenticated building
            // identity for its pristine predecessor, after a confirmed vacant
            // provider slot. A building directory is never enrollment proof.
            if vacant_genesis_build == Some(path.as_path()) && current.is_none() {
                obsolete.push(path);
                continue;
            }
            if path != self.genesis_path() {
                let name = entry.file_name();
                let (seq, epoch) = self.stage_identity(
                    name.to_str()
                        .ok_or_else(|| invalid("invalid recovery stage name"))?,
                )?;
                if current.is_some_and(|state| {
                    state.current.store == self.id
                        && state.pending.is_none()
                        && (seq < state.current.seq
                            || (state.current.seq.checked_add(1) == Some(seq)
                                && epoch < state.epoch))
                }) {
                    obsolete.push(path);
                    continue;
                }
            }
            count = count
                .checked_add(1)
                .ok_or_else(|| invalid("stage count overflow"))?;
            bytes = add_bytes(bytes, stage_bytes(&path)?)?;
        }
        // Validate the complete inventory first. Do not remove anything if
        // the budget is blocked or the inventory contains unknown material.
        check_stage_budget(count, bytes, new_bytes)?;
        for path in obsolete {
            fs::remove_dir_all(path)?;
        }
        directory.sync_all()?;
        Ok(())
    }

    fn get(&self) -> io::Result<Snapshot> {
        let s = self.witness.read(self.id)?;
        if s.current.store != self.id
            || s.pending
                .as_ref()
                .is_some_and(|p| !p.valid() || p.prior != s.current || p.epoch != s.epoch)
        {
            return Err(invalid("invalid witness response"));
        }
        Ok(s)
    }

    fn require_current(&self, txn: &Txn) -> io::Result<Snapshot> {
        let local = commitment(txn, &self.key, self.id)?;
        let remote = self.get()?;
        if remote.pending.is_some() || remote.current != local {
            return Err(invalid("continuity pending or divergent"));
        }
        Ok(remote)
    }

    // Explicit reconciliation, never an automatic cancellation or a
    // fallback from a failed authorization. An uncertain fence response
    // authorizes no deletion; re-read the provider before retrying.
    fn reconcile_unprepared(&self, store: &StateStore) -> io::Result<()> {
        let lock = store.lock()?;
        let directory = self.lock_stages()?;
        let local = snapshot_txn(store, &lock, store.read_snapshot()?)?;
        let before = self.require_current(&local)?;
        let mut expected = before.clone();
        expected.fence(&before.current, before.epoch)?;
        self.witness.fence(&before.current, before.epoch)?;
        let after = self.require_current(&local)?;
        if after != expected {
            return Err(invalid("witness fence not confirmed"));
        }
        self.admit_stage(&directory, Some(&after), None, None)
    }

    fn fault_at(&self, point: LocalFault) -> io::Result<()> {
        let mut f = self
            .fault
            .lock()
            .map_err(|_| invalid("fault lock poisoned"))?;
        if *f == Some(point) {
            *f = None;
            return Err(io::Error::other("injected local publication interruption"));
        }
        Ok(())
    }

    pub(super) fn commit(
        &self,
        mut txn: Txn,
        before_publish: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        // Same exclusive StateStore lock from read through remote finalize.
        // Recheck against actual durable predecessor, not mutated txn bytes.
        let directory = self.lock_stages()?;
        let original = snapshot_txn(&txn.store, &txn._lock, txn.store.read_snapshot()?)?;
        let predecessor = self.require_current(&original)?;
        let prior = predecessor.current.clone();
        if txn.get(NS, MARKER)? != original.get(NS, MARKER)? {
            return Err(invalid("continuity marker is coordinator-owned"));
        }
        drop(original);
        if txn.changed.is_empty() {
            return Ok(());
        }
        let seq = prior
            .seq
            .checked_add(1)
            .ok_or_else(|| invalid("continuity exhausted"))?;
        txn.put(NS, MARKER, marker(self.id, seq))?;
        validate(&txn.tree)?;
        let next = commitment(&txn, &self.key, self.id)?;
        let step = Transition {
            token: Uuid::new_v4(),
            epoch: predecessor.epoch,
            prior,
            next,
        };
        let stage = self.step_path(&step);
        self.admit_stage(
            &directory,
            Some(&predecessor),
            Some(tree_backup_bytes(&txn.tree)?),
            None,
        )?;
        // Durable exact successor before prepare: randomness/nonce/ciphertext
        // must never be reconstructed from a request after an uncertain ack.
        self.backup_stage(&txn.store, &stage, &txn.tree, &self.step_name(&step, true))?;
        let staged = self.verified_stage(&stage)?;
        if staged != *txn.tree {
            return Err(invalid("continuity stage readback differs"));
        }
        self.witness.prepare(&step)?;
        txn.store.publish(&txn.tree, Some(&txn.changed), || {
            self.fault_at(LocalFault::BeforePublish)?;
            before_publish()
        })?;
        self.fault_at(LocalFault::AfterPublish)?;
        let observed = snapshot_txn(&txn.store, &txn._lock, txn.store.read_snapshot()?)?;
        if commitment(&observed, &self.key, self.id)? != step.next {
            return Err(invalid("continuity successor readback differs"));
        }
        self.witness.finalize(&step)?;
        // A successful acknowledgement alone is not the final gate.
        let confirmed = self.get()?;
        if confirmed.pending.is_some() || confirmed.current != step.next {
            return Err(invalid("continuity finalization not confirmed"));
        }
        // No permit can be returned by reserve_inner/dispatch_inner until
        // this returns success. Recovery never returns a permit.
        Ok(())
    }

    fn recover(&self, store: &StateStore) -> io::Result<()> {
        let lock = store.lock()?;
        let _directory = self.lock_stages()?;
        let current = snapshot_txn(store, &lock, store.read_snapshot()?)?;
        let local = commitment(&current, &self.key, self.id)?;
        let remote = self.get()?;
        let Some(step) = remote.pending else {
            return if local == remote.current {
                Ok(())
            } else {
                Err(invalid("stale or divergent canonical state"))
            };
        };
        let tree = if local == step.prior {
            // No stage => deny. Never pick a previous backup or recreate a
            // request with a new random nonce/receipt.
            let candidate =
                snapshot_txn(store, &lock, self.verified_stage(&self.step_path(&step))?)?;
            if commitment(&candidate, &self.key, self.id)? != step.next {
                return Err(invalid(
                    "continuity stage does not match prepared successor",
                ));
            }
            candidate.tree
        } else if local == step.next {
            // Re-publish exact successor to establish local durability even
            // when prior exchange/sync result was uncertain.
            current.tree
        } else {
            return Err(invalid("continuity recovery divergent"));
        };
        store.publish(&tree, None, || Ok(()))?;
        let observed = snapshot_txn(store, &lock, store.read_snapshot()?)?;
        if commitment(&observed, &self.key, self.id)? != step.next {
            return Err(invalid("continuity recovery readback differs"));
        }
        self.witness.finalize(&step)?;
        self.require_current(&observed)?;
        Ok(())
    }
}

pub(super) fn check_open(txn: &Txn) -> io::Result<()> {
    if let Some(guard) = &txn.store.head_witness {
        guard.require_current(txn)?;
    } else if has_marker(&txn.tree) {
        return Err(invalid("witness candidate requires its guard"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        native_intent::{
            Admission, IntentMaterial, KeyedNativeIntent, Settlement, TerminalReceipt,
        },
        private_dir,
    };
    use std::{
        fs,
        sync::{
            atomic::{AtomicBool, Ordering},
            Barrier,
        },
        thread,
    };

    // In-memory linearizable authority deliberately lives outside the local
    // snapshot. It is NOT a durable remote service; fault tests model
    // acknowledgement loss and client restart, not host/provider power loss.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum AckFault {
        EnrollBefore,
        EnrollAfter,
        FenceBefore,
        FenceAfter,
        PrepareBefore,
        PrepareAfter,
        FinalizeBefore,
        FinalizeAfter,
    }
    struct Authority {
        id: Uuid,
        state: Mutex<Option<Snapshot>>,
        unavailable: AtomicBool,
        fault: Mutex<Option<AckFault>>,
    }
    impl Authority {
        fn fail(&self, point: AckFault) -> io::Result<()> {
            let mut f = self.fault.lock().unwrap();
            if *f == Some(point) {
                *f = None;
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "injected witness ack loss",
                ));
            }
            Ok(())
        }
        fn available(&self) -> io::Result<()> {
            if self.unavailable.load(Ordering::SeqCst) {
                Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "witness unavailable",
                ))
            } else {
                Ok(())
            }
        }
    }
    impl Witness for Authority {
        fn read_slot(&self, store: Uuid) -> io::Result<Option<Snapshot>> {
            self.available()?;
            if self.id != store || store.is_nil() {
                return Err(invalid("witness identity mismatch"));
            }
            Ok(self.state.lock().unwrap().clone())
        }
        fn read(&self, store: Uuid) -> io::Result<Snapshot> {
            self.read_slot(store)?
                .ok_or_else(|| invalid("witness not enrolled"))
        }
        fn enroll(&self, head: &Head) -> io::Result<()> {
            self.available()?;
            self.fail(AckFault::EnrollBefore)?;
            let mut state = self.state.lock().unwrap();
            if head.store != self.id || head.seq != 0 || state.is_some() {
                return Err(invalid("witness enrollment conflict"));
            }
            *state = Some(Snapshot {
                current: head.clone(),
                epoch: 0,
                pending: None,
            });
            drop(state);
            self.fail(AckFault::EnrollAfter)
        }
        fn fence(&self, head: &Head, epoch: u64) -> io::Result<()> {
            self.available()?;
            self.fail(AckFault::FenceBefore)?;
            let mut s = self.state.lock().unwrap();
            s.as_mut()
                .ok_or_else(|| invalid("witness not enrolled"))?
                .fence(head, epoch)?;
            drop(s);
            self.fail(AckFault::FenceAfter)
        }
        fn prepare(&self, step: &Transition) -> io::Result<()> {
            self.available()?;
            self.fail(AckFault::PrepareBefore)?;
            let mut s = self.state.lock().unwrap();
            s.as_mut()
                .ok_or_else(|| invalid("witness not enrolled"))?
                .prepare(step)?;
            drop(s);
            self.fail(AckFault::PrepareAfter)
        }
        fn finalize(&self, step: &Transition) -> io::Result<()> {
            self.available()?;
            self.fail(AckFault::FinalizeBefore)?;
            let mut s = self.state.lock().unwrap();
            s.as_mut()
                .ok_or_else(|| invalid("witness not enrolled"))?
                .finalize(step)?;
            drop(s);
            self.fail(AckFault::FinalizeAfter)
        }
    }

    fn derive_fixture(key: &NativeIntentKey, store: &StateStore, id: Uuid) -> KeyedNativeIntent {
        key.derive_from_store(
            store,
            id,
            &IntentMaterial {
                origin: "https://dp.example",
                actor: "synthetic",
                partition: &["tenant"],
                resource_kind: "ath-definition",
                resource_id: "watcher",
                operation: "ath.definition.schedule",
                revisions: &["fixture"],
                canonical_input: b"fixture",
            },
        )
        .unwrap()
    }

    const OWNER: (&str, &str) = ("member-a", "site-a");
    const LEASE: &str = "lease-a";
    struct Lab {
        dir: PathBuf,
        store: StateStore,
        key: Arc<NativeIntentKey>,
        authority: Arc<Authority>,
        guard: Arc<Guard>,
        genesis: Tree,
    }
    impl Lab {
        fn new() -> Self {
            let mut lab = Self::unenrolled();
            lab.guard.enroll_new(&lab.store).unwrap();
            lab.genesis = lab.store.read_snapshot().unwrap();
            lab.store.head_witness = Some(lab.guard.clone());
            lab
        }
        fn unenrolled() -> Self {
            let dir = std::env::temp_dir().join(format!("reach-head-witness-{}", Uuid::new_v4()));
            private_dir(&dir).unwrap();
            let store = StateStore::open(dir.join("state")).unwrap();
            let key = Arc::new(NativeIntentKey::from_state_key(&[42; 32]));
            let id = Uuid::new_v4();
            let genesis = store.read_snapshot().unwrap();
            let authority = Arc::new(Authority {
                id,
                state: Mutex::new(None),
                unavailable: AtomicBool::new(false),
                fault: Mutex::new(None),
            });
            let stages = dir.join("stages");
            private_dir(&stages).unwrap();
            let guard = Arc::new(Guard {
                id,
                key: key.clone(),
                witness: authority.clone(),
                stages,
                fault: Mutex::new(None),
                backup_stop: None,
            });
            Self {
                dir,
                store,
                key,
                authority,
                guard,
                genesis,
            }
        }
        fn reopen(&self) -> StateStore {
            let mut s = StateStore::open(&self.store.root).unwrap();
            s.head_witness = Some(self.guard.clone());
            s
        }
        fn intent(&self, id: Uuid) -> KeyedNativeIntent {
            derive_fixture(&self.key, &self.store, id)
        }
        fn state(&self) -> Snapshot {
            self.authority.read(self.guard.id).unwrap()
        }
        fn reserve(&self, store: &StateStore, intent: &KeyedNativeIntent) -> io::Result<Admission> {
            self.key.reserve(store, intent, OWNER, LEASE, |_| Ok(()))
        }
        fn rollback_fixture(&self, tree: &Tree) {
            let _lock = self.store.lock().unwrap();
            // Direct synthetic snapshot replacement, bypassing ordinary
            // restore solely to model rollback of the whole local authority.
            self.store.publish(tree, None, || Ok(())).unwrap();
        }
    }
    impl Drop for Lab {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.dir).unwrap();
        }
    }

    #[test]
    fn head_witness_enrollment_ack_and_local_publication_faults() {
        for (ack, fault, enrolled, published) in [
            (Some(AckFault::EnrollBefore), None, false, false),
            (Some(AckFault::EnrollAfter), None, true, false),
            (None, Some(LocalFault::BeforePublish), true, false),
            (None, Some(LocalFault::AfterPublish), true, true),
        ] {
            let mut lab = Lab::unenrolled();
            let before = lab.store.read_snapshot().unwrap();
            *lab.authority.fault.lock().unwrap() = ack;
            *lab.guard.fault.lock().unwrap() = fault;
            assert!(lab.guard.enroll_new(&lab.store).is_err());
            assert_eq!(
                lab.authority.read_slot(lab.guard.id).unwrap().is_some(),
                enrolled
            );
            assert_eq!(lab.store.read_snapshot().unwrap() != before, published);
            assert!(lab.guard.genesis_path().exists());
            let mut reopen = StateStore::open_existing(&lab.store.root).unwrap();
            reopen.head_witness = Some(lab.guard.clone());
            assert_eq!(reopen.begin_read().is_ok(), published);
            if enrolled {
                assert!(lab.guard.enroll_new(&lab.store).is_err());
                lab.guard.recover_enrollment(&lab.store).unwrap();
            } else {
                assert!(lab.guard.recover_enrollment(&lab.store).is_err());
                assert!(lab.store.read_snapshot().unwrap() == before);
                lab.guard.enroll_new(&lab.store).unwrap();
            }
            lab.store.head_witness = Some(lab.guard.clone());
            assert!(lab.store.begin_read().is_ok());
            assert_eq!(lab.state().current.seq, 0);
            assert!(lab.state().pending.is_none());
            let intent = lab.intent(Uuid::new_v4());
            assert!(matches!(
                lab.reserve(&lab.store, &intent).unwrap(),
                Admission::Reserved(_)
            ));
            assert_eq!(lab.state().current.seq, 1);
            assert!(lab.guard.recover_enrollment(&lab.store).is_err());
        }
    }

    #[test]
    fn head_witness_enrollment_requires_slot_exact_stage_and_pristine_predecessor() {
        let lab = Lab::unenrolled();
        let before = lab.store.read_snapshot().unwrap();
        assert!(lab.authority.read_slot(Uuid::new_v4()).is_err());
        lab.authority.unavailable.store(true, Ordering::SeqCst);
        assert!(lab.guard.enroll_new(&lab.store).is_err());
        assert!(!lab.guard.genesis_path().exists());
        lab.authority.unavailable.store(false, Ordering::SeqCst);
        assert!(lab.guard.recover_enrollment(&lab.store).is_err());
        assert!(lab.store.read_snapshot().unwrap() == before);
        *lab.authority.fault.lock().unwrap() = Some(AckFault::EnrollAfter);
        assert!(lab.guard.enroll_new(&lab.store).is_err());
        let head = lab.state().current;
        let path = lab.guard.genesis_path();
        let saved = lab.dir.join("held-genesis");
        fs::rename(&path, &saved).unwrap();
        assert!(lab.guard.recover_enrollment(&lab.store).is_err());
        lab.store.backup(&path, &before).unwrap();
        assert!(lab.guard.recover_enrollment(&lab.store).is_err());
        fs::remove_dir_all(&path).unwrap();
        fs::rename(&saved, &path).unwrap();
        let mut changed = lab.store.begin().unwrap();
        changed
            .put("fixture", "other", b"changed".to_vec())
            .unwrap();
        changed.commit().unwrap();
        let changed = lab.store.read_snapshot().unwrap();
        assert!(lab.guard.recover_enrollment(&lab.store).is_err());
        assert!(lab.store.read_snapshot().unwrap() == changed);
        lab.rollback_fixture(&before);
        private_dir(&lab.store.root.join("native-intents")).unwrap();
        assert!(lab.guard.recover_enrollment(&lab.store).is_err());
        assert_eq!(lab.state().current, head);
        lab.rollback_fixture(&before);
        lab.guard.recover_enrollment(&lab.store).unwrap();
        assert_eq!(lab.state().current, head);
        assert!(lab.store.begin().is_err());
    }

    #[test]
    fn head_witness_enrollment_retires_only_exact_vacant_genesis_building() {
        let lab = Lab::unenrolled();
        let tx = lab.guard.stage_genesis(lab.store.begin().unwrap()).unwrap();
        let head = commitment(&tx, &lab.key, lab.guard.id).unwrap();
        drop(tx);
        let building = lab
            .guard
            .stages
            .join(lab.guard.genesis_building_name(&head));
        private_dir(&building).unwrap();
        // A partial stage is not a backup. No inference from age or bytes.
        crate::write_file(&building.join("partial"), 0o600, b"partial").unwrap();
        let unknown = lab.guard.stages.join("unrecognized");
        private_dir(&unknown).unwrap();
        assert!(lab.guard.enroll_new(&lab.store).is_err());
        assert!(building.exists());
        assert!(unknown.exists());
        fs::remove_dir(&unknown).unwrap();
        lab.authority.unavailable.store(true, Ordering::SeqCst);
        assert!(lab.guard.enroll_new(&lab.store).is_err());
        assert!(building.exists());
        lab.authority.unavailable.store(false, Ordering::SeqCst);
        // A changed predecessor changes the expected genesis identity;
        // do not retire the old building on that basis.
        let before = lab.store.read_snapshot().unwrap();
        let mut tx = lab.store.begin().unwrap();
        tx.put("fixture", "other", b"changed".to_vec()).unwrap();
        tx.commit().unwrap();
        assert!(lab.guard.enroll_new(&lab.store).is_err());
        assert!(building.exists());
        lab.rollback_fixture(&before);
        lab.guard.enroll_new(&lab.store).unwrap();
        assert!(!building.exists());
        assert_eq!(lab.state().current, head);
        assert!(lab.guard.genesis_path().exists());
        assert!(lab.guard.enroll_new(&lab.store).is_err());
    }

    #[test]
    fn head_witness_enrollment_never_replaces_authenticated_history_or_competing_slot() {
        let lab = Lab::unenrolled();
        lab.key.provision_new(&lab.store).unwrap();
        let before = lab.store.read_snapshot().unwrap();
        assert!(lab.guard.enroll_new(&lab.store).is_err());
        assert!(lab.authority.read_slot(lab.guard.id).unwrap().is_none());
        assert!(lab.store.read_snapshot().unwrap() == before);

        let lab = Lab::unenrolled();
        let other = Lab::unenrolled();
        let competitor = Guard {
            id: lab.guard.id,
            key: other.key.clone(),
            witness: lab.authority.clone(),
            stages: other.guard.stages.clone(),
            fault: Mutex::new(None),
            backup_stop: None,
        };
        let mut txn = other.store.begin().unwrap();
        txn.put("fixture", "other", b"different".to_vec()).unwrap();
        txn.commit().unwrap();
        let before_a = lab.store.read_snapshot().unwrap();
        let before_b = other.store.read_snapshot().unwrap();
        let (a, b) = thread::scope(|s| {
            let a = s.spawn(|| lab.guard.enroll_new(&lab.store));
            let b = s.spawn(|| competitor.enroll_new(&other.store));
            (a.join().unwrap(), b.join().unwrap())
        });
        assert_ne!(a.is_ok(), b.is_ok());
        let (winner, loser, loser_before) = if a.is_ok() {
            (&lab.store, &other.store, before_b)
        } else {
            (&other.store, &lab.store, before_a)
        };
        assert!(loser.read_snapshot().unwrap() == loser_before);
        let lock = winner.lock().unwrap();
        let txn = snapshot_txn(winner, &lock, winner.read_snapshot().unwrap()).unwrap();
        assert_eq!(
            commitment(&txn, &lab.key, lab.guard.id).unwrap(),
            lab.state().current
        );
        assert_eq!(lab.state().current.seq, 0);
    }

    fn recovery_stage_names(lab: &Lab) -> BTreeSet<PathBuf> {
        fs::read_dir(&lab.guard.stages)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect()
    }

    fn commit_fixture(lab: &Lab, value: u64) -> io::Result<()> {
        let mut t = lab.store.begin()?;
        t.put("lease", "fixture.json", value.to_string().into_bytes())?;
        t.commit()
    }

    #[test]
    fn head_witness_retention_bounds_successful_transitions_and_keeps_latest() {
        let lab = Lab::new();
        for n in 1..=20 {
            commit_fixture(&lab, n).unwrap();
            assert_eq!(lab.state().current.seq, n);
            let names = recovery_stage_names(&lab);
            assert!(names.contains(&lab.guard.genesis_path()));
            let sequences: BTreeSet<_> = names
                .iter()
                .filter(|p| **p != lab.guard.genesis_path())
                .map(|p| {
                    lab.guard
                        .stage_identity(p.file_name().unwrap().to_str().unwrap())
                        .unwrap()
                        .0
                })
                .collect();
            let expected = if n == 1 {
                BTreeSet::from([1])
            } else {
                BTreeSet::from([n - 1, n])
            };
            assert_eq!(sequences, expected);
            assert_eq!(names.len(), sequences.len() + 1);
            let current = lab.store.read_snapshot().unwrap();
            assert!(names.iter().any(|p| p != &lab.guard.genesis_path()
                && verified_backup(p).is_ok_and(|tree| tree == current)));
        }
        assert_eq!(recovery_stage_names(&lab).len(), 3);
    }

    #[test]
    fn head_witness_retention_never_prunes_uncertain_or_unavailable_state() {
        let lab = Lab::new();
        commit_fixture(&lab, 1).unwrap();
        commit_fixture(&lab, 2).unwrap();
        *lab.authority.fault.lock().unwrap() = Some(AckFault::PrepareAfter);
        assert!(commit_fixture(&lab, 3).is_err());
        let step = lab.state().pending.unwrap();
        let pending = lab.guard.step_path(&step);
        assert!(pending.exists());
        let before = recovery_stage_names(&lab);
        assert!(commit_fixture(&lab, 4).is_err());
        lab.authority.unavailable.store(true, Ordering::SeqCst);
        assert!(lab.guard.recover(&lab.reopen()).is_err());
        assert_eq!(recovery_stage_names(&lab), before);
        lab.authority.unavailable.store(false, Ordering::SeqCst);
        lab.guard.recover(&lab.reopen()).unwrap();
        assert!(pending.exists());
        assert_eq!(lab.state().current, step.next);
        commit_fixture(&lab, 4).unwrap();
        assert!(pending.exists()); // immediately preceding confirmed stage
        commit_fixture(&lab, 5).unwrap();
        assert!(!pending.exists()); // now strictly superseded
    }

    #[test]
    fn head_witness_retention_capacity_fails_closed_without_discarding_uncertain_stages() {
        let lab = Lab::new();
        let before = lab.store.read_snapshot().unwrap();
        // Repeated ambiguous pre-prepare responses may not authorize deleting
        // any same/future-sequence candidate. Admission stops at the cap.
        for n in 1..STAGE_COUNT_LIMIT {
            *lab.authority.fault.lock().unwrap() = Some(AckFault::PrepareBefore);
            assert!(commit_fixture(&lab, n as u64).is_err());
        }
        let names = recovery_stage_names(&lab);
        assert_eq!(names.len(), STAGE_COUNT_LIMIT);
        let err = commit_fixture(&lab, 99).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::StorageFull);
        assert_eq!(recovery_stage_names(&lab), names);
        assert!(lab.store.read_snapshot().unwrap() == before);
        assert_eq!(lab.state().current.seq, 0);
        assert!(lab.state().pending.is_none());
        check_stage_budget(STAGE_COUNT_LIMIT - 1, STAGE_BYTES_LIMIT - 1, Some(1)).unwrap();
        assert_eq!(
            check_stage_budget(1, STAGE_BYTES_LIMIT, Some(1))
                .unwrap_err()
                .kind(),
            io::ErrorKind::StorageFull
        );
        assert_eq!(
            check_stage_budget(STAGE_COUNT_LIMIT, 0, Some(0))
                .unwrap_err()
                .kind(),
            io::ErrorKind::StorageFull
        );
        assert!(check_stage_budget(1, u64::MAX, Some(1)).is_err());
    }

    // Reconstruct only a synthetic previously staged request to model a
    // delayed network delivery. Production recovery must never do this.
    fn abandoned_step(lab: &Lab, path: &Path) -> Transition {
        let name = path.file_name().unwrap().to_str().unwrap();
        let (seq, epoch) = lab.guard.stage_identity(name).unwrap();
        let token = Uuid::parse_str(name.split('.').nth(3).unwrap()).unwrap();
        let lock = lab.store.lock().unwrap();
        let tree = lab.guard.verified_stage(path).unwrap();
        let txn = snapshot_txn(&lab.store, &lock, tree).unwrap();
        let next = commitment(&txn, &lab.key, lab.guard.id).unwrap();
        assert_eq!(next.seq, seq);
        let prior = lab.state().current;
        let step = Transition {
            token,
            epoch,
            prior,
            next,
        };
        assert_eq!(lab.guard.step_path(&step), path);
        step
    }

    fn abandoned_paths(lab: &Lab) -> Vec<PathBuf> {
        recovery_stage_names(lab)
            .into_iter()
            .filter(|p| p != &lab.guard.genesis_path())
            .collect()
    }

    #[test]
    fn head_witness_fence_recovers_saturated_unprepared_capacity() {
        let lab = Lab::new();
        let before = lab.store.read_snapshot().unwrap();
        for n in 1..STAGE_COUNT_LIMIT {
            *lab.authority.fault.lock().unwrap() = Some(AckFault::PrepareBefore);
            assert!(commit_fixture(&lab, n as u64).is_err());
        }
        assert_eq!(
            commit_fixture(&lab, 99).unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
        let delayed: Vec<_> = abandoned_paths(&lab)
            .iter()
            .map(|p| abandoned_step(&lab, p))
            .collect();
        assert_eq!(delayed.len(), STAGE_COUNT_LIMIT - 1);
        let old = lab.state();
        lab.guard.reconcile_unprepared(&lab.reopen()).unwrap();
        assert_eq!(lab.state().current, old.current);
        assert_eq!(lab.state().epoch, old.epoch + 1);
        assert!(lab.state().pending.is_none());
        assert!(lab.store.read_snapshot().unwrap() == before);
        assert_eq!(
            recovery_stage_names(&lab),
            BTreeSet::from([lab.guard.genesis_path()])
        );
        for step in &delayed {
            assert!(lab.authority.prepare(step).is_err());
            assert!(lab.authority.finalize(step).is_err());
        }
        commit_fixture(&lab, 100).unwrap();
        assert_eq!(lab.state().current.seq, 1);
        assert_eq!(lab.state().epoch, 1);
    }

    #[test]
    fn head_witness_fence_ack_loss_and_unavailable_provider_preserve_stages() {
        for fault in [AckFault::FenceBefore, AckFault::FenceAfter] {
            let lab = Lab::new();
            *lab.authority.fault.lock().unwrap() = Some(AckFault::PrepareBefore);
            assert!(commit_fixture(&lab, 1).is_err());
            let delayed = abandoned_step(&lab, &abandoned_paths(&lab)[0]);
            let before = recovery_stage_names(&lab);
            lab.authority.unavailable.store(true, Ordering::SeqCst);
            assert!(lab.guard.reconcile_unprepared(&lab.store).is_err());
            assert_eq!(recovery_stage_names(&lab), before);
            lab.authority.unavailable.store(false, Ordering::SeqCst);
            *lab.authority.fault.lock().unwrap() = Some(fault);
            assert!(lab.guard.reconcile_unprepared(&lab.store).is_err());
            assert_eq!(recovery_stage_names(&lab), before);
            assert_eq!(lab.state().epoch, u64::from(fault == AckFault::FenceAfter));
            lab.guard.reconcile_unprepared(&lab.reopen()).unwrap();
            assert!(lab.authority.prepare(&delayed).is_err());
            assert!(abandoned_paths(&lab).is_empty());
            assert_eq!(lab.state().current.seq, 0);
            commit_fixture(&lab, 2).unwrap();
            assert_eq!(lab.state().current.seq, 1);
        }
    }

    #[test]
    fn head_witness_fence_and_delayed_prepare_have_exactly_one_winner() {
        let lab = Lab::new();
        *lab.authority.fault.lock().unwrap() = Some(AckFault::PrepareBefore);
        assert!(commit_fixture(&lab, 1).is_err());
        let path = abandoned_paths(&lab).remove(0);
        let delayed = abandoned_step(&lab, &path);
        let before = lab.state();
        let barrier = Barrier::new(2);
        let (prepare, fence) = thread::scope(|s| {
            let a = s.spawn(|| {
                barrier.wait();
                lab.authority.prepare(&delayed)
            });
            let b = s.spawn(|| {
                barrier.wait();
                lab.guard.reconcile_unprepared(&lab.store)
            });
            (a.join().unwrap(), b.join().unwrap())
        });
        assert_ne!(prepare.is_ok(), fence.is_ok());
        if prepare.is_ok() {
            assert_eq!(lab.state().pending, Some(delayed.clone()));
            assert_eq!(lab.state().epoch, before.epoch);
            assert!(path.exists());
            assert!(lab.guard.reconcile_unprepared(&lab.store).is_err());
            assert!(path.exists());
            lab.guard.recover(&lab.reopen()).unwrap();
            assert_eq!(lab.state().current, delayed.next);
        } else {
            assert_eq!(lab.state().current, before.current);
            assert_eq!(lab.state().epoch, before.epoch + 1);
            assert!(!path.exists());
            assert!(lab.authority.prepare(&delayed).is_err());
        }
    }

    #[test]
    fn head_witness_fence_never_cancels_prepared_or_wraps_epoch() {
        let lab = Lab::new();
        *lab.authority.fault.lock().unwrap() = Some(AckFault::PrepareAfter);
        assert!(commit_fixture(&lab, 1).is_err());
        let pending = lab.state();
        let paths = recovery_stage_names(&lab);
        assert!(lab.guard.reconcile_unprepared(&lab.store).is_err());
        assert!(lab
            .authority
            .fence(&pending.current, pending.epoch)
            .is_err());
        assert_eq!(lab.state(), pending);
        assert_eq!(recovery_stage_names(&lab), paths);
        lab.guard.recover(&lab.reopen()).unwrap();
        let state = lab.state();
        let mut exhausted = Snapshot {
            epoch: u64::MAX,
            ..state
        };
        let copy = exhausted.clone();
        let head = exhausted.current.clone();
        assert!(exhausted.fence(&head, u64::MAX).is_err());
        assert_eq!(exhausted, copy);
    }

    #[test]
    fn head_witness_retention_unknown_stage_blocks_and_partial_retirement_resumes() {
        let lab = Lab::new();
        commit_fixture(&lab, 1).unwrap();
        commit_fixture(&lab, 2).unwrap();
        let names = recovery_stage_names(&lab);
        let retired = names
            .iter()
            .find(|p| {
                p.file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .starts_with("stage.1.")
            })
            .unwrap();
        // Simulate process loss part way through deleting an authenticated,
        // already superseded fixture stage. Its name remains the proof.
        fs::remove_file(retired.join(crate::MANIFEST)).unwrap();
        let unknown = lab.guard.stages.join("unrecognized");
        private_dir(&unknown).unwrap();
        let before = recovery_stage_names(&lab);
        assert!(commit_fixture(&lab, 3).is_err());
        assert_eq!(recovery_stage_names(&lab), before);
        assert_eq!(lab.state().current.seq, 2);
        fs::remove_dir(&unknown).unwrap();
        commit_fixture(&lab, 3).unwrap();
        assert!(!retired.exists());
        assert_eq!(lab.state().current.seq, 3);
        // Tamper only the authenticated name of a future-stage candidate.
        *lab.authority.fault.lock().unwrap() = Some(AckFault::PrepareBefore);
        assert!(commit_fixture(&lab, 4).is_err());
        let future = recovery_stage_names(&lab)
            .into_iter()
            .find(|p| {
                p.file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .starts_with("stage.4.")
            })
            .unwrap();
        let tampered = future.with_file_name(format!(
            "{}x",
            future.file_name().unwrap().to_str().unwrap()
        ));
        fs::rename(&future, &tampered).unwrap();
        let before = recovery_stage_names(&lab);
        assert!(commit_fixture(&lab, 4).is_err());
        assert_eq!(recovery_stage_names(&lab), before);
    }

    #[test]
    fn head_witness_stale_store_and_missing_guard_refuse_replay() {
        let lab = Lab::new();
        let id = Uuid::new_v4();
        let intent = lab.intent(id);
        let permit = match lab.reserve(&lab.store, &intent).unwrap() {
            Admission::Reserved(p) => p,
            a => panic!("{a:?}"),
        };
        assert_eq!(lab.state().current.seq, 1);
        assert!(lab
            .key
            .begin_dispatch(&lab.store, permit, LEASE, |_| Ok(()))
            .unwrap());
        assert_eq!(lab.state().current.seq, 2);
        assert!(lab
            .key
            .mark_quiesced(&lab.store, &intent, OWNER, LEASE, |_| Ok(()))
            .unwrap());
        let proof = lab
            .key
            .evidence_digest(&intent, OWNER, &json!({"synthetic_readback":true}))
            .unwrap();
        assert_eq!(
            lab.key
                .confirm(&lab.store, &intent, OWNER, &proof, |_| Ok(()))
                .unwrap(),
            Settlement::Verified
        );
        assert_eq!(lab.state().current.seq, 4);
        assert_eq!(
            lab.key
                .terminal_receipt(&lab.store, id, OWNER, |_| Ok(()))
                .unwrap(),
            Some(TerminalReceipt::Verified)
        );
        let latest = lab.store.read_snapshot().unwrap();
        lab.rollback_fixture(&lab.genesis);
        // Old anchor/MAC is still genuinely valid; witness independently denies.
        let lock = lab.store.lock().unwrap();
        lab.key
            .verify(&snapshot_txn(&lab.store, &lock, lab.store.read_snapshot().unwrap()).unwrap())
            .unwrap();
        drop(lock);
        assert!(lab.reserve(&lab.reopen(), &intent).is_err());
        assert!(lab.guard.recover(&lab.reopen()).is_err());
        assert_eq!(lab.state().current.seq, 4);
        let plain = StateStore::open(&lab.store.root).unwrap();
        assert!(plain.begin().is_err());
        assert!(plain.begin_read().is_err());
        lab.rollback_fixture(&latest);
        lab.guard.recover(&lab.reopen()).unwrap();
        assert_eq!(
            lab.reserve(&lab.reopen(), &intent).unwrap(),
            Admission::Verified
        );
    }

    #[test]
    fn head_witness_ack_and_publication_faults_never_issue_permit() {
        for (ack, local, advanced, pending) in [
            (Some(AckFault::PrepareBefore), None, false, false),
            (Some(AckFault::PrepareAfter), None, false, true),
            (None, Some(LocalFault::BeforePublish), false, true),
            (None, Some(LocalFault::AfterPublish), true, true),
            (Some(AckFault::FinalizeBefore), None, true, true),
            (Some(AckFault::FinalizeAfter), None, true, false),
        ] {
            let lab = Lab::new();
            let id = Uuid::new_v4();
            let intent = lab.intent(id);
            *lab.authority.fault.lock().unwrap() = ack;
            *lab.guard.fault.lock().unwrap() = local;
            assert!(
                lab.reserve(&lab.store, &intent).is_err(),
                "must not return permit after {ack:?}/{local:?}"
            );
            let actual = lab.store.read_snapshot().unwrap();
            assert_eq!(actual != lab.genesis, advanced);
            assert_eq!(lab.state().pending.is_some(), pending);
            if pending {
                assert!(lab.reserve(&lab.reopen(), &intent).is_err());
            }
            // Replacement caller has no old in-process dispatch permit.
            lab.guard.recover(&lab.reopen()).unwrap();
            let expected = if advanced || pending { 1 } else { 0 };
            assert_eq!(lab.state().current.seq, expected);
            assert!(lab.state().pending.is_none());
            if expected == 1 {
                assert_eq!(
                    lab.reserve(&lab.reopen(), &intent).unwrap(),
                    Admission::Pending
                );
                let recovered = lab
                    .key
                    .recover(&lab.reopen(), id, OWNER, |_| Ok(()))
                    .unwrap()
                    .unwrap();
                assert!(!recovered.dispatched);
            } else {
                assert!(matches!(
                    lab.reserve(&lab.reopen(), &intent).unwrap(),
                    Admission::Reserved(_)
                ));
            }
        }
    }

    #[test]
    fn head_witness_pending_missing_tampered_and_unavailable_deny() {
        let lab = Lab::new();
        let intent = lab.intent(Uuid::new_v4());
        lab.authority.unavailable.store(true, Ordering::SeqCst);
        assert!(lab.reserve(&lab.store, &intent).is_err());
        assert!(lab.guard.recover(&lab.reopen()).is_err());
        lab.authority.unavailable.store(false, Ordering::SeqCst);
        *lab.authority.fault.lock().unwrap() = Some(AckFault::PrepareAfter);
        assert!(lab.reserve(&lab.store, &intent).is_err());
        let step = lab.state().pending.unwrap();
        let stage = lab.guard.step_path(&step);
        let saved = lab.dir.join("held-stage");
        fs::rename(&stage, &saved).unwrap();
        assert!(lab.guard.recover(&lab.reopen()).is_err());
        std::os::unix::fs::symlink(&saved, &stage).unwrap();
        assert!(lab.guard.recover(&lab.reopen()).is_err());
        fs::remove_file(&stage).unwrap();
        // A separately valid backup of the PREDECESSOR cannot stand in for
        // prepared successor material, even with a correct manifest.
        lab.store.backup(&stage, &lab.genesis).unwrap();
        assert!(lab.guard.recover(&lab.reopen()).is_err());
        assert_eq!(lab.state().pending, Some(step));
        fs::remove_dir_all(&stage).unwrap();
        fs::rename(&saved, &stage).unwrap();
        lab.guard.recover(&lab.reopen()).unwrap();
        assert_eq!(
            lab.reserve(&lab.reopen(), &intent).unwrap(),
            Admission::Pending
        );
    }

    #[test]
    fn head_witness_two_local_copies_cas_one_winner() {
        let lab = Lab::new();
        let mut clone = StateStore::open(lab.dir.join("clone")).unwrap();
        {
            let _lock = clone.lock().unwrap();
            clone.publish(&lab.genesis, None, || Ok(())).unwrap();
        }
        clone.head_witness = Some(lab.guard.clone());
        let a = lab.intent(Uuid::new_v4());
        let b = lab.intent(Uuid::new_v4());
        let barrier = Barrier::new(2);
        let (x, y) = thread::scope(|s| {
            let one = s.spawn(|| {
                lab.key.reserve(&lab.store, &a, OWNER, LEASE, |_| {
                    barrier.wait();
                    Ok(())
                })
            });
            let two = s.spawn(|| {
                lab.key.reserve(&clone, &b, OWNER, LEASE, |_| {
                    barrier.wait();
                    Ok(())
                })
            });
            (one.join().unwrap(), two.join().unwrap())
        });
        let wins = usize::from(matches!(x, Ok(Admission::Reserved(_))))
            + usize::from(matches!(y, Ok(Admission::Reserved(_))));
        assert_eq!(wins, 1);
        assert!(x.is_err() || y.is_err());
        assert_eq!(lab.state().current.seq, 1);
        assert!(lab.state().pending.is_none());
        assert_ne!(lab.store.begin_read().is_ok(), clone.begin_read().is_ok());
    }

    // Disk-backed witness TEST DOUBLE: only commitments live in this other
    // fixture root. It survives the client's SIGKILL, but is on the same
    // development filesystem and is NOT an independent production domain.
    struct DiskAuthority {
        store: StateStore,
        stop: Option<(String, PathBuf)>,
    }

    impl DiskAuthority {
        fn decode(t: &Txn) -> io::Result<Snapshot> {
            let raw = t
                .get("", "witness.json")?
                .ok_or_else(|| invalid("fixture witness missing"))?;
            let v: Value = serde_json::from_slice(raw)?;
            parse_snapshot(&v)
        }
        fn open(dir: &std::path::Path, stop: Option<(String, PathBuf)>) -> io::Result<Self> {
            let path = dir.join("witness");
            if !fs::symlink_metadata(&path)?.is_dir() {
                return Err(invalid("fixture witness root missing"));
            }
            let store = StateStore::open(path)?;
            Ok(Self { store, stop })
        }
        fn stop_at(&self, phase: &str) -> io::Result<()> {
            if let Some((wanted, ready)) = &self.stop {
                if wanted == phase {
                    crate::write_file(ready, 0o600, phase.as_bytes())?;
                    loop {
                        thread::park();
                    }
                }
            }
            Ok(())
        }
        fn update(&self, change: impl FnOnce(&mut Snapshot) -> io::Result<()>) -> io::Result<()> {
            let mut t = self.store.begin()?;
            let mut state = Self::decode(&t)?;
            change(&mut state)?;
            t.put(
                "",
                "witness.json",
                serde_json::to_vec(&snapshot_value(&state))?,
            )?;
            t.commit()
        }
    }
    impl Witness for DiskAuthority {
        fn read(&self, store: Uuid) -> io::Result<Snapshot> {
            let txn = self.store.begin_read()?;
            let state = Self::decode(&txn)?;
            if state.current.store != store {
                return Err(invalid("witness identity mismatch"));
            }
            Ok(state)
        }
        fn fence(&self, head: &Head, epoch: u64) -> io::Result<()> {
            self.update(|s| s.fence(head, epoch))
        }
        fn prepare(&self, step: &Transition) -> io::Result<()> {
            self.stop_at("before-prepare")?;
            self.update(|s| s.prepare(step))?;
            self.stop_at("prepared")
        }
        fn finalize(&self, step: &Transition) -> io::Result<()> {
            self.stop_at("published")?;
            self.update(|s| s.finalize(step))?;
            self.stop_at("finalized")
        }
    }

    fn disk_guard(
        dir: &std::path::Path,
        id: Uuid,
        key: Arc<NativeIntentKey>,
        stop: Option<(String, PathBuf)>,
    ) -> (StateStore, Arc<Guard>) {
        let guard = Arc::new(Guard {
            id,
            key,
            witness: Arc::new(DiskAuthority::open(dir, stop.clone()).unwrap()),
            stages: dir.join("stages"),
            fault: Mutex::new(None),
            backup_stop: stop,
        });
        let mut store = StateStore::open(dir.join("state")).unwrap();
        store.head_witness = Some(guard.clone());
        (store, guard)
    }

    #[test]
    fn head_witness_fence_disk_provider_reopen_rejects_delayed_prepare() {
        let lab = Lab::new();
        *lab.authority.fault.lock().unwrap() = Some(AckFault::PrepareBefore);
        assert!(commit_fixture(&lab, 1).is_err());
        let step = abandoned_step(&lab, &abandoned_paths(&lab)[0]);
        let witness = StateStore::open(lab.dir.join("witness")).unwrap();
        let mut t = witness.begin().unwrap();
        t.put(
            "",
            "witness.json",
            serde_json::to_vec(&snapshot_value(&lab.state())).unwrap(),
        )
        .unwrap();
        t.commit().unwrap();
        drop(witness);
        let (store, guard) = disk_guard(&lab.dir, lab.guard.id, lab.key.clone(), None);
        guard.reconcile_unprepared(&store).unwrap();
        drop(store);
        drop(guard);
        let (reopened, guard) = disk_guard(&lab.dir, lab.guard.id, lab.key.clone(), None);
        assert_eq!(guard.get().unwrap().epoch, 1);
        assert_eq!(guard.get().unwrap().current, step.prior);
        assert!(guard.witness.prepare(&step).is_err());
        assert!(abandoned_paths(&lab).is_empty());
        let mut tx = reopened.begin().unwrap();
        tx.put("lease", "fixture.json", b"2".to_vec()).unwrap();
        tx.commit().unwrap();
        assert_eq!(guard.get().unwrap().current.seq, 1);
        assert_eq!(guard.get().unwrap().epoch, 1);
    }

    #[test]
    fn head_witness_process_child() {
        let Some(dir) = std::env::var_os("REACH_HEAD_WITNESS_FIXTURE_ROOT") else {
            return;
        };
        let dir = PathBuf::from(dir);
        let id = Uuid::parse_str(&std::env::var("REACH_HEAD_WITNESS_FIXTURE_ID").unwrap()).unwrap();
        let request =
            Uuid::parse_str(&std::env::var("REACH_HEAD_WITNESS_FIXTURE_REQUEST").unwrap()).unwrap();
        let phase = std::env::var("REACH_HEAD_WITNESS_FIXTURE_PHASE").unwrap();
        let key = Arc::new(NativeIntentKey::from_state_key(&[42; 32]));
        let (store, _guard) = disk_guard(&dir, id, key.clone(), Some((phase, dir.join("ready"))));
        let intent = derive_fixture(&key, &store, request);
        key.reserve(&store, &intent, OWNER, LEASE, |_| Ok(()))
            .unwrap();
        panic!("fixture failed to stop before returning permit");
    }

    #[test]
    fn head_witness_actual_client_process_death() {
        use std::{
            process::{Command, Stdio},
            time::{Duration, Instant},
        };
        for phase in [
            "backup-created",
            "backup-synced",
            "backup-renamed",
            "before-prepare",
            "prepared",
            "published",
            "finalized",
        ] {
            let lab = Lab::new();
            let witness = StateStore::open(lab.dir.join("witness")).unwrap();
            let mut t = witness.begin().unwrap();
            t.put(
                "",
                "witness.json",
                serde_json::to_vec(&snapshot_value(&lab.state())).unwrap(),
            )
            .unwrap();
            t.commit().unwrap();
            let (store, guard) = disk_guard(&lab.dir, lab.guard.id, lab.key.clone(), None);
            let request = Uuid::new_v4();
            let intent = derive_fixture(&lab.key, &store, request);
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "head_witness_candidate::tests::head_witness_process_child",
                ])
                .env("REACH_HEAD_WITNESS_FIXTURE_ROOT", &lab.dir)
                .env("REACH_HEAD_WITNESS_FIXTURE_ID", guard.id.to_string())
                .env("REACH_HEAD_WITNESS_FIXTURE_REQUEST", request.to_string())
                .env("REACH_HEAD_WITNESS_FIXTURE_PHASE", phase)
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let ready = lab.dir.join("ready");
            let start = Instant::now();
            while !ready.exists() && start.elapsed() < Duration::from_secs(15) {
                if child.try_wait().unwrap().is_some() {
                    panic!("child exited before {phase}");
                }
                thread::sleep(Duration::from_millis(5));
            }
            let witnessed = ready.exists();
            child.kill().unwrap();
            assert!(!child.wait().unwrap().success());
            assert!(witnessed, "child did not reach {phase}");
            let (reopened, guard) = disk_guard(&lab.dir, guard.id, lab.key.clone(), None);
            let remote = guard.get().unwrap();
            assert_eq!(
                remote.pending.is_some(),
                matches!(phase, "prepared" | "published")
            );
            assert_eq!(remote.current.seq, if phase == "finalized" { 1 } else { 0 });
            assert_eq!(
                reopened.read_snapshot().unwrap() != lab.genesis,
                matches!(phase, "published" | "finalized")
            );
            guard.recover(&reopened).unwrap();
            if matches!(
                phase,
                "backup-created" | "backup-synced" | "backup-renamed" | "before-prepare"
            ) {
                // Both the unfinished authenticated building and the complete
                // but never-prepared backup must survive until a confirmed fence.
                let stages = abandoned_paths(&lab);
                assert_eq!(stages.len(), 1);
                let name = stages[0].file_name().unwrap().to_str().unwrap();
                assert_eq!(
                    name.starts_with("building."),
                    matches!(phase, "backup-created" | "backup-synced")
                );
                assert!(guard.stage_identity(name).is_ok());
                assert_eq!(guard.get().unwrap().epoch, 0);
                guard.reconcile_unprepared(&reopened).unwrap();
                assert!(abandoned_paths(&lab).is_empty());
                assert_eq!(guard.get().unwrap().epoch, 1);
                assert!(matches!(
                    lab.reserve(&reopened, &intent).unwrap(),
                    Admission::Reserved(_)
                ));
            } else {
                assert_eq!(lab.reserve(&reopened, &intent).unwrap(), Admission::Pending);
                let r = lab
                    .key
                    .recover(&reopened, request, OWNER, |_| Ok(()))
                    .unwrap()
                    .unwrap();
                assert!(!r.dispatched);
            }
            assert_eq!(guard.get().unwrap().current.seq, 1);
            assert!(guard.get().unwrap().pending.is_none());
        }
    }

    #[test]
    fn head_witness_same_sequence_different_lease_and_missing_identity_deny() {
        let lab = Lab::new();
        let intent = lab.intent(Uuid::new_v4());
        let mut t = lab.store.begin().unwrap();
        t.put("lease", "fixture.json", b"1".to_vec()).unwrap();
        t.commit().unwrap();
        let latest = lab.store.read_snapshot().unwrap();
        let mut changed = latest.clone();
        changed
            .get_mut(std::path::Path::new("lease/fixture.json"))
            .unwrap()
            .bytes = Some(b"2".to_vec());
        lab.rollback_fixture(&changed);
        assert!(lab.reserve(&lab.reopen(), &intent).is_err());
        assert!(lab.guard.recover(&lab.reopen()).is_err());
        let mut missing = latest.clone();
        missing.retain(|p, _| !p.starts_with(NS));
        lab.rollback_fixture(&missing);
        assert!(lab.reserve(&lab.reopen(), &intent).is_err());
        assert!(lab.guard.recover(&lab.reopen()).is_err());
        lab.rollback_fixture(&latest);
        lab.guard.recover(&lab.reopen()).unwrap();
        assert_eq!(lab.state().current.seq, 1);
        assert!(matches!(
            lab.reserve(&lab.reopen(), &intent).unwrap(),
            Admission::Reserved(_)
        ));
    }

    #[test]
    fn head_witness_dispatch_ack_loss_never_reissues_permit() {
        let lab = Lab::new();
        let id = Uuid::new_v4();
        let intent = lab.intent(id);
        let permit = match lab.reserve(&lab.store, &intent).unwrap() {
            Admission::Reserved(p) => p,
            a => panic!("{a:?}"),
        };
        *lab.authority.fault.lock().unwrap() = Some(AckFault::FinalizeAfter);
        assert!(lab
            .key
            .begin_dispatch(&lab.store, permit, LEASE, |_| Ok(()))
            .is_err());
        lab.guard.recover(&lab.reopen()).unwrap();
        let recovered = lab
            .key
            .recover(&lab.reopen(), id, OWNER, |_| Ok(()))
            .unwrap()
            .unwrap();
        assert!(recovered.dispatched);
        assert!(!recovered.quiesced);
        assert_eq!(
            lab.reserve(&lab.reopen(), &intent).unwrap(),
            Admission::Pending
        );
        // No manufactured quiescence or upstream effect proof is returned.
        assert_eq!(
            lab.key
                .terminal_receipt(&lab.reopen(), id, OWNER, |_| Ok(()))
                .unwrap(),
            None
        );
        assert_eq!(lab.state().current.seq, 2);
    }
}
