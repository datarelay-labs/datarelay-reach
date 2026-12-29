//! Durable native write admission, built on the Core's existing StateStore.
//! This is not an authorization or dispatch API. The trusted Core must derive
//! scope/target/intent digests, hold the current native lease, and verify target
//! readback before settling. Never dispatch on an error or Existing outcome.
use crate::{invalid, StateStore, Txn};
use serde_json::{json, Value};
use sha2::Sha256;
use std::{io, path::PathBuf};
use uuid::Uuid;

#[path = "lifecycle.rs"]
mod lifecycle;
use lifecycle::{seconds, RequestClock};
#[path = "rekey.rs"]
mod rekey;

const NS: &str = "native-intents";
pub(super) fn namespace_present(txn: &Txn) -> bool {
    txn.tree.keys().any(|path| path.starts_with(NS))
}

const FILE: &str = "ledger.json";
const MAX_RECORDS: usize = 4096;
const LEGACY_MAX_BYTES: usize = 2 * 1024 * 1024;
const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_HISTORY_BYTES: usize = 64 * 1024 * 1024;
const MAX_HISTORY_RECORDS: usize = 100_000;
const MAX_HISTORY_WORKFLOWS: usize = 32_768;
// Maximum encoded recovery: 65,536 canonical u8 values (four bytes each),
// 21 bounded metadata strings (at most two bytes per input byte), AEAD,
// hex expansion, record envelope, and the terminal transition margin.
const CHILD_HEADROOM: usize = 640 * 1024;
const ARCHIVE_PREFIX: &str = "archive-";
// A terminal proof replaces JSON null with a quoted 64-digit digest (+62).
// Phase names can grow by at most two bytes. Reserve this space for every
// unresolved row, plus an encrypted assigned-ID receipt (128 bytes + AEAD overhead, hex encoded).
const TRANSITION_HEADROOM: usize = 416;
const HISTORY_MAC: &str = "history-v1";
const MAX_WORKFLOWS: usize = 128;
const MAX_WORKFLOW_INPUT: usize = 65536;
const MAX_WORKFLOW_PREVIEW: usize = 4096;
const WORKFLOW_HEADROOM: usize = 2 * MAX_WORKFLOW_PREVIEW + 256;

// Parent checkpoints are part of the same authenticated history, not a second ledger.
// v8 is deliberately unreadable by earlier binaries.
fn workflow_rows(data: &Value) -> io::Result<Vec<Value>> {
    if data["version"] != 8 {
        return if data.get("workflows").is_none() {
            Ok(vec![])
        } else {
            Err(invalid("unexpected native workflow history"))
        };
    }
    let rows = data["workflows"]
        .as_array()
        .filter(|r| !r.is_empty() && r.len() <= MAX_HISTORY_WORKFLOWS)
        .ok_or_else(|| invalid("invalid native workflow history"))?;
    validate_workflow_rows(rows)?;
    Ok(rows.clone())
}

fn validate_workflow_rows(rows: &[Value]) -> io::Result<()> {
    let mut ids = std::collections::HashSet::new();
    for row in rows {
        if row.as_object().is_none_or(|o| o.len() != 6)
            || !digest(field(row, "owner")?)
            || !matches!(row["sequence"].as_u64(), Some(0 | 1))
        {
            return Err(invalid("invalid native workflow record"));
        }
        for name in ["request", "create", "replace"] {
            let id = Uuid::parse_str(field(row, name)?)
                .map_err(|_| invalid("invalid native workflow id"))?;
            if id.is_nil() || id.to_string() != field(row, name)? || !ids.insert(id) {
                return Err(invalid("duplicate native workflow id"));
            }
        }
        let ciphertext = field(row, "sealed")?;
        if !(58..=2 * (MAX_WORKFLOW_INPUT + MAX_WORKFLOW_PREVIEW + 128)).contains(&ciphertext.len())
            || ciphertext.len() % 2 != 0
            || !ciphertext
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(invalid("invalid encrypted native workflow"));
        }
    }
    Ok(())
}
#[cfg(test)]
fn stored_workflows(txn: &Txn) -> io::Result<Vec<Value>> {
    Ok(load_history(txn)?.workflows)
}
#[cfg(test)]
fn with_workflows(bytes: Vec<u8>, rows: &[Value]) -> io::Result<Vec<u8>> {
    if rows.is_empty() {
        return Ok(bytes);
    }
    let mut data: Value = serde_json::from_slice(&bytes)?;
    data["version"] = json!(8);
    data["workflows"] = json!(rows);
    workflow_rows(&data)?;
    Ok(serde_json::to_vec(&data)?)
}
fn workflow_headroom(rows: &[Value]) -> usize {
    rows.iter()
        .filter(|r| r["sequence"] == 0)
        .count()
        .saturating_mul(WORKFLOW_HEADROOM)
}

// Terminal parents and their children move together. An abandoned create
// permanently consumes the parent and both child IDs; a pending/manual-ack
// record never becomes cold. Retain exact encrypted inputs and receipts so
// recovery still performs current readback rather than trusting stale success.
// A shared placement plan is used by both the reader and writer. The
// reader checks source membership without cloning every JSON row or building
// a second archive tree just to compare equality.
struct ArchivePlacements {
    records: Vec<Option<u8>>,
    workflows: Vec<Option<u8>>,
}
fn archive_bucket(id: &str) -> io::Result<u8> {
    use sha2::Digest;
    let id = Uuid::parse_str(id).map_err(|_| invalid("invalid archive id"))?;
    Ok(Sha256::digest(id.as_bytes())[0])
}
fn archive_name(bucket: u8) -> String {
    format!("{ARCHIVE_PREFIX}{bucket:02x}.json")
}
fn archive_placements(rows: &[Value], workflows: &[Value]) -> io::Result<ArchivePlacements> {
    let facts = rows
        .iter()
        .map(|row| Ok((field(row, "request")?, field(row, "phase")?)))
        .collect::<io::Result<Vec<_>>>()?;
    archive_placements_facts(&facts, workflows)
}

fn archive_placements_facts(
    rows: &[(&str, &str)],
    workflows: &[Value],
) -> io::Result<ArchivePlacements> {
    use std::collections::HashMap;
    let by_id: HashMap<_, _> = rows.iter().copied().collect();
    let mut groups = HashMap::new();
    let mut workflow_buckets = Vec::with_capacity(workflows.len());
    for row in workflows {
        let create = field(row, "create")?;
        let replace = field(row, "replace")?;
        let c = by_id.get(create).copied();
        let r = by_id.get(replace).copied();
        let terminal = (c == Some("cancelled") && !by_id.contains_key(replace))
            || (c == Some("verified") && matches!(r, Some("verified" | "cancelled")));
        let bucket = if terminal {
            Some(archive_bucket(field(row, "request")?)?)
        } else {
            None
        };
        groups.insert(create, bucket);
        groups.insert(replace, bucket);
        workflow_buckets.push(bucket);
    }
    let mut record_buckets = Vec::with_capacity(rows.len());
    for &(id, phase) in rows {
        let dest = match groups.get(id) {
            Some(bucket) => *bucket,
            None if matches!(phase, "verified" | "cancelled") => Some(archive_bucket(id)?),
            _ => None,
        };
        record_buckets.push(dest);
    }
    Ok(ArchivePlacements {
        records: record_buckets,
        workflows: workflow_buckets,
    })
}
fn archive_partition(
    mut data: Value,
) -> io::Result<(Value, std::collections::BTreeMap<String, Value>)> {
    use std::collections::BTreeMap;
    let workflows = workflow_rows(&data)?;
    let rows = std::mem::take(
        data["records"]
            .as_array_mut()
            .ok_or_else(|| invalid("invalid history rows"))?,
    );
    let places = archive_placements(&rows, &workflows)?;
    let mut hot_records = vec![];
    let mut hot_workflows = vec![];
    let mut cold: BTreeMap<u8, Value> = BTreeMap::new();
    for (row, dest) in rows.into_iter().zip(places.records) {
        if let Some(bucket) = dest {
            cold.entry(bucket)
                .or_insert_with(|| json!({"records":[],"workflows":[]}))["records"]
                .as_array_mut()
                .unwrap()
                .push(row);
        } else {
            hot_records.push(row);
        }
    }
    for (row, dest) in workflows.into_iter().zip(places.workflows) {
        if let Some(bucket) = dest {
            cold.entry(bucket)
                .or_insert_with(|| json!({"records":[],"workflows":[]}))["workflows"]
                .as_array_mut()
                .unwrap()
                .push(row);
        } else {
            hot_workflows.push(row);
        }
    }
    let mut hot = json!({"version":9,"archive":{}});
    hot["records"] = Value::Array(hot_records);
    hot["workflows"] = Value::Array(hot_workflows);
    Ok((
        hot,
        cold.into_iter()
            .map(|(bucket, part)| (archive_name(bucket), part))
            .collect(),
    ))
}

pub(super) fn is_history_json(path: &std::path::Path) -> bool {
    path.parent() == Some(std::path::Path::new(NS))
        && path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| {
                name == FILE || (name.starts_with(ARCHIVE_PREFIX) && name.ends_with(".json"))
            })
}

// A single immutable transaction supplies the original bytes. Visit a
// segment only after checking its authenticated manifest entry and limits.
// A projected receipt is returned only after the complete scan succeeds.
fn visit_history(
    txn: &Txn,
    mut visit: impl FnMut(Value, u64, Option<u8>) -> io::Result<()>,
) -> io::Result<bool> {
    use sha2::Digest;
    let Some(bytes) = txn.get(NS, FILE)? else {
        visit(json!({"version":5,"records":[]}), 5, None)?;
        return Ok(false);
    };
    let mut root = txn.decode_native_json(NS, FILE)?;
    let archive_files: Vec<_> = txn
        .keys(NS)?
        .into_iter()
        .filter(|k| k.starts_with(ARCHIVE_PREFIX))
        .collect();
    if root["version"] != 9 {
        if bytes.len() > LEGACY_MAX_BYTES || !archive_files.is_empty() {
            return Err(invalid(
                "unexpected native archive or legacy history too large",
            ));
        }
        if root["records"]
            .as_array()
            .is_none_or(|r| r.len() > MAX_RECORDS)
            || root
                .get("workflows")
                .is_some_and(|w| w.as_array().is_none_or(|r| r.len() > MAX_WORKFLOWS))
        {
            return Err(invalid("invalid legacy history capacity"));
        }
        let version = root["version"].as_u64();
        if root
            .as_object()
            .is_none_or(|o| o.len() != if version == Some(8) { 3 } else { 2 })
            || !matches!(version, Some(5..=8))
        {
            return Err(invalid("invalid native intent ledger version"));
        }
        // Preserve legacy's exact presence and nonempty workflow rules.
        workflow_rows(&root)?;
        visit(root, version.unwrap(), None)?;
        return Ok(false);
    }
    if bytes.len() > MAX_BYTES
        || root.as_object().is_none_or(|o| o.len() != 4)
        || root["records"]
            .as_array()
            .is_none_or(|r| r.len() > MAX_RECORDS)
        || root["workflows"]
            .as_array()
            .is_none_or(|r| r.len() > MAX_WORKFLOWS)
    {
        return Err(invalid("invalid native active history"));
    }
    let manifest_value = root
        .as_object_mut()
        .unwrap()
        .remove("archive")
        .ok_or_else(|| invalid("invalid native archive manifest"))?;
    let manifest = manifest_value
        .as_object()
        .ok_or_else(|| invalid("invalid native archive manifest"))?;
    if manifest.len() > 256
        || archive_files.len() != manifest.len()
        || !archive_files.iter().all(|k| manifest.contains_key(k))
    {
        return Err(invalid("native archive inventory mismatch"));
    }
    // Effective v7/v8 record constraints are identical for v9, regardless
    // of whether the complete history has any workflow rows.
    let mut record_count = root["records"].as_array().unwrap().len();
    let mut workflow_count = root["workflows"].as_array().unwrap().len();
    visit(root, 8, None)?;
    let mut total = bytes.len();
    for (name, hash) in manifest {
        if name.len() != 15
            || !name.starts_with(ARCHIVE_PREFIX)
            || !name.ends_with(".json")
            || !name.as_bytes()[8..10]
                .iter()
                .copied()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(invalid("invalid native archive name"));
        }
        let part = txn
            .get(NS, name)?
            .ok_or_else(|| invalid("native archive missing"))?;
        total = total.saturating_add(part.len());
        if total > MAX_HISTORY_BYTES
            || hash.as_str() != Some(&format!("{:x}", Sha256::digest(part)))
        {
            return Err(invalid("native archive authentication failed"));
        }
        let bucket = u8::from_str_radix(&name[8..10], 16)
            .map_err(|_| invalid("invalid native archive name"))?;
        let segment = txn.decode_native_json(NS, name)?;
        if segment.as_object().is_none_or(|o| o.len() != 2) {
            return Err(invalid("invalid native archive segment"));
        }
        let rows = segment["records"]
            .as_array()
            .ok_or_else(|| invalid("invalid native archive rows"))?;
        let workflows = segment["workflows"]
            .as_array()
            .ok_or_else(|| invalid("invalid native archive rows"))?;
        if rows
            .iter()
            .any(|r| !matches!(r["phase"].as_str(), Some("verified" | "cancelled")))
        {
            return Err(invalid("unresolved native archive record"));
        }
        record_count = record_count.saturating_add(rows.len());
        workflow_count = workflow_count.saturating_add(workflows.len());
        if record_count > MAX_HISTORY_RECORDS || workflow_count > MAX_HISTORY_WORKFLOWS {
            return Err(invalid("native retained history capacity"));
        }
        if rows.is_empty() && workflows.is_empty() {
            return Err(invalid("invalid native history partition"));
        }
        visit(segment, 8, Some(bucket))?;
    }
    Ok(true)
}

/// How full the history of writes is, in percent of the nearest of its limits. Nothing is ever dropped from it (a request that was
/// used once must never run again), so whoever runs the deployment has to know long before it is full and writes stop.
pub fn history_percent(txn: &Txn) -> io::Result<u64> {
    let mut bytes = 0;
    for key in txn.keys(NS)? {
        bytes += txn.get(NS, &key)?.map_or(0, <[u8]>::len);
    }
    let mut records = 0;
    visit_history(txn, |data, _, _| {
        records += data["records"].as_array().map_or(0, Vec::len);
        Ok(())
    })?;
    Ok((bytes * 100 / MAX_HISTORY_BYTES).max(records * 100 / MAX_HISTORY_RECORDS) as u64)
}

fn workflow_child(row: &Value, request: Uuid) -> Option<&'static str> {
    let id = request.to_string();
    if row["create"] == id {
        Some("query.saved.create")
    } else if row["replace"] == id {
        Some("ath.definition.schedule")
    } else {
        None
    }
}

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Scope is the stable authorized actor/site/account/tenant identity, not a
/// transient connection. Target identifies the same native resource across
/// actors. Intent covers the operation, schema/build revision and exact input.
/// The trusted caller must derive these using domain-separated digests; no
/// plaintext request payload, credentials, cookies or native response is persisted.
#[derive(Clone, PartialEq, Eq)]
pub struct NativeIntent {
    request: Uuid,
    scope: String,
    target: String,
    intent: String,
}

impl NativeIntent {
    pub(crate) fn new(request: Uuid, scope: &str, target: &str, intent: &str) -> io::Result<Self> {
        if request.is_nil() || ![scope, target, intent].into_iter().all(digest) {
            return Err(invalid("invalid native write identity"));
        }
        Ok(Self {
            request,
            scope: scope.to_owned(),
            target: target.to_owned(),
            intent: intent.to_owned(),
        })
    }
}

/// A non-cloneable in-process permit, issued only by a committed reservation.
/// It is not a credential and must never be exposed to the MCP caller.
#[derive(PartialEq, Eq)]
pub struct DispatchPermit {
    root: PathBuf,
    request: Uuid,
    nonce: Uuid,
    lease: String,
    scoped_owner_tag: Option<String>,
}

impl std::fmt::Debug for DispatchPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DispatchPermit(..)")
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Admission {
    /// The reservation committed before returning. A separate durable dispatch
    /// transition and current lease/effect check are still required.
    Reserved(DispatchPermit),
    Pending,
    Verified,
    Cancelled,
    Conflict,
    TargetBusy,
    Capacity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settlement {
    Verified,
    NotDispatched,
    NotQuiesced,
    AlreadyVerified,
    Conflict,
    NotFound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Reserved,
    Dispatched,
    Verified,
    Cancelled,
}

impl Phase {
    fn parse(value: &str) -> io::Result<Self> {
        match value {
            "reserved" => Ok(Self::Reserved),
            "dispatched" => Ok(Self::Dispatched),
            "verified" => Ok(Self::Verified),
            "cancelled" => Ok(Self::Cancelled),
            _ => Err(invalid("invalid native intent phase")),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Reserved => "reserved",
            Self::Dispatched => "dispatched",
            Self::Verified => "verified",
            Self::Cancelled => "cancelled",
        }
    }

    fn pending(self) -> bool {
        matches!(self, Self::Reserved | Self::Dispatched)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cancellation {
    Cancelled,
    AlreadyCancelled,
    DispatchStarted,
    Conflict,
    NotFound,
}

struct Record {
    finished: Option<u64>,
    intent: NativeIntent,
    nonce: Uuid,
    phase: Phase,
    proof: Option<String>,
    recovery: Option<String>,
    owner_tag: Option<String>,
    lease_tag: Option<String>,
    quiesced: bool,
    assigned_id: Option<String>,
    manual_ack: Option<u16>,
}

fn field<'a>(value: &'a Value, key: &str) -> io::Result<&'a str> {
    value[key]
        .as_str()
        .ok_or_else(|| invalid("invalid native intent ledger"))
}

// One authenticated reconstruction supplies both record and parent views.
// Neither view escapes the current transaction during a mutation.
struct LoadedHistory {
    records: Vec<Record>,
    workflows: Vec<Value>,
}
#[cfg(test)]
fn load(txn: &Txn) -> io::Result<Vec<Record>> {
    Ok(load_history(txn)?.records)
}
fn parse_record(row: &Value, version: u64) -> io::Result<Record> {
    let has_receipt = row.get("assigned_id").is_some();
    let has_manual_ack = row.get("manual_ack").is_some();
    if row.as_object().is_none_or(|o| {
        o.len()
            != 11
                + usize::from(row.get("finished").is_some())
                + usize::from(has_receipt)
                + usize::from(has_manual_ack)
    }) || (has_receipt && !matches!(version, 6..=8))
        || (has_manual_ack && (!matches!(version, 7 | 8) || has_receipt))
        || row.get("proof").is_none()
        || row.get("recovery").is_none()
    {
        return Err(invalid("invalid native intent record"));
    }
    let request = Uuid::parse_str(field(row, "request")?)
        .map_err(|_| invalid("invalid native intent request"))?;
    let intent = NativeIntent::new(
        request,
        field(row, "scope")?,
        field(row, "target")?,
        field(row, "intent")?,
    )?;
    let nonce = Uuid::parse_str(field(row, "nonce")?)
        .map_err(|_| invalid("invalid native intent nonce"))?;
    let phase = Phase::parse(field(row, "phase")?)?;
    if nonce.is_nil() || (phase == Phase::Verified) == row["proof"].is_null() {
        return Err(invalid("invalid native intent transition"));
    }
    let proof = if row["proof"].is_null() {
        None
    } else {
        let proof = field(row, "proof")?;
        if !digest(proof) {
            return Err(invalid("invalid native intent proof"));
        }
        Some(proof.to_owned())
    };
    let recovery = if row["recovery"].is_null() {
        None
    } else {
        let value = field(row, "recovery")?;
        if !phase.pending()
            || value.len() < 58
            || value.len() % 2 != 0
            || !value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(invalid("invalid encrypted native recovery"));
        }
        Some(value.to_owned())
    };
    let tag = |name: &str| -> io::Result<Option<String>> {
        match row.get(name) {
            Some(Value::Null) => Ok(None),
            Some(Value::String(value)) if digest(value) => Ok(Some(value.clone())),
            _ => Err(invalid("invalid native ownership tag")),
        }
    };
    let owner_tag = tag("owner_tag")?;
    let lease_tag = tag("lease_tag")?;
    let quiesced = row["quiesced"]
        .as_bool()
        .ok_or_else(|| invalid("invalid native quiescence"))?;
    let assigned_id = if has_receipt {
        let value = field(row, "assigned_id")?;
        if !(58..=320).contains(&value.len())
            || value.len() % 2 != 0
            || !value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || !quiesced
            || owner_tag.is_none()
            || !matches!(phase, Phase::Dispatched | Phase::Verified)
        {
            return Err(invalid("invalid native creation receipt"));
        }
        Some(value.to_owned())
    } else {
        None
    };
    let manual_ack = if has_manual_ack {
        let code = row["manual_ack"]
            .as_u64()
            .filter(|v| (200..=299).contains(v))
            .ok_or_else(|| invalid("invalid manual run receipt"))?;
        if phase != Phase::Dispatched || !quiesced || owner_tag.is_none() || recovery.is_none() {
            return Err(invalid("invalid manual run receipt transition"));
        }
        Some(code as u16)
    } else {
        None
    };
    if owner_tag.is_some() != lease_tag.is_some()
        || (quiesced && !matches!(phase, Phase::Dispatched | Phase::Verified))
        || (owner_tag.is_some() && phase == Phase::Verified && !quiesced)
    {
        return Err(invalid("invalid native transition evidence"));
    }
    let finished = row
        .get("finished")
        .map(|time| {
            time.as_u64()
                .filter(|_| !phase.pending())
                .ok_or_else(|| invalid("invalid native completion time"))
        })
        .transpose()?;
    Ok(Record {
        finished,
        intent,
        nonce,
        phase,
        proof,
        recovery,
        owner_tag,
        lease_tag,
        quiesced,
        assigned_id,
        manual_ack,
    })
}

fn load_history(txn: &Txn) -> io::Result<LoadedHistory> {
    load_history_selected(txn, false, |_| true)
}

fn load_history_selected(
    txn: &Txn,
    keyed: bool,
    select: impl Fn(&Record) -> bool,
) -> io::Result<LoadedHistory> {
    use std::collections::{HashMap, HashSet};
    let mut records = Vec::new();
    let mut workflows = Vec::new();
    let mut request_owners = HashMap::new();
    let mut pending_targets = HashSet::new();
    let mut facts = Vec::new();
    let mut record_sources = Vec::new();
    let mut workflow_sources = Vec::new();
    let archive = sizing_phase!(
        "archive_auth_parse_placement",
        visit_history(txn, |mut data, version, source| {
            let rows = data["records"]
                .as_array_mut()
                .ok_or_else(|| invalid("invalid native intent ledger rows"))?;
            for row in std::mem::take(rows) {
                let record = parse_record(&row, version)?;
                if keyed
                    && (record.owner_tag.is_none()
                        || record.lease_tag.is_none()
                        || (record.phase.pending() && record.recovery.is_none()))
                {
                    return Err(invalid("native intent recovery missing"));
                }
                if request_owners
                    .insert(record.intent.request, record.owner_tag.clone())
                    .is_some()
                    || (record.phase.pending()
                        && !pending_targets.insert(record.intent.target.clone()))
                {
                    return Err(invalid("duplicate native intent ledger reservation"));
                }
                // Raw request spelling is significant to the existing partition
                // algorithm. UUID identity remains canonical for global uniqueness.
                facts.push((field(&row, "request")?.to_owned(), record.phase));
                record_sources.push(source);
                if select(&record) {
                    records.push(record);
                }
            }
            if let Some(rows) = data.get_mut("workflows") {
                let rows = rows
                    .as_array_mut()
                    .ok_or_else(|| invalid("invalid native workflow history"))?;
                workflow_sources.extend(std::iter::repeat_n(source, rows.len()));
                workflows.append(rows);
            }
            Ok(())
        })
    )?;
    validate_workflow_rows(&workflows)?;
    if archive {
        let borrowed = facts
            .iter()
            .map(|(id, phase)| (id.as_str(), phase.label()))
            .collect::<Vec<_>>();
        let placements = archive_placements_facts(&borrowed, &workflows)?;
        if placements.records != record_sources || placements.workflows != workflow_sources {
            return Err(invalid("invalid native history partition"));
        }
    }
    // Check all parent/child identities after the complete scan, not just
    // records selected for a receipt or recovery. No early positive return.
    for row in &workflows {
        let owner = field(row, "owner")?;
        for name in ["request", "create", "replace"] {
            let id =
                Uuid::parse_str(field(row, name)?).map_err(|_| invalid("invalid workflow id"))?;
            if request_owners
                .get(&id)
                .is_some_and(|tag| name == "request" || tag.as_deref() != Some(owner))
            {
                return Err(invalid("native workflow child ownership mismatch"));
            }
        }
    }
    Ok(LoadedHistory { records, workflows })
}

#[cfg(test)]
fn encode(records: &[Record]) -> io::Result<Vec<u8>> {
    Ok(serde_json::to_vec(&encode_data(records, &[])?)?)
}
fn encode_data(records: &[Record], workflows: &[Value]) -> io::Result<Value> {
    let rows: Vec<_> = records
        .iter()
        .map(|r| {
            let mut row = json!({
                "request": r.intent.request.to_string(),
                "scope": r.intent.scope,
                "target": r.intent.target,
                "intent": r.intent.intent,
                "nonce": r.nonce.to_string(),
                "phase": r.phase.label(),
                "proof": r.proof,
                "recovery": r.recovery,
                "owner_tag": r.owner_tag,
                "lease_tag": r.lease_tag,
                "quiesced": r.quiesced,
            });
            if let Some(time) = r.finished {
                row["finished"] = json!(time);
            }
            if let Some(id) = &r.assigned_id {
                row["assigned_id"] = json!(id);
            }
            if let Some(code) = r.manual_ack {
                row["manual_ack"] = json!(code);
            }
            row
        })
        .collect();
    let version = if !workflows.is_empty() {
        8
    } else if records.iter().any(|r| r.manual_ack.is_some()) {
        7
    } else if records.iter().any(|r| r.assigned_id.is_some()) {
        6
    } else {
        5
    };
    let mut data = json!({"version":version});
    data["records"] = Value::Array(rows);
    if !workflows.is_empty() {
        data["workflows"] = Value::Array(workflows.to_vec());
        workflow_rows(&data)?;
    }
    Ok(data)
}

#[derive(Debug, Clone, Copy)]
struct HistoryUsage {
    // Actual bytes plus the transition/preview margin; this must fit even
    // for legacy parents with more unadmitted children than v9 permits.
    committed_active_bytes: usize,
    committed_total_bytes: usize,
    active_bytes: usize,
    active_records: usize,
    active_workflows: usize,
    total_bytes: usize,
    total_records: usize,
    total_workflows: usize,
}
impl HistoryUsage {
    fn fits(self) -> bool {
        self.active_bytes <= MAX_BYTES
            && self.active_records <= MAX_RECORDS
            && self.active_workflows <= MAX_WORKFLOWS
            && self.total_bytes <= MAX_HISTORY_BYTES
            && self.total_records <= MAX_HISTORY_RECORDS
            && self.total_workflows <= MAX_HISTORY_WORKFLOWS
    }
    // A legacy v8 state might already owe more reservations than the new
    // budget permits. Existing children can consume (not increase) that debt.
    // Actual serialized bytes remain bounded by write_history.
    fn no_growth(self, before: Self) -> bool {
        self.committed_active_bytes <= MAX_BYTES
            && self.committed_total_bytes <= MAX_HISTORY_BYTES
            && self.active_bytes <= before.active_bytes
            && self.active_records <= before.active_records
            && self.active_workflows <= before.active_workflows
            && self.total_bytes <= before.total_bytes
            && self.total_records <= before.total_records
            && self.total_workflows <= before.total_workflows
    }
}
struct PreparedArchive {
    hot: Value,
    cold: std::collections::BTreeMap<String, Vec<u8>>,
    total_records: usize,
    total_workflows: usize,
}
impl PreparedArchive {
    #[cfg(test)]
    fn from_bytes(bytes: &[u8]) -> io::Result<Self> {
        Self::from_data(serde_json::from_slice(bytes)?)
    }
    fn from_data(data: Value) -> io::Result<Self> {
        let total_records = data["records"]
            .as_array()
            .ok_or_else(|| invalid("invalid history rows"))?
            .len();
        let total_workflows = data
            .get("workflows")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let (hot, cold) = archive_partition(data)?;
        let cold = cold
            .into_iter()
            .map(|(name, part)| Ok((name, serde_json::to_vec(&part)?)))
            .collect::<io::Result<_>>()?;
        Ok(Self {
            hot,
            cold,
            total_records,
            total_workflows,
        })
    }

    fn usage(&self) -> io::Result<HistoryUsage> {
        let records = self.hot["records"].as_array().unwrap();
        let workflows = self.hot["workflows"].as_array().unwrap();
        let ids: std::collections::HashSet<_> = records
            .iter()
            .filter_map(|r| r["request"].as_str())
            .collect();
        let missing = workflows
            .iter()
            .map(|r| {
                ["create", "replace"]
                    .iter()
                    .filter(|k| !ids.contains(r[**k].as_str().unwrap_or("")))
                    .count()
            })
            .sum::<usize>();
        let pending = records
            .iter()
            .filter(|r| matches!(r["phase"].as_str(), Some("reserved" | "dispatched")))
            .count();
        let committed_extra = pending
            .saturating_mul(TRANSITION_HEADROOM)
            .saturating_add(workflow_headroom(workflows));
        let future_extra = missing.saturating_mul(CHILD_HEADROOM);
        // Manifest overhead is bounded by 256 short name/hash entries. Reserve
        // that fixed overhead once, not once per historical request.
        let committed_active_bytes = serde_json::to_vec(&self.hot)?
            .len()
            .saturating_add(32 * 1024)
            .saturating_add(committed_extra);
        let mut committed_total_bytes = committed_active_bytes;
        for part in self.cold.values() {
            committed_total_bytes = committed_total_bytes.saturating_add(part.len());
        }
        let active_bytes = committed_active_bytes.saturating_add(future_extra);
        let total_bytes = committed_total_bytes.saturating_add(future_extra);
        Ok(HistoryUsage {
            committed_active_bytes,
            committed_total_bytes,
            active_bytes,
            active_records: records.len().saturating_add(missing),
            active_workflows: workflows.len(),
            total_bytes,
            total_records: self.total_records.saturating_add(missing),
            total_workflows: self.total_workflows,
        })
    }
}
#[cfg(test)]
fn history_usage(bytes: &[u8]) -> io::Result<HistoryUsage> {
    PreparedArchive::from_bytes(bytes)?.usage()
}
#[cfg(test)]
fn fits_admission(bytes: &[u8]) -> io::Result<bool> {
    Ok(history_usage(bytes)?.fits())
}

fn save(
    txn: Txn,
    records: &[Record],
    workflows: &[Value],
    key: Option<&NativeIntentKey>,
    before_rename: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let data = encode_data(records, workflows)?;
    if let Some(key) = key {
        publish_archive(txn, PreparedArchive::from_data(data)?, key, before_rename)
    } else {
        publish_legacy(txn, serde_json::to_vec(&data)?, before_rename)
    }
}

#[cfg(test)]
fn write_history(
    txn: Txn,
    bytes: Vec<u8>,
    key: Option<&NativeIntentKey>,
    before_rename: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    if let Some(key) = key {
        publish_archive(
            txn,
            PreparedArchive::from_bytes(&bytes)?,
            key,
            before_rename,
        )
    } else {
        publish_legacy(txn, bytes, before_rename)
    }
}

fn publish_legacy(
    mut txn: Txn,
    bytes: Vec<u8>,
    before_rename: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    if bytes.len() > LEGACY_MAX_BYTES {
        return Err(invalid("native intent ledger too large"));
    }
    txn.put(NS, FILE, bytes)?;
    txn.commit_with(before_rename)
}

fn publish_archive(
    txn: Txn,
    prepared: PreparedArchive,
    key: &NativeIntentKey,
    before_rename: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    stage_archive(txn, prepared, key)?.commit_with(before_rename)
}

fn stage_archive(
    mut txn: Txn,
    prepared: PreparedArchive,
    key: &NativeIntentKey,
) -> io::Result<Txn> {
    stage_archive_in(&mut txn, prepared, key)?;
    Ok(txn)
}

fn stage_archive_in(
    txn: &mut Txn,
    prepared: PreparedArchive,
    key: &NativeIntentKey,
) -> io::Result<()> {
    use sha2::Digest;
    let PreparedArchive { mut hot, cold, .. } = prepared;
    let mut manifest = serde_json::Map::new();
    let mut total = 0usize;
    for (name, encoded) in cold {
        total = total.saturating_add(encoded.len());
        manifest.insert(
            name.clone(),
            json!(format!("{:x}", Sha256::digest(&encoded))),
        );
        if let Some(previous) = txn.get(NS, &name)? {
            if previous == encoded.as_slice() {
                continue;
            }
            // Only changed buckets need decoded append-only comparison.
            let previous: Value = serde_json::from_slice(previous)?;
            let part: Value = serde_json::from_slice(&encoded)?;
            for field in ["records", "workflows"] {
                let rows = part[field]
                    .as_array()
                    .ok_or_else(|| invalid("invalid native archive rows"))?;
                let retained: std::collections::HashMap<_, _> =
                    rows.iter().map(|r| (r["request"].as_str(), r)).collect();
                if previous[field].as_array().is_none_or(|rows| {
                    rows.iter()
                        .any(|r| retained.get(&r["request"].as_str()).copied() != Some(r))
                }) {
                    return Err(invalid("native archive would alter retained history"));
                }
            }
        }
        txn.put(NS, &name, encoded)?;
    }
    if txn
        .keys(NS)?
        .iter()
        .any(|k| k.starts_with(ARCHIVE_PREFIX) && !manifest.contains_key(k))
    {
        return Err(invalid("native archive would lose retained history"));
    }
    hot["archive"] = manifest.into();
    let encoded = serde_json::to_vec(&hot)?;
    if encoded.len() > MAX_BYTES || total.saturating_add(encoded.len()) > MAX_HISTORY_BYTES {
        return Err(invalid("native intent history too large"));
    }
    let clock = RequestClock::read(txn)?;
    txn.put(NS, HISTORY_MAC, clock.tag(key, &encoded))?;
    txn.put(NS, FILE, encoded)
}

/// Ledger ownership only, not a work-session registry or execution authority.
/// The caller must derive a scoped owner from the platform's authenticated
/// Scope and validate that scope and lease in the admission transaction.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NativeLedgerOwner<'a> {
    member: &'a str,
    site: &'a str,
    work: Option<&'a str>,
}
impl<'a, A: AsRef<str> + ?Sized, B: AsRef<str> + ?Sized> From<(&'a A, &'a B)>
    for NativeLedgerOwner<'a>
{
    fn from((member, site): (&'a A, &'a B)) -> Self {
        Self {
            member: member.as_ref(),
            site: site.as_ref(),
            work: None,
        }
    }
}
impl<'a> NativeLedgerOwner<'a> {
    /// Stable work identity for durable ownership, not generation authority.
    /// A renewed generation must be checked separately by the caller.
    pub fn work(member: &'a str, site: &'a str, work: &'a str) -> io::Result<Self> {
        let owner = Self {
            member,
            site,
            work: Some(work),
        };
        owner.validate()?;
        Ok(owner)
    }
    fn validate(self) -> io::Result<()> {
        if [self.member, self.site]
            .iter()
            .any(|s| s.is_empty() || s.len() > 1024)
            || self.work.is_some_and(|w| {
                w.len() != 35
                    || !w.starts_with("ws_")
                    || !w.as_bytes()[3..]
                        .iter()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
            })
        {
            return Err(invalid("invalid native intent owner"));
        }
        Ok(())
    }
}

/// Stable, domain-separated key derived from the Core's existing state key.
/// No secret key, native identity or request body is written to the ledger.
/// An existing namespace is never silently re-keyed or re-created.
pub struct NativeIntentKey(zeroize::Zeroizing<[u8; 32]>);

/// Opaque result of verified keyed derivation. Only the keyed ledger methods
/// can consume it. It cannot be constructed from arbitrary caller digests.
#[derive(PartialEq, Eq)]
pub struct KeyedNativeIntent {
    intent: NativeIntent,
    anchor: Vec<u8>,
    recovery: zeroize::Zeroizing<Vec<u8>>,
}

/// Recovery is not authorization to execute. Only the original request's
/// owner under a current lease can retrieve its unresolved typed material.
pub struct RecoveredIntent {
    pub intent: KeyedNativeIntent,
    pub material: Value,
    pub dispatched: bool,
    pub quiesced: bool,
    pub assigned_id: Option<String>,
    pub manual_ack: Option<u16>,
}

/// Owner-scoped discovery reveals only request IDs and durable phase facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingIntent {
    pub request: Uuid,
    pub dispatched: bool,
    pub quiesced: bool,
}

pub enum SettlementSnapshot {
    Verified(Option<String>),
    Cancelled,
    Pending,
    Absent,
}

/// Historical terminal outcome, not a fresh native state observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminalReceipt {
    Verified,
    Cancelled,
}

/// Private Core continuation. Only the original member/site under a current
/// lease may read or advance it. Child IDs are never effect permits.
#[derive(Clone, PartialEq, Eq)]
pub struct WorkflowCheckpoint {
    pub create: Uuid,
    pub replace: Uuid,
    pub sequence: u64,
    pub input: Value,
    pub preview: Option<Value>,
}
impl std::fmt::Debug for WorkflowCheckpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WorkflowCheckpoint(..)")
    }
}

const KEY_FILE: &str = "key-v1";
const KEY_LABEL: &[u8] = b"reach/native-intent/key/v1";
const ANCHOR_LABEL: &[u8] = b"reach/native-intent/anchor/v1";

/// Only trusted Core code may construct this from verified registered native
/// context. This is digest material, not evidence of authorization. The
/// current allocation and Worker generation are checked separately at dispatch.
/// The partition is the actual upstream resource partition, never the local
/// member, registered-site UUID, browser allocation, or catalog revision.
pub struct IntentMaterial<'a> {
    pub origin: &'a str,
    pub actor: &'a str,
    pub partition: &'a [&'a str],
    pub resource_kind: &'a str,
    pub resource_id: &'a str,
    pub operation: &'a str,
    pub revisions: &'a [&'a str],
    pub canonical_input: &'a [u8],
}

impl NativeIntentKey {
    pub fn from_state_key(state_key: &[u8; 32]) -> Self {
        use hmac::{Hmac, Mac};
        let mut mac = Hmac::<Sha256>::new_from_slice(state_key).expect("fixed HMAC key");
        mac.update(KEY_LABEL);
        let mut key = zeroize::Zeroizing::new([0; 32]);
        key.copy_from_slice(&mac.finalize().into_bytes());
        Self(key)
    }

    fn mac(&self, label: &[u8]) -> hmac::Hmac<Sha256> {
        use hmac::Mac;
        let mut mac = hmac::Hmac::<Sha256>::new_from_slice(&self.0[..]).expect("fixed HMAC key");
        mac.update(label);
        mac.update(&[0]);
        mac
    }

    #[cfg(test)]
    pub(super) fn candidate_stage_tag(&self, material: &[u8]) -> String {
        use hmac::Mac;
        let mut mac = self.mac(b"reach/head-witness-candidate/stage-name/v1");
        mac.update(material);
        format!("{:x}", mac.finalize().into_bytes())
    }

    /// Explicit first-use provisioning only; never call as an automatic
    /// recovery fallback. Complete state loss requires separate evidence
    /// before the owner can authorize provisioning again.
    pub fn provision_new(&self, store: &StateStore) -> io::Result<()> {
        self.stage_new(store.begin()?)?.commit()
    }

    // Keep genesis preparation and normal provisioning byte-identical.
    pub(super) fn stage_new(&self, mut txn: Txn) -> io::Result<Txn> {
        use hmac::Mac;
        if namespace_present(&txn) {
            return Err(invalid("native intent namespace already exists"));
        }
        txn.put(
            NS,
            KEY_FILE,
            self.mac(ANCHOR_LABEL).finalize().into_bytes().to_vec(),
        )?;
        stage_archive(
            txn,
            PreparedArchive::from_data(encode_data(&[], &[])?)?,
            self,
        )
    }

    /// Whether any native namespace entry exists. Presence is not validity.
    pub fn provisioned(txn: &Txn) -> bool {
        namespace_present(txn)
    }

    /// Call inside the same transaction as the lease and ledger check. Missing
    /// history, missing anchor, invalid history, or a changed key is denial.
    pub fn verify(&self, txn: &Txn) -> io::Result<()> {
        self.verified_history_selected(txn, |_| false).map(|_| ())
    }

    /// Legacy stores without any native namespace remain compatible.
    /// A present namespace, even an empty directory or non-directory
    /// entry, is evidence requiring authentication, never fresh state.
    pub fn verify_if_present(&self, txn: &Txn) -> io::Result<()> {
        if namespace_present(txn) {
            self.verify(txn)?;
        }
        Ok(())
    }

    #[cfg(test)]
    fn verified_records(&self, txn: &Txn) -> io::Result<Vec<Record>> {
        Ok(self.verified_history(txn)?.records)
    }

    fn verified_history(&self, txn: &Txn) -> io::Result<LoadedHistory> {
        self.verified_history_selected(txn, |_| true)
    }

    fn verified_history_selected(
        &self,
        txn: &Txn,
        select: impl Fn(&Record) -> bool,
    ) -> io::Result<LoadedHistory> {
        self.authenticate_root(txn)?;
        sizing_phase!("load_history", load_history_selected(txn, true, select))
    }

    fn authenticate_root(&self, txn: &Txn) -> io::Result<()> {
        use hmac::Mac;
        let anchor = txn
            .get(NS, KEY_FILE)?
            .ok_or_else(|| invalid("native intent key anchor missing"))?;
        self.mac(ANCHOR_LABEL)
            .verify_slice(anchor)
            .map_err(|_| invalid("native intent key mismatch"))?;
        let bytes = txn
            .get(NS, FILE)?
            .ok_or_else(|| invalid("native intent history missing"))?;
        let tag = txn
            .get(NS, HISTORY_MAC)?
            .ok_or_else(|| invalid("native intent history MAC missing"))?;
        let (mut mac, tag) = match tag.len() {
            32 => (self.mac(b"reach/native-intent/history/v1"), tag),
            112 => {
                let mut mac = self.mac(b"reach/native-intent/history/v2");
                mac.update(&tag[..80]);
                (mac, &tag[80..])
            }
            _ => return Err(invalid("invalid native history authentication")),
        };
        mac.update(bytes);
        mac.verify_slice(tag)
            .map_err(|_| invalid("native intent history authentication failed"))?;
        Ok(())
    }

    // A private unvalidated history snapshot never reaches a caller or a
    // lease callback. The authenticated visitor parses every deferred file:
    // root plus precisely the archive inventory. Unknown JSON outside that
    // inventory is still checked by generic validation, and extra archive
    // files fail inventory matching. Only a fully verified ReadTxn escapes.
    fn read_projected(
        &self,
        store: &StateStore,
        select: impl Fn(&Record) -> bool,
    ) -> io::Result<(crate::ReadTxn, LoadedHistory)> {
        let txn = store.begin_locked(libc::LOCK_SH, crate::NativeJsonMode::Deferred)?;
        let history = self.verified_history_selected(&txn, select)?;
        Ok((crate::ReadTxn(txn), history))
    }

    fn digest_parts(&self, label: &[u8], parts: &Value) -> io::Result<String> {
        use hmac::Mac;
        let mut mac = self.mac(label);
        mac.update(&serde_json::to_vec(parts)?);
        Ok(format!("{:x}", mac.finalize().into_bytes()))
    }

    /// The caller supplies exact, canonical input bytes from the reviewed
    /// operation, not a caller-provided digest or an arbitrary request.
    /// Exclusion is stable across actors, site registrations and revisions.
    pub fn derive(
        &self,
        txn: &Txn,
        request: Uuid,
        material: &IntentMaterial<'_>,
    ) -> io::Result<KeyedNativeIntent> {
        self.verify(txn)?;
        self.derive_material(request, material)
    }

    /// Derive from a fresh validated immutable native snapshot. Admission
    /// still rechecks the current lease and authenticated history exclusively.
    pub fn derive_from_store(
        &self,
        store: &StateStore,
        request: Uuid,
        material: &IntentMaterial<'_>,
    ) -> io::Result<KeyedNativeIntent> {
        let (_txn, _) = self.read_projected(store, |_| false)?;
        self.derive_material(request, material)
    }

    fn derive_material(
        &self,
        request: Uuid,
        material: &IntentMaterial<'_>,
    ) -> io::Result<KeyedNativeIntent> {
        use hmac::Mac;
        let valid = |text: &str| {
            !text.is_empty() && text.len() <= 1024 && !text.chars().any(char::is_control)
        };
        if ![
            material.origin,
            material.actor,
            material.resource_kind,
            material.resource_id,
            material.operation,
        ]
        .into_iter()
        .all(valid)
            || material.partition.is_empty()
            || material.partition.len() > 8
            || !material.partition.iter().all(|part| valid(part))
            || material.revisions.is_empty()
            || material.revisions.len() > 8
            || !material.revisions.iter().all(|revision| valid(revision))
            || material.canonical_input.is_empty()
            || material.canonical_input.len() > 65536
        {
            return Err(invalid("invalid native intent material"));
        }
        let scope = self.digest_parts(
            b"reach/native-intent/scope/v1",
            &json!([material.origin, material.actor, material.partition]),
        )?;
        let target = self.digest_parts(
            b"reach/native-intent/target/v1",
            &json!([
                material.origin,
                material.partition,
                material.resource_kind,
                material.resource_id
            ]),
        )?;
        let mut mac = self.mac(b"reach/native-intent/operation/v1");
        let metadata = serde_json::to_vec(&json!([
            scope,
            target,
            material.operation,
            material.revisions
        ]))?;
        mac.update(&(metadata.len() as u64).to_be_bytes());
        mac.update(&metadata);
        mac.update(material.canonical_input);
        let intent = format!("{:x}", mac.finalize().into_bytes());
        Ok(KeyedNativeIntent {
            intent: NativeIntent::new(request, &scope, &target, &intent)?,
            anchor: self.mac(ANCHOR_LABEL).finalize().into_bytes().to_vec(),
            recovery: zeroize::Zeroizing::new(serde_json::to_vec(&json!({
                "origin": material.origin, "actor": material.actor,
                "partition": material.partition, "resource_kind": material.resource_kind,
                "resource_id": material.resource_id, "operation": material.operation,
                "revisions": material.revisions, "canonical_input": material.canonical_input,
            }))?),
        })
    }

    fn bind_owner<'a>(
        &self,
        intent: &KeyedNativeIntent,
        owner: impl Into<NativeLedgerOwner<'a>>,
    ) -> io::Result<NativeIntent> {
        let owner = owner.into();
        use hmac::Mac;
        self.mac(ANCHOR_LABEL)
            .verify_slice(&intent.anchor)
            .map_err(|_| invalid("native intent key mismatch"))?;
        owner.validate()?;
        let mut bound = intent.intent.clone();
        // Only ownership changes: the upstream target exclusion digest
        // and exact intent material remain independent of work identity.
        bound.scope = if let Some(work) = owner.work {
            self.digest_parts(
                b"reach/native-intent/owner/v2",
                &json!([owner.member, owner.site, work, bound.scope]),
            )?
        } else {
            self.digest_parts(
                b"reach/native-intent/owner/v1",
                &json!([owner.member, owner.site, bound.scope]),
            )?
        };
        Ok(bound)
    }

    fn owner_tag<'a>(&self, owner: impl Into<NativeLedgerOwner<'a>>) -> io::Result<String> {
        let owner = owner.into();
        owner.validate()?;
        if let Some(work) = owner.work {
            self.digest_parts(
                b"reach/native-intent/discovery-owner/v2",
                &json!([owner.member, owner.site, work]),
            )
        } else {
            self.digest_parts(
                b"reach/native-intent/discovery-owner/v1",
                &json!([owner.member, owner.site]),
            )
        }
    }

    fn lease_tag<'a>(
        &self,
        owner: impl Into<NativeLedgerOwner<'a>>,
        lease: &str,
    ) -> io::Result<String> {
        let owner = owner.into();
        if lease.is_empty() || lease.len() > 128 {
            return Err(invalid("invalid native intent lease"));
        }
        owner.validate()?;
        if let Some(work) = owner.work {
            self.digest_parts(
                b"reach/native-intent/dispatch-lease/v2",
                &json!([owner.member, owner.site, work, lease]),
            )
        } else {
            self.digest_parts(
                b"reach/native-intent/dispatch-lease/v1",
                &json!([owner.member, owner.site, lease]),
            )
        }
    }

    fn open_workflow<'a>(
        &self,
        row: &Value,
        owner: impl Into<NativeLedgerOwner<'a>>,
    ) -> io::Result<WorkflowCheckpoint> {
        let owner = owner.into();
        if row["owner"] != self.owner_tag(owner)? {
            return Err(invalid("native workflow owner mismatch"));
        }
        let aad = serde_json::to_vec(&json!([
            "reach/native-workflow/v1",
            row["request"],
            row["create"],
            row["replace"],
            row["owner"],
            row["sequence"]
        ]))?;
        let ciphertext = field(row, "sealed")?;
        let bytes = (0..ciphertext.len())
            .step_by(2)
            .map(|i| {
                u8::from_str_radix(&ciphertext[i..i + 2], 16)
                    .map_err(|_| invalid("invalid native workflow encoding"))
            })
            .collect::<io::Result<Vec<_>>>()?;
        let plaintext =
            zeroize::Zeroizing::new(crate::legacy::decrypt(&self.recovery_key(), &aad, &bytes)?);
        let data: Value = serde_json::from_slice(&plaintext)?;
        let sequence = row["sequence"]
            .as_u64()
            .ok_or_else(|| invalid("invalid native workflow sequence"))?;
        if data
            .as_object()
            .is_none_or(|o| o.len() != 2 || !o.contains_key("input") || !o.contains_key("preview"))
            || !data["input"].is_object()
            || (sequence == 0) != data["preview"].is_null()
            || (sequence == 1 && !data["preview"].is_object())
        {
            return Err(invalid("invalid native workflow material"));
        }
        let id = |name| {
            Uuid::parse_str(field(row, name)?).map_err(|_| invalid("invalid native workflow child"))
        };
        Ok(WorkflowCheckpoint {
            create: id("create")?,
            replace: id("replace")?,
            sequence,
            input: data["input"].clone(),
            preview: (!data["preview"].is_null()).then(|| data["preview"].clone()),
        })
    }

    fn seal_workflow<'a>(
        &self,
        request: Uuid,
        owner: impl Into<NativeLedgerOwner<'a>>,
        checkpoint: &WorkflowCheckpoint,
    ) -> io::Result<Value> {
        let owner = owner.into();
        if !checkpoint.input.is_object()
            || serde_json::to_vec(&checkpoint.input)?.len() > MAX_WORKFLOW_INPUT
            || !matches!(checkpoint.sequence, 0 | 1)
            || (checkpoint.sequence == 0) != checkpoint.preview.is_none()
            || checkpoint.preview.as_ref().is_some_and(|v| !v.is_object())
        {
            return Err(invalid("invalid native workflow material"));
        }
        if let Some(preview) = &checkpoint.preview {
            if serde_json::to_vec(preview)?.len() > MAX_WORKFLOW_PREVIEW {
                return Err(invalid("native workflow preview too large"));
            }
        }
        let tag = self.owner_tag(owner)?;
        let mut row = json!({"request":request.to_string(),"create":checkpoint.create.to_string(),"replace":checkpoint.replace.to_string(),"owner":tag,"sequence":checkpoint.sequence});
        let aad = serde_json::to_vec(&json!([
            "reach/native-workflow/v1",
            row["request"],
            row["create"],
            row["replace"],
            row["owner"],
            row["sequence"]
        ]))?;
        let data = zeroize::Zeroizing::new(serde_json::to_vec(
            &json!({"input":checkpoint.input,"preview":checkpoint.preview}),
        )?);
        let encrypted = crate::legacy::seal_bytes(&self.recovery_key(), &aad, &data)?;
        use std::fmt::Write;
        let mut hex = String::with_capacity(encrypted.len() * 2);
        for b in encrypted {
            write!(&mut hex, "{b:02x}").expect("string write");
        }
        row["sealed"] = json!(hex);
        Ok(row)
    }

    /// Persist immutable parent input and two exclusive child request IDs before
    /// any native effect. Replay with a changed input is never a new workflow.
    pub fn bind_workflow<'a>(
        &self,
        store: &StateStore,
        request: Uuid,
        owner: impl Into<NativeLedgerOwner<'a>>,
        input: &Value,
        check: impl FnOnce(&Txn) -> io::Result<()>,
    ) -> io::Result<WorkflowCheckpoint> {
        let owner = owner.into();
        if request.is_nil() {
            return Err(invalid("invalid native workflow request"));
        }
        let mut txn = store.begin_native()?;
        check(&txn)?;
        let LoadedHistory {
            records,
            mut workflows,
        } = self.verified_history(&txn)?;
        let request_text = request.to_string();
        if let Some(row) = workflows.iter().find(|r| r["request"] == request_text) {
            let checkpoint = self.open_workflow(row, owner)?;
            if checkpoint.input != *input {
                return Err(invalid("native workflow input conflict"));
            }
            return Ok(checkpoint);
        }
        let clock = RequestClock::read(&txn)?;
        if clock.floor > 0 {
            clock.check(self, request, seconds()?)?;
        }
        let used = |id: Uuid| {
            let text = id.to_string();
            records.iter().any(|r| r.intent.request == id)
                || workflows.iter().any(|r| {
                    ["request", "create", "replace"]
                        .iter()
                        .any(|k| r[*k] == text)
                })
        };
        if used(request) {
            return Err(invalid("native workflow capacity or request conflict"));
        }
        // Existing checkpoints remain recoverable at the retained limit.
        // Deny only new admissions, before constructing an unencodable
        // MAX_HISTORY_WORKFLOWS + 1 history or allocating child identities.
        if workflows.len() >= MAX_HISTORY_WORKFLOWS {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "native workflow capacity",
            ));
        }
        let mut clock = RequestClock::read(&txn)?;
        let create = clock.next(self, seconds()?)?;
        let replace = clock.next(self, seconds()?)?;
        let tag = clock.tag(self, txn.get(NS, FILE)?.unwrap());
        txn.put(NS, HISTORY_MAC, tag)?;
        if used(create)
            || used(replace)
            || create == replace
            || create == request
            || replace == request
        {
            return Err(invalid("native workflow child conflict"));
        }
        let checkpoint = WorkflowCheckpoint {
            create,
            replace,
            sequence: 0,
            input: input.clone(),
            preview: None,
        };
        workflows.push(self.seal_workflow(request, owner, &checkpoint)?);
        let prepared = PreparedArchive::from_data(encode_data(&records, &workflows)?)?;
        if !prepared.usage()?.fits() {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "native workflow capacity",
            ));
        }
        publish_archive(txn, prepared, self, || Ok(()))?;
        Ok(checkpoint)
    }

    /// Recovery is a read of the original checkpoint, not a fresh admission.
    pub fn recover_workflow<'a>(
        &self,
        store: &StateStore,
        request: Uuid,
        owner: impl Into<NativeLedgerOwner<'a>>,
        check: impl FnOnce(&Txn) -> io::Result<()>,
    ) -> io::Result<Option<WorkflowCheckpoint>> {
        let owner = owner.into();
        let (txn, history) = self.read_projected(store, |_| false)?;
        check(&txn)?;
        history
            .workflows
            .iter()
            .find(|r| r["request"] == request.to_string())
            .map(|r| self.open_workflow(r, owner))
            .transpose()
    }

    /// The positive creation receipt and immutable preview checkpoint are
    /// checked and committed under the same current-lease transaction.
    pub fn checkpoint_workflow_preview<'a>(
        &self,
        store: &StateStore,
        request: Uuid,
        owner: impl Into<NativeLedgerOwner<'a>>,
        expected: &WorkflowCheckpoint,
        preview: &Value,
        check: impl FnOnce(&Txn) -> io::Result<()>,
    ) -> io::Result<WorkflowCheckpoint> {
        let owner = owner.into();
        let txn = store.begin_native()?;
        check(&txn)?;
        let LoadedHistory {
            records,
            mut workflows,
        } = self.verified_history(&txn)?;
        let before = PreparedArchive::from_data(encode_data(&records, &workflows)?)?.usage()?;
        let row = workflows
            .iter_mut()
            .find(|r| r["request"] == request.to_string())
            .ok_or_else(|| invalid("native workflow not found"))?;
        let current = self.open_workflow(row, owner)?;
        if current != *expected || current.sequence != 0 {
            return Err(invalid("native workflow checkpoint conflict"));
        }
        let tag = self.owner_tag(owner)?;
        let child = records
            .iter()
            .find(|r| {
                r.intent.request == current.create
                    && r.phase == Phase::Verified
                    && r.owner_tag.as_ref() == Some(&tag)
            })
            .ok_or_else(|| invalid("native workflow creation not verified"))?;
        let id = self
            .open_assigned_id(child, owner)?
            .ok_or_else(|| invalid("native workflow creation id missing"))?;
        if preview["id"] != id {
            return Err(invalid("native workflow preview id mismatch"));
        }
        let next = WorkflowCheckpoint {
            sequence: 1,
            preview: Some(preview.clone()),
            ..current
        };
        *row = self.seal_workflow(request, owner, &next)?;
        let prepared = PreparedArchive::from_data(encode_data(&records, &workflows)?)?;
        let after = prepared.usage()?;
        if !after.fits() && !after.no_growth(before) {
            return Err(invalid("native workflow capacity"));
        }
        publish_archive(txn, prepared, self, || Ok(()))?;
        Ok(next)
    }

    /// Bounded authenticated snapshot. No plan, foreign request ID or permit.
    pub fn discover<'a>(
        &self,
        store: &StateStore,
        owner: impl Into<NativeLedgerOwner<'a>>,
        check: impl FnOnce(&Txn) -> io::Result<()>,
    ) -> io::Result<Vec<PendingIntent>> {
        let owner = owner.into();
        let (txn, history) = self.read_projected(store, |r| r.phase.pending())?;
        check(&txn)?;
        let records = history.records;
        let tag = self.owner_tag(owner)?;
        Ok(records
            .iter()
            .filter(|r| r.phase.pending() && r.owner_tag.as_ref() == Some(&tag))
            .map(|r| PendingIntent {
                request: r.intent.request,
                dispatched: r.phase == Phase::Dispatched,
                quiesced: r.quiesced,
            })
            .collect())
    }

    /// Resolve phase and assigned ID from the same authenticated history.
    pub fn settlement_snapshot<'a>(
        &self,
        store: &StateStore,
        request: Uuid,
        owner: impl Into<NativeLedgerOwner<'a>>,
    ) -> io::Result<SettlementSnapshot> {
        let owner = owner.into();
        let (_txn, history) = self.read_projected(store, |r| r.intent.request == request)?;
        let tag = self.owner_tag(owner)?;
        Ok(
            match history
                .records
                .iter()
                .find(|r| r.intent.request == request && r.owner_tag.as_ref() == Some(&tag))
            {
                Some(r) => match r.phase {
                    Phase::Verified => {
                        SettlementSnapshot::Verified(self.open_assigned_id(r, owner)?)
                    }
                    Phase::Cancelled => SettlementSnapshot::Cancelled,
                    _ => SettlementSnapshot::Pending,
                },
                None => SettlementSnapshot::Absent,
            },
        )
    }

    /// A receipt contains no native data or proof digest. It is historical
    /// and owner-scoped; unknown, foreign and unresolved IDs return None.
    pub fn terminal_receipt<'a>(
        &self,
        store: &StateStore,
        request: Uuid,
        owner: impl Into<NativeLedgerOwner<'a>>,
        check: impl FnOnce(&Txn) -> io::Result<()>,
    ) -> io::Result<Option<TerminalReceipt>> {
        let owner = owner.into();
        let (txn, history) = self.read_projected(store, |r| r.intent.request == request)?;
        check(&txn)?;
        let records = history.records;
        let tag = self.owner_tag(owner)?;
        Ok(records
            .iter()
            .find(|r| r.intent.request == request && r.owner_tag.as_ref() == Some(&tag))
            .and_then(|r| match r.phase {
                Phase::Verified => Some(TerminalReceipt::Verified),
                Phase::Cancelled => Some(TerminalReceipt::Cancelled),
                _ => None,
            }))
    }

    fn recovery_key(&self) -> zeroize::Zeroizing<[u8; 32]> {
        use hmac::Mac;
        let mut key = zeroize::Zeroizing::new([0; 32]);
        key.copy_from_slice(
            &self
                .mac(b"reach/native-intent/recovery-key/v1")
                .finalize()
                .into_bytes(),
        );
        key
    }

    fn recovery_aad<'a>(
        intent: &NativeIntent,
        owner: impl Into<NativeLedgerOwner<'a>>,
    ) -> io::Result<Vec<u8>> {
        let owner = owner.into();
        owner.validate()?;
        let aad = if let Some(work) = owner.work {
            json!([
                "reach/native-intent/recovery/v2",
                intent.request.to_string(),
                intent.scope,
                intent.target,
                intent.intent,
                owner.member,
                owner.site,
                work
            ])
        } else {
            json!([
                "reach/native-intent/recovery/v1",
                intent.request.to_string(),
                intent.scope,
                intent.target,
                intent.intent,
                owner.member,
                owner.site
            ])
        };
        Ok(serde_json::to_vec(&aad)?)
    }

    fn seal_recovery<'a>(
        &self,
        intent: &KeyedNativeIntent,
        bound: &NativeIntent,
        owner: impl Into<NativeLedgerOwner<'a>>,
    ) -> io::Result<String> {
        let owner = owner.into();
        let bytes = crate::legacy::seal_bytes(
            &self.recovery_key(),
            &Self::recovery_aad(bound, owner)?,
            &intent.recovery,
        )?;
        use std::fmt::Write;
        let mut text = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            write!(&mut text, "{byte:02x}").expect("writing to String cannot fail");
        }
        Ok(text)
    }

    /// Retrieve only an existing unresolved reservation, never a fresh permit.
    /// The current lease check shares the same transaction as authenticated read.
    pub fn recover<'a>(
        &self,
        store: &StateStore,
        request: Uuid,
        owner: impl Into<NativeLedgerOwner<'a>>,
        check: impl FnOnce(&Txn) -> io::Result<()>,
    ) -> io::Result<Option<RecoveredIntent>> {
        let owner = owner.into();
        let (txn, history) = self.read_projected(store, |r| r.intent.request == request)?;
        check(&txn)?;
        let records = history.records;
        let Some(record) = records
            .iter()
            .find(|r| r.intent.request == request && r.phase.pending())
        else {
            return Ok(None);
        };
        if record.owner_tag.as_ref() != Some(&self.owner_tag(owner)?) {
            return Err(invalid("native recovery owner mismatch"));
        }
        let recovery = record
            .recovery
            .as_deref()
            .ok_or_else(|| invalid("native intent recovery missing"))?;
        let bytes = (0..recovery.len())
            .step_by(2)
            .map(|i| {
                u8::from_str_radix(&recovery[i..i + 2], 16)
                    .map_err(|_| invalid("invalid recovery encoding"))
            })
            .collect::<io::Result<Vec<_>>>()?;
        let plaintext = zeroize::Zeroizing::new(crate::legacy::decrypt(
            &self.recovery_key(),
            &Self::recovery_aad(&record.intent, owner)?,
            &bytes,
        )?);
        let material: Value = serde_json::from_slice(&plaintext)?;
        let parts = |name: &str| -> io::Result<Vec<&str>> {
            material[name]
                .as_array()
                .ok_or_else(|| invalid("invalid recovery material"))?
                .iter()
                .map(|v| {
                    v.as_str()
                        .ok_or_else(|| invalid("invalid recovery material"))
                })
                .collect()
        };
        let partition = parts("partition")?;
        let revisions = parts("revisions")?;
        let input: Vec<u8> = serde_json::from_value(material["canonical_input"].clone())?;
        let intent = self.derive_material(
            request,
            &IntentMaterial {
                origin: field(&material, "origin")?,
                actor: field(&material, "actor")?,
                partition: &partition,
                resource_kind: field(&material, "resource_kind")?,
                resource_id: field(&material, "resource_id")?,
                operation: field(&material, "operation")?,
                revisions: &revisions,
                canonical_input: &input,
            },
        )?;
        if self.bind_owner(&intent, owner)? != record.intent
            || intent.recovery.as_slice() != plaintext.as_slice()
        {
            return Err(invalid("native recovery identity mismatch"));
        }
        Ok(Some(RecoveredIntent {
            intent,
            material,
            dispatched: record.phase == Phase::Dispatched,
            quiesced: record.quiesced,
            assigned_id: self.open_assigned_id(record, owner)?,
            manual_ack: record.manual_ack,
        }))
    }

    /// The lease check and key/history check share the ledger transaction.
    pub fn reserve<'a>(
        &self,
        store: &StateStore,
        intent: &KeyedNativeIntent,
        owner: impl Into<NativeLedgerOwner<'a>>,
        lease: &str,
        check: impl FnOnce(&Txn) -> io::Result<()>,
    ) -> io::Result<Admission> {
        let owner = owner.into();
        self.reserve_bound(store, intent, owner, lease, None, check)
    }

    /// Only a trusted parent coordinator may admit its named child.
    pub fn reserve_workflow_child<'a>(
        &self,
        store: &StateStore,
        intent: &KeyedNativeIntent,
        owner: impl Into<NativeLedgerOwner<'a>>,
        lease: &str,
        parent: Uuid,
        check: impl FnOnce(&Txn) -> io::Result<()>,
    ) -> io::Result<Admission> {
        let owner = owner.into();
        self.reserve_bound(store, intent, owner, lease, Some(parent), check)
    }

    fn reserve_bound<'a>(
        &self,
        store: &StateStore,
        intent: &KeyedNativeIntent,
        owner: impl Into<NativeLedgerOwner<'a>>,
        lease: &str,
        parent: Option<Uuid>,
        check: impl FnOnce(&Txn) -> io::Result<()>,
    ) -> io::Result<Admission> {
        let owner = owner.into();
        let bound = self.bind_owner(intent, owner)?;
        let recovery = self.seal_recovery(intent, &bound, owner)?;
        if parent.is_some()
            && recovery.len().saturating_add(2048 + TRANSITION_HEADROOM) > CHILD_HEADROOM
        {
            return Ok(Admission::Capacity);
        }
        reserve_inner(
            store,
            &bound,
            lease,
            Some(KeyedReservation {
                key: self,
                recovery,
                owner_tag: self.owner_tag(owner)?,
                lease_tag: self.lease_tag(owner, lease)?,
                operation: field(
                    &serde_json::from_slice::<Value>(&intent.recovery)?,
                    "operation",
                )?
                .to_owned(),
                parent,
                scoped: owner.work.is_some(),
            }),
            check,
            || Ok(()),
        )
    }

    pub fn begin_dispatch(
        &self,
        store: &StateStore,
        permit: DispatchPermit,
        lease: &str,
        check: impl FnOnce(&Txn) -> io::Result<()>,
    ) -> io::Result<bool> {
        if permit.scoped_owner_tag.is_some() {
            return Ok(false);
        }
        dispatch_inner(store, permit, lease, Some(self), check, || Ok(()))
    }

    /// Scoped permits can only cross the dispatch boundary with the same
    /// work owner and original lease, plus the caller's transactional guard.
    pub fn begin_dispatch_owned<'a>(
        &self,
        store: &StateStore,
        permit: DispatchPermit,
        owner: NativeLedgerOwner<'a>,
        lease: &str,
        check: impl FnOnce(&Txn) -> io::Result<()>,
    ) -> io::Result<bool> {
        if owner.work.is_none() || permit.scoped_owner_tag.as_ref() != Some(&self.owner_tag(owner)?)
        {
            return Ok(false);
        }
        dispatch_inner(store, permit, lease, Some(self), check, || Ok(()))
    }

    /// Trusted caller must validate the private IPC completion and allocation.
    /// A replacement lease cannot manufacture local quiescence evidence.
    pub fn mark_quiesced<'a>(
        &self,
        store: &StateStore,
        intent: &KeyedNativeIntent,
        owner: impl Into<NativeLedgerOwner<'a>>,
        lease: &str,
        check: impl FnOnce(&Txn) -> io::Result<()>,
    ) -> io::Result<bool> {
        let owner = owner.into();
        let bound = self.bind_owner(intent, owner)?;
        let tag = self.lease_tag(owner, lease)?;
        let txn = store.begin_native()?;
        check(&txn)?;
        let LoadedHistory {
            mut records,
            workflows,
        } = self.verified_history(&txn)?;
        let Some(record) = records.iter_mut().find(|r| r.intent == bound) else {
            return Ok(false);
        };
        if record.phase != Phase::Dispatched || record.lease_tag.as_ref() != Some(&tag) {
            return Ok(false);
        }
        if record.quiesced {
            return Ok(true);
        }
        record.quiesced = true;
        save(txn, &records, &workflows, Some(self), || Ok(()))?;
        Ok(true)
    }

    fn valid_assigned_id(id: &str) -> bool {
        !id.is_empty()
            && id.len() <= 128
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }

    fn creation_operation(intent: &KeyedNativeIntent) -> io::Result<bool> {
        let material: Value = serde_json::from_slice(&intent.recovery)?;
        Ok(match field(&material, "operation")? {
            "ath.definition.create"
            | "query.saved.create"
            | "case.comment.create"
            | "detection.profile.create" => true,
            // A change that makes a new object excludes others by its name, every other change by its object.
            "object.definition.change" => match field(&material, "resource_kind")? {
                "ath.creation-name" | "query.creation-name" | "alert_type.creation-name" => true,
                "ath.definition" => {
                    let input: Vec<u8> =
                        serde_json::from_value(material["canonical_input"].clone())?;
                    serde_json::from_slice::<Value>(&input)?["parameters"]["action"] == "run"
                }
                _ => false,
            },
            _ => false,
        })
    }

    fn receipt_aad<'a>(
        intent: &NativeIntent,
        owner: impl Into<NativeLedgerOwner<'a>>,
    ) -> io::Result<Vec<u8>> {
        let owner = owner.into();
        let mut aad = b"reach/native-intent/assigned-id/v1".to_vec();
        aad.extend(Self::recovery_aad(intent, owner)?);
        Ok(aad)
    }

    fn open_assigned_id<'a>(
        &self,
        record: &Record,
        owner: impl Into<NativeLedgerOwner<'a>>,
    ) -> io::Result<Option<String>> {
        let owner = owner.into();
        let Some(value) = &record.assigned_id else {
            return Ok(None);
        };
        let bytes = (0..value.len())
            .step_by(2)
            .map(|i| {
                u8::from_str_radix(&value[i..i + 2], 16)
                    .map_err(|_| invalid("invalid native creation receipt encoding"))
            })
            .collect::<io::Result<Vec<_>>>()?;
        let plaintext = zeroize::Zeroizing::new(crate::legacy::decrypt(
            &self.recovery_key(),
            &Self::receipt_aad(&record.intent, owner)?,
            &bytes,
        )?);
        let id =
            std::str::from_utf8(&plaintext).map_err(|_| invalid("invalid native creation ID"))?;
        if !Self::valid_assigned_id(id) {
            return Err(invalid("invalid native creation ID"));
        }
        Ok(Some(id.to_owned()))
    }

    /// Only the original live allocation can atomically record a trusted
    /// server-assigned ID and local quiescence after dispatch. Neither a
    /// name lookup nor allocation retirement can manufacture this receipt.
    pub fn mark_creation_receipt<'a>(
        &self,
        store: &StateStore,
        intent: &KeyedNativeIntent,
        owner: impl Into<NativeLedgerOwner<'a>>,
        lease: &str,
        id: &str,
        check: impl FnOnce(&Txn) -> io::Result<()>,
    ) -> io::Result<bool> {
        let owner = owner.into();
        if !Self::creation_operation(intent)? || !Self::valid_assigned_id(id) {
            return Err(invalid("invalid native creation receipt input"));
        }
        let bound = self.bind_owner(intent, owner)?;
        let tag = self.lease_tag(owner, lease)?;
        let txn = store.begin_native()?;
        check(&txn)?;
        let LoadedHistory {
            mut records,
            workflows,
        } = self.verified_history(&txn)?;
        let Some(record) = records.iter_mut().find(|r| r.intent == bound) else {
            return Ok(false);
        };
        if record.phase != Phase::Dispatched || record.lease_tag.as_ref() != Some(&tag) {
            return Ok(false);
        }
        if let Some(existing) = self.open_assigned_id(record, owner)? {
            return Ok(existing == id);
        }
        record.assigned_id = Some(self.seal_assigned_id(&bound, owner, id)?);
        record.quiesced = true;
        save(txn, &records, &workflows, Some(self), || Ok(()))?;
        Ok(true)
    }

    /// The answer to a sent creation was lost, and the created object was then found in the product by content that only this
    /// request can have written. The caller has proved exactly that. The original allocation must have finished or be gone,
    /// so that nothing of it can still be on its way. An ID that was received before is never replaced.
    pub fn mark_creation_found<'a>(
        &self,
        store: &StateStore,
        intent: &KeyedNativeIntent,
        owner: impl Into<NativeLedgerOwner<'a>>,
        id: &str,
        current_leases: impl FnOnce(&Txn) -> io::Result<Vec<String>>,
    ) -> io::Result<bool> {
        let owner = owner.into();
        let material: Value = serde_json::from_slice(&intent.recovery)?;
        if field(&material, "operation")? != "case.comment.create" || !Self::valid_assigned_id(id) {
            return Err(invalid("invalid native creation evidence"));
        }
        let bound = self.bind_owner(intent, owner)?;
        let txn = store.begin_native()?;
        let tags = current_leases(&txn)?
            .iter()
            .map(|lease| self.lease_tag(owner, lease))
            .collect::<io::Result<Vec<_>>>()?;
        let LoadedHistory {
            mut records,
            workflows,
        } = self.verified_history(&txn)?;
        let Some(record) = records.iter_mut().find(|r| r.intent == bound) else {
            return Ok(false);
        };
        let gone = record
            .lease_tag
            .as_ref()
            .is_some_and(|tag| !tags.contains(tag));
        if record.phase != Phase::Dispatched || !(record.quiesced || gone) {
            return Ok(false);
        }
        if let Some(existing) = self.open_assigned_id(record, owner)? {
            return Ok(existing == id);
        }
        record.assigned_id = Some(self.seal_assigned_id(&bound, owner, id)?);
        record.quiesced = true;
        save(txn, &records, &workflows, Some(self), || Ok(()))?;
        Ok(true)
    }

    fn seal_assigned_id<'a>(
        &self,
        bound: &NativeIntent,
        owner: impl Into<NativeLedgerOwner<'a>>,
        id: &str,
    ) -> io::Result<String> {
        let encrypted = crate::legacy::seal_bytes(
            &self.recovery_key(),
            &Self::receipt_aad(bound, owner)?,
            id.as_bytes(),
        )?;
        use std::fmt::Write;
        let mut encoded = String::with_capacity(encrypted.len() * 2);
        for byte in encrypted {
            write!(&mut encoded, "{byte:02x}").expect("writing to String cannot fail");
        }
        Ok(encoded)
    }

    /// Persist the exact response status on the original allocation. This is
    /// an acknowledged request, NOT a verified run or proof of causation.
    /// Acknowledged records stay pending and retain their exclusion target.
    pub fn mark_manual_ack<'a>(
        &self,
        store: &StateStore,
        intent: &KeyedNativeIntent,
        owner: impl Into<NativeLedgerOwner<'a>>,
        lease: &str,
        code: u16,
        check: impl FnOnce(&Txn) -> io::Result<()>,
    ) -> io::Result<bool> {
        let owner = owner.into();
        let material: Value = serde_json::from_slice(&intent.recovery)?;
        if field(&material, "operation")? != "ath.run.manual" || !(200..=299).contains(&code) {
            return Err(invalid("invalid manual acknowledgement"));
        }
        let bound = self.bind_owner(intent, owner)?;
        let tag = self.lease_tag(owner, lease)?;
        let txn = store.begin_native()?;
        check(&txn)?;
        let LoadedHistory {
            mut records,
            workflows,
        } = self.verified_history(&txn)?;
        let Some(record) = records.iter_mut().find(|r| r.intent == bound) else {
            return Ok(false);
        };
        if record.phase != Phase::Dispatched
            || record.lease_tag.as_ref() != Some(&tag)
            || record.assigned_id.is_some()
        {
            return Ok(false);
        }
        if let Some(previous) = record.manual_ack {
            return Ok(previous == code);
        }
        record.manual_ack = Some(code);
        record.quiesced = true;
        save(txn, &records, &workflows, Some(self), || Ok(()))?;
        Ok(true)
    }

    /// Historical assigned identity, not evidence of successful settlement.
    /// The authenticated owner and current lease check share the read transaction.
    pub fn creation_receipt<'a>(
        &self,
        store: &StateStore,
        request: Uuid,
        owner: impl Into<NativeLedgerOwner<'a>>,
        check: impl FnOnce(&Txn) -> io::Result<()>,
    ) -> io::Result<Option<String>> {
        let owner = owner.into();
        let (txn, history) = self.read_projected(store, |r| r.intent.request == request)?;
        check(&txn)?;
        let tag = self.owner_tag(owner)?;
        let records = history.records;
        match records
            .iter()
            .find(|r| r.intent.request == request && r.owner_tag.as_ref() == Some(&tag))
        {
            Some(record) => self.open_assigned_id(record, owner),
            None => Ok(None),
        }
    }

    /// Trusted allocation cleanup only, after positive child/profile reap and
    /// fully drained proxy. The lease must already be retired. Never accepts
    /// a replacement lease as evidence about an original allocation.
    /// Reserved rows lose their permits; dispatched rows remain pending for
    /// independent exact positive readback. No fresh dispatch is possible.
    pub fn retire_allocation<'a>(
        &self,
        store: &StateStore,
        owner: impl Into<NativeLedgerOwner<'a>>,
        original_lease: &str,
        check_retired: impl FnOnce(&Txn) -> io::Result<()>,
    ) -> io::Result<usize> {
        let owner = owner.into();
        let tag = self.lease_tag(owner, original_lease)?;
        let txn = store.begin_native()?;
        check_retired(&txn)?;
        // Normal browser close does not provision an experimental ledger.
        if txn.keys(NS)?.is_empty() {
            return Ok(0);
        }
        let LoadedHistory {
            mut records,
            workflows,
        } = self.verified_history(&txn)?;
        let mut changed = 0;
        for record in records
            .iter_mut()
            .filter(|r| r.phase.pending() && r.lease_tag.as_ref() == Some(&tag))
        {
            match record.phase {
                Phase::Reserved => {
                    record.phase = Phase::Cancelled;
                    record.finished = Some(RequestClock::read(&txn)?.time()?);
                    record.recovery = None;
                    changed += 1;
                }
                Phase::Dispatched if !record.quiesced => {
                    record.quiesced = true;
                    changed += 1;
                }
                _ => {}
            }
        }
        if changed != 0 {
            save(txn, &records, &workflows, Some(self), || Ok(()))?;
        }
        Ok(changed)
    }

    /// A reserved row is safe to cancel only if its original lease is no
    /// longer present. The current-owner check, lease inventory and atomic
    /// tombstone publication share the dispatch transaction lock.
    pub fn cancel_abandoned<'a>(
        &self,
        store: &StateStore,
        intent: &KeyedNativeIntent,
        owner: impl Into<NativeLedgerOwner<'a>>,
        current_leases: impl FnOnce(&Txn) -> io::Result<Vec<String>>,
    ) -> io::Result<Cancellation> {
        let owner = owner.into();
        let bound = self.bind_owner(intent, owner)?;
        let txn = store.begin_native()?;
        let LoadedHistory {
            mut records,
            workflows,
        } = self.verified_history(&txn)?;
        let tags = current_leases(&txn)?
            .iter()
            .map(|id| self.lease_tag(owner, id))
            .collect::<io::Result<Vec<_>>>()?;
        let Some(record) = records
            .iter_mut()
            .find(|r| r.intent.request == bound.request)
        else {
            return Ok(Cancellation::NotFound);
        };
        if record.intent != bound {
            return Ok(Cancellation::Conflict);
        }
        match record.phase {
            Phase::Cancelled => return Ok(Cancellation::AlreadyCancelled),
            Phase::Reserved => {}
            _ => return Ok(Cancellation::DispatchStarted),
        }
        if record
            .lease_tag
            .as_ref()
            .is_none_or(|tag| tags.contains(tag))
        {
            return Ok(Cancellation::Conflict);
        }
        record.phase = Phase::Cancelled;
        record.finished = Some(RequestClock::read(&txn)?.time()?);
        record.recovery = None;
        save(txn, &records, &workflows, Some(self), || Ok(()))?;
        Ok(Cancellation::Cancelled)
    }

    /// End a dispatch whose one-shot request provably never left: the original live allocation reports that its own
    /// gate admitted nothing and is gone, or that the product refused the request and the object was read again unchanged.
    /// Silence, a timeout or a lost allocation is never that proof.
    pub fn cancel_unsent<'a>(
        &self,
        store: &StateStore,
        intent: &KeyedNativeIntent,
        owner: impl Into<NativeLedgerOwner<'a>>,
        lease: &str,
        check: impl FnOnce(&Txn) -> io::Result<()>,
    ) -> io::Result<bool> {
        let owner = owner.into();
        let bound = self.bind_owner(intent, owner)?;
        let tag = self.lease_tag(owner, lease)?;
        let txn = store.begin_native()?;
        check(&txn)?;
        let LoadedHistory {
            mut records,
            workflows,
        } = self.verified_history(&txn)?;
        let Some(record) = records.iter_mut().find(|r| r.intent == bound) else {
            return Ok(false);
        };
        if record.phase != Phase::Dispatched
            || record.quiesced
            || record.assigned_id.is_some()
            || record.lease_tag.as_ref() != Some(&tag)
        {
            return Ok(false);
        }
        record.phase = Phase::Cancelled;
        record.finished = Some(RequestClock::read(&txn)?.time()?);
        record.recovery = None;
        save(txn, &records, &workflows, Some(self), || Ok(()))?;
        Ok(true)
    }

    pub fn cancel_before_dispatch<'a>(
        &self,
        store: &StateStore,
        intent: &KeyedNativeIntent,
        owner: impl Into<NativeLedgerOwner<'a>>,
        check: impl FnOnce(&Txn) -> io::Result<()>,
    ) -> io::Result<Cancellation> {
        let owner = owner.into();
        let bound = self.bind_owner(intent, owner)?;
        cancel_inner(store, &bound, Some(self), check, || Ok(()))
    }

    /// Authenticate the already validated witness without persisting the
    /// native response or a guessable unkeyed digest of its identity.
    pub fn evidence_digest<'a>(
        &self,
        intent: &KeyedNativeIntent,
        owner: impl Into<NativeLedgerOwner<'a>>,
        witness: &Value,
    ) -> io::Result<String> {
        let owner = owner.into();
        let bound = self.bind_owner(intent, owner)?;
        self.digest_parts(
            b"reach/native-intent/witness/v1",
            &json!([
                bound.request.to_string(),
                bound.scope,
                bound.target,
                bound.intent,
                witness
            ]),
        )
    }

    pub fn confirm<'a>(
        &self,
        store: &StateStore,
        intent: &KeyedNativeIntent,
        owner: impl Into<NativeLedgerOwner<'a>>,
        evidence: &str,
        check: impl FnOnce(&Txn) -> io::Result<()>,
    ) -> io::Result<Settlement> {
        let owner = owner.into();
        let bound = self.bind_owner(intent, owner)?;
        let creation = Self::creation_operation(intent)?;
        let material: Value = serde_json::from_slice(&intent.recovery)?;
        if field(&material, "operation")? == "ath.run.manual" {
            return Err(invalid("manual execution attribution not qualified"));
        }
        confirm_inner(store, &bound, evidence, Some(self), creation, check, || {
            Ok(())
        })
    }
}

/// One atomic reservation. Both identical request replay and another request
/// for an unresolved target are refused. Pending includes any crash before or
/// after dispatch: absence of a response is never evidence of no effect.
/// The trusted lease owner supplies a check against this exact transaction.
/// It must not acquire another StateStore lock. The lease identifier binds
/// the in-process permit to its original allocation, not to a new session.
#[cfg(test)]
pub(crate) fn reserve_checked(
    store: &StateStore,
    intent: &NativeIntent,
    lease: &str,
    check: impl FnOnce(&Txn) -> io::Result<()>,
) -> io::Result<Admission> {
    reserve_inner(store, intent, lease, None, check, || Ok(()))
}

#[cfg(test)]
fn reserve(store: &StateStore, intent: &NativeIntent) -> io::Result<Admission> {
    reserve_checked(store, intent, "fixture-lease", |_| Ok(()))
}

#[cfg(test)]
fn reserve_with(
    store: &StateStore,
    intent: &NativeIntent,
    before_rename: impl FnOnce() -> io::Result<()>,
) -> io::Result<Admission> {
    reserve_inner(
        store,
        intent,
        "fixture-lease",
        None,
        |_| Ok(()),
        before_rename,
    )
}

struct KeyedReservation<'a> {
    key: &'a NativeIntentKey,
    recovery: String,
    owner_tag: String,
    lease_tag: String,
    operation: String,
    parent: Option<Uuid>,
    scoped: bool,
}

fn reserve_inner(
    store: &StateStore,
    intent: &NativeIntent,
    lease: &str,
    keyed_recovery: Option<KeyedReservation<'_>>,
    check: impl FnOnce(&Txn) -> io::Result<()>,
    before_rename: impl FnOnce() -> io::Result<()>,
) -> io::Result<Admission> {
    if lease.is_empty() || lease.len() > 128 {
        return Err(invalid("invalid native intent lease"));
    }
    let txn = store.begin_native()?;
    check(&txn)?;
    let LoadedHistory {
        mut records,
        workflows,
    } = match keyed_recovery.as_ref() {
        Some(r) => r.key.verified_history(&txn)?,
        None => load_history(&txn)?,
    };
    let mut parent_found = false;
    for row in &workflows {
        if row["request"] == intent.request.to_string() {
            return Ok(Admission::Conflict);
        }
        if let Some(operation) = workflow_child(row, intent.request) {
            if keyed_recovery.as_ref().is_none_or(|r| {
                row["owner"] != r.owner_tag
                    || operation != r.operation
                    || r.parent.is_none_or(|p| row["request"] != p.to_string())
            }) || (operation == "ath.definition.schedule" && row["sequence"] != 1)
            {
                return Ok(Admission::Conflict);
            }
            parent_found = true;
        }
    }
    if keyed_recovery.as_ref().is_some_and(|r| r.parent.is_some()) && !parent_found {
        return Ok(Admission::Conflict);
    }
    if let Some(existing) = records.iter().find(|r| r.intent.request == intent.request) {
        return Ok(if existing.intent != *intent {
            Admission::Conflict
        } else {
            match existing.phase {
                Phase::Verified => Admission::Verified,
                Phase::Cancelled => Admission::Cancelled,
                Phase::Reserved | Phase::Dispatched => Admission::Pending,
            }
        });
    }
    if let Some(r) = &keyed_recovery {
        let clock = RequestClock::read(&txn)?;
        if clock.floor > 0 {
            clock.check(r.key, intent.request, seconds()?)?;
        }
    }
    if records
        .iter()
        .any(|r| r.phase.pending() && r.intent.target == intent.target)
    {
        return Ok(Admission::TargetBusy);
    }
    let nonce = Uuid::new_v4();
    let scoped_owner_tag = keyed_recovery
        .as_ref()
        .filter(|r| r.scoped)
        .map(|r| r.owner_tag.clone());
    let (key, recovery, owner_tag, lease_tag) = match keyed_recovery {
        Some(r) => (
            Some(r.key),
            Some(r.recovery),
            Some(r.owner_tag),
            Some(r.lease_tag),
        ),
        None => (None, None, None, None),
    };
    records.push(Record {
        finished: None,
        intent: intent.clone(),
        nonce,
        phase: Phase::Reserved,
        proof: None,
        recovery,
        owner_tag,
        lease_tag,
        quiesced: false,
        assigned_id: None,
        manual_ack: None,
    });
    // Capacity is a normal admission refusal, not an ambiguous storage
    // failure. Never consume the headroom owed to existing pending rows.
    let data = encode_data(&records, &workflows)?;
    let legacy_bytes = if key.is_none() {
        Some(serde_json::to_vec(&data)?)
    } else {
        None
    };
    let prepared = PreparedArchive::from_data(data)?;
    let after = prepared.usage()?;
    if !after.fits() {
        if !parent_found {
            return Ok(Admission::Capacity);
        }
        // Only an already-admitted legacy parent may consume existing debt.
        // The last row is the proposed reservation; the prior view is exact.
        let before =
            PreparedArchive::from_data(encode_data(&records[..records.len() - 1], &workflows)?)?
                .usage()?;
        if !after.no_growth(before) {
            return Ok(Admission::Capacity);
        }
    }
    if let Some(key) = key {
        publish_archive(txn, prepared, key, before_rename)?;
    } else {
        publish_legacy(
            txn,
            legacy_bytes.ok_or_else(|| invalid("missing legacy history"))?,
            before_rename,
        )?;
    }
    Ok(Admission::Reserved(DispatchPermit {
        root: store.root.clone(),
        request: intent.request,
        nonce,
        lease: lease.to_owned(),
        scoped_owner_tag,
    }))
}

/// Consume the original permit and durably mark the dispatch boundary.
/// The trusted caller must check the current lease before and after this
/// operation. A crash or commit failure must never cause automatic dispatch.
#[cfg(test)]
pub(crate) fn begin_dispatch_checked(
    store: &StateStore,
    permit: DispatchPermit,
    lease: &str,
    check: impl FnOnce(&Txn) -> io::Result<()>,
) -> io::Result<bool> {
    dispatch_inner(store, permit, lease, None, check, || Ok(()))
}

#[cfg(test)]
fn begin_dispatch(store: &StateStore, permit: DispatchPermit) -> io::Result<bool> {
    begin_dispatch_checked(store, permit, "fixture-lease", |_| Ok(()))
}

#[cfg(test)]
fn begin_dispatch_with(
    store: &StateStore,
    permit: DispatchPermit,
    before_rename: impl FnOnce() -> io::Result<()>,
) -> io::Result<bool> {
    dispatch_inner(
        store,
        permit,
        "fixture-lease",
        None,
        |_| Ok(()),
        before_rename,
    )
}

fn dispatch_inner(
    store: &StateStore,
    permit: DispatchPermit,
    lease: &str,
    key: Option<&NativeIntentKey>,
    check: impl FnOnce(&Txn) -> io::Result<()>,
    before_rename: impl FnOnce() -> io::Result<()>,
) -> io::Result<bool> {
    if store.root != permit.root || permit.lease != lease {
        return Ok(false);
    }
    let txn = store.begin_native()?;
    check(&txn)?;
    let LoadedHistory {
        mut records,
        workflows,
    } = match key {
        Some(key) => key.verified_history(&txn)?,
        None => load_history(&txn)?,
    };
    if let Some(key) = key {
        let clock = RequestClock::read(&txn)?;
        if clock.floor > 0 {
            clock.check(key, permit.request, seconds()?)?;
        }
    }
    let Some(record) = records
        .iter_mut()
        .find(|r| r.intent.request == permit.request)
    else {
        return Ok(false);
    };
    if record.nonce != permit.nonce || record.phase != Phase::Reserved {
        return Ok(false);
    }
    record.phase = Phase::Dispatched;
    save(txn, &records, &workflows, key, before_rename)?;
    Ok(true)
}

/// Trusted Core only: cancel an exact, authorized intent BEFORE dispatch.
/// This is a compare-and-transition under the same atomic lock as dispatch.
/// A surviving permit is invalidated by the cancelled tombstone. A request
/// that crossed the dispatch boundary cannot be cancelled by this function.
/// Never use a timeout, a missing object or a failed read as no-effect proof.
#[cfg(test)]
fn cancel_before_dispatch_checked(
    store: &StateStore,
    intent: &NativeIntent,
    check: impl FnOnce(&Txn) -> io::Result<()>,
) -> io::Result<Cancellation> {
    cancel_inner(store, intent, None, check, || Ok(()))
}

#[cfg(test)]
fn cancel_before_dispatch(store: &StateStore, intent: &NativeIntent) -> io::Result<Cancellation> {
    cancel_before_dispatch_checked(store, intent, |_| Ok(()))
}

#[cfg(test)]
fn cancel_with(
    store: &StateStore,
    intent: &NativeIntent,
    before_rename: impl FnOnce() -> io::Result<()>,
) -> io::Result<Cancellation> {
    cancel_inner(store, intent, None, |_| Ok(()), before_rename)
}

fn cancel_inner(
    store: &StateStore,
    intent: &NativeIntent,
    key: Option<&NativeIntentKey>,
    check: impl FnOnce(&Txn) -> io::Result<()>,
    before_rename: impl FnOnce() -> io::Result<()>,
) -> io::Result<Cancellation> {
    let txn = store.begin_native()?;
    check(&txn)?;
    let LoadedHistory {
        mut records,
        workflows,
    } = match key {
        Some(key) => key.verified_history(&txn)?,
        None => load_history(&txn)?,
    };
    let Some(record) = records
        .iter_mut()
        .find(|r| r.intent.request == intent.request)
    else {
        return Ok(Cancellation::NotFound);
    };
    if record.intent != *intent {
        return Ok(Cancellation::Conflict);
    }
    match record.phase {
        Phase::Cancelled => return Ok(Cancellation::AlreadyCancelled),
        Phase::Dispatched | Phase::Verified => return Ok(Cancellation::DispatchStarted),
        Phase::Reserved => {
            record.phase = Phase::Cancelled;
            record.finished = Some(RequestClock::read(&txn)?.time()?);
        }
    }
    record.recovery = None;
    save(txn, &records, &workflows, key, before_rename)?;
    Ok(Cancellation::Cancelled)
}

/// Trusted Core only, after dispatch has quiesced and exact semantic readback
/// confirms the effect. The proof is a digest of the validated witness, NOT
/// caller-supplied approval. No negative/timeout/cancel receipt clears a target.
/// Future integration must enforce quiescence, authority and witness binding.
#[cfg(test)]
pub(crate) fn confirm_checked(
    store: &StateStore,
    intent: &NativeIntent,
    evidence: &str,
    check: impl FnOnce(&Txn) -> io::Result<()>,
) -> io::Result<Settlement> {
    confirm_inner(store, intent, evidence, None, false, check, || Ok(()))
}

#[cfg(test)]
fn confirm(store: &StateStore, intent: &NativeIntent, evidence: &str) -> io::Result<Settlement> {
    confirm_checked(store, intent, evidence, |_| Ok(()))
}

#[cfg(test)]
fn confirm_with(
    store: &StateStore,
    intent: &NativeIntent,
    evidence: &str,
    before_rename: impl FnOnce() -> io::Result<()>,
) -> io::Result<Settlement> {
    confirm_inner(
        store,
        intent,
        evidence,
        None,
        false,
        |_| Ok(()),
        before_rename,
    )
}

fn confirm_inner(
    store: &StateStore,
    intent: &NativeIntent,
    evidence: &str,
    key: Option<&NativeIntentKey>,
    require_assigned_id: bool,
    check: impl FnOnce(&Txn) -> io::Result<()>,
    before_rename: impl FnOnce() -> io::Result<()>,
) -> io::Result<Settlement> {
    if !digest(evidence) {
        return Err(invalid("invalid native intent evidence"));
    }
    let txn = store.begin_native()?;
    check(&txn)?;
    let LoadedHistory {
        mut records,
        workflows,
    } = match key {
        Some(key) => key.verified_history(&txn)?,
        None => load_history(&txn)?,
    };
    // Preserve the original creation receipt gate and error precedence,
    // using the exact same authenticated snapshot as settlement.
    if require_assigned_id
        && !records
            .iter()
            .any(|r| r.intent == *intent && r.assigned_id.is_some())
    {
        return Err(invalid("native creation receipt missing"));
    }
    let Some(record) = records
        .iter_mut()
        .find(|r| r.intent.request == intent.request)
    else {
        return Ok(Settlement::NotFound);
    };
    if record.intent != *intent {
        return Ok(Settlement::Conflict);
    }
    if matches!(record.phase, Phase::Reserved | Phase::Cancelled) {
        return Ok(Settlement::NotDispatched);
    }
    if key.is_some() && !record.quiesced {
        return Ok(Settlement::NotQuiesced);
    }
    if let Some(previous) = &record.proof {
        return Ok(if previous == evidence {
            Settlement::AlreadyVerified
        } else {
            Settlement::Conflict
        });
    }
    record.phase = Phase::Verified;
    record.finished = Some(RequestClock::read(&txn)?.time()?);
    record.proof = Some(evidence.to_owned());
    record.recovery = None;
    save(txn, &records, &workflows, key, before_rename)?;
    Ok(Settlement::Verified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, sync::Barrier, thread};

    struct Lab(PathBuf);

    impl Lab {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!("reach-intent-test-{}", Uuid::new_v4()));
            crate::private_dir(&root).unwrap();
            Self(root)
        }

        fn store(&self) -> StateStore {
            StateStore::open(self.0.join("state")).unwrap()
        }
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn hash(c: char) -> String {
        c.to_string().repeat(64)
    }

    fn intent() -> NativeIntent {
        NativeIntent::new(Uuid::new_v4(), &hash('a'), &hash('b'), &hash('c')).unwrap()
    }

    fn reserved(store: &StateStore, intent: &NativeIntent) -> DispatchPermit {
        match reserve(store, intent).unwrap() {
            Admission::Reserved(permit) => permit,
            other => panic!("expected reservation, got {other:?}"),
        }
    }

    fn keyed_material<'a>(
        actor: &'a str,
        revisions: &'a [&'a str],
        input: &'a [u8],
    ) -> IntentMaterial<'a> {
        IntentMaterial {
            origin: "https://dp.example",
            actor,
            partition: &["tenant-1", "organization-1"],
            resource_kind: "ath-definition",
            resource_id: "watcher-1",
            operation: "ath.definition.schedule",
            revisions,
            canonical_input: input,
        }
    }

    #[test]
    fn workflow_checkpoint_is_owner_bound_immutable_and_survives_child_transitions() {
        let lab = Lab::new();
        workflow_checkpoint_contract(&lab, || lab.store());
    }

    #[cfg(feature = "sqlite-candidate")]
    #[test]
    fn sqlite_candidate_native_workflow_contract() {
        let lab = Lab::new();
        let root = lab.0.join("state");
        StateStore::open_sqlite_candidate(&root, true).unwrap();
        workflow_checkpoint_contract(&lab, || {
            StateStore::open_sqlite_candidate(&root, false).unwrap()
        });
    }

    fn workflow_checkpoint_contract(lab: &Lab, open: impl Fn() -> StateStore) {
        let store = open();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        key.provision_new(&store).unwrap();
        let owner = ("member-a", "site-a");
        let request = Uuid::new_v4();
        let input = json!({"name":"fixture","window":[1,2]});
        let pre_workflow = lab.0.join("pre-workflow");
        store.snapshot_backup(&pre_workflow).unwrap();
        let checkpoint = key
            .bind_workflow(&store, request, owner, &input, |_| Ok(()))
            .unwrap();
        assert!(store.restore_backup(&pre_workflow).is_err());
        let before_preview = lab.0.join("before-preview");
        store.snapshot_backup(&before_preview).unwrap();
        let bytes = store
            .begin()
            .unwrap()
            .get(NS, FILE)
            .unwrap()
            .unwrap()
            .to_vec();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["version"],
            9
        );
        assert!(!String::from_utf8(bytes).unwrap().contains("fixture"));
        assert_eq!(checkpoint.input, input);
        assert_ne!(checkpoint.create, checkpoint.replace);
        assert_eq!(checkpoint.sequence, 0);
        assert!(checkpoint.preview.is_none());
        let same = key
            .bind_workflow(&store, request, owner, &input, |_| Ok(()))
            .unwrap();
        assert_eq!(same, checkpoint);
        assert!(key
            .bind_workflow(&store, request, owner, &json!({"name":"changed"}), |_| Ok(
                ()
            ))
            .is_err());
        assert!(key
            .bind_workflow(&store, request, ("member-b", "site-a"), &input, |_| Ok(()))
            .is_err());
        assert!(key
            .bind_workflow(&store, request, owner, &input, |_| Err(invalid("revoked")))
            .is_err());
        let child = key
            .derive(
                &store.begin().unwrap(),
                checkpoint.create,
                &IntentMaterial {
                    operation: "query.saved.create",
                    ..keyed_material("actor", &["build"], b"fixture")
                },
            )
            .unwrap();
        assert_eq!(
            key.reserve(&store, &child, owner, "lease-a", |_| Ok(()))
                .unwrap(),
            Admission::Conflict
        );
        assert_eq!(
            key.reserve_workflow_child(
                &store,
                &child,
                owner,
                "lease-a",
                Uuid::new_v4(),
                |_| Ok(())
            )
            .unwrap(),
            Admission::Conflict
        );
        let permit = match key
            .reserve_workflow_child(&store, &child, owner, "lease-a", request, |_| Ok(()))
            .unwrap()
        {
            Admission::Reserved(p) => p,
            other => panic!("{other:?}"),
        };
        assert!(key
            .begin_dispatch(&store, permit, "lease-a", |_| Ok(()))
            .unwrap());
        assert!(key
            .mark_creation_receipt(
                &store,
                &child,
                owner,
                "lease-a",
                "query-created",
                |_| Ok(())
            )
            .unwrap());
        assert_eq!(
            key.confirm(&store, &child, owner, &hash('a'), |_| Ok(()))
                .unwrap(),
            Settlement::Verified
        );
        let reopened = open();
        let same = key
            .bind_workflow(&reopened, request, owner, &input, |_| Ok(()))
            .unwrap();
        assert_eq!(same, checkpoint);
        let preview = json!({"id":"query-created","revision":hash('a'),"reported_total":42});
        let next = key
            .checkpoint_workflow_preview(&reopened, request, owner, &checkpoint, &preview, |_| {
                Ok(())
            })
            .unwrap();
        assert_eq!(next.sequence, 1);
        assert_eq!(next.preview.as_ref(), Some(&preview));
        assert!(key
            .checkpoint_workflow_preview(
                &reopened,
                request,
                owner,
                &checkpoint,
                &json!({"id":"other"}),
                |_| Ok(())
            )
            .is_err());
        assert_eq!(
            key.bind_workflow(&reopened, request, owner, &input, |_| Ok(()))
                .unwrap(),
            next
        );
        assert!(key.verify(&reopened.begin().unwrap()).is_ok());
        assert!(reopened.restore_backup(&before_preview).is_err());
        let exact = lab.0.join("exact-v8");
        reopened.snapshot_backup(&exact).unwrap();
        reopened.restore_backup(&exact).unwrap();
        assert_eq!(
            key.recover_workflow(&reopened, request, owner, |_| Ok(()))
                .unwrap(),
            Some(next)
        );
    }

    #[test]
    fn workflow_capacity_reserves_children_and_preview_before_any_effect() {
        let lab = Lab::new();
        let store = lab.store();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        key.provision_new(&store).unwrap();
        let owner = ("member-a", "site-a");
        let request = Uuid::new_v4();
        let input = json!({"name":"original"});
        let first = key
            .bind_workflow(&store, request, owner, &input, |_| Ok(()))
            .unwrap();
        let mut count = 1;
        loop {
            let id = Uuid::new_v4();
            if let Err(error) = key.bind_workflow(&store, id, owner, &input, |_| Ok(())) {
                assert_eq!(error.kind(), io::ErrorKind::StorageFull);
                break;
            }
            count += 1;
            assert!(count <= MAX_WORKFLOWS);
        }
        eprintln!("v9 admitted {count} complete workflow reservations before capacity");
        assert!(
            count >= 10,
            "expected at least ten concurrent workflow reservations, got {count}"
        );
        let txn = store.begin().unwrap();
        let rows = stored_workflows(&txn).unwrap();
        let bytes = with_workflows(encode(&load(&txn).unwrap()).unwrap(), &rows).unwrap();
        let before = history_usage(&bytes).unwrap();
        assert!(before.fits());
        assert_eq!(before.active_records, count * 2);
        assert!(before.active_bytes > MAX_BYTES - 2 * CHILD_HEADROOM - WORKFLOW_HEADROOM - 1024);
        let raw = txn.get(NS, FILE).unwrap().unwrap().to_vec();
        drop(txn);
        assert_eq!(
            key.bind_workflow(&store, request, owner, &input, |_| Ok(()))
                .unwrap(),
            first
        );
        assert_eq!(store.begin().unwrap().get(NS, FILE).unwrap().unwrap(), raw);
        // A competing operation cannot spend the reserved workflow headroom.
        let spare = vec![255; 65536];
        let mut competing = 0;
        loop {
            let target = format!("competing-{competing}");
            let other = key
                .derive(
                    &store.begin().unwrap(),
                    Uuid::new_v4(),
                    &IntentMaterial {
                        resource_id: &target,
                        ..keyed_material("actor", &["build"], &spare)
                    },
                )
                .unwrap();
            match key
                .reserve(&store, &other, owner, "lease-a", |_| Ok(()))
                .unwrap()
            {
                Admission::Capacity => break,
                Admission::Reserved(_) => {
                    competing += 1;
                    assert!(competing < 4);
                }
                result => panic!("{result:?}"),
            }
        }
        // Maximal valid material consumes the pre-reserved child budget.
        let max = vec![255; 65536];
        let actor = "\"".repeat(1024);
        let scope = [actor.as_str(); 8];
        let child = key
            .derive(
                &store.begin().unwrap(),
                first.create,
                &IntentMaterial {
                    origin: &actor,
                    actor: &actor,
                    partition: &scope,
                    resource_kind: &actor,
                    resource_id: &actor,
                    operation: "query.saved.create",
                    revisions: &scope,
                    canonical_input: &max,
                },
            )
            .unwrap();
        let permit = match key
            .reserve_workflow_child(&store, &child, owner, "lease-a", request, |_| Ok(()))
            .unwrap()
        {
            Admission::Reserved(p) => p,
            other => panic!("{other:?}"),
        };
        assert!(key
            .begin_dispatch(&store, permit, "lease-a", |_| Ok(()))
            .unwrap());
        assert!(key
            .mark_creation_receipt(
                &store,
                &child,
                owner,
                "lease-a",
                "query-created",
                |_| Ok(())
            )
            .unwrap());
        assert_eq!(
            key.confirm(&store, &child, owner, &hash('a'), |_| Ok(()))
                .unwrap(),
            Settlement::Verified
        );
        let preview = json!({"id":"query-created","padding":"x".repeat(MAX_WORKFLOW_PREVIEW-64)});
        let next = key
            .checkpoint_workflow_preview(&store, request, owner, &first, &preview, |_| Ok(()))
            .unwrap();
        assert_eq!(next.sequence, 1);
        let replace = key
            .derive(
                &store.begin().unwrap(),
                first.replace,
                &IntentMaterial {
                    operation: "ath.definition.schedule",
                    ..keyed_material("actor", &["build"], &max)
                },
            )
            .unwrap();
        let permit = match key
            .reserve_workflow_child(&store, &replace, owner, "lease-a", request, |_| Ok(()))
            .unwrap()
        {
            Admission::Reserved(p) => p,
            other => panic!("{other:?}"),
        };
        assert!(key
            .begin_dispatch(&store, permit, "lease-a", |_| Ok(()))
            .unwrap());
        assert!(key
            .mark_quiesced(&store, &replace, owner, "lease-a", |_| Ok(()))
            .unwrap());
        assert_eq!(
            key.confirm(&store, &replace, owner, &hash('b'), |_| Ok(()))
                .unwrap(),
            Settlement::Verified
        );
        let reopened = lab.store();
        assert_eq!(
            key.recover_workflow(&reopened, request, owner, |_| Ok(()))
                .unwrap(),
            Some(next)
        );
        assert_eq!(
            key.creation_receipt(&reopened, first.create, owner, |_| Ok(()))
                .unwrap()
                .as_deref(),
            Some("query-created")
        );
        assert_eq!(
            key.reserve_workflow_child(&reopened, &replace, owner, "lease-b", request, |_| Ok(()))
                .unwrap(),
            Admission::Verified
        );
        let txn = reopened.begin().unwrap();
        let hot: Value = serde_json::from_slice(txn.get(NS, FILE).unwrap().unwrap()).unwrap();
        assert_eq!(hot["workflows"].as_array().unwrap().len(), count - 1);
        assert_eq!(hot["archive"].as_object().unwrap().len(), 1);
        drop(txn);
        assert!(key
            .bind_workflow(&reopened, Uuid::new_v4(), owner, &input, |_| Ok(()))
            .is_ok());
    }

    // Batch only the already settled rows. The live dispatch, archive publication,
    // restart, rollback and recovery use the file store and its real locks.
    #[test]
    #[ignore = "large native lifecycle integration"]
    fn native_lifecycle_beyond_former_maximum() {
        let lab = Lab::new();
        let store = lab.store();
        let key = NativeIntentKey::from_state_key(&[7; 32]);
        key.provision_new(&store).unwrap();
        let before = lab.0.join("before");
        store.snapshot_backup(&before).unwrap();
        let request = key.mint_request(&store).unwrap();
        let material = keyed_material("actor", &["one"], b"input");
        let intent = key.derive_from_store(&store, request, &material).unwrap();
        let owner = ("alice", "site");
        let Admission::Reserved(permit) = key
            .reserve(&store, &intent, owner, "lease", |_| Ok(()))
            .unwrap()
        else {
            panic!("missing permit")
        };
        assert!(key
            .begin_dispatch(&store, permit, "lease", |_| Ok(()))
            .unwrap());
        let mut sent = std::collections::HashSet::new();
        for turn in 0..21 {
            let mut txn = store.begin_native().unwrap();
            let mut clock = RequestClock::read(&txn).unwrap();
            let time = (clock.last >> 24) + 1;
            let mut rows = key.verified_records(&txn).unwrap();
            assert_eq!(rows.len(), 1);
            for i in 0..4800 {
                let id = clock.next(&key, time).unwrap();
                assert!(sent.insert(id));
                let tag = key
                    .owner_tag((&format!("person-{}", i % 20), "site"))
                    .unwrap();
                let mut row = seed_terminal_record(id, tag, Phase::Verified);
                row.finished = Some(time);
                rows.push(row);
            }
            let tag = clock.tag(&key, txn.get(NS, FILE).unwrap().unwrap());
            txn.put(NS, HISTORY_MAC, tag).unwrap();
            save(txn, &rows, &[], Some(&key), || Ok(())).unwrap();
            let cutoff = (time + 1) << 24;
            if turn == 0 {
                for step in ["created", "synced", "verified", "publish"] {
                    let mut attempt = clock;
                    let result = key
                        .retire(store.begin_native().unwrap(), &mut attempt, cutoff, |at| {
                            if step == at {
                                Err(io::Error::other("injected"))
                            } else {
                                Ok(())
                            }
                        })
                        .and_then(|txn| txn.commit_with(|| Err(io::Error::other("injected"))));
                    assert!(result.is_err());
                    assert_eq!(
                        key.verified_records(&lab.store().begin().unwrap())
                            .unwrap()
                            .len(),
                        4801
                    );
                }
            }
            key.retire(
                store.begin_native().unwrap(),
                &mut clock,
                cutoff,
                |_| Ok(()),
            )
            .unwrap()
            .commit()
            .unwrap();
            assert!(key
                .check_request(&lab.store(), rows[1].intent.request)
                .is_err());
        }
        assert!(sent.len() > MAX_HISTORY_RECORDS);
        assert_eq!(key.retain_since(&store, 0).unwrap(), 0);
        assert!(key.retain_since(&store, u64::MAX).unwrap() >= 21);
        assert!(key
            .check_request(&store, *sent.iter().next().unwrap())
            .is_err());
        store
            .restore_preserving_native(&before, &key, |txn| key.verify(txn), |_, _| Ok(()))
            .unwrap();
        let after = lab.0.join("after");
        store.snapshot_backup(&after).unwrap();
        let fresh = StateStore::open(lab.0.join("recovered")).unwrap();
        fresh
            .recover_empty(&after, |txn| key.recover_floor(txn))
            .unwrap();
        assert_eq!(
            key.reserve(&fresh, &intent, owner, "lease", |_| Ok(()))
                .unwrap(),
            Admission::Pending
        );
        let next = key.mint_request(&fresh).unwrap();
        let blocked = key.derive_from_store(&fresh, next, &material).unwrap();
        assert_eq!(
            key.reserve(&fresh, &blocked, owner, "lease", |_| Ok(()))
                .unwrap(),
            Admission::TargetBusy
        );
        let mut other = keyed_material("bob", &["two"], b"input");
        other.resource_id = "watcher-2";
        let allowed = key.derive_from_store(&fresh, next, &other).unwrap();
        assert!(matches!(
            key.reserve(&fresh, &allowed, ("bob", "site"), "other", |_| Ok(()))
                .unwrap(),
            Admission::Reserved(_)
        ));
    }

    fn seed_terminal_record(request: Uuid, owner_tag: String, phase: Phase) -> Record {
        Record {
            finished: None,
            intent: NativeIntent::new(request, &hash('a'), &hash('b'), &hash('c')).unwrap(),
            nonce: Uuid::new_v4(),
            phase,
            proof: (phase == Phase::Verified).then(|| hash('d')),
            recovery: None,
            owner_tag: Some(owner_tag),
            lease_tag: Some(hash('e')),
            quiesced: phase == Phase::Verified,
            assigned_id: None,
            manual_ack: None,
        }
    }

    #[cfg(feature = "sqlite-candidate")]
    #[test]
    fn sqlite_candidate_authenticated_archive_contract() {
        let lab = Lab::new();
        let root = lab.0.join("state");
        let store = StateStore::open_sqlite_candidate(&root, true).unwrap();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        key.provision_new(&store).unwrap();
        let owner = ("member-a", "site-a");
        let tag = key.owner_tag(owner).unwrap();
        let records = (0..1024)
            .map(|_| seed_terminal_record(Uuid::new_v4(), tag.clone(), Phase::Verified))
            .collect::<Vec<_>>();
        let request = records[0].intent.request;
        let before = lab.0.join("before");
        store.snapshot_backup(&before).unwrap();
        write_history(
            store.begin().unwrap(),
            encode(&records).unwrap(),
            Some(&key),
            || Ok(()),
        )
        .unwrap();
        let reopened = StateStore::open_sqlite_candidate(&root, false).unwrap();
        assert_eq!(
            key.terminal_receipt(&reopened, request, owner, |_| Ok(()))
                .unwrap(),
            Some(TerminalReceipt::Verified)
        );
        assert_eq!(
            key.terminal_receipt(&reopened, request, ("member-b", "site-a"), |_| Ok(()))
                .unwrap(),
            None
        );
        assert!(key
            .terminal_receipt(&reopened, request, owner, |_| Err(invalid("revoked")))
            .is_err());
        assert!(reopened.restore_backup(&before).is_err());
        let mut t = reopened.begin().unwrap();
        assert_eq!(key.verified_records(&t).unwrap().len(), 1024);
        let archive = archive_name(archive_bucket(&request.to_string()).unwrap());
        let mut bytes = t.get(NS, &archive).unwrap().unwrap().to_vec();
        let mut part: Value = serde_json::from_slice(&bytes).unwrap();
        part["records"].as_array_mut().unwrap().pop();
        bytes = serde_json::to_vec(&part).unwrap();
        t.put(NS, &archive, bytes).unwrap();
        t.commit().unwrap();
        assert!(key
            .terminal_receipt(&reopened, request, owner, |_| Ok(()))
            .is_err());
    }

    // Test oracle independent of the production reader/placement algorithm:
    // hash every raw JSON row by identity, compare against the original
    // synthetic inputs and across reopen/denied admissions. No selected-only
    // success can conceal the loss or alteration of an unrelated record.
    fn row_digests(data: &Value, out: &mut std::collections::BTreeMap<(String, String), String>) {
        use sha2::Digest;
        for kind in ["records", "workflows"] {
            for row in data
                .get(kind)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let id = row["request"].as_str().unwrap().to_owned();
                let hash = format!("{:x}", Sha256::digest(serde_json::to_vec(row).unwrap()));
                assert!(out.insert((kind.to_owned(), id), hash).is_none());
            }
        }
    }

    fn independent_history_snapshot(
        store: &StateStore,
    ) -> (
        usize,
        std::collections::BTreeMap<(String, String), String>,
        Value,
    ) {
        // Read actual fixture bytes without using visit_history or its placement
        // algorithm. The state snapshot is locked by the ordinary reader.
        let txn = store.begin_read().unwrap();
        let mut rows = std::collections::BTreeMap::new();
        let mut inventory = serde_json::Map::new();
        let mut total = 0;
        use sha2::Digest;
        for name in txn.keys(NS).unwrap() {
            let raw = txn.get(NS, &name).unwrap().unwrap();
            inventory.insert(name.clone(), json!(format!("{:x}", Sha256::digest(raw))));
            if name == FILE || name.starts_with(ARCHIVE_PREFIX) {
                total += raw.len();
                row_digests(&serde_json::from_slice(raw).unwrap(), &mut rows);
            }
        }
        (total, rows, Value::Object(inventory))
    }

    fn boundary_workflow(
        key: &NativeIntentKey,
        owner: (&str, &str),
        id: Uuid,
        padding: usize,
    ) -> (Record, Value, WorkflowCheckpoint) {
        let checkpoint = WorkflowCheckpoint {
            create: Uuid::new_v4(),
            replace: Uuid::new_v4(),
            sequence: 0,
            input: json!({"pad":"x".repeat(padding)}),
            preview: None,
        };
        let row = key.seal_workflow(id, owner, &checkpoint).unwrap();
        let cancelled = seed_terminal_record(
            checkpoint.create,
            key.owner_tag(owner).unwrap(),
            Phase::Cancelled,
        );
        (cancelled, row, checkpoint)
    }

    // Fixture-only authenticated corruption injection. Do not expose a
    // production signing/mutation interface. Root and part are replaced
    // within the same ordinary StateStore transaction.
    fn inject_signed_part(store: &StateStore, key: &NativeIntentKey, name: &str, raw: Vec<u8>) {
        use hmac::Mac;
        use sha2::Digest;
        let mut t = store.begin().unwrap();
        let mut root: Value = serde_json::from_slice(t.get(NS, FILE).unwrap().unwrap()).unwrap();
        root["archive"][name] = json!(format!("{:x}", Sha256::digest(&raw)));
        let encoded = serde_json::to_vec(&root).unwrap();
        let mut mac = key.mac(b"reach/native-intent/history/v1");
        mac.update(&encoded);
        t.put(NS, name, raw).unwrap();
        t.put(NS, FILE, encoded).unwrap();
        t.put(NS, HISTORY_MAC, mac.finalize().into_bytes().to_vec())
            .unwrap();
        t.commit().unwrap();
    }

    #[test]
    #[ignore = "exact retained workflow count; run explicitly in release profile"]
    fn retained_workflow_exact_capacity_and_continuity() {
        let lab = Lab::new();
        let store = lab.store();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        key.provision_new(&store).unwrap();
        let owner = ("member-a", "site-a");
        let mut records = Vec::new();
        let mut workflows = Vec::new();
        let mut samples = Vec::new();
        for i in 0..MAX_HISTORY_WORKFLOWS {
            let id = Uuid::new_v4();
            let (record, row, checkpoint) = boundary_workflow(&key, owner, id, 0);
            if [0, MAX_HISTORY_WORKFLOWS / 2, MAX_HISTORY_WORKFLOWS - 1].contains(&i) {
                samples.push((id, checkpoint));
            }
            records.push(record);
            workflows.push(row);
        }
        let data = encode_data(&records, &workflows).unwrap();
        let mut expected = std::collections::BTreeMap::new();
        row_digests(&data, &mut expected);
        let prepared = PreparedArchive::from_data(data).unwrap();
        let usage = prepared.usage().unwrap();
        assert_eq!(usage.total_workflows, MAX_HISTORY_WORKFLOWS);
        assert!(usage.fits());
        drop(records);
        drop(workflows);
        publish_archive(store.begin().unwrap(), prepared, &key, || Ok(())).unwrap();
        let reopened = lab.store();
        let before = independent_history_snapshot(&reopened);
        assert_eq!(before.1, expected);
        for (id, checkpoint) in &samples {
            assert_eq!(
                key.recover_workflow(&reopened, *id, owner, |_| Ok(()))
                    .unwrap(),
                Some(checkpoint.clone())
            );
            assert_eq!(
                key.terminal_receipt(&reopened, checkpoint.create, owner, |_| Ok(()))
                    .unwrap(),
                Some(TerminalReceipt::Cancelled)
            );
        }
        let (id, checkpoint) = &samples[0];
        assert_eq!(
            key.bind_workflow(&reopened, *id, owner, &checkpoint.input, |_| Ok(()))
                .unwrap(),
            *checkpoint
        );
        // Existing request conflict remains an error; capacity is a distinct
        // normal refusal for a genuinely new parent.
        assert!(key
            .bind_workflow(
                &reopened,
                *id,
                owner,
                &json!({"different":true}),
                |_| Ok(())
            )
            .is_err());
        assert_eq!(
            key.bind_workflow(&reopened, Uuid::new_v4(), owner, &json!({}), |_| Ok(()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::StorageFull
        );
        assert_eq!(independent_history_snapshot(&reopened), before);
        // Test independently signed +1 state even if an offline writer bypasses
        // the admission budget. Keep placement and ownership valid.
        let extra_id = Uuid::new_v4();
        let (extra_record, extra_row, _) = boundary_workflow(&key, owner, extra_id, 0);
        let name = archive_name(archive_bucket(&extra_id.to_string()).unwrap());
        let t = reopened.begin_read().unwrap();
        let old = t.get(NS, &name).unwrap().unwrap().to_vec();
        drop(t);
        let mut part: Value = serde_json::from_slice(&old).unwrap();
        let mut extra = encode_data(&[extra_record], &[extra_row]).unwrap();
        part["records"]
            .as_array_mut()
            .unwrap()
            .append(extra["records"].as_array_mut().unwrap());
        part["workflows"]
            .as_array_mut()
            .unwrap()
            .append(extra["workflows"].as_array_mut().unwrap());
        inject_signed_part(&reopened, &key, &name, serde_json::to_vec(&part).unwrap());
        assert!(key
            .recover_workflow(&reopened, *id, owner, |_| Ok(()))
            .is_err());
        inject_signed_part(&reopened, &key, &name, old);
        assert_eq!(independent_history_snapshot(&reopened), before);
        assert_eq!(
            key.recover_workflow(&reopened, *id, owner, |_| Ok(()))
                .unwrap(),
            Some(checkpoint.clone())
        );
        eprintln!(
            "WORKFLOW_BOUNDARY count={} actual_bytes={} budget_bytes={} verified_rows={}",
            MAX_HISTORY_WORKFLOWS,
            before.0,
            usage.total_bytes,
            expected.len()
        );
    }

    #[test]
    #[ignore = "exact retained byte capacity; run explicitly in release profile"]
    fn retained_byte_exact_capacity_and_continuity() {
        let lab = Lab::new();
        let store = lab.store();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        key.provision_new(&store).unwrap();
        let owner = ("member-a", "site-a");
        let mut records = Vec::new();
        let mut workflows = Vec::new();
        let mut checkpoints = Vec::new();
        // 600 sealed terminal workflow inputs have sufficient variable-length
        // ciphertext capacity to approach 64 MiB without hitting count limits.
        for _ in 0..600 {
            let id = Uuid::new_v4();
            let (record, row, checkpoint) = boundary_workflow(&key, owner, id, 0);
            records.push(record);
            workflows.push(row);
            checkpoints.push((id, checkpoint));
        }
        let base = PreparedArchive::from_data(encode_data(&records, &workflows).unwrap())
            .unwrap()
            .usage()
            .unwrap();
        // Hex ciphertext grows two bytes per single-byte input character.
        // Hit the largest representable canonical budget <= cap exactly.
        let mut remaining = (MAX_HISTORY_BYTES - base.total_bytes) / 2;
        for (row, (id, checkpoint)) in workflows.iter_mut().zip(&mut checkpoints) {
            let padding = remaining.min(MAX_WORKFLOW_INPUT - 32);
            remaining -= padding;
            checkpoint.input = json!({"pad":"x".repeat(padding)});
            *row = key.seal_workflow(*id, owner, checkpoint).unwrap();
        }
        assert_eq!(remaining, 0);
        let data = encode_data(&records, &workflows).unwrap();
        let mut expected = std::collections::BTreeMap::new();
        row_digests(&data, &mut expected);
        let prepared = PreparedArchive::from_data(data).unwrap();
        let budget = prepared.usage().unwrap().total_bytes;
        assert!(prepared.usage().unwrap().fits());
        assert!(MAX_HISTORY_BYTES - budget <= 1);
        // A two-byte growth in a valid sealed row crosses the conservative
        // admission budget. No fabricated low-cap configuration is used.
        let index = checkpoints
            .iter()
            .position(|(_, c)| c.input["pad"].as_str().unwrap().len() < MAX_WORKFLOW_INPUT - 32)
            .unwrap();
        let (id, checkpoint) = &mut checkpoints[index];
        let mut larger = checkpoint.clone();
        larger.input["pad"] = json!(format!("{}x", larger.input["pad"].as_str().unwrap()));
        workflows[index] = key.seal_workflow(*id, owner, &larger).unwrap();
        let over = PreparedArchive::from_data(encode_data(&records, &workflows).unwrap())
            .unwrap()
            .usage()
            .unwrap();
        assert_eq!(over.total_bytes, budget + 2);
        assert!(!over.fits());
        drop(workflows);
        drop(records);
        publish_archive(store.begin().unwrap(), prepared, &key, || Ok(())).unwrap();
        let reopened = lab.store();
        let before = independent_history_snapshot(&reopened);
        assert_eq!(before.1, expected);
        let (id, checkpoint) = &checkpoints[0];
        assert_eq!(
            key.recover_workflow(&reopened, *id, owner, |_| Ok(()))
                .unwrap(),
            Some(checkpoint.clone())
        );
        let intent = key
            .derive_from_store(
                &reopened,
                Uuid::new_v4(),
                &keyed_material("actor", &["build"], b"fixture"),
            )
            .unwrap();
        assert_eq!(
            key.reserve(&reopened, &intent, owner, "lease-a", |_| Ok(()))
                .unwrap(),
            Admission::Capacity
        );
        assert_eq!(
            key.bind_workflow(&reopened, Uuid::new_v4(), owner, &json!({}), |_| Ok(()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::StorageFull
        );
        assert_eq!(independent_history_snapshot(&reopened), before);

        // Raw serialized limit is distinct from the conservative budget:
        // valid JSON trailing whitespace is authenticated and counted.
        let name = archive_name(archive_bucket(&id.to_string()).unwrap());
        let t = reopened.begin_read().unwrap();
        let old = t.get(NS, &name).unwrap().unwrap().to_vec();
        drop(t);
        let mut exact = old.clone();
        exact.resize(old.len() + MAX_HISTORY_BYTES - before.0, b' ');
        inject_signed_part(&reopened, &key, &name, exact.clone());
        let at_cap = independent_history_snapshot(&reopened);
        assert_eq!(at_cap.0, MAX_HISTORY_BYTES);
        assert_eq!(at_cap.1, expected);
        assert_eq!(
            key.recover_workflow(&reopened, *id, owner, |_| Ok(()))
                .unwrap(),
            Some(checkpoint.clone())
        );
        exact.push(b' ');
        inject_signed_part(&reopened, &key, &name, exact);
        assert!(key
            .recover_workflow(&reopened, *id, owner, |_| Ok(()))
            .is_err());
        inject_signed_part(&reopened, &key, &name, old);
        assert_eq!(independent_history_snapshot(&reopened), before);
        assert_eq!(
            key.recover_workflow(&reopened, *id, owner, |_| Ok(()))
                .unwrap(),
            Some(checkpoint.clone())
        );
        eprintln!("BYTE_BOUNDARY canonical_bytes={} budget_bytes={budget} next_budget={} exact_raw_bytes={} verified_rows={}",before.0,over.total_bytes,at_cap.0,expected.len());
    }

    /// Explicit record-cap sizing and writer progress with distinct synthetic owners.
    /// No external DP, production state or real lease is used.
    #[test]
    #[ignore = "full retained record capacity; run explicitly in release profile"]
    fn retained_history_capacity_and_writer_progress() {
        let lab = Lab::new();
        retained_capacity_contract(|| lab.store());
    }

    #[cfg(feature = "sqlite-candidate")]
    #[test]
    #[ignore = "full retained record capacity on candidate; run explicitly in release profile"]
    fn sqlite_candidate_retained_history_capacity() {
        let lab = Lab::new();
        let root = lab.0.join("state");
        StateStore::open_sqlite_candidate(&root, true).unwrap();
        retained_capacity_contract(|| StateStore::open_sqlite_candidate(&root, false).unwrap());
    }

    fn retained_capacity_contract(open: impl Fn() -> StateStore) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::{Duration, Instant};
        let store = open();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        key.provision_new(&store).unwrap();
        let owners: Vec<_> = (0..10).map(|i| format!("member-{i}")).collect();
        let tags: Vec<_> = owners
            .iter()
            .map(|o| key.owner_tag((o, "site-a")).unwrap())
            .collect();
        let records: Vec<_> = (0..MAX_HISTORY_RECORDS)
            .map(|i| seed_terminal_record(Uuid::new_v4(), tags[i % 10].clone(), Phase::Verified))
            .collect();
        let requests: Vec<_> = records.iter().take(10).map(|r| r.intent.request).collect();
        let bytes = encode(&records).unwrap();
        drop(records);
        let usage = history_usage(&bytes).unwrap();
        assert_eq!(usage.total_records, MAX_HISTORY_RECORDS);
        assert!(usage.fits());
        write_history(store.begin().unwrap(), bytes, Some(&key), || Ok(())).unwrap();
        let first_start = Barrier::new(11);
        let (reader_wall, mut latencies) = thread::scope(|scope| {
            let start = &first_start;
            let mut handles = Vec::new();
            for (request, owner) in requests.iter().zip(&owners) {
                let store = store.clone();
                let key = &key;
                handles.push(scope.spawn(move || {
                    start.wait();
                    let before = Instant::now();
                    assert_eq!(
                        key.terminal_receipt(&store, *request, (owner, "site-a"), |_| Ok(()))
                            .unwrap(),
                        Some(TerminalReceipt::Verified)
                    );
                    before.elapsed().as_secs_f64() * 1000.0
                }));
            }
            let before = Instant::now();
            start.wait();
            let latencies = handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>();
            (before.elapsed().as_secs_f64() * 1000.0, latencies)
        });
        latencies.sort_by(f64::total_cmp);
        eprintln!(
            "CAPACITY_READ {}",
            json!({"records":usage.total_records,"budget_bytes":usage.total_bytes,"reader_wall_ms":reader_wall,"reader_ms":latencies})
        );
        // Keep all ten readers issuing real authenticated reads while a
        // separate transaction tries to publish a synthetic state marker.
        let start = Barrier::new(11);
        let active = AtomicUsize::new(0);
        let completed = AtomicUsize::new(0);
        let (writer_wait, writer_total, reads_before_writer, reads_total) =
            thread::scope(|scope| {
                for (request, owner) in requests.iter().zip(&owners) {
                    let store = store.clone();
                    let key = &key;
                    let start = &start;
                    let active = &active;
                    let completed = &completed;
                    scope.spawn(move || {
                        start.wait();
                        for round in 0..3 {
                            assert_eq!(
                                key.terminal_receipt(&store, *request, (owner, "site-a"), |_| {
                                    if round == 0 {
                                        active.fetch_add(1, Ordering::SeqCst);
                                        // Ensure all first readers hold the shared lock together.
                                        let ready = Instant::now();
                                        while active.load(Ordering::SeqCst) < 10 {
                                            assert!(ready.elapsed() < Duration::from_secs(60));
                                            thread::sleep(Duration::from_millis(1));
                                        }
                                    }
                                    Ok(())
                                })
                                .unwrap(),
                                Some(TerminalReceipt::Verified)
                            );
                            completed.fetch_add(1, Ordering::SeqCst);
                        }
                    });
                }
                start.wait();
                let ready = Instant::now();
                while active.load(Ordering::SeqCst) < 10 {
                    assert!(ready.elapsed() < Duration::from_secs(60));
                    thread::sleep(Duration::from_millis(1));
                }
                crate::sizing_profile::start();
                let before = Instant::now();
                let mut writer = store.begin().unwrap();
                let acquired = before.elapsed().as_secs_f64() * 1000.0;
                let reads = completed.load(Ordering::SeqCst);
                writer
                    .put("", "capacity-probe.json", b"1".to_vec())
                    .unwrap();
                writer.commit().unwrap();
                let elapsed = before.elapsed().as_secs_f64() * 1000.0;
                let profile = crate::sizing_profile::finish();
                eprintln!(
                    "CAPACITY_WRITER_PROFILE {}",
                    json!({"phases":profile,"begin_ms":acquired})
                );
                (profile["lock_wait"], elapsed, reads, 30)
            });
        assert_eq!(completed.load(Ordering::SeqCst), reads_total);
        eprintln!(
            "CAPACITY_WRITER {}",
            json!({"writer_wait_ms":writer_wait,"writer_total_ms":writer_total,"reads_completed_at_acquire":reads_before_writer,"reads_total":reads_total})
        );
        let reopened = open();
        let txn = reopened.begin().unwrap();
        assert_eq!(
            txn.get("", "capacity-probe.json").unwrap(),
            Some(b"1".as_slice())
        );
        assert_eq!(
            key.verified_records(&txn).unwrap().len(),
            MAX_HISTORY_RECORDS
        );
        drop(txn);
        assert_eq!(
            key.terminal_receipt(&reopened, requests[0], (&owners[1], "site-a"), |_| Ok(()))
                .unwrap(),
            None
        );
        let material = keyed_material("actor-one", &["build-1", "registry-1"], b"input-1");
        let intent = key
            .derive_from_store(&reopened, Uuid::new_v4(), &material)
            .unwrap();
        assert!(matches!(
            key.reserve(
                &reopened,
                &intent,
                (&owners[0], "site-a"),
                "lease-a",
                |_| Ok(())
            )
            .unwrap(),
            Admission::Capacity
        ));
        let txn = reopened.begin().unwrap();
        assert_eq!(
            key.verified_records(&txn).unwrap().len(),
            MAX_HISTORY_RECORDS
        );
    }

    /// Opt-in release-profile sizing. Real authenticated v9 StateStore files,
    /// synthetic terminal receipts, no external targets or service state.
    #[test]
    #[ignore = "retained-history performance sizing; run explicitly in release profile"]
    fn retained_history_performance_sizing() {
        use std::time::Instant;
        fn ms(t: std::time::Duration) -> f64 {
            t.as_secs_f64() * 1000.0
        }
        for count in [1_000, 10_000, 50_000] {
            let lab = Lab::new();
            let store = lab.store();
            let key = NativeIntentKey::from_state_key(&[42; 32]);
            key.provision_new(&store).unwrap();
            let owner = ("member-a", "site-a");
            let tag = key.owner_tag(owner).unwrap();
            let records = (0..count)
                .map(|_| seed_terminal_record(Uuid::new_v4(), tag.clone(), Phase::Verified))
                .collect::<Vec<_>>();
            let requests = records
                .iter()
                .step_by(count / 5)
                .map(|r| r.intent.request)
                .collect::<Vec<_>>();
            let bytes = encode(&records).unwrap();
            assert!(fits_admission(&bytes).unwrap());
            let seed = Instant::now();
            write_history(store.begin().unwrap(), bytes, Some(&key), || Ok(())).unwrap();
            let seed_ms = ms(seed.elapsed());
            let txn = store.begin().unwrap();
            let root: Value = serde_json::from_slice(txn.get(NS, FILE).unwrap().unwrap()).unwrap();
            assert_eq!(root["version"], 9);
            let buckets = root["archive"].as_object().unwrap();
            let archive_bytes = buckets
                .keys()
                .map(|name| txn.get(NS, name).unwrap().unwrap().len())
                .sum::<usize>();
            let bucket_count = buckets.len();
            drop(txn);
            drop(records);
            let reopened = lab.store();
            let mut single = Vec::new();
            let mut profiles = Vec::new();
            for request in &requests {
                crate::sizing_profile::start();
                let started = Instant::now();
                assert_eq!(
                    key.terminal_receipt(&reopened, *request, owner, |_| Ok(()))
                        .unwrap(),
                    Some(TerminalReceipt::Verified)
                );
                single.push(ms(started.elapsed()));
                profiles.push(crate::sizing_profile::finish());
            }
            single.sort_by(f64::total_cmp);
            let barrier = Barrier::new(requests.len() + 1);
            let (wall, mut concurrent) = thread::scope(|scope| {
                let handles = requests
                    .iter()
                    .map(|request| {
                        let key = &key;
                        let store = reopened.clone();
                        let barrier = &barrier;
                        scope.spawn(move || {
                            barrier.wait();
                            let started = Instant::now();
                            assert_eq!(
                                key.terminal_receipt(&store, *request, owner, |_| Ok(()))
                                    .unwrap(),
                                Some(TerminalReceipt::Verified)
                            );
                            ms(started.elapsed())
                        })
                    })
                    .collect::<Vec<_>>();
                let began = Instant::now();
                barrier.wait();
                let times = handles
                    .into_iter()
                    .map(|h| h.join().unwrap())
                    .collect::<Vec<_>>();
                (ms(began.elapsed()), times)
            });
            concurrent.sort_by(f64::total_cmp);
            let request = Uuid::new_v4();
            let material = keyed_material("actor-one", &["build-1", "registry-1"], b"input-1");
            let started = Instant::now();
            let intent = key
                .derive_from_store(&reopened, request, &material)
                .unwrap();
            let derive_ms = ms(started.elapsed());
            crate::sizing_profile::start();
            let started = Instant::now();
            assert!(matches!(
                key.reserve(&reopened, &intent, owner, "lease-a", |_| Ok(()))
                    .unwrap(),
                Admission::Reserved(_)
            ));
            let reserve_ms = ms(started.elapsed());
            let reserve_profile = crate::sizing_profile::finish();
            crate::sizing_profile::start();
            let started = Instant::now();
            assert_eq!(
                key.cancel_before_dispatch(&reopened, &intent, owner, |_| Ok(()))
                    .unwrap(),
                Cancellation::Cancelled
            );
            let cancel_ms = ms(started.elapsed());
            let cancel_profile = crate::sizing_profile::finish();
            assert_eq!(
                key.terminal_receipt(&reopened, request, owner, |_| Ok(()))
                    .unwrap(),
                Some(TerminalReceipt::Cancelled)
            );
            assert_eq!(
                key.terminal_receipt(&reopened, requests[0], owner, |_| Ok(()))
                    .unwrap(),
                Some(TerminalReceipt::Verified)
            );
            let txn = reopened.begin().unwrap();
            assert_eq!(key.verified_records(&txn).unwrap().len(), count + 1);
            eprintln!(
                "RETAINED_PROFILE {}",
                json!({"records":count,"receipts":profiles,
                "reserve":reserve_profile,"cancel":cancel_profile})
            );
            eprintln!(
                "RETAINED_SIZING {}",
                json!({"records":count,"buckets":bucket_count,"archive_bytes":archive_bytes,
              "seed_ms":seed_ms,"single_ms":single,"concurrent_ms":concurrent,"concurrent_wall_ms":wall,
              "derive_ms":derive_ms,"reserve_ms":reserve_ms,"cancel_ms":cancel_ms})
            );
        }
    }

    #[test]
    fn selected_history_validates_unselected_authenticated_rows() {
        let lab = Lab::new();
        let store = lab.store();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        key.provision_new(&store).unwrap();
        let owner = ("member-a", "site-a");
        let tag = key.owner_tag(owner).unwrap();
        let selected = Uuid::new_v4();
        let other = std::iter::repeat_with(Uuid::new_v4)
            .find(|id| {
                archive_bucket(&id.to_string()).unwrap()
                    != archive_bucket(&selected.to_string()).unwrap()
            })
            .unwrap();
        let rows = vec![
            seed_terminal_record(selected, tag.clone(), Phase::Verified),
            seed_terminal_record(other, tag, Phase::Verified),
        ];
        write_history(
            store.begin().unwrap(),
            encode(&rows).unwrap(),
            Some(&key),
            || Ok(()),
        )
        .unwrap();
        let txn = store.begin_read().unwrap();
        let projected = key
            .verified_history_selected(&txn, |r| r.intent.request == selected)
            .unwrap();
        assert_eq!(projected.records.len(), 1);
        assert_eq!(projected.records[0].intent.request, selected);
        drop(txn);
        // An unrelated signed row with invalid transition evidence must still
        // deny a lookup. Selection never limits the authenticated scan.
        let mut txn = store.begin().unwrap();
        let name = archive_name(archive_bucket(&other.to_string()).unwrap());
        let mut segment: Value =
            serde_json::from_slice(txn.get(NS, &name).unwrap().unwrap()).unwrap();
        segment["records"][0]["quiesced"] = json!(false);
        let bytes = serde_json::to_vec(&segment).unwrap();
        use hmac::Mac;
        use sha2::Digest;
        let mut root: Value = serde_json::from_slice(txn.get(NS, FILE).unwrap().unwrap()).unwrap();
        root["archive"][&name] = json!(format!("{:x}", Sha256::digest(&bytes)));
        txn.put(NS, &name, bytes).unwrap();
        let bytes = serde_json::to_vec(&root).unwrap();
        let mut mac = key.mac(b"reach/native-intent/history/v1");
        mac.update(&bytes);
        txn.put(NS, HISTORY_MAC, mac.finalize().into_bytes().to_vec())
            .unwrap();
        txn.put(NS, FILE, bytes).unwrap();
        txn.commit().unwrap();
        assert!(key
            .terminal_receipt(&store, selected, owner, |_| Ok(()))
            .is_err());
    }

    #[test]
    fn projected_read_rejects_invalid_history_before_exposing_snapshot() {
        use hmac::Mac;
        use sha2::Digest;
        let lab = Lab::new();
        let store = lab.store();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        key.provision_new(&store).unwrap();
        let owner = ("member-a", "site-a");
        let request = Uuid::new_v4();
        let records = vec![seed_terminal_record(
            request,
            key.owner_tag(owner).unwrap(),
            Phase::Verified,
        )];
        write_history(
            store.begin().unwrap(),
            encode(&records).unwrap(),
            Some(&key),
            || Ok(()),
        )
        .unwrap();
        let name = archive_name(archive_bucket(&request.to_string()).unwrap());
        let dir = lab.0.join("state").join(NS);
        let root_path = dir.join(FILE);
        let mac_path = dir.join(HISTORY_MAC);
        let part_path = dir.join(&name);
        let original_root = fs::read(&root_path).unwrap();
        let original_mac = fs::read(&mac_path).unwrap();
        let original_part = fs::read(&part_path).unwrap();
        let sign_root = |bytes: &[u8]| {
            let mut mac = key.mac(b"reach/native-intent/history/v1");
            mac.update(bytes);
            fs::write(&root_path, bytes).unwrap();
            fs::write(&mac_path, mac.finalize().into_bytes()).unwrap();
        };
        let assert_denied = || {
            let mut invoked = false;
            assert!(key
                .terminal_receipt(&store, request, owner, |_| {
                    invoked = true;
                    Ok(())
                })
                .is_err());
            assert!(!invoked, "invalid snapshot reached lease callback");
        };
        // Authenticated but syntactically invalid root and archive bytes.
        sign_root(b"{");
        assert_denied();
        assert!(store.begin_read().is_err());
        fs::write(&root_path, &original_root).unwrap();
        fs::write(&mac_path, &original_mac).unwrap();
        let mut root: Value = serde_json::from_slice(&original_root).unwrap();
        root["archive"][&name] = json!(format!("{:x}", Sha256::digest(b"{")));
        fs::write(&part_path, b"{").unwrap();
        sign_root(&serde_json::to_vec(&root).unwrap());
        assert_denied();
        fs::write(&part_path, &original_part).unwrap();
        fs::write(&root_path, &original_root).unwrap();
        fs::write(&mac_path, &original_mac).unwrap();

        // Deferred-but-unreferenced archive JSON is denied by inventory;
        // non-history JSON retains exact generic validation rules.
        let extra = dir.join("archive-extra.json");
        crate::write_file(&extra, 0o600, b"{}").unwrap();
        assert_denied();
        fs::remove_file(&extra).unwrap();
        let unknown = dir.join("other.json");
        crate::write_file(&unknown, 0o600, b"{").unwrap();
        assert_denied();
        fs::remove_file(&unknown).unwrap();
        let other = lab.0.join("state").join("members.json");
        crate::write_file(&other, 0o600, b"{}").unwrap();
        assert_denied();
        fs::remove_file(&other).unwrap();
        // Private mode is checked even for deferred files.
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&part_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_denied();
        fs::set_permissions(&part_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            key.terminal_receipt(&store, request, owner, |txn| {
                // The ordinary immutable Txn delivered to authorization sees the
                // same bytes. It remains valid for generic readers.
                assert_eq!(txn.get(NS, &name)?, Some(original_part.as_slice()));
                Ok(())
            })
            .unwrap(),
            Some(TerminalReceipt::Verified)
        );
    }

    #[test]
    fn authenticated_archive_rejects_wrong_placement_and_empty_buckets() {
        use hmac::Mac;
        use sha2::Digest;
        let lab = Lab::new();
        let store = lab.store();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        key.provision_new(&store).unwrap();
        let owner = ("member-a", "site-a");
        let tag = key.owner_tag(owner).unwrap();
        let parent = Uuid::new_v4();
        let parent_bucket = archive_bucket(&parent.to_string()).unwrap();
        let child = std::iter::repeat_with(Uuid::new_v4)
            .find(|id| archive_bucket(&id.to_string()).unwrap() != parent_bucket)
            .unwrap();
        let checkpoint = WorkflowCheckpoint {
            create: child,
            replace: Uuid::new_v4(),
            sequence: 0,
            input: json!({"name":"fixture"}),
            preview: None,
        };
        let records = vec![seed_terminal_record(child, tag, Phase::Cancelled)];
        let workflows = vec![key.seal_workflow(parent, owner, &checkpoint).unwrap()];
        let bytes = with_workflows(encode(&records).unwrap(), &workflows).unwrap();
        write_history(store.begin().unwrap(), bytes, Some(&key), || Ok(())).unwrap();
        assert_eq!(
            key.recover_workflow(&store, parent, owner, |_| Ok(()))
                .unwrap(),
            Some(checkpoint)
        );
        let original = archive_name(parent_bucket);
        let other = archive_name(archive_bucket(&child.to_string()).unwrap());
        for mode in 0..4 {
            let mut txn = store.begin().unwrap();
            let mut root: Value =
                serde_json::from_slice(txn.get(NS, FILE).unwrap().unwrap()).unwrap();
            let mut part: Value =
                serde_json::from_slice(txn.get(NS, &original).unwrap().unwrap()).unwrap();
            match mode {
                0 => {
                    // Valid terminal record moved away from its parent bucket.
                    let moved = part["records"].as_array_mut().unwrap().pop().unwrap();
                    let bytes =
                        serde_json::to_vec(&json!({"records":[moved],"workflows":[]})).unwrap();
                    root["archive"][&other] = json!(format!("{:x}", Sha256::digest(&bytes)));
                    txn.put(NS, &other, bytes).unwrap();
                }
                1 => {
                    // Valid terminal parent moved into the hot ledger.
                    root["workflows"]
                        .as_array_mut()
                        .unwrap()
                        .push(part["workflows"].as_array_mut().unwrap().pop().unwrap());
                }
                2 => {
                    // Extra empty bucket, despite a matching authenticated manifest.
                    let bytes = serde_json::to_vec(&json!({"records":[],"workflows":[]})).unwrap();
                    root["archive"][&other] = json!(format!("{:x}", Sha256::digest(&bytes)));
                    txn.put(NS, &other, bytes).unwrap();
                }
                _ => {
                    // Both terminal members moved together to the wrong bucket.
                    let bytes = serde_json::to_vec(&part).unwrap();
                    root["archive"][&other] = json!(format!("{:x}", Sha256::digest(&bytes)));
                    txn.put(NS, &other, bytes).unwrap();
                    root["archive"].as_object_mut().unwrap().remove(&original);
                    txn.delete(NS, &original).unwrap();
                }
            }
            if mode != 3 {
                let bytes = serde_json::to_vec(&part).unwrap();
                root["archive"][&original] = json!(format!("{:x}", Sha256::digest(&bytes)));
                txn.put(NS, &original, bytes).unwrap();
            }
            // Re-sign within the test to exercise the independent placement
            // invariant, not merely a rejected outer authentication tag.
            let bytes = serde_json::to_vec(&root).unwrap();
            let mut mac = key.mac(b"reach/native-intent/history/v1");
            mac.update(&bytes);
            txn.put(NS, HISTORY_MAC, mac.finalize().into_bytes().to_vec())
                .unwrap();
            txn.put(NS, FILE, bytes).unwrap();
            let error = key.verify(&txn).unwrap_err();
            assert_eq!(
                error.to_string(),
                "invalid native history partition",
                "mode {mode}"
            );
        }
        assert_eq!(
            key.terminal_receipt(&store, child, owner, |_| Ok(()))
                .unwrap(),
            Some(TerminalReceipt::Cancelled)
        );
    }

    #[test]
    fn archive_retains_beyond_legacy_lifetime_limits_and_denies_tampering() {
        let lab = Lab::new();
        let store = lab.store();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        key.provision_new(&store).unwrap();
        let owner = ("member-a", "site-a");
        let tag = key.owner_tag(owner).unwrap();
        let input = json!({"name":"original"});
        let mut records = vec![];
        let mut workflows = vec![];
        let mut first = None;
        for _ in 0..MAX_WORKFLOWS + 2 {
            let request = Uuid::new_v4();
            let c = WorkflowCheckpoint {
                create: Uuid::new_v4(),
                replace: Uuid::new_v4(),
                sequence: 0,
                input: input.clone(),
                preview: None,
            };
            records.push(seed_terminal_record(
                c.create,
                tag.clone(),
                Phase::Cancelled,
            ));
            workflows.push(key.seal_workflow(request, owner, &c).unwrap());
            if first.is_none() {
                first = Some((request, c));
            }
        }
        for _ in 0..MAX_RECORDS + 1 {
            records.push(seed_terminal_record(
                Uuid::new_v4(),
                tag.clone(),
                Phase::Verified,
            ));
        }
        let bytes = with_workflows(encode(&records).unwrap(), &workflows).unwrap();
        assert!(bytes.len() > LEGACY_MAX_BYTES);
        assert!(fits_admission(&bytes).unwrap());
        write_history(store.begin().unwrap(), bytes, Some(&key), || Ok(())).unwrap();
        let before = lab.0.join("archive");
        store.snapshot_backup(&before).unwrap();
        let (request, c) = first.unwrap();
        let reopened = lab.store();
        assert_eq!(
            key.bind_workflow(&reopened, request, owner, &input, |_| Ok(()))
                .unwrap(),
            c
        );
        assert!(key
            .bind_workflow(
                &reopened,
                request,
                owner,
                &json!({"name":"changed"}),
                |_| Ok(())
            )
            .is_err());
        assert_eq!(
            key.terminal_receipt(&reopened, c.create, owner, |_| Ok(()))
                .unwrap(),
            Some(TerminalReceipt::Cancelled)
        );
        assert!(key
            .bind_workflow(&reopened, c.replace, owner, &input, |_| Ok(()))
            .is_err());
        let fresh = Uuid::new_v4();
        assert!(key
            .bind_workflow(&reopened, fresh, owner, &input, |_| Ok(()))
            .is_ok());
        assert!(reopened.restore_backup(&before).is_err());
        let txn = reopened.begin().unwrap();
        let hot: Value = serde_json::from_slice(txn.get(NS, FILE).unwrap().unwrap()).unwrap();
        assert_eq!(hot["workflows"].as_array().unwrap().len(), 1);
        assert!(hot["records"].as_array().unwrap().is_empty());
        assert_eq!(load(&txn).unwrap().len(), records.len());
        assert_eq!(stored_workflows(&txn).unwrap().len(), workflows.len() + 1);
        let name = hot["archive"]
            .as_object()
            .unwrap()
            .keys()
            .next()
            .unwrap()
            .clone();
        let original = txn.get(NS, &name).unwrap().unwrap().to_vec();
        drop(txn);
        // Authenticated archive updates are append-only in identity and content.
        let txn = reopened.begin().unwrap();
        let mut retained = load(&txn).unwrap();
        let parents = stored_workflows(&txn).unwrap();
        retained.retain(|r| r.intent.request != c.create);
        let invalid_update = with_workflows(encode(&retained).unwrap(), &parents).unwrap();
        assert!(write_history(txn, invalid_update, Some(&key), || Ok(())).is_err());
        assert_eq!(
            key.terminal_receipt(&reopened, c.create, owner, |_| Ok(()))
                .unwrap(),
            Some(TerminalReceipt::Cancelled)
        );
        let txn = reopened.begin().unwrap();
        let mut retained = load(&txn).unwrap();
        let parents = stored_workflows(&txn).unwrap();
        let extra_id = Uuid::new_v4();
        retained.push(seed_terminal_record(extra_id, tag.clone(), Phase::Verified));
        let addition = with_workflows(encode(&retained).unwrap(), &parents).unwrap();
        assert!(
            write_history(txn, addition, Some(&key), || Err(io::Error::other(
                "fixture before commit"
            )))
            .is_err()
        );
        assert!(key
            .terminal_receipt(&reopened, extra_id, owner, |_| Ok(()))
            .unwrap()
            .is_none());
        for mode in 0..3 {
            let mut txn = reopened.begin().unwrap();
            match mode {
                0 => {
                    txn.delete(NS, &name).unwrap();
                }
                1 => {
                    txn.put(NS, &name, br#"{"records":[],"workflows":[]}"#.to_vec())
                        .unwrap();
                }
                _ => {
                    txn.put(NS, "archive-extra.json", original.clone()).unwrap();
                }
            }
            txn.commit().unwrap();
            assert!(key.verify(&reopened.begin().unwrap()).is_err());
            assert!(key
                .bind_workflow(&reopened, Uuid::new_v4(), owner, &input, |_| Ok(()))
                .is_err());
            let mut txn = reopened.begin().unwrap();
            if mode == 2 {
                txn.delete(NS, "archive-extra.json").unwrap();
            } else {
                txn.put(NS, &name, original.clone()).unwrap();
            }
            txn.commit().unwrap();
            key.verify(&reopened.begin().unwrap()).unwrap();
        }
    }

    #[test]
    fn legacy_v8_overcommitted_parents_migrate_without_losing_child_reservations() {
        use hmac::Mac;
        let lab = Lab::new();
        let store = lab.store();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        key.provision_new(&store).unwrap();
        let owner = ("member-a", "site-a");
        let request = Uuid::new_v4();
        let input = json!({"name":"original"});
        let c = WorkflowCheckpoint {
            create: Uuid::new_v4(),
            replace: Uuid::new_v4(),
            sequence: 0,
            input: input.clone(),
            preview: None,
        };
        let mut rows = vec![key.seal_workflow(request, owner, &c).unwrap()];
        for _ in 1..MAX_WORKFLOWS {
            let other = WorkflowCheckpoint {
                create: Uuid::new_v4(),
                replace: Uuid::new_v4(),
                sequence: 0,
                input: input.clone(),
                preview: None,
            };
            rows.push(key.seal_workflow(Uuid::new_v4(), owner, &other).unwrap());
        }
        let bytes = with_workflows(encode(&[]).unwrap(), &rows).unwrap();
        assert!(bytes.len() < LEGACY_MAX_BYTES && !fits_admission(&bytes).unwrap());
        let mut txn = store.begin().unwrap();
        let mut mac = key.mac(b"reach/native-intent/history/v1");
        mac.update(&bytes);
        txn.put(NS, HISTORY_MAC, mac.finalize().into_bytes().to_vec())
            .unwrap();
        txn.put(NS, FILE, bytes.clone()).unwrap();
        txn.commit().unwrap();
        key.verify(&store.begin().unwrap()).unwrap();
        assert_eq!(
            key.recover_workflow(&store, request, owner, |_| Ok(()))
                .unwrap(),
            Some(c.clone())
        );
        assert_eq!(
            store.begin().unwrap().get(NS, FILE).unwrap().unwrap(),
            bytes
        );
        assert!(key
            .bind_workflow(&store, Uuid::new_v4(), owner, &input, |_| Ok(()))
            .is_err());
        let child = key
            .derive(
                &store.begin().unwrap(),
                c.create,
                &IntentMaterial {
                    operation: "query.saved.create",
                    ..keyed_material("actor", &["build"], b"fixture")
                },
            )
            .unwrap();
        let permit = match key
            .reserve_workflow_child(&store, &child, owner, "lease", request, |_| Ok(()))
            .unwrap()
        {
            Admission::Reserved(p) => p,
            other => panic!("{other:?}"),
        };
        assert!(key
            .begin_dispatch(&store, permit, "lease", |_| Ok(()))
            .unwrap());
        assert!(key
            .mark_creation_receipt(&store, &child, owner, "lease", "query-id", |_| Ok(()))
            .unwrap());
        assert_eq!(
            key.confirm(&store, &child, owner, &hash('a'), |_| Ok(()))
                .unwrap(),
            Settlement::Verified
        );
        let preview = json!({"id":"query-id"});
        assert_eq!(
            key.checkpoint_workflow_preview(&store, request, owner, &c, &preview, |_| Ok(()))
                .unwrap()
                .sequence,
            1
        );
        let txn = store.begin().unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(txn.get(NS, FILE).unwrap().unwrap()).unwrap()
                ["version"],
            9
        );
        assert_eq!(stored_workflows(&txn).unwrap().len(), MAX_WORKFLOWS);
        assert!(key.verify(&txn).is_ok());
    }

    #[test]
    fn keyed_identity_is_stable_and_excludes_across_actors_and_revisions() {
        let lab = Lab::new();
        let store = lab.store();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        let request = Uuid::new_v4();
        let material = keyed_material("actor-one", &["build-1", "registry-1"], b"input-1");
        assert!(key
            .derive(&store.begin().unwrap(), request, &material)
            .is_err());
        key.provision_new(&store).unwrap();
        assert!(key.provision_new(&store).is_err());
        let original = key
            .derive(&store.begin().unwrap(), request, &material)
            .unwrap();
        let reopened = NativeIntentKey::from_state_key(&[42; 32]);
        let same = reopened
            .derive(&lab.store().begin().unwrap(), request, &material)
            .unwrap();
        assert!(original == same);
        let foreign = reopened
            .derive(
                &store.begin().unwrap(),
                Uuid::new_v4(),
                &keyed_material("actor-two", &["build-2"], b"input-2"),
            )
            .unwrap();
        assert_ne!(original.intent.scope, foreign.intent.scope);
        assert_eq!(original.intent.target, foreign.intent.target);
        assert_ne!(original.intent.intent, foreign.intent.intent);
        let changed = reopened
            .derive(
                &store.begin().unwrap(),
                request,
                &keyed_material("actor-one", &["build-1", "registry-1"], b"input-2"),
            )
            .unwrap();
        assert_eq!(original.intent.target, changed.intent.target);
        assert_ne!(original.intent.intent, changed.intent.intent);
        let _permit = match key
            .reserve(&store, &original, ("member-a", "site-a"), "lease-a", |_| {
                Ok(())
            })
            .unwrap()
        {
            Admission::Reserved(permit) => permit,
            other => panic!("expected reservation, got {other:?}"),
        };
        assert_eq!(
            key.reserve(&store, &foreign, ("member-b", "site-b"), "lease-b", |_| Ok(
                ()
            ),)
                .unwrap(),
            Admission::TargetBusy
        );
        assert_eq!(
            key.reserve(&store, &changed, ("member-a", "site-a"), "lease-a", |_| Ok(
                ()
            ),)
                .unwrap(),
            Admission::Conflict
        );
        let txn = store.begin().unwrap();
        let stored = txn.get(NS, FILE).unwrap().unwrap();
        let stored = std::str::from_utf8(stored).unwrap();
        for value in ["actor-one", "tenant-1", "watcher-1", "input-1"] {
            assert!(!stored.contains(value));
        }
    }

    #[test]
    fn manual_ack_stays_pending_and_cannot_be_confirmed_as_execution() {
        let lab = Lab::new();
        let store = lab.store();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        key.provision_new(&store).unwrap();
        let owner = ("member-a", "site-a");
        let request = Uuid::new_v4();
        let intent = key
            .derive(
                &store.begin().unwrap(),
                request,
                &IntentMaterial {
                    operation: "ath.run.manual",
                    ..keyed_material("actor", &["build"], b"original")
                },
            )
            .unwrap();
        let permit = match key
            .reserve(&store, &intent, owner, "lease-a", |_| Ok(()))
            .unwrap()
        {
            Admission::Reserved(p) => p,
            other => panic!("{other:?}"),
        };
        assert!(!key
            .mark_manual_ack(&store, &intent, owner, "lease-a", 200, |_| Ok(()))
            .unwrap());
        assert!(key
            .begin_dispatch(&store, permit, "lease-a", |_| Ok(()))
            .unwrap());
        assert!(!key
            .mark_manual_ack(&store, &intent, owner, "replacement", 200, |_| Ok(()))
            .unwrap());
        assert!(key
            .mark_manual_ack(&store, &intent, owner, "lease-a", 500, |_| Ok(()))
            .is_err());
        let before_ack = lab.0.join("before-ack");
        store.snapshot_backup(&before_ack).unwrap();
        assert!(key
            .mark_manual_ack(&store, &intent, owner, "lease-a", 200, |_| Ok(()))
            .unwrap());
        assert!(key
            .mark_manual_ack(&store, &intent, owner, "lease-a", 200, |_| Ok(()))
            .unwrap());
        assert!(!key
            .mark_manual_ack(&store, &intent, owner, "lease-a", 202, |_| Ok(()))
            .unwrap());
        let ack_backup = lab.0.join("after-ack");
        store.snapshot_backup(&ack_backup).unwrap();
        assert!(store.restore_backup(&before_ack).is_err());
        store.restore_backup(&ack_backup).unwrap();
        let reopened = lab.store();
        let recovered = key
            .recover(&reopened, request, owner, |_| Ok(()))
            .unwrap()
            .unwrap();
        assert!(recovered.dispatched && recovered.quiesced);
        assert_eq!(recovered.manual_ack, Some(200));
        assert_eq!(recovered.assigned_id, None);
        assert!(key
            .recover(&reopened, request, ("foreign", "site-a"), |_| Ok(()))
            .is_err());
        assert_eq!(
            key.reserve(&reopened, &recovered.intent, owner, "replacement", |_| Ok(
                ()
            ))
            .unwrap(),
            Admission::Pending
        );
        let second = key
            .derive(
                &reopened.begin().unwrap(),
                Uuid::new_v4(),
                &IntentMaterial {
                    operation: "ath.run.manual",
                    ..keyed_material("actor", &["build"], b"new input")
                },
            )
            .unwrap();
        assert_eq!(
            key.reserve(&reopened, &second, owner, "replacement", |_| Ok(()))
                .unwrap(),
            Admission::TargetBusy
        );
        assert!(key
            .confirm(&reopened, &recovered.intent, owner, &hash('d'), |_| Ok(()))
            .is_err());
        assert_eq!(
            key.terminal_receipt(&reopened, request, owner, |_| Ok(()))
                .unwrap(),
            None
        );
        // v7 can coexist with the earlier assigned-ID receipt format.
        let creation_request = Uuid::new_v4();
        let creation = key
            .derive(
                &reopened.begin().unwrap(),
                creation_request,
                &IntentMaterial {
                    operation: "ath.definition.create",
                    resource_id: "new-watcher",
                    ..keyed_material("actor", &["build"], b"creation")
                },
            )
            .unwrap();
        let permit = match key
            .reserve(&reopened, &creation, owner, "replacement", |_| Ok(()))
            .unwrap()
        {
            Admission::Reserved(p) => p,
            other => panic!("{other:?}"),
        };
        assert!(key
            .begin_dispatch(&reopened, permit, "replacement", |_| Ok(()))
            .unwrap());
        assert!(key
            .mark_creation_receipt(
                &reopened,
                &creation,
                owner,
                "replacement",
                "new-id",
                |_| Ok(())
            )
            .unwrap());
        assert_eq!(
            key.confirm(&reopened, &creation, owner, &hash('e'), |_| Ok(()))
                .unwrap(),
            Settlement::Verified
        );
        let reopened = lab.store();
        assert_eq!(
            key.creation_receipt(&reopened, creation_request, owner, |_| Ok(()))
                .unwrap()
                .as_deref(),
            Some("new-id")
        );
        assert_eq!(
            key.recover(&reopened, request, owner, |_| Ok(()))
                .unwrap()
                .unwrap()
                .manual_ack,
            Some(200)
        );
    }

    /// The comment was found in the product. That settles the request only when its own allocation cannot be sending it
    /// any more, for the original owner, for a comment, and never against an ID that was received.
    #[test]
    fn a_found_comment_settles_a_dispatched_request_whose_allocation_is_gone() {
        let lab = Lab::new();
        let store = lab.store();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        key.provision_new(&store).unwrap();
        let owner = ("member-a", "site-a");
        let live = |ids: &[&str]| {
            let ids: Vec<String> = ids.iter().map(|id| (*id).to_owned()).collect();
            move |_: &Txn| Ok(ids)
        };
        let send = |operation, resource_id| {
            let request = Uuid::new_v4();
            let intent = key
                .derive(
                    &store.begin().unwrap(),
                    request,
                    &IntentMaterial {
                        operation,
                        resource_id,
                        ..keyed_material("actor", &["build"], b"original")
                    },
                )
                .unwrap();
            let Admission::Reserved(permit) = key
                .reserve(&store, &intent, owner, "lease-a", |_| Ok(()))
                .unwrap()
            else {
                panic!("reserved")
            };
            (request, intent, permit)
        };
        let (request, intent, permit) = send("case.comment.create", "case-1");
        let found = |leases: &[&str], id: &str| {
            key.mark_creation_found(&store, &intent, owner, id, live(leases))
                .unwrap()
        };
        assert!(!found(&[], "c1"), "nothing was sent");
        assert!(key
            .begin_dispatch(&store, permit, "lease-a", |_| Ok(()))
            .unwrap());
        assert!(
            !found(&["lease-a", "lease-b"], "c1"),
            "it may still be sending"
        );
        assert!(key
            .mark_creation_found(&store, &intent, ("member-b", "site-a"), "c1", live(&[]))
            .is_ok_and(|marked| !marked));
        assert!(key
            .mark_creation_found(&store, &intent, owner, "bad/id", live(&[]))
            .is_err());
        assert!(key
            .mark_creation_found(&store, &intent, owner, "c1", |_| Err(invalid("no lease")))
            .is_err());
        assert!(found(&["lease-b"], "c1"));
        assert!(found(&["lease-b"], "c1"));
        assert!(!found(&["lease-b"], "c2"), "one request made one comment");
        let recovered = key
            .recover(&lab.store(), request, owner, |_| Ok(()))
            .unwrap()
            .unwrap();
        assert_eq!(recovered.assigned_id.as_deref(), Some("c1"));
        assert_eq!(
            key.confirm(&store, &intent, owner, &hash('d'), |_| Ok(()))
                .unwrap(),
            Settlement::Verified
        );
        // An ATH is not told apart by its content, so finding one proves nothing.
        let (_, ath, permit) = send("ath.definition.create", "ath-1");
        assert!(key
            .begin_dispatch(&store, permit, "lease-a", |_| Ok(()))
            .unwrap());
        assert!(key
            .mark_creation_found(&store, &ath, owner, "a1", live(&[]))
            .is_err());
    }

    #[test]
    fn creation_receipt_is_original_lease_bound_and_survives_reopen() {
        let lab = Lab::new();
        let store = lab.store();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        key.provision_new(&store).unwrap();
        let owner = ("member-a", "site-a");
        for operation in [
            "ath.definition.create",
            "query.saved.create",
            "case.comment.create",
        ] {
            let request = Uuid::new_v4();
            let intent = key
                .derive(
                    &store.begin().unwrap(),
                    request,
                    &IntentMaterial {
                        operation,
                        resource_id: operation,
                        ..keyed_material("actor", &["build"], b"original")
                    },
                )
                .unwrap();
            let permit = match key
                .reserve(&store, &intent, owner, "lease-a", |_| Ok(()))
                .unwrap()
            {
                Admission::Reserved(permit) => permit,
                other => panic!("{other:?}"),
            };
            assert!(!key
                .mark_creation_receipt(
                    &store,
                    &intent,
                    owner,
                    "lease-a",
                    "server-id-42",
                    |_| Ok(())
                )
                .unwrap());
            assert!(key
                .begin_dispatch(&store, permit, "lease-a", |_| Ok(()))
                .unwrap());
            assert!(!key
                .mark_creation_receipt(
                    &store,
                    &intent,
                    owner,
                    "replacement",
                    "server-id-42",
                    |_| Ok(())
                )
                .unwrap());
            assert!(!matches!(
                key.mark_creation_receipt(
                    &store,
                    &intent,
                    ("other", "site-a"),
                    "lease-a",
                    "server-id-42",
                    |_| Ok(())
                ),
                Ok(true)
            ));
            assert!(key
                .mark_quiesced(&store, &intent, owner, "lease-a", |_| Ok(()))
                .unwrap());
            assert!(key
                .confirm(&store, &intent, owner, &hash('d'), |_| Ok(()))
                .is_err());
            assert!(key
                .mark_creation_receipt(&store, &intent, owner, "lease-a", "bad/id", |_| Ok(()))
                .is_err());
            assert!(key
                .mark_creation_receipt(
                    &store,
                    &intent,
                    owner,
                    "lease-a",
                    "server-id-42",
                    |_| Ok(())
                )
                .unwrap());
            assert!(key
                .mark_creation_receipt(
                    &store,
                    &intent,
                    owner,
                    "lease-a",
                    "server-id-42",
                    |_| Ok(())
                )
                .unwrap());
            assert!(!key
                .mark_creation_receipt(
                    &store,
                    &intent,
                    owner,
                    "lease-a",
                    "different-id",
                    |_| Ok(())
                )
                .unwrap());
            let reopened = lab.store();
            let recovered = key
                .recover(&reopened, request, owner, |_| Ok(()))
                .unwrap()
                .unwrap();
            assert!(recovered.dispatched && recovered.quiesced);
            assert_eq!(recovered.assigned_id.as_deref(), Some("server-id-42"));
            assert_eq!(
                key.reserve(&reopened, &recovered.intent, owner, "replacement", |_| Ok(
                    ()
                ))
                .unwrap(),
                Admission::Pending
            );
            assert_eq!(
                key.confirm(&reopened, &recovered.intent, owner, &hash('d'), |_| Ok(()))
                    .unwrap(),
                Settlement::Verified
            );
            assert_eq!(
                key.creation_receipt(&reopened, request, owner, |_| Ok(()))
                    .unwrap()
                    .as_deref(),
                Some("server-id-42")
            );
            assert!(key
                .creation_receipt(&reopened, request, ("other", "site-a"), |_| Ok(()))
                .unwrap()
                .is_none());
            let txn = reopened.begin().unwrap();
            assert!(!std::str::from_utf8(txn.get(NS, FILE).unwrap().unwrap())
                .unwrap()
                .contains("server-id-42"));
        }
    }

    #[test]
    fn work_owned_ledger_isolates_recovery_but_preserves_global_target_exclusion() {
        let lab = Lab::new();
        let store = lab.store();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        key.provision_new(&store).unwrap();
        let wa = "ws_11111111111111111111111111111111";
        let wb = "ws_22222222222222222222222222222222";
        let a = NativeLedgerOwner::work("member-a", "site-a", wa).unwrap();
        let b = NativeLedgerOwner::work("member-a", "site-a", wb).unwrap();
        let legacy = ("member-a", "site-a");
        assert!(NativeLedgerOwner::work("member-a", "site-a", "ws_bad").is_err());
        assert!(NativeLedgerOwner::work(
            "member-a",
            "site-a",
            "ws_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        )
        .is_err());
        assert!(NativeLedgerOwner::work("", "site-a", wa).is_err());
        let material = keyed_material("actor-one", &["build"], b"input");
        let request = Uuid::new_v4();
        let intent = key
            .derive(&store.begin().unwrap(), request, &material)
            .unwrap();
        let foreign = key
            .derive(&store.begin().unwrap(), Uuid::new_v4(), &material)
            .unwrap();
        let bound_a = key.bind_owner(&intent, a).unwrap();
        let bound_b = key.bind_owner(&intent, b).unwrap();
        let bound_legacy = key.bind_owner(&intent, legacy).unwrap();
        assert_ne!(bound_a.scope, bound_b.scope);
        assert_ne!(bound_a.scope, bound_legacy.scope);
        assert_eq!(bound_a.target, bound_b.target);
        assert_eq!(bound_a.target, bound_legacy.target);
        assert_ne!(
            key.lease_tag(a, "same").unwrap(),
            key.lease_tag(b, "same").unwrap()
        );
        let permit = match key
            .reserve(&store, &intent, a, "lease-a", |_| Ok(()))
            .unwrap()
        {
            Admission::Reserved(p) => p,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            key.reserve(&store, &intent, b, "lease-b", |_| Ok(()))
                .unwrap(),
            Admission::Conflict
        );
        assert_eq!(
            key.reserve(&store, &foreign, b, "lease-b", |_| Ok(()))
                .unwrap(),
            Admission::TargetBusy
        );
        assert_eq!(
            key.reserve(&store, &foreign, legacy, "lease-legacy", |_| Ok(()))
                .unwrap(),
            Admission::TargetBusy
        );
        assert_eq!(key.discover(&store, a, |_| Ok(())).unwrap().len(), 1);
        assert!(key.discover(&store, b, |_| Ok(())).unwrap().is_empty());
        assert!(key.discover(&store, legacy, |_| Ok(())).unwrap().is_empty());
        assert!(key.recover(&store, request, b, |_| Ok(())).is_err());
        assert!(key.recover(&store, request, legacy, |_| Ok(())).is_err());
        assert_eq!(
            key.cancel_before_dispatch(&store, &intent, b, |_| Ok(()))
                .unwrap(),
            Cancellation::Conflict
        );
        assert_eq!(
            key.retire_allocation(&store, b, "lease-a", |_| Ok(()))
                .unwrap(),
            0
        );
        assert!(key
            .begin_dispatch_owned(&store, permit, a, "lease-a", |_| Ok(()))
            .unwrap());
        drop(store);
        let reopened = lab.store();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        assert!(
            key.recover(&reopened, request, a, |_| Ok(()))
                .unwrap()
                .unwrap()
                .dispatched
        );
        assert_eq!(
            key.reserve(&reopened, &intent, a, "renewed-lease", |_| Ok(()))
                .unwrap(),
            Admission::Pending
        );
        assert!(!key
            .mark_quiesced(&reopened, &intent, b, "lease-a", |_| Ok(()))
            .unwrap());
        assert!(!key
            .mark_quiesced(&reopened, &intent, a, "renewed-lease", |_| Ok(()))
            .unwrap());
        assert!(key
            .mark_quiesced(&reopened, &intent, a, "lease-a", |_| Ok(()))
            .unwrap());
        assert_eq!(
            key.confirm(&reopened, &intent, b, &hash('d'), |_| Ok(()))
                .unwrap(),
            Settlement::Conflict
        );
        assert_eq!(
            key.confirm(&reopened, &intent, a, &hash('d'), |_| Ok(()))
                .unwrap(),
            Settlement::Verified
        );
        assert_eq!(
            key.terminal_receipt(&reopened, request, a, |_| Ok(()))
                .unwrap(),
            Some(TerminalReceipt::Verified)
        );
        assert!(key
            .terminal_receipt(&reopened, request, b, |_| Ok(()))
            .unwrap()
            .is_none());
        assert!(key
            .terminal_receipt(&reopened, request, legacy, |_| Ok(()))
            .unwrap()
            .is_none());
        // Legacy pending history must still exclude new scoped admissions.
        let _p = match key
            .reserve(&reopened, &foreign, legacy, "lease-legacy", |_| Ok(()))
            .unwrap()
        {
            Admission::Reserved(p) => p,
            other => panic!("{other:?}"),
        };
        let fresh = key
            .derive(&reopened.begin().unwrap(), Uuid::new_v4(), &material)
            .unwrap();
        assert_eq!(
            key.reserve(&reopened, &fresh, b, "lease-b", |_| Ok(()))
                .unwrap(),
            Admission::TargetBusy
        );
        assert!(key
            .recover(&reopened, foreign.intent.request, a, |_| Ok(()))
            .is_err());
        assert!(key
            .recover(&reopened, foreign.intent.request, legacy, |_| Ok(()))
            .unwrap()
            .is_some());
        let txn = reopened.begin().unwrap();
        assert!(key.verify(&txn).is_ok());
        let raw = std::str::from_utf8(txn.get(NS, FILE).unwrap().unwrap()).unwrap();
        assert!(!raw.contains(wa) && !raw.contains(wb));
    }

    #[test]
    fn work_owned_parent_checkpoint_refuses_foreign_child_and_legacy_adoption() {
        let lab = Lab::new();
        let store = lab.store();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        key.provision_new(&store).unwrap();
        let a = NativeLedgerOwner::work("m", "s", "ws_11111111111111111111111111111111").unwrap();
        let b = NativeLedgerOwner::work("m", "s", "ws_22222222222222222222222222222222").unwrap();
        let id = Uuid::new_v4();
        let input = json!({"name":"example"});
        let cp = key
            .bind_workflow(&store, id, a, &input, |_| Ok(()))
            .unwrap();
        assert!(key
            .bind_workflow(&store, id, b, &input, |_| Ok(()))
            .is_err());
        assert!(key.recover_workflow(&store, id, b, |_| Ok(())).is_err());
        assert!(key
            .recover_workflow(&store, id, ("m", "s"), |_| Ok(()))
            .is_err());
        assert_eq!(
            key.recover_workflow(&store, id, a, |_| Ok(())).unwrap(),
            Some(cp.clone())
        );
        let mut material = keyed_material("actor", &["build"], b"create");
        material.operation = "query.saved.create";
        material.resource_kind = "saved-query-name";
        let child = key
            .derive(&store.begin().unwrap(), cp.create, &material)
            .unwrap();
        assert_eq!(
            key.reserve_workflow_child(&store, &child, b, "lease-b", id, |_| Ok(()))
                .unwrap(),
            Admission::Conflict
        );
        let p = match key
            .reserve_workflow_child(&store, &child, a, "lease-a", id, |_| Ok(()))
            .unwrap()
        {
            Admission::Reserved(p) => p,
            other => panic!("{other:?}"),
        };
        assert!(key
            .begin_dispatch_owned(&store, p, a, "lease-a", |_| Ok(()))
            .unwrap());
        assert!(!key
            .mark_creation_receipt(&store, &child, b, "lease-a", "created-1", |_| Ok(()))
            .unwrap());
        assert!(key
            .mark_creation_receipt(&store, &child, a, "lease-a", "created-1", |_| Ok(()))
            .unwrap());
        assert!(key
            .creation_receipt(&store, cp.create, b, |_| Ok(()))
            .unwrap()
            .is_none());
        assert_eq!(
            key.creation_receipt(&store, cp.create, a, |_| Ok(()))
                .unwrap()
                .as_deref(),
            Some("created-1")
        );
        let legacy_id = Uuid::new_v4();
        key.bind_workflow(&store, legacy_id, ("m", "s"), &input, |_| Ok(()))
            .unwrap();
        assert!(key
            .recover_workflow(&store, legacy_id, a, |_| Ok(()))
            .is_err());
    }

    #[test]
    fn authenticated_recovery_survives_reopen_without_granting_another_dispatch() {
        let lab = Lab::new();
        let store = lab.store();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        key.provision_new(&store).unwrap();
        let request = Uuid::new_v4();
        let owner = ("member-a", "site-a");
        let material = keyed_material(
            "fixture-private-actor",
            &["build", "registry", "query"],
            b"private-original-plan",
        );
        let original = key
            .derive(&store.begin().unwrap(), request, &material)
            .unwrap();
        let permit = match key
            .reserve(&store, &original, owner, "lease-a", |_| Ok(()))
            .unwrap()
        {
            Admission::Reserved(permit) => permit,
            other => panic!("expected reservation, got {other:?}"),
        };
        let txn = store.begin().unwrap();
        let raw = std::str::from_utf8(txn.get(NS, FILE).unwrap().unwrap()).unwrap();
        for secret in [
            "fixture-private-actor",
            "private-original-plan",
            "member-a",
            "site-a",
        ] {
            assert!(!raw.contains(secret));
        }
        drop(txn);
        let reopened = lab.store();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        let recovered = key
            .recover(&reopened, request, owner, |_| Ok(()))
            .unwrap()
            .unwrap();
        assert!(!recovered.dispatched);
        assert!(recovered.intent == original);
        assert_eq!(recovered.material["actor"], "fixture-private-actor");
        assert_eq!(
            serde_json::from_value::<Vec<u8>>(recovered.material["canonical_input"].clone())
                .unwrap(),
            b"private-original-plan"
        );
        assert!(key
            .recover(&reopened, request, ("member-b", "site-a"), |_| Ok(()))
            .is_err());
        assert!(key
            .recover(&reopened, request, ("member-a", "site-b"), |_| Ok(()))
            .is_err());
        assert!(key
            .recover(&reopened, request, owner, |_| Err(invalid("revoked")))
            .is_err());
        assert!(key
            .begin_dispatch(&reopened, permit, "lease-a", |_| Ok(()))
            .unwrap());
        let recovered = key
            .recover(&lab.store(), request, owner, |_| Ok(()))
            .unwrap()
            .unwrap();
        assert!(recovered.dispatched);
        assert!(recovered.intent == original);
        assert_eq!(
            key.reserve(&reopened, &recovered.intent, owner, "replacement", |_| Ok(
                ()
            ))
            .unwrap(),
            Admission::Pending
        );
        assert_eq!(
            key.confirm(&reopened, &recovered.intent, owner, &hash('d'), |_| Ok(()))
                .unwrap(),
            Settlement::NotQuiesced
        );
        assert!(!key
            .mark_quiesced(&reopened, &recovered.intent, owner, "replacement", |_| Ok(
                ()
            ))
            .unwrap());
        assert!(key
            .mark_quiesced(&reopened, &recovered.intent, owner, "lease-a", |_| Ok(()))
            .unwrap());
        assert_eq!(
            key.confirm(&reopened, &recovered.intent, owner, &hash('d'), |_| Ok(()))
                .unwrap(),
            Settlement::Verified
        );
        assert!(key
            .recover(&reopened, request, owner, |_| Ok(()))
            .unwrap()
            .is_none());
        assert_eq!(
            key.terminal_receipt(&reopened, request, owner, |_| Ok(()))
                .unwrap(),
            Some(TerminalReceipt::Verified)
        );
        assert!(key
            .terminal_receipt(&reopened, request, ("other", "site-a"), |_| Ok(()))
            .unwrap()
            .is_none());
        assert!(key
            .terminal_receipt(&reopened, request, owner, |_| Err(invalid("revoked")))
            .is_err());
        let txn = reopened.begin().unwrap();
        assert!(load(&txn).unwrap()[0].recovery.is_none());
        assert!(key.verify(&txn).is_ok());
    }

    #[test]
    fn valid_json_row_deletion_and_recovery_tampering_fail_closed() {
        for deletion in [true, false] {
            let lab = Lab::new();
            let store = lab.store();
            let key = NativeIntentKey::from_state_key(&[42; 32]);
            key.provision_new(&store).unwrap();
            let request = Uuid::new_v4();
            let material = keyed_material("actor", &["build"], b"fixture");
            let original = key
                .derive(&store.begin().unwrap(), request, &material)
                .unwrap();
            let _permit = key
                .reserve(&store, &original, ("member", "site"), "lease", |_| Ok(()))
                .unwrap();
            let mut txn = store.begin().unwrap();
            let mut data: Value =
                serde_json::from_slice(txn.get(NS, FILE).unwrap().unwrap()).unwrap();
            if deletion {
                data["records"] = json!([]);
            } else {
                let mut ciphertext = data["records"][0]["recovery"].as_str().unwrap().to_owned();
                let last = ciphertext.pop().unwrap();
                ciphertext.push(if last == 'a' { 'b' } else { 'a' });
                data["records"][0]["recovery"] = json!(ciphertext);
            }
            txn.put(NS, FILE, serde_json::to_vec(&data).unwrap())
                .unwrap();
            txn.commit().unwrap();
            assert!(key.verify(&store.begin().unwrap()).is_err());
            assert!(key
                .recover(&store, request, ("member", "site"), |_| Ok(()))
                .is_err());
            assert!(key
                .reserve(&store, &original, ("member", "site"), "lease", |_| Ok(()))
                .is_err());
        }
    }

    #[test]
    fn first_use_refuses_empty_native_namespace_after_history_loss() {
        let lab = Lab::new();
        let store = lab.store();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        // A surviving empty namespace is evidence of prior use, not a
        // pristine store. The same predicate must govern verify/provision.
        crate::private_dir(&lab.0.join("state").join(NS)).unwrap();
        let before = store.read_snapshot().unwrap();
        assert!(key.verify_if_present(&store.begin().unwrap()).is_err());
        assert!(key.provision_new(&store).is_err());
        assert!(store.read_snapshot().unwrap() == before);
    }

    #[test]
    fn key_change_and_partial_history_loss_fail_closed() {
        let lab = Lab::new();
        let store = lab.store();
        let key = NativeIntentKey::from_state_key(&[42; 32]);
        key.provision_new(&store).unwrap();
        let wrong = NativeIntentKey::from_state_key(&[43; 32]);
        assert!(wrong.verify(&store.begin().unwrap()).is_err());
        assert!(wrong.provision_new(&store).is_err());
        let mut txn = store.begin().unwrap();
        txn.delete(NS, FILE).unwrap();
        txn.commit().unwrap();
        assert!(key.verify(&store.begin().unwrap()).is_err());
        assert!(key.provision_new(&store).is_err());

        let other = Lab::new();
        let store = other.store();
        key.provision_new(&store).unwrap();
        let mut txn = store.begin().unwrap();
        txn.delete(NS, KEY_FILE).unwrap();
        txn.commit().unwrap();
        assert!(key.verify(&store.begin().unwrap()).is_err());
        assert!(key.provision_new(&store).is_err());
    }

    #[test]
    fn crash_or_lost_reply_never_reopens_dispatch() {
        let lab = Lab::new();
        let i = intent();
        let permit = reserved(&lab.store(), &i);
        assert_eq!(
            confirm(&lab.store(), &i, &hash('d')).unwrap(),
            Settlement::NotDispatched
        );
        assert!(begin_dispatch(&lab.store(), permit).unwrap());
        // Reopen exactly the same state; no runtime memory or replay token.
        for _ in 0..1000 {
            assert_eq!(reserve(&lab.store(), &i).unwrap(), Admission::Pending);
        }
        let another = intent();
        assert_eq!(
            reserve(&lab.store(), &another).unwrap(),
            Admission::TargetBusy
        );
        assert_eq!(
            confirm(&lab.store(), &i, &hash('d')).unwrap(),
            Settlement::Verified
        );
        assert_eq!(reserve(&lab.store(), &i).unwrap(), Admission::Verified);
        assert_eq!(
            confirm(&lab.store(), &i, &hash('d')).unwrap(),
            Settlement::AlreadyVerified
        );
        let _permit = reserved(&lab.store(), &another);
    }

    #[test]
    fn request_conflicts_and_cross_actor_settlement_do_not_release_target() {
        let lab = Lab::new();
        let i = intent();
        let mut foreign = i.clone();
        foreign.scope = hash('e');
        let permit = reserved(&lab.store(), &i);
        assert!(begin_dispatch(&lab.store(), permit).unwrap());
        assert_eq!(
            reserve(&lab.store(), &foreign).unwrap(),
            Admission::Conflict
        );
        assert_eq!(
            confirm(&lab.store(), &foreign, &hash('d')).unwrap(),
            Settlement::Conflict
        );
        assert!(confirm(&lab.store(), &i, "not evidence").is_err());
        assert_eq!(
            reserve(&lab.store(), &intent()).unwrap(),
            Admission::TargetBusy
        );
        assert_eq!(
            confirm(&lab.store(), &intent(), &hash('d')).unwrap(),
            Settlement::NotFound
        );
        assert_eq!(
            confirm(&lab.store(), &i, &hash('d')).unwrap(),
            Settlement::Verified
        );
        assert_eq!(
            confirm(&lab.store(), &i, &hash('e')).unwrap(),
            Settlement::Conflict
        );
    }

    #[test]
    fn forty_eight_concurrent_requests_have_one_target_reservation() {
        let lab = Lab::new();
        let store = lab.store();
        let barrier = Barrier::new(48);
        let answers = thread::scope(|scope| {
            let handles: Vec<_> = (0..48)
                .map(|_| {
                    scope.spawn(|| {
                        let i = intent();
                        barrier.wait();
                        reserve(&store, &i).unwrap()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(
            answers
                .iter()
                .filter(|a| matches!(a, Admission::Reserved(_)))
                .count(),
            1
        );
        assert_eq!(
            answers
                .iter()
                .filter(|a| matches!(a, Admission::TargetBusy))
                .count(),
            47
        );
    }

    #[test]
    fn abandoned_reservation_never_issues_another_permit() {
        let lab = Lab::new();
        let i = intent();
        drop(reserved(&lab.store(), &i));
        assert_eq!(reserve(&lab.store(), &i).unwrap(), Admission::Pending);
        assert_eq!(
            confirm(&lab.store(), &i, &hash('d')).unwrap(),
            Settlement::NotDispatched
        );
        assert_eq!(
            reserve(&lab.store(), &intent()).unwrap(),
            Admission::TargetBusy
        );
    }

    #[test]
    fn dispatch_permit_is_bound_to_original_store() {
        let lab = Lab::new();
        let other = Lab::new();
        let i = intent();
        let permit = reserved(&lab.store(), &i);
        let other_permit = reserved(&other.store(), &i);
        assert!(!begin_dispatch(&other.store(), permit).unwrap());
        assert_eq!(
            confirm(&other.store(), &i, &hash('d')).unwrap(),
            Settlement::NotDispatched
        );
        assert!(begin_dispatch(&other.store(), other_permit).unwrap());
    }

    #[test]
    fn cancellation_keeps_tombstone_and_revokes_surviving_permit() {
        let lab = Lab::new();
        let i = intent();
        let permit = reserved(&lab.store(), &i);
        let mut foreign = i.clone();
        foreign.scope = hash('e');
        assert_eq!(
            cancel_before_dispatch(&lab.store(), &foreign).unwrap(),
            Cancellation::Conflict
        );
        assert_eq!(
            cancel_before_dispatch(&lab.store(), &i).unwrap(),
            Cancellation::Cancelled
        );
        assert!(!begin_dispatch(&lab.store(), permit).unwrap());
        assert_eq!(reserve(&lab.store(), &i).unwrap(), Admission::Cancelled);
        assert_eq!(
            cancel_before_dispatch(&lab.store(), &i).unwrap(),
            Cancellation::AlreadyCancelled
        );
        assert_eq!(
            confirm(&lab.store(), &i, &hash('d')).unwrap(),
            Settlement::NotDispatched
        );
        let _permit = reserved(&lab.store(), &intent());
    }

    #[test]
    fn dispatch_and_cancellation_are_mutually_exclusive() {
        let lab = Lab::new();
        let store = lab.store();
        let i = intent();
        let permit = reserved(&store, &i);
        let barrier = Barrier::new(2);
        let (started, cancelled) = thread::scope(|scope| {
            let dispatch = scope.spawn(|| {
                barrier.wait();
                begin_dispatch(&store, permit).unwrap()
            });
            let cancel = scope.spawn(|| {
                barrier.wait();
                cancel_before_dispatch(&store, &i).unwrap()
            });
            (dispatch.join().unwrap(), cancel.join().unwrap())
        });
        if started {
            assert_eq!(cancelled, Cancellation::DispatchStarted);
            assert_eq!(reserve(&store, &i).unwrap(), Admission::Pending);
        } else {
            assert_eq!(cancelled, Cancellation::Cancelled);
            assert_eq!(reserve(&store, &i).unwrap(), Admission::Cancelled);
        }
    }

    #[test]
    fn cancellation_failure_preserves_reservation() {
        let lab = Lab::new();
        let i = intent();
        let permit = reserved(&lab.store(), &i);
        assert!(cancel_with(&lab.store(), &i, injected_failure).is_err());
        assert_eq!(reserve(&lab.store(), &i).unwrap(), Admission::Pending);
        assert!(begin_dispatch(&lab.store(), permit).unwrap());
        assert_eq!(
            cancel_before_dispatch(&lab.store(), &i).unwrap(),
            Cancellation::DispatchStarted
        );
    }

    fn injected_failure() -> io::Result<()> {
        Err(io::Error::other("injected before atomic publication"))
    }

    #[test]
    fn reservation_publication_failure_never_returns_permit() {
        let lab = Lab::new();
        let i = intent();
        assert!(reserve_with(&lab.store(), &i, injected_failure).is_err());
        // No permit was returned and the transaction was not published.
        let permit = reserved(&lab.store(), &i);
        assert!(begin_dispatch(&lab.store(), permit).unwrap());
    }

    #[test]
    fn dispatch_publication_failure_consumes_permit_and_preserves_pending() {
        let lab = Lab::new();
        let i = intent();
        let permit = reserved(&lab.store(), &i);
        assert!(begin_dispatch_with(&lab.store(), permit, injected_failure).is_err());
        assert_eq!(reserve(&lab.store(), &i).unwrap(), Admission::Pending);
        assert_eq!(
            confirm(&lab.store(), &i, &hash('d')).unwrap(),
            Settlement::NotDispatched
        );
        assert_eq!(
            reserve(&lab.store(), &intent()).unwrap(),
            Admission::TargetBusy
        );
    }

    #[test]
    fn settlement_publication_failure_never_unlocks_target() {
        let lab = Lab::new();
        let i = intent();
        let permit = reserved(&lab.store(), &i);
        assert!(begin_dispatch(&lab.store(), permit).unwrap());
        assert!(confirm_with(&lab.store(), &i, &hash('d'), injected_failure).is_err());
        assert_eq!(reserve(&lab.store(), &i).unwrap(), Admission::Pending);
        assert_eq!(
            reserve(&lab.store(), &intent()).unwrap(),
            Admission::TargetBusy
        );
        // Only trusted verified readback may settle; it never dispatches again.
        assert_eq!(
            confirm(&lab.store(), &i, &hash('d')).unwrap(),
            Settlement::Verified
        );
    }

    #[test]
    fn corrupted_ledger_refuses_new_admission() {
        let lab = Lab::new();
        let store = lab.store();
        let mut txn = store.begin().unwrap();
        txn.put(NS, FILE, br#"{"version":3,"records":[{}]}"#.to_vec())
            .unwrap();
        txn.commit().unwrap();
        assert!(reserve(&store, &intent()).is_err());
    }

    #[test]
    fn conflicting_state_path_cannot_grant_reservation() {
        let lab = Lab::new();
        let store = lab.store();
        // A directory at the reserved file path is a conflict, not empty state.
        let mut txn = store.begin().unwrap();
        txn.put(NS, "ledger.json/child", b"record".to_vec())
            .unwrap();
        txn.commit().unwrap();
        assert!(reserve(&store, &intent()).is_err());
    }
}
