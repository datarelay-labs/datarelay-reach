//! Durable native write admission, built on the Core's existing StateStore.
//! This is not an authorization or dispatch API. The trusted Core must derive
//! scope/target/intent digests, hold the current native lease, and verify target
//! readback before settling. Never dispatch on an error or Existing outcome.
use crate::{invalid, StateStore, Txn};
use serde_json::{json, Value};
use std::io;
use uuid::Uuid;

const NS: &str = "native-intents";
const FILE: &str = "ledger.json";
const MAX_RECORDS: usize = 4096;
const MAX_BYTES: usize = 2 * 1024 * 1024;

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
/// request payload, credentials, cookies or native response is persisted.
#[derive(Clone, PartialEq, Eq)]
pub struct NativeIntent {
    request: Uuid,
    scope: String,
    target: String,
    intent: String,
}

impl NativeIntent {
    pub fn new(request: Uuid, scope: &str, target: &str, intent: &str) -> io::Result<Self> {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// The reservation committed before returning; only this result allows
    /// the current caller to proceed to a separate lease/effect check.
    Reserved,
    Pending,
    Verified,
    Conflict,
    TargetBusy,
    Capacity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settlement {
    Verified,
    AlreadyVerified,
    Conflict,
    NotFound,
}

struct Record {
    intent: NativeIntent,
    proof: Option<String>,
}

fn field<'a>(value: &'a Value, key: &str) -> io::Result<&'a str> {
    value[key]
        .as_str()
        .ok_or_else(|| invalid("invalid native intent ledger"))
}

fn load(txn: &Txn) -> io::Result<Vec<Record>> {
    let Some(bytes) = txn.get(NS, FILE)? else {
        return Ok(Vec::new());
    };
    if bytes.len() > MAX_BYTES {
        return Err(invalid("native intent ledger too large"));
    }
    let data: Value = serde_json::from_slice(bytes)?;
    if data.as_object().is_none_or(|o| o.len() != 2) || data["version"] != 1 {
        return Err(invalid("invalid native intent ledger version"));
    }
    let rows = data["records"]
        .as_array()
        .filter(|rows| rows.len() <= MAX_RECORDS)
        .ok_or_else(|| invalid("invalid native intent ledger rows"))?;
    let mut requests = std::collections::HashSet::new();
    let mut pending_targets = std::collections::HashSet::new();
    let mut records = Vec::with_capacity(rows.len());
    for row in rows {
        if row.as_object().is_none_or(|o| o.len() != 5) || row.get("proof").is_none() {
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
        let proof = if row["proof"].is_null() {
            None
        } else {
            let proof = field(row, "proof")?;
            if !digest(proof) {
                return Err(invalid("invalid native intent proof"));
            }
            Some(proof.to_owned())
        };
        if !requests.insert(request)
            || (proof.is_none() && !pending_targets.insert(intent.target.clone()))
        {
            return Err(invalid("duplicate native intent ledger reservation"));
        }
        records.push(Record { intent, proof });
    }
    Ok(records)
}

fn save(mut txn: Txn, records: &[Record]) -> io::Result<()> {
    let rows: Vec<_> = records
        .iter()
        .map(|r| {
            json!({
                "request": r.intent.request.to_string(),
                "scope": r.intent.scope,
                "target": r.intent.target,
                "intent": r.intent.intent,
                "proof": r.proof,
            })
        })
        .collect();
    let bytes = serde_json::to_vec(&json!({"version": 1, "records": rows}))?;
    if bytes.len() > MAX_BYTES {
        return Err(invalid("native intent ledger too large"));
    }
    txn.put(NS, FILE, bytes)?;
    txn.commit()
}

/// One atomic reservation. Both identical request replay and another request
/// for an unresolved target are refused. Pending includes any crash before or
/// after dispatch: absence of a response is never evidence of no effect.
pub fn reserve(store: &StateStore, intent: &NativeIntent) -> io::Result<Admission> {
    let txn = store.begin()?;
    let mut records = load(&txn)?;
    if let Some(existing) = records.iter().find(|r| r.intent.request == intent.request) {
        return Ok(if existing.intent != *intent {
            Admission::Conflict
        } else if existing.proof.is_some() {
            Admission::Verified
        } else {
            Admission::Pending
        });
    }
    if records
        .iter()
        .any(|r| r.proof.is_none() && r.intent.target == intent.target)
    {
        return Ok(Admission::TargetBusy);
    }
    if records.len() >= MAX_RECORDS {
        return Ok(Admission::Capacity);
    }
    records.push(Record {
        intent: intent.clone(),
        proof: None,
    });
    save(txn, &records)?;
    Ok(Admission::Reserved)
}

/// Trusted Core only, after dispatch has quiesced and exact semantic readback
/// confirms the effect. The proof is a digest of the validated witness, NOT
/// caller-supplied approval. No negative/timeout/cancel receipt clears a target.
/// Future integration must enforce quiescence, authority and witness binding.
pub fn confirm(
    store: &StateStore,
    intent: &NativeIntent,
    evidence: &str,
) -> io::Result<Settlement> {
    if !digest(evidence) {
        return Err(invalid("invalid native intent evidence"));
    }
    let txn = store.begin()?;
    let mut records = load(&txn)?;
    let Some(record) = records.iter_mut().find(|r| r.intent.request == intent.request) else {
        return Ok(Settlement::NotFound);
    };
    if record.intent != *intent {
        return Ok(Settlement::Conflict);
    }
    if let Some(previous) = &record.proof {
        return Ok(if previous == evidence {
            Settlement::AlreadyVerified
        } else {
            Settlement::Conflict
        });
    }
    record.proof = Some(evidence.to_owned());
    save(txn, &records)?;
    Ok(Settlement::Verified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf, sync::Barrier, thread};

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

    #[test]
    fn crash_or_lost_reply_never_reopens_dispatch() {
        let lab = Lab::new();
        let i = intent();
        assert_eq!(reserve(&lab.store(), &i).unwrap(), Admission::Reserved);
        // Reopen exactly the same state; no runtime memory or replay token.
        for _ in 0..1000 {
            assert_eq!(reserve(&lab.store(), &i).unwrap(), Admission::Pending);
        }
        let another = intent();
        assert_eq!(reserve(&lab.store(), &another).unwrap(), Admission::TargetBusy);
        assert_eq!(confirm(&lab.store(), &i, &hash('d')).unwrap(), Settlement::Verified);
        assert_eq!(reserve(&lab.store(), &i).unwrap(), Admission::Verified);
        assert_eq!(confirm(&lab.store(), &i, &hash('d')).unwrap(), Settlement::AlreadyVerified);
        assert_eq!(reserve(&lab.store(), &another).unwrap(), Admission::Reserved);
    }

    #[test]
    fn request_conflicts_and_cross_actor_settlement_do_not_release_target() {
        let lab = Lab::new();
        let i = intent();
        let mut foreign = i.clone();
        foreign.scope = hash('e');
        assert_eq!(reserve(&lab.store(), &i).unwrap(), Admission::Reserved);
        assert_eq!(reserve(&lab.store(), &foreign).unwrap(), Admission::Conflict);
        assert_eq!(confirm(&lab.store(), &foreign, &hash('d')).unwrap(), Settlement::Conflict);
        assert!(confirm(&lab.store(), &i, "not evidence").is_err());
        assert_eq!(reserve(&lab.store(), &intent()).unwrap(), Admission::TargetBusy);
        assert_eq!(confirm(&lab.store(), &intent(), &hash('d')).unwrap(), Settlement::NotFound);
        assert_eq!(confirm(&lab.store(), &i, &hash('d')).unwrap(), Settlement::Verified);
        assert_eq!(confirm(&lab.store(), &i, &hash('e')).unwrap(), Settlement::Conflict);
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
            handles.into_iter().map(|h| h.join().unwrap()).collect::<Vec<_>>()
        });
        assert_eq!(answers.iter().filter(|&&a| a == Admission::Reserved).count(), 1);
        assert_eq!(answers.iter().filter(|&&a| a == Admission::TargetBusy).count(), 47);
    }

    #[test]
    fn corrupted_or_oversized_ledger_refuses_new_admission() {
        let lab = Lab::new();
        let store = lab.store();
        let mut txn = store.begin().unwrap();
        txn.put(NS, FILE, br#"{"version":1,"records":[{}]}"#.to_vec()).unwrap();
        txn.commit().unwrap();
        assert!(reserve(&store, &intent()).is_err());
    }

    #[test]
    fn failed_persistence_cannot_grant_reservation() {
        let lab = Lab::new();
        let store = lab.store();
        // A directory at the reserved file path is a conflict, not empty state.
        let mut txn = store.begin().unwrap();
        txn.put(NS, "ledger.json/child", b"record".to_vec()).unwrap();
        txn.commit().unwrap();
        assert!(reserve(&store, &intent()).is_err());
    }
}
