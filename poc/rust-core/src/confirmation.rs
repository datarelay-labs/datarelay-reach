//! Trusted-only, memory-only confirmation contract. No operation dispatch,
//! approval UI, permission escalation or MCP exposure. The caller independently
//! validates native identity, operation effects, scope and human approval.
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Impact {
    Reset,
    BulkDelete,
    Upgrade,
    Restore,
    AuthChange,
    BroadDetectionChange,
    CollectionStop,
    ExternalResponse,
}
impl Impact {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "RESET" => Self::Reset,
            "BULK_DELETE" => Self::BulkDelete,
            "UPGRADE" => Self::Upgrade,
            "RESTORE" => Self::Restore,
            "AUTH_CHANGE" => Self::AuthChange,
            "BROAD_DETECTION_CHANGE" => Self::BroadDetectionChange,
            "COLLECTION_STOP" => Self::CollectionStop,
            "EXTERNAL_RESPONSE" => Self::ExternalResponse,
            _ => return None,
        })
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Capacity,
    Closed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Approve,
    Deny,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Pending,
    Approved,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    pub connection_id: String,
    pub account_id: String,
    pub dp_id: String,
    pub operation_id: String,
    pub build_sha256: String,
    pub impact: Impact,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub id: Uuid,
    pub scope: Scope,
    pub expires: Instant,
    pub status: Status,
}
struct Bound {
    scope: Scope,
    digest: [u8; 32],
}
struct Entry {
    bound: Bound,
    expires: Instant,
    status: Status,
}
#[derive(Default)]
struct State {
    closed: bool,
    entries: BTreeMap<Uuid, Entry>,
}
pub struct ConfirmationStore {
    state: Mutex<State>,
    ttl: Duration,
    capacity: usize,
}
fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
}
fn identifier(v: &Value, key: &str) -> Result<String, Error> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| valid_id(s))
        .map(str::to_owned)
        .ok_or(Error::Invalid)
}
fn canonical(v: &Value, depth: usize, nodes: &mut usize, bytes: &mut Vec<u8>) -> Result<(), Error> {
    *nodes += 1;
    if *nodes > 2048 || depth > 12 {
        return Err(Error::Invalid);
    }
    match v {
        Value::Null => bytes.extend_from_slice(b"null"),
        Value::Bool(b) => bytes.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::String(s) => {
            if s.encode_utf16().count() > 4096 {
                return Err(Error::Invalid);
            }
            serde_json::to_writer(&mut *bytes, s).map_err(|_| Error::Invalid)?;
        }
        // Restrict exact numeric domain to safe integral values. Non-integer floats
        // require operation-specific normalization before this candidate can approve.
        Value::Number(n) => {
            let i = n
                .as_i64()
                .or_else(|| {
                    n.as_f64()
                        .filter(|f| {
                            f.is_finite() && f.fract() == 0.0 && f.abs() <= 9007199254740991.0
                        })
                        .map(|f| f as i64)
                })
                .filter(|i| i.unsigned_abs() <= 9007199254740991)
                .ok_or(Error::Invalid)?;
            bytes.extend_from_slice(i.to_string().as_bytes());
        }
        Value::Array(a) => {
            if a.len() > 256 {
                return Err(Error::Invalid);
            }
            bytes.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    bytes.push(b',')
                }
                canonical(x, depth + 1, nodes, bytes)?;
            }
            bytes.push(b']');
        }
        Value::Object(o) => {
            if o.len() > 128 {
                return Err(Error::Invalid);
            }
            bytes.push(b'{');
            let mut keys = o.keys().collect::<Vec<_>>();
            keys.sort_unstable();
            for (i, k) in keys.into_iter().enumerate() {
                if k.is_empty()
                    || k.len() > 128
                    || !k
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
                    || matches!(k.as_str(), "__proto__" | "prototype" | "constructor")
                {
                    return Err(Error::Invalid);
                }
                if i > 0 {
                    bytes.push(b',')
                }
                serde_json::to_writer(&mut *bytes, k).map_err(|_| Error::Invalid)?;
                bytes.push(b':');
                canonical(&o[k], depth + 1, nodes, bytes)?;
            }
            bytes.push(b'}');
        }
    }
    if bytes.len() > 32768 {
        return Err(Error::Invalid);
    }
    Ok(())
}
fn binding(v: &Value) -> Result<Bound, Error> {
    let o = v.as_object().ok_or(Error::Invalid)?;
    if o.len() != 7 || !o.contains_key("parameters") {
        return Err(Error::Invalid);
    }
    let build = v["build_sha256"]
        .as_str()
        .filter(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or(Error::Invalid)?
        .to_owned();
    let scope = Scope {
        connection_id: identifier(v, "connection_id")?,
        account_id: identifier(v, "account_id")?,
        dp_id: identifier(v, "dp_id")?,
        operation_id: identifier(v, "operation_id")?,
        build_sha256: build,
        impact: Impact::parse(v["impact"].as_str().ok_or(Error::Invalid)?).ok_or(Error::Invalid)?,
    };
    let mut bytes = Vec::new();
    canonical(&v["parameters"], 0, &mut 0, &mut bytes)?;
    Ok(Bound {
        scope,
        digest: Sha256::digest(&bytes).into(),
    })
}
fn same(a: &Bound, b: &Bound) -> bool {
    a.scope == b.scope && a.digest == b.digest
}
impl ConfirmationStore {
    pub fn new(ttl: Duration, capacity: usize) -> Result<Self, Error> {
        if ttl.is_zero() || ttl > Duration::from_secs(300) || !(1..=128).contains(&capacity) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            state: Mutex::new(State::default()),
            ttl,
            capacity,
        })
    }
    fn expire(s: &mut State, now: Instant) {
        s.entries.retain(|_, e| e.expires > now)
    }
    pub fn request(&self, target: &Value, now: Instant) -> Result<Receipt, Error> {
        let bound = binding(target)?;
        let mut s = self.state.lock().map_err(|_| Error::Closed)?;
        if s.closed {
            return Err(Error::Closed);
        }
        Self::expire(&mut s, now);
        if s.entries.len() >= self.capacity {
            return Err(Error::Capacity);
        }
        let expires = now.checked_add(self.ttl).ok_or(Error::Invalid)?;
        let id = Uuid::new_v4();
        if s.entries.contains_key(&id) {
            return Err(Error::Capacity);
        }
        let receipt = Receipt {
            id,
            scope: bound.scope.clone(),
            expires,
            status: Status::Pending,
        };
        s.entries.insert(
            id,
            Entry {
                bound,
                expires,
                status: Status::Pending,
            },
        );
        Ok(receipt)
    }
    /// Trusted UI caller only; never expose this method as a model tool.
    pub fn decide_from_trusted_ui(
        &self,
        id: Uuid,
        target: &Value,
        decision: Decision,
        now: Instant,
    ) -> bool {
        let Ok(bound) = binding(target) else {
            return false;
        };
        let Ok(mut s) = self.state.lock() else {
            return false;
        };
        Self::expire(&mut s, now);
        if s.closed {
            return false;
        }
        let Some(e) = s.entries.get_mut(&id) else {
            return false;
        };
        if e.status != Status::Pending || !same(&e.bound, &bound) {
            return false;
        }
        match decision {
            Decision::Approve => e.status = Status::Approved,
            Decision::Deny => {
                s.entries.remove(&id);
            }
        }
        true
    }
    /// Atomically consume immediately before actual dispatch, after all native
    /// authorization and effect checks. This does not authorize a DP operation.
    pub fn consume(&self, id: Uuid, target: &Value, now: Instant) -> bool {
        let Ok(bound) = binding(target) else {
            return false;
        };
        let Ok(mut s) = self.state.lock() else {
            return false;
        };
        Self::expire(&mut s, now);
        if s.closed
            || !s
                .entries
                .get(&id)
                .is_some_and(|e| e.status == Status::Approved && same(&e.bound, &bound))
        {
            return false;
        }
        s.entries.remove(&id);
        true
    }
    pub fn cancel_connection(&self, id: &str) {
        if let Ok(mut s) = self.state.lock() {
            s.entries.retain(|_, e| e.bound.scope.connection_id != id)
        }
    }
    pub fn close(&self) {
        if let Ok(mut s) = self.state.lock() {
            s.closed = true;
            s.entries.clear();
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::{Arc, Barrier};
    fn target() -> Value {
        json!({"connection_id":"connection-A","account_id":"user-A","dp_id":"dp-A","operation_id":"fixture.reset","build_sha256":"a".repeat(64),"parameters":{"target":"fixture-only","options":{"b":true,"a":1}},"impact":"RESET"})
    }
    #[test]
    fn scope_binding_and_single_use() {
        let s = ConfirmationStore::new(Duration::from_secs(1), 32).unwrap();
        let t = target();
        let now = Instant::now();
        let r = s.request(&t, now).unwrap();
        assert!(!s.consume(r.id, &t, now));
        for (k, v) in [
            ("connection_id", json!("other")),
            ("account_id", json!("other")),
            ("dp_id", json!("other")),
            ("operation_id", json!("other")),
            ("build_sha256", json!("b".repeat(64))),
            ("impact", json!("UPGRADE")),
            ("parameters", json!({"target":"other"})),
        ] {
            let mut bad = t.clone();
            bad[k] = v;
            assert!(!s.decide_from_trusted_ui(r.id, &bad, Decision::Approve, now));
        }
        let mut reordered = t.clone();
        reordered["parameters"] = json!({"options":{"a":1.0,"b":true},"target":"fixture-only"});
        assert!(s.decide_from_trusted_ui(r.id, &reordered, Decision::Approve, now));
        assert!(!s.decide_from_trusted_ui(r.id, &t, Decision::Approve, now));
        assert!(s.consume(r.id, &t, now));
        assert!(!s.consume(r.id, &t, now));
    }
    #[test]
    fn denial_expiry_cancel_and_restart() {
        let s = ConfirmationStore::new(Duration::from_millis(100), 2).unwrap();
        let t = target();
        let now = Instant::now();
        let a = s.request(&t, now).unwrap();
        assert!(s.decide_from_trusted_ui(a.id, &t, Decision::Deny, now));
        assert!(!s.consume(a.id, &t, now));
        let b = s.request(&t, now).unwrap();
        assert!(s.decide_from_trusted_ui(b.id, &t, Decision::Approve, now));
        assert!(!s.consume(b.id, &t, now + Duration::from_millis(100)));
        let c = s.request(&t, now).unwrap();
        let mut other = t.clone();
        other["connection_id"] = json!("other");
        let d = s.request(&other, now).unwrap();
        assert!(s.decide_from_trusted_ui(c.id, &t, Decision::Approve, now));
        assert!(s.decide_from_trusted_ui(d.id, &other, Decision::Approve, now));
        s.cancel_connection("connection-A");
        assert!(!s.consume(c.id, &t, now));
        assert!(s.consume(d.id, &other, now));
        let e = s.request(&t, now).unwrap();
        s.close();
        assert!(!s.consume(e.id, &t, now));
        assert_eq!(s.request(&t, now), Err(Error::Closed));
        assert!(!ConfirmationStore::new(Duration::from_secs(1), 1)
            .unwrap()
            .consume(e.id, &t, now));
    }
    #[test]
    fn bounds_and_ambiguous_input_fail_closed() {
        let s = ConfirmationStore::new(Duration::from_secs(1), 1).unwrap();
        let now = Instant::now();
        let t = target();
        for p in [
            json!({"x":1.5}),
            json!({"x":9007199254740992u64}),
            json!({"__proto__":{}}),
            json!({"x":"x".repeat(4097)}),
            json!({"x":vec![0;257]}),
            json!({"x":vec!["a".repeat(4096);9]}),
        ] {
            let mut bad = t.clone();
            bad["parameters"] = p;
            assert_eq!(s.request(&bad, now), Err(Error::Invalid));
        }
        let mut bad = t.clone();
        bad["impact"] = json!("ALLOW");
        assert_eq!(s.request(&bad, now), Err(Error::Invalid));
        s.request(&t, now).unwrap();
        assert_eq!(s.request(&t, now), Err(Error::Capacity));
    }
    #[test]
    fn concurrent_consumption_has_exactly_one_winner() {
        let s = Arc::new(ConfirmationStore::new(Duration::from_secs(1), 1).unwrap());
        let t = target();
        let now = Instant::now();
        let r = s.request(&t, now).unwrap();
        assert!(s.decide_from_trusted_ui(r.id, &t, Decision::Approve, now));
        let b = Arc::new(Barrier::new(16));
        let jobs = (0..16)
            .map(|_| {
                let (s, t, b) = (s.clone(), t.clone(), b.clone());
                std::thread::spawn(move || {
                    b.wait();
                    s.consume(r.id, &t, now)
                })
            })
            .collect::<Vec<_>>();
        assert_eq!(
            jobs.into_iter()
                .map(|j| j.join().unwrap() as usize)
                .sum::<usize>(),
            1
        );
    }
}
