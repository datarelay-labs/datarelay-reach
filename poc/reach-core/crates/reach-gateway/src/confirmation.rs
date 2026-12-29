//! Trusted operation confirmations. The gateway does not expose this store as an MCP tool.
use reach_sync::Mutex;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use uuid::Uuid;

const INVALID: &str = "Invalid trusted operation binding";

#[derive(Clone, Serialize)]
pub struct Scope {
    pub connection_id: String,
    pub account_id: String,
    pub dp_id: String,
    pub operation_id: String,
    pub build_sha256: String,
    pub impact: Impact,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Impact {
    Reset,
    BulkDelete,
    Upgrade,
    Restore,
    AuthChange,
    BroadDetectionChange,
    CollectionStop,
    ExternalResponse,
    FileImport,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum State {
    Pending,
    Approved,
}

#[derive(Clone, Copy)]
pub enum Decision {
    Approve,
    Deny,
}

#[derive(Serialize)]
pub struct Confirmation {
    pub confirmation_id: Uuid,
    #[serde(flatten)]
    pub scope: Scope,
    pub expires_at: u64,
    pub state: State,
}

pub struct Store {
    clock: fn() -> u64,
    ttl_ms: u64,
    capacity: usize,
    data: Mutex<Data>,
}

#[derive(Default)]
struct Data {
    entries: HashMap<Uuid, ([u8; 32], Confirmation)>,
    closed: bool,
}

impl Store {
    pub fn new(clock: fn() -> u64, ttl_ms: u64, capacity: usize) -> Result<Self, &'static str> {
        if !(1..=300_000).contains(&ttl_ms) || !(1..=128).contains(&capacity) {
            return Err("Invalid confirmation limits");
        }
        Ok(Self {
            clock,
            ttl_ms,
            capacity,
            data: Default::default(),
        })
    }

    pub fn request(&self, scope: &Scope, parameters: &Value) -> Result<Confirmation, &'static str> {
        let mut data = self.data.lock().unwrap();
        if data.closed {
            return Err("Confirmation store closed");
        }
        let digest = binding(scope, parameters)?;
        let now = (self.clock)();
        data.expire(now);
        if data.entries.len() >= self.capacity {
            return Err("Confirmation capacity reached");
        }
        let confirmation_id = Uuid::new_v4();
        let expires_at = now.saturating_add(self.ttl_ms);
        let view = || Confirmation {
            confirmation_id,
            scope: scope.clone(),
            expires_at,
            state: State::Pending,
        };
        data.entries.insert(confirmation_id, (digest, view()));
        Ok(view())
    }

    /// The caller authenticates the human and its connection before calling this method.
    pub fn decide_from_trusted_ui(
        &self,
        key: Uuid,
        scope: &Scope,
        parameters: &Value,
        decision: Decision,
    ) -> bool {
        let mut data = self.data.lock().unwrap();
        data.expire((self.clock)());
        let Some((digest, confirmation)) = data.entries.get_mut(&key) else {
            return false;
        };
        if confirmation.state != State::Pending || binding(scope, parameters).as_ref() != Ok(digest)
        {
            return false;
        }
        match decision {
            Decision::Approve => confirmation.state = State::Approved,
            Decision::Deny => {
                data.entries.remove(&key);
            }
        }
        true
    }

    /// Consume only after native identity and effect revalidation, immediately before dispatch.
    pub fn consume(&self, key: Uuid, scope: &Scope, parameters: &Value) -> bool {
        let mut data = self.data.lock().unwrap();
        data.expire((self.clock)());
        let Some((digest, view)) = data.entries.get(&key) else {
            return false;
        };
        if view.state != State::Approved || binding(scope, parameters).as_ref() != Ok(digest) {
            return false;
        }
        data.entries.remove(&key);
        true
    }

    pub fn cancel_connection(&self, connection: &str) {
        self.data
            .lock()
            .unwrap()
            .entries
            .retain(|_, (_, entry)| entry.scope.connection_id != connection);
    }

    pub fn close(&self) {
        let mut data = self.data.lock().unwrap();
        data.closed = true;
        data.entries.clear();
    }
}

impl Data {
    fn expire(&mut self, now: u64) {
        self.entries.retain(|_, (_, entry)| entry.expires_at > now);
    }
}

fn binding(scope: &Scope, parameters: &Value) -> Result<[u8; 32], &'static str> {
    for id in [
        &scope.connection_id,
        &scope.account_id,
        &scope.dp_id,
        &scope.operation_id,
    ] {
        if !(1..=128).contains(&id.len())
            || !id.as_bytes()[0].is_ascii_alphanumeric()
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
        {
            return Err(INVALID);
        }
    }
    if scope.build_sha256.len() != 64
        || !scope
            .build_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(INVALID);
    }
    let normalized = normalize(parameters, 0, &mut 0)?;
    let json = serde_json::to_string(&normalized).map_err(|_| INVALID)?;
    if json.len() > 32_768 {
        return Err("Input too large");
    }
    let encoded = serde_json::to_vec(&(scope, json)).map_err(|_| INVALID)?;
    Ok(Sha256::digest(encoded).into())
}

fn normalize(value: &Value, depth: usize, nodes: &mut usize) -> Result<Value, &'static str> {
    *nodes += 1;
    if *nodes > 2048 || depth > 12 {
        return Err("Input too complex");
    }
    match value {
        Value::Null | Value::Bool(_) => Ok(value.clone()),
        Value::String(text) if text.encode_utf16().count() <= 4096 => Ok(value.clone()),
        Value::Number(number) => {
            let num = number.as_f64().ok_or("Invalid normalized input")?;
            if num.fract() == 0.0 {
                if num.abs() > 9_007_199_254_740_991.0 {
                    return Err("Invalid normalized input");
                }
                Ok(Value::from(num as i64))
            } else {
                Ok(value.clone())
            }
        }
        Value::Array(values) if values.len() <= 256 => values
            .iter()
            .map(|value| normalize(value, depth + 1, nodes))
            .collect(),
        Value::Object(values) if values.len() <= 128 => {
            let mut keys = values.keys().collect::<Vec<_>>();
            keys.sort_unstable();
            let mut normalized = serde_json::Map::new();
            for key in keys {
                if !(1..=128).contains(&key.len())
                    || !key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                    || matches!(key.as_str(), "__proto__" | "prototype" | "constructor")
                {
                    return Err("Invalid input key");
                }
                normalized.insert(key.clone(), normalize(&values[key], depth + 1, nodes)?);
            }
            Ok(Value::Object(normalized))
        }
        Value::Array(_) | Value::Object(_) => Err("Input too large"),
        Value::String(_) => Err("Invalid normalized input"),
    }
}
