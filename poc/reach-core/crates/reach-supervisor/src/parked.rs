//! Parked decisions. A worker that needs a Core decision (a numeric destination for a
//! dial, or whether a main-document request targets a registered origin) emits an
//! EVENT carrying an application correlation id (an EVENT has request id zero) and
//! parks the operation. Core answers with a REQUEST `decision` bound to that
//! correlation, the parked operation's deadline and the worker generation. The
//! decision is consumed once; loss, expiry or an invalid value fails closed.
//!
//! This module holds both halves: the value rules and `DecisionPolicy` used by the
//! Core side (`core.rs`), and `ParkedDecisions`, the worker-side table.

use reach_sync::Mutex;
use serde_json::Value;
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Condvar},
    time::Duration,
};

use crate::clock::now_ms;

pub const DECISION_LIMIT: usize = 32;
/// A parked decision lives four seconds; the Core accepts a little slack on top.
pub const PARK_MS: u64 = 4000;
pub const MAX_EXPIRY_AHEAD_MS: u64 = 4100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecisionKind {
    Destination,
    RegisteredOrigin,
    /// The address a registered site's own resources are dialled at: `null` or one numeric IP.
    SiteDestination,
}

impl DecisionKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Destination => "destination",
            Self::RegisteredOrigin => "registered_origin",
            Self::SiteDestination => "site_destination",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "destination" => Some(Self::Destination),
            "registered_origin" => Some(Self::RegisteredOrigin),
            "site_destination" => Some(Self::SiteDestination),
            _ => None,
        }
    }

    /// The value a parked operation receives when nothing was decided.
    pub fn deny(self) -> Value {
        match self {
            Self::Destination | Self::SiteDestination => Value::Null,
            Self::RegisteredOrigin => Value::Bool(false),
        }
    }
}

/// Core-side policy. Implementations may block (DNS); each call runs on its own
/// thread and is abandoned at the decision deadline.
pub trait DecisionPolicy: Send + Sync + 'static {
    /// `null`, one numeric IP string, or one to sixteen of them.
    fn destination(&self, hostname: &str, port: u16) -> Value;
    /// `null` or the registered site id (1..=128 characters).
    fn registered_origin(&self, origin: &str) -> Value;
    /// The destination decision for a worker that belongs to `member`. The Core always calls
    /// this form; the default ignores the member, which is right for a policy that is the same
    /// for everyone (an address policy).
    fn destination_for(&self, _member: &str, hostname: &str, port: u16) -> Value {
        self.destination(hostname, port)
    }
    /// The registered-origin decision for a worker that belongs to `member`. A site registry is
    /// per member, so an implementation that answers from one must override this form: the
    /// default ignores the member.
    fn registered_origin_for(&self, _member: &str, origin: &str) -> Value {
        self.registered_origin(origin)
    }
    /// The address for a resource of a registered site's page (`null` or one numeric IP). The default
    /// refuses: a policy that does not know registered sites must never dial for one.
    fn site_destination_for(&self, _member: &str, _hostname: &str) -> Value {
        Value::Null
    }
}

/// The value a registered-origin policy returns when its registry cannot answer. It is neither
/// `null` nor a site id, so the Core leaves the worker parked until the decision deadline denies
/// it; answering `null` instead would tell the worker "not a registered site" on a lookup that
/// failed.
pub fn registry_unavailable() -> Value {
    Value::Bool(false)
}

fn numeric_ip(text: &str) -> bool {
    // A scoped IPv6 address ("fe80::1%eth0") is refused: fail closed.
    text.parse::<IpAddr>().is_ok()
}

/// Validity of a decision value for `kind`, identical to `decisionValue` in
/// `poc/worker-host/parked_decisions.mjs` (scoped IPv6 literals are stricter here).
pub fn decision_value(kind: DecisionKind, value: &Value) -> bool {
    match kind {
        DecisionKind::RegisteredOrigin => match value {
            Value::Null => true,
            Value::String(site) => !site.is_empty() && site.chars().count() <= 128,
            _ => false,
        },
        DecisionKind::SiteDestination => match value {
            Value::Null => true,
            Value::String(ip) => numeric_ip(ip),
            _ => false,
        },
        DecisionKind::Destination => match value {
            Value::Null => true,
            Value::String(ip) => numeric_ip(ip),
            Value::Array(list) => {
                (1..=16).contains(&list.len())
                    && list.iter().all(|ip| ip.as_str().is_some_and(numeric_ip))
            }
            _ => false,
        },
    }
}

pub fn decimal(value: &Value) -> Option<u64> {
    let text = value.as_str()?;
    let canonical = text == "0"
        || (!text.is_empty()
            && text.len() <= 20
            && !text.starts_with('0')
            && text.bytes().all(|b| b.is_ascii_digit()));
    if canonical {
        text.parse().ok()
    } else {
        None
    }
}

struct Entry {
    kind: DecisionKind,
    expiry: u64,
    value: Option<Value>,
    wake: Arc<Condvar>,
}

#[derive(Default)]
struct Table {
    sequence: u64,
    closed: bool,
    entries: HashMap<u64, Entry>,
}

/// Worker-side table of parked decisions.
pub struct ParkedDecisions {
    generation: u64,
    limit: usize,
    emit: Box<dyn Fn(Value) -> bool + Send + Sync>,
    table: Mutex<Table>,
    time: fn() -> u64,
}

impl ParkedDecisions {
    /// `emit` sends the `decision_required` EVENT payload and reports whether it was sent.
    pub fn new(generation: u64, emit: impl Fn(Value) -> bool + Send + Sync + 'static) -> Self {
        Self {
            generation,
            limit: DECISION_LIMIT,
            emit: Box::new(emit),
            table: Mutex::new(Table::default()),
            time: now_ms,
        }
    }

    #[cfg(test)]
    fn with_clock(mut self, time: fn() -> u64) -> Self {
        self.time = time;
        self
    }

    /// Park until Core decides, the operation deadline passes (`deadline` 0 = none), the
    /// park window (4 s) ends, `cancelled` returns true, or the table closes. Returns the
    /// decided value, or the kind's deny value.
    pub fn park(
        &self,
        kind: DecisionKind,
        target: Value,
        deadline: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Value {
        let now = (self.time)();
        let expiry = if deadline != 0 && deadline < now + PARK_MS {
            deadline
        } else {
            now + PARK_MS
        };
        let wake = Arc::new(Condvar::new());
        let correlation;
        {
            let mut table = self.table.lock().expect("parked lock");
            if table.closed || cancelled() || expiry <= now || table.entries.len() >= self.limit {
                return kind.deny();
            }
            table.sequence += 1;
            correlation = table.sequence;
            table.entries.insert(
                correlation,
                Entry {
                    kind,
                    expiry,
                    value: None,
                    wake: wake.clone(),
                },
            );
        }
        let sent = (self.emit)(serde_json::json!({
            "kind": kind.name(),
            "target": target,
            "correlation": correlation.to_string(),
            "expires": expiry.to_string(),
        }));
        let mut table = self.table.lock().expect("parked lock");
        loop {
            let done = match table.entries.get(&correlation) {
                None => Some(kind.deny()),
                Some(entry) if entry.value.is_some() => entry.value.clone(),
                Some(_) if !sent || table.closed || cancelled() => Some(kind.deny()),
                Some(entry) => {
                    let now = (self.time)();
                    if now >= entry.expiry {
                        Some(kind.deny())
                    } else {
                        let slice = (entry.expiry - now).min(20);
                        let (guard, _) = wake
                            .wait_timeout(table, Duration::from_millis(slice))
                            .expect("parked lock");
                        table = guard;
                        None
                    }
                }
            };
            if let Some(value) = done {
                table.entries.remove(&correlation);
                return value;
            }
        }
    }

    /// Apply a Core `decision` REQUEST. A frame of another generation, an unknown or
    /// already consumed correlation, an expired entry and an invalid value never
    /// release the parked operation with a permissive value.
    pub fn decide(&self, frame_generation: u64, correlation: &Value, value: &Value) -> bool {
        if frame_generation != self.generation {
            return false;
        }
        let Some(correlation) = decimal(correlation) else {
            return false;
        };
        let mut table = self.table.lock().expect("parked lock");
        let Some(entry) = table.entries.get_mut(&correlation) else {
            return false;
        };
        if entry.value.is_some() {
            return false;
        }
        let allowed = (self.time)() < entry.expiry && decision_value(entry.kind, value);
        entry.value = Some(if allowed {
            value.clone()
        } else {
            entry.kind.deny()
        });
        entry.wake.notify_all();
        allowed
    }

    pub fn close(&self) {
        let mut table = self.table.lock().expect("parked lock");
        table.closed = true;
        for entry in table.entries.values() {
            entry.wake.notify_all();
        }
    }

    pub fn pending(&self) -> usize {
        self.table.lock().expect("parked lock").entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{
        sync::atomic::{AtomicBool, Ordering},
        thread,
    };

    #[test]
    fn value_rules_match_the_node_reference() {
        use DecisionKind::*;
        assert!(decision_value(Destination, &json!(null)));
        assert!(decision_value(Destination, &json!("203.0.113.7")));
        assert!(decision_value(Destination, &json!("2001:db8::1")));
        assert!(decision_value(
            Destination,
            &json!(["203.0.113.7", "2001:db8::1"])
        ));
        assert!(!decision_value(Destination, &json!("example.com")));
        assert!(!decision_value(Destination, &json!("999.1.1.1")));
        assert!(!decision_value(Destination, &json!("fe80::1%eth0")));
        assert!(!decision_value(Destination, &json!([])));
        assert!(!decision_value(Destination, &json!(vec!["1.1.1.1"; 17])));
        assert!(!decision_value(Destination, &json!(true)));
        assert!(decision_value(RegisteredOrigin, &json!(null)));
        assert!(decision_value(RegisteredOrigin, &json!("site-1")));
        assert!(!decision_value(RegisteredOrigin, &json!("")));
        assert!(!decision_value(RegisteredOrigin, &json!("x".repeat(129))));
        assert!(!decision_value(RegisteredOrigin, &json!(true)));
        assert!(!decision_value(RegisteredOrigin, &json!(["a"])));
    }

    #[test]
    fn decimal_strings_are_canonical_u64() {
        assert_eq!(decimal(&json!("0")), Some(0));
        assert_eq!(decimal(&json!("18446744073709551615")), Some(u64::MAX));
        for bad in ["", "01", "-1", "1.0", "18446744073709551616", " 1"] {
            assert_eq!(decimal(&json!(bad)), None, "{bad}");
        }
        assert_eq!(decimal(&json!(5)), None);
    }

    fn table(emitted: Arc<Mutex<Vec<Value>>>) -> Arc<ParkedDecisions> {
        Arc::new(ParkedDecisions::new(7, move |event| {
            emitted.lock().unwrap().push(event);
            true
        }))
    }

    fn wait_for(emitted: &Arc<Mutex<Vec<Value>>>, count: usize) -> Value {
        for _ in 0..500 {
            if emitted.lock().unwrap().len() >= count {
                return emitted.lock().unwrap()[count - 1].clone();
            }
            thread::sleep(Duration::from_millis(2));
        }
        panic!("event was not emitted");
    }

    #[test]
    fn a_decision_releases_the_parked_operation_once() {
        let emitted = Arc::default();
        let parked = table(Arc::clone(&emitted));
        let waiting = {
            let parked = Arc::clone(&parked);
            thread::spawn(move || {
                parked.park(
                    DecisionKind::Destination,
                    json!({"hostname": "a.test", "port": 443}),
                    0,
                    &|| false,
                )
            })
        };
        let event = wait_for(&emitted, 1);
        assert_eq!(event["kind"], "destination");
        assert_eq!(event["target"]["hostname"], "a.test");
        let correlation = event["correlation"].clone();
        // Another generation, an invalid value and a bad correlation do not release it.
        assert!(!parked.decide(6, &correlation, &json!("203.0.113.7")));
        assert!(!parked.decide(7, &json!("999"), &json!("203.0.113.7")));
        assert_eq!(parked.pending(), 1);
        assert!(parked.decide(7, &correlation, &json!("203.0.113.7")));
        assert_eq!(waiting.join().unwrap(), json!("203.0.113.7"));
        // Consumed: a replay is refused.
        assert!(!parked.decide(7, &correlation, &json!("203.0.113.8")));
        assert_eq!(parked.pending(), 0);
    }

    #[test]
    fn an_invalid_value_fails_closed() {
        let emitted = Arc::default();
        let parked = table(Arc::clone(&emitted));
        let waiting = {
            let parked = Arc::clone(&parked);
            thread::spawn(move || {
                parked.park(
                    DecisionKind::RegisteredOrigin,
                    json!({"origin": "https://a.test"}),
                    0,
                    &|| false,
                )
            })
        };
        let event = wait_for(&emitted, 1);
        assert!(!parked.decide(7, &event["correlation"], &json!(true)));
        assert_eq!(waiting.join().unwrap(), json!(false));
    }

    #[test]
    fn the_operation_deadline_bounds_the_park_and_denies() {
        let parked = table(Arc::default());
        let started = std::time::Instant::now();
        let value = parked.park(DecisionKind::Destination, json!({}), now_ms() + 60, &|| {
            false
        });
        assert_eq!(value, Value::Null);
        assert!(started.elapsed() < Duration::from_millis(1500));
        // A deadline already in the past never emits.
        let emitted = Arc::default();
        let parked = table(Arc::clone(&emitted));
        assert_eq!(
            parked.park(DecisionKind::Destination, json!({}), 1, &|| false),
            Value::Null
        );
        assert!(emitted.lock().unwrap().is_empty());
    }

    #[test]
    fn cancel_and_close_deny_and_limit_is_enforced() {
        let emitted: Arc<Mutex<Vec<Value>>> = Arc::default();
        let parked = table(Arc::clone(&emitted));
        let flag = Arc::new(AtomicBool::new(false));
        let waiting = {
            let parked = Arc::clone(&parked);
            let flag = Arc::clone(&flag);
            thread::spawn(move || {
                parked.park(DecisionKind::Destination, json!({}), 0, &|| {
                    flag.load(Ordering::SeqCst)
                })
            })
        };
        wait_for(&emitted, 1);
        flag.store(true, Ordering::SeqCst);
        assert_eq!(waiting.join().unwrap(), Value::Null);

        let mut threads = Vec::new();
        for _ in 0..DECISION_LIMIT {
            let parked = Arc::clone(&parked);
            threads.push(thread::spawn(move || {
                parked.park(DecisionKind::Destination, json!({}), 0, &|| false)
            }));
        }
        for _ in 0..500 {
            if parked.pending() == DECISION_LIMIT {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(parked.pending(), DECISION_LIMIT);
        // One more is refused immediately.
        assert_eq!(
            parked.park(DecisionKind::RegisteredOrigin, json!({}), 0, &|| false),
            json!(false)
        );
        parked.close();
        for t in threads {
            assert_eq!(t.join().unwrap(), Value::Null);
        }
        assert_eq!(
            parked.park(DecisionKind::Destination, json!({}), 0, &|| false),
            Value::Null
        );
    }

    #[test]
    fn expired_entries_cannot_be_decided() {
        static CLOCK: Mutex<u64> = Mutex::new(1000);
        fn fake() -> u64 {
            *CLOCK.lock().unwrap()
        }
        let emitted: Arc<Mutex<Vec<Value>>> = Arc::default();
        let sink = Arc::clone(&emitted);
        let parked = Arc::new(
            ParkedDecisions::new(7, move |event| {
                sink.lock().unwrap().push(event);
                true
            })
            .with_clock(fake),
        );
        let waiting = {
            let parked = Arc::clone(&parked);
            thread::spawn(move || parked.park(DecisionKind::Destination, json!({}), 0, &|| false))
        };
        let event = wait_for(&emitted, 1);
        assert_eq!(event["expires"], "5000");
        *CLOCK.lock().unwrap() = 5000;
        assert!(!parked.decide(7, &event["correlation"], &json!("203.0.113.7")));
        assert_eq!(waiting.join().unwrap(), Value::Null);
    }

    #[test]
    fn a_site_destination_is_null_or_one_numeric_address() {
        use DecisionKind::SiteDestination;
        assert_eq!(
            DecisionKind::parse("site_destination"),
            Some(SiteDestination)
        );
        assert_eq!(SiteDestination.name(), "site_destination");
        assert_eq!(SiteDestination.deny(), Value::Null);
        assert!(decision_value(SiteDestination, &json!(null)));
        assert!(decision_value(SiteDestination, &json!("203.0.113.7")));
        assert!(decision_value(SiteDestination, &json!("2001:db8::1")));
        // A list, a hostname, a scoped address or a boolean is not an answer for one dial.
        assert!(!decision_value(SiteDestination, &json!(["203.0.113.7"])));
        assert!(!decision_value(SiteDestination, &json!("example.test")));
        assert!(!decision_value(SiteDestination, &json!("fe80::1%eth0")));
        assert!(!decision_value(SiteDestination, &json!(true)));
    }

    #[test]
    fn a_policy_that_does_not_know_registered_sites_refuses_their_resources() {
        struct Plain;
        impl DecisionPolicy for Plain {
            fn destination(&self, _hostname: &str, _port: u16) -> Value {
                json!("203.0.113.7")
            }
            fn registered_origin(&self, _origin: &str) -> Value {
                Value::Null
            }
        }
        assert_eq!(Plain.site_destination_for("alice", "cdn.test"), Value::Null);
    }
}
