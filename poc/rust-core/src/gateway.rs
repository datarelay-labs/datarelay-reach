//! Read-only candidate dispatch. Trusted callers bind a lease and independently
//! authenticate transport requests; this module does not issue or accept credentials.
use crate::{
    catalog,
    session_ledger::{Lease, LedgerError, SessionLedger},
};
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeRead {
    Status,
    CurrentUser,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeOutcome {
    Authenticated,
    Anonymous,
    IdentityLost,
    CurrentUserVerified,
    Invalid,
    Timeout,
}
fn fail(status: &str) -> Value {
    json!({"status":status})
}
fn ok(mut data: Value) -> Value {
    data.as_object_mut()
        .expect("object")
        .insert("status".into(), json!("OK"));
    data
}
fn exact(value: &Value, keys: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|v| v.len() == keys.len() && keys.iter().all(|k| v.contains_key(*k)))
}

pub fn tools() -> Value {
    let empty = json!({"type":"object","properties":{},"additionalProperties":false});
    let ids = json!({"type":"string","enum":["auth.status","user.current"]});
    json!([
      {"name":"auth_status","description":"Read native authentication state","inputSchema":empty},
      {"name":"search_operations","description":"Search and paginate verified read-only PoC operations","inputSchema":{"type":"object","properties":{"query":{"type":"string","maxLength":128},"area":{"type":"string","enum":["authentication","system","sensor","connector","data","detection","event","case","parser","ids","report"]},"page":{"type":"integer","minimum":1,"maximum":10000},"page_size":{"type":"integer","minimum":1,"maximum":50}},"additionalProperties":false}},
      {"name":"describe_operation","description":"Describe a fixed PoC operation","inputSchema":{"type":"object","properties":{"operation_id":ids},"required":["operation_id"],"additionalProperties":false}},
      {"name":"execute_operation","description":"Run a fixed read-only PoC operation","inputSchema":{"type":"object","properties":{"operation_id":ids,"parameters":empty},"required":["operation_id","parameters"],"additionalProperties":false}}
    ])
}

struct Shared {
    ledger: Arc<Mutex<SessionLedger>>,
    lease: Lease,
    busy: AtomicBool,
    was_authenticated: AtomicBool,
}
#[derive(Clone)]
pub struct ReadGateway(Arc<Shared>);
pub enum Dispatch {
    Immediate(Value),
    Native(ReadFlight),
}
/// A native operation must be completed by the trusted adapter. A cancelled or
/// dropped flight invalidates its lease and retains the capacity reservation.
pub struct ReadFlight {
    shared: Arc<Shared>,
    op: NativeRead,
    finished: bool,
}
impl Shared {
    fn active(&self) -> bool {
        self.ledger.lock().is_ok_and(|l| l.active(self.lease))
    }
    fn invalidate(&self) {
        if let Ok(mut l) = self.ledger.lock() {
            let _ = l.invalidate(self.lease);
        }
    }
}
impl ReadGateway {
    pub fn new(
        ledger: Arc<Mutex<SessionLedger>>,
        lease: Lease,
        initially_authenticated: bool,
    ) -> Result<Self, LedgerError> {
        ledger
            .lock()
            .map_err(|_| LedgerError::Closed)?
            .claim(lease)?;
        Ok(Self(Arc::new(Shared {
            ledger,
            lease,
            busy: AtomicBool::new(false),
            was_authenticated: AtomicBool::new(initially_authenticated),
        })))
    }
    pub fn active(&self) -> bool {
        self.0.active()
    }
    pub fn begin(&self, tool: &str, args: &Value) -> Dispatch {
        let immediate = Dispatch::Immediate;
        let op = match tool {
            "auth_status" if !exact(args, &[]) => return immediate(fail("INVALID_INPUT")),
            "auth_status" => Some(NativeRead::Status),
            "search_operations" => None,
            "describe_operation" | "execute_operation" => {
                let valid = if tool == "describe_operation" {
                    exact(args, &["operation_id"])
                } else {
                    exact(args, &["operation_id", "parameters"]) && exact(&args["parameters"], &[])
                };
                if !valid {
                    return immediate(fail("INVALID_INPUT"));
                }
                match args["operation_id"].as_str() {
                    Some("auth.status") => Some(NativeRead::Status),
                    Some("user.current") => Some(NativeRead::CurrentUser),
                    _ => return immediate(fail("UNVERIFIED_OPERATION")),
                }
            }
            _ => return immediate(fail("UNVERIFIED_OPERATION")),
        };
        if !self.active() {
            return immediate(fail("AUTH_REQUIRED"));
        }
        if tool == "search_operations" {
            return immediate(
                catalog::search(args)
                    .map(ok)
                    .unwrap_or_else(|_| fail("INVALID_INPUT")),
            );
        }
        if tool == "describe_operation" {
            return immediate(ok(catalog::describe(
                args["operation_id"].as_str().unwrap(),
            )
            .unwrap()));
        }
        if self
            .0
            .busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return immediate(fail("LIMIT_EXCEEDED"));
        }
        if !self.active() {
            self.0.busy.store(false, Ordering::Release);
            return immediate(fail("AUTH_REQUIRED"));
        }
        Dispatch::Native(ReadFlight {
            shared: self.0.clone(),
            op: op.expect("native operation"),
            finished: false,
        })
    }
}
impl ReadFlight {
    pub fn operation(&self) -> NativeRead {
        self.op
    }
    /// Recheck the same lease after the adapter result; raw upstream values
    /// cannot be returned. Adapter must prove native identity before/after reads.
    pub fn complete(mut self, outcome: NativeOutcome) -> Value {
        // Serialize the final check and any invalidation with other ledger changes.
        let result = match self.shared.ledger.lock() {
            Ok(mut ledger) if ledger.active(self.shared.lease) => match outcome {
                NativeOutcome::Timeout => {
                    let _ = ledger.invalidate(self.shared.lease);
                    fail("UPSTREAM_TIMEOUT")
                }
                NativeOutcome::IdentityLost => {
                    let _ = ledger.invalidate(self.shared.lease);
                    fail("AUTH_REQUIRED")
                }
                NativeOutcome::Anonymous => {
                    if self.shared.was_authenticated.load(Ordering::Acquire) {
                        let _ = ledger.invalidate(self.shared.lease);
                    }
                    if self.op == NativeRead::Status {
                        ok(json!({"authenticated":false}))
                    } else {
                        fail("AUTH_REQUIRED")
                    }
                }
                NativeOutcome::Authenticated if self.op == NativeRead::Status => {
                    self.shared.was_authenticated.store(true, Ordering::Release);
                    ok(json!({"authenticated":true}))
                }
                NativeOutcome::CurrentUserVerified if self.op == NativeRead::CurrentUser => {
                    self.shared.was_authenticated.store(true, Ordering::Release);
                    ok(json!({"current_user_read":true}))
                }
                _ => fail("UPSTREAM_ERROR"),
            },
            _ => fail("AUTH_REQUIRED"),
        };
        self.finished = true;
        result
    }
}
impl Drop for ReadFlight {
    fn drop(&mut self) {
        if !self.finished {
            self.shared.invalidate();
        }
        self.shared.busy.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};
    fn setup() -> (Arc<Mutex<SessionLedger>>, Lease, ReadGateway) {
        let mut l = SessionLedger::new(1).unwrap();
        let now = Instant::now();
        let lease = l.reserve(1, now, Duration::from_secs(1)).unwrap();
        l.activate(lease, now).unwrap();
        let l = Arc::new(Mutex::new(l));
        let g = ReadGateway::new(l.clone(), lease, true).unwrap();
        (l, lease, g)
    }
    fn native(d: Dispatch) -> ReadFlight {
        match d {
            Dispatch::Native(f) => f,
            _ => panic!("expected native"),
        }
    }
    fn value(d: Dispatch) -> Value {
        match d {
            Dispatch::Immediate(v) => v,
            _ => panic!("expected immediate"),
        }
    }
    #[test]
    fn one_read_per_binding_and_cancel_retains_slot() {
        let (l, lease, g) = setup();
        let flight = native(g.begin("auth_status", &json!({})));
        assert_eq!(
            value(g.begin("auth_status", &json!({})))["status"],
            "LIMIT_EXCEEDED"
        );
        drop(flight);
        assert!(!g.active());
        assert_eq!(l.lock().unwrap().reserved(), 1);
        l.lock().unwrap().finish_cleanup(lease).unwrap();
    }
    #[test]
    fn revoke_during_read_discards_success_and_new_lease_isolated() {
        let (l, lease, g) = setup();
        let flight = native(g.begin(
            "execute_operation",
            &json!({"operation_id":"user.current","parameters":{}}),
        ));
        l.lock().unwrap().invalidate(lease).unwrap();
        assert_eq!(
            flight.complete(NativeOutcome::CurrentUserVerified)["status"],
            "AUTH_REQUIRED"
        );
        assert_eq!(
            value(g.begin("search_operations", &json!({})))["status"],
            "AUTH_REQUIRED"
        );
    }
    #[test]
    fn identity_loss_and_timeout_are_terminal() {
        for (outcome, status) in [
            (NativeOutcome::IdentityLost, "AUTH_REQUIRED"),
            (NativeOutcome::Timeout, "UPSTREAM_TIMEOUT"),
        ] {
            let (_, _, g) = setup();
            assert_eq!(
                native(g.begin("auth_status", &json!({}))).complete(outcome)["status"],
                status
            );
            assert!(!g.active());
        }
    }
    #[test]
    fn only_catalog_and_allowlisted_native_reads() {
        let (_, _, g) = setup();
        assert_eq!(
            value(g.begin("search_operations", &json!({})))["pagination"]["total"],
            2
        );
        assert_eq!(
            value(g.begin("describe_operation", &json!({"operation_id":"system.info"})))["status"],
            "UNVERIFIED_OPERATION"
        );
        assert_eq!(
            value(g.begin(
                "execute_operation",
                &json!({"operation_id":"user.current","parameters":{"url":"x"}})
            ))["status"],
            "INVALID_INPUT"
        );
        assert_eq!(
            native(g.begin("auth_status", &json!({}))).complete(NativeOutcome::Authenticated),
            json!({"status":"OK","authenticated":true})
        );
    }
}
