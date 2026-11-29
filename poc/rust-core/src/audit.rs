//! Bounded memory-only, trusted-reader audit metadata. Never retain model
//! arguments, upstream data, identity fingerprints, URLs or credentials.
use serde_json::Value;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

pub const CAPACITY: usize = 64;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub sequence: u64,
    pub timestamp_unix_ms: u64,
    pub elapsed_ms: u64,
    pub tool: &'static str,
    pub operation: Option<&'static str>,
    pub status: &'static str,
}
#[derive(Default)]
struct State {
    sequence: u64,
    evicted: u64,
    events: VecDeque<AuditEvent>,
}
#[derive(Clone, Default)]
pub struct AuditTrail(Arc<Mutex<State>>);
#[derive(Debug, Clone)]
pub struct AuditSnapshot {
    pub evicted: u64,
    pub events: Vec<AuditEvent>,
}
fn millis(d: std::time::Duration) -> u64 {
    d.as_millis().try_into().unwrap_or(u64::MAX)
}
fn tool_label(s: &str) -> &'static str {
    match s {
        "auth_status" => "auth_status",
        "authenticate" => "authenticate",
        "logout" => "logout",
        "search_operations" => "search_operations",
        "describe_operation" => "describe_operation",
        "execute_operation" => "execute_operation",
        _ => "unknown",
    }
}
fn status_label(s: &str) -> &'static str {
    match s {
        "OK" => "OK",
        "INVALID_INPUT" => "INVALID_INPUT",
        "UNVERIFIED_OPERATION" => "UNVERIFIED_OPERATION",
        "AUTH_REQUIRED" => "AUTH_REQUIRED",
        "UPSTREAM_ERROR" => "UPSTREAM_ERROR",
        "UPSTREAM_TIMEOUT" => "UPSTREAM_TIMEOUT",
        "LIMIT_EXCEEDED" => "LIMIT_EXCEEDED",
        "OUTCOME_UNKNOWN" => "OUTCOME_UNKNOWN",
        _ => "UNKNOWN",
    }
}
impl AuditTrail {
    /// Trusted application code only. Cloned handle preserves bounded metadata
    /// after transport reconnect or binding removal; not an MCP tool.
    pub fn snapshot(&self) -> AuditSnapshot {
        let s = self.0.lock().unwrap_or_else(|e| e.into_inner());
        AuditSnapshot {
            evicted: s.evicted,
            events: s.events.iter().cloned().collect(),
        }
    }
    pub(crate) fn start(&self, tool: &str, args: &Value) -> AuditFlight {
        let tool = tool_label(tool);
        let op = if matches!(tool, "describe_operation" | "execute_operation") {
            match args.get("operation_id").and_then(Value::as_str) {
                Some("auth.status") => Some("auth.status"),
                Some("user.current") => Some("user.current"),
                _ => None,
            }
        } else {
            None
        };
        AuditFlight {
            trail: self.clone(),
            tool,
            op,
            started: Instant::now(),
            finished: false,
        }
    }
    pub(crate) fn cleanup(&self, kind: &'static str, disposed: bool, started: Instant) {
        let tool = match kind {
            "logout" => "cleanup_logout",
            _ => "cleanup_revoke",
        };
        self.record(
            tool,
            None,
            if disposed {
                "DISPOSED"
            } else {
                "DISPOSAL_FAILED"
            },
            started,
        )
    }
    fn record(
        &self,
        tool: &'static str,
        operation: Option<&'static str>,
        status: &'static str,
        started: Instant,
    ) {
        let mut s = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sequence) = s.sequence.checked_add(1) else {
            return;
        };
        s.sequence = sequence;
        if s.events.len() == CAPACITY {
            s.events.pop_front();
            s.evicted = s.evicted.saturating_add(1);
        }
        s.events.push_back(AuditEvent {
            sequence,
            timestamp_unix_ms: millis(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default(),
            ),
            elapsed_ms: millis(started.elapsed()),
            tool,
            operation,
            status,
        });
    }
}
pub(crate) struct AuditFlight {
    trail: AuditTrail,
    tool: &'static str,
    op: Option<&'static str>,
    started: Instant,
    finished: bool,
}
impl AuditFlight {
    pub(crate) fn finish(mut self, result: &Value) {
        self.trail.record(
            self.tool,
            self.op,
            status_label(result["status"].as_str().unwrap_or("")),
            self.started,
        );
        self.finished = true;
    }
}
impl Drop for AuditFlight {
    fn drop(&mut self) {
        if !self.finished {
            self.trail
                .record(self.tool, self.op, "CANCELLED", self.started)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn bounds_and_redacts_untrusted_labels() {
        let t = AuditTrail::default();
        for _ in 0..80 {
            t.start(
                "private-password",
                &json!({"operation_id":"private-cookie","password":"secret-value"}),
            )
            .finish(&json!({"status":"private-token"}));
        }
        let s = t.snapshot();
        assert_eq!(s.evicted, 16);
        assert_eq!(s.events.len(), 64);
        assert_eq!(s.events[0].sequence, 17);
        assert_eq!(s.events[63].sequence, 80);
        assert!(s
            .events
            .iter()
            .all(|e| e.tool == "unknown" && e.operation.is_none() && e.status == "UNKNOWN"));
        assert!(!format!("{s:?}").contains("private"));
    }
    #[test]
    fn cancellation_and_cleanup_are_distinct() {
        let t = AuditTrail::default();
        drop(t.start(
            "execute_operation",
            &json!({"operation_id":"user.current","parameters":{"secret":"never retained"}}),
        ));
        t.cleanup("revoke", false, Instant::now());
        let s = t.snapshot();
        assert_eq!(s.events[0].status, "CANCELLED");
        assert_eq!(s.events[0].operation, Some("user.current"));
        assert_eq!(s.events[1].status, "DISPOSAL_FAILED");
        assert_eq!(s.events[1].tool, "cleanup_revoke");
    }
}
