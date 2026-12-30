//! MCP error contract (C43): every non-OK result says what kind of answer it is and whether repeating is safe.
//! Mirrors `poc/mcp/error_contract.mjs` for the statuses this gateway can produce; the shared fixture
//! (`tool-contract-cases.json`) is the parity check. Any other status gets the same conservative
//! `unavailable` advice as the JS table.
use serde_json::{json, Value};

const OBSERVE: &str =
    "The action may have been carried out and must not be repeated before observing the page.";

fn contract(class: &str, retry: &str, next: &str) -> Value {
    json!({"class": class, "retry": retry, "next": next})
}

/// `None` for a successful status.
pub fn for_status(status: &str) -> Option<Value> {
    Some(match status {
        "OK" => return None,
        "AUTH_REQUIRED" => contract(
            "auth_required",
            "after_user",
            "Ask the person to complete sign-in.",
        ),
        "OUTCOME_UNKNOWN" | "UNVERIFIED_OPERATION" => {
            contract("effect_unverified", "after_observe", OBSERVE)
        }
        "UPSTREAM_ERROR" => contract(
            "upstream",
            "after_wait",
            "Wait for the upstream service to recover before trying again.",
        ),
        s if s == "INVALID_INPUT" || s.starts_with("INVALID_") => contract(
            "invalid_argument",
            "after_fix",
            "Correct the arguments before trying again.",
        ),
        _ => contract(
            "unavailable",
            "after_observe",
            "Check current availability before deciding whether to try again.",
        ),
    })
}

/// Adds `error` to a non-OK result object that has none. `status` and every other field stay as they are.
pub fn attach(result: &mut Value) {
    let Some(object) = result.as_object_mut() else {
        return;
    };
    if object.contains_key("error") {
        return;
    }
    let Some(status) = object.get("status").and_then(Value::as_str) else {
        return;
    };
    if let Some(error) = for_status(status) {
        object.insert("error".into(), error);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ok_has_no_error_and_other_fields_survive() {
        let mut ok = json!({"status": "OK", "authenticated": true});
        attach(&mut ok);
        assert_eq!(ok, json!({"status": "OK", "authenticated": true}));
        let mut denied = json!({"status": "AUTH_REQUIRED", "action": "RECONNECT_VIA_WEB_LOGIN"});
        attach(&mut denied);
        assert_eq!(denied["action"], "RECONNECT_VIA_WEB_LOGIN");
        assert_eq!(denied["error"]["class"], "auth_required");
        assert_eq!(denied["error"]["retry"], "after_user");
    }

    #[test]
    fn an_unverified_effect_is_never_blindly_repeatable() {
        for status in ["OUTCOME_UNKNOWN", "UNVERIFIED_OPERATION"] {
            let error = for_status(status).unwrap();
            assert_eq!(error["class"], "effect_unverified");
            assert_eq!(error["retry"], "after_observe");
        }
    }

    #[test]
    fn an_existing_error_key_and_an_unknown_status_are_handled() {
        let mut keep = json!({"status": "UPSTREAM_ERROR", "error": "x"});
        attach(&mut keep);
        assert_eq!(keep["error"], "x");
        let mut unknown = json!({"status": "SOMETHING_NEW"});
        attach(&mut unknown);
        assert_eq!(unknown["error"]["class"], "unavailable");
        let mut not_object = json!("text");
        attach(&mut not_object);
        assert_eq!(not_object, json!("text"));
    }
}
