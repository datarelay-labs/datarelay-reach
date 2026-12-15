//! Profile-specific MCP tool definitions and the public native operation catalog.
use serde_json::{json, Value};
use std::sync::LazyLock;

static FIXTURE: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../contract/gateway_catalog.json"))
        .expect("generated gateway catalog")
});

// Compose the optional, scoped preview tool from the frozen helper contract.
// Never advertise the other native tools until their actual runtime is bound.
fn preview_tools(base: &str) -> Vec<Value> {
    let mut tools = FIXTURE["profiles"][base].as_array().unwrap().clone();
    let mut preview = FIXTURE["profiles"]["registered_native_workspace"]
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "native_preview_query")
        .unwrap()
        .clone();
    let schema = &mut preview["inputSchema"];
    schema["properties"]["site_id"] = json!({"type":"string","maxLength":36,"description":"Registered DP site ID from site_list"});
    schema["properties"]["page_id"] = json!({"type":"string","maxLength":128,"description":"Page ID, required if more than one page is open"});
    schema["required"]
        .as_array_mut()
        .unwrap()
        .push(json!("site_id"));
    tools.push(preview);
    tools
}

static PREVIEW: LazyLock<Vec<Value>> =
    LazyLock::new(|| preview_tools("registered_workspace_with_public_context"));
static DESKTOP_PREVIEW: LazyLock<Vec<Value>> = LazyLock::new(|| preview_tools("desktop"));

pub fn tools(profile: &str) -> Option<&'static [Value]> {
    match profile {
        "registered_workspace_with_native_preview" => return Some(PREVIEW.as_slice()),
        "desktop_with_native_preview" => return Some(DESKTOP_PREVIEW.as_slice()),
        _ => {}
    }
    FIXTURE["profiles"]
        .get(profile)?
        .as_array()
        .map(Vec::as_slice)
}

pub fn initialize(profile: Option<&str>, protocol_version: &str) -> Value {
    let profile = profile.map(|name| match name {
        "registered_workspace_with_native_preview" => "registered_workspace_with_public_context",
        "desktop_with_native_preview" => "desktop",
        other => other,
    });
    let handshake = profile.and_then(|profile| FIXTURE["handshakes"].get(profile));
    let mut result = json!({
        "protocolVersion": protocol_version,
        "serverInfo": {"name": "isoc-private-http-poc", "version": handshake.and_then(|h| h["server"]["version"].as_str()).unwrap_or("0.0.1")},
        "capabilities": handshake.map_or_else(|| json!({"tools": {}}), |h| h["capabilities"].clone()),
    });
    if let Some(instructions) = handshake.and_then(|h| h.get("instructions")) {
        result["instructions"] = instructions.clone();
    }
    result
}

pub fn native_catalog_json() -> &'static str {
    FIXTURE["nativeCatalog"].as_str().expect("native catalog")
}

pub fn error_contract(status: &str, data: &Value) -> Option<&'static Value> {
    if FIXTURE["okLike"]
        .as_array()?
        .iter()
        .any(|value| value == status)
    {
        return None;
    }
    let special = &FIXTURE["special"];
    Some(match status {
        "AUTH_REQUIRED" if data["reason"] == "site_registration_required" => &special["register"],
        "FORBIDDEN"
            if data["credential_isolation"] == "unavailable"
                || data["reason"] == "credential_isolation_unavailable" =>
        {
            &special["isolation"]
        }
        "BROWSER_UNAVAILABLE" if data["reason"] == "page_unresponsive" => {
            &special["pageUnresponsive"]
        }
        "DEADLINE_REACHED" | "OPERATION_TIMEOUT"
            if matches!(data["effect"].as_str(), Some("dispatched" | "unknown")) =>
        {
            &special["dispatchedDeadline"]
        }
        status => FIXTURE["statuses"].get(status).unwrap_or_else(|| {
            if status.starts_with("INVALID_") {
                &special["invalid"]
            } else {
                &special["fallback"]
            }
        }),
    })
}

pub fn attach_error(result: &mut Value) {
    if result.get("error").is_some() {
        return;
    }
    if let Some(contract) = result["status"]
        .as_str()
        .and_then(|status| error_contract(status, &result["data"]))
    {
        result["error"] = contract.clone();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn hash(bytes: impl AsRef<[u8]>) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }

    #[test]
    fn optional_preview_profiles_extend_only_the_reviewed_helper() {
        for (base, extended) in [
            (
                "registered_workspace_with_public_context",
                "registered_workspace_with_native_preview",
            ),
            ("desktop", "desktop_with_native_preview"),
        ] {
            let ordinary = tools(base).unwrap();
            let native = tools(extended).unwrap();
            assert_eq!(native.len(), ordinary.len() + 1);
            assert_eq!(&native[..ordinary.len()], ordinary);
            let preview = native.last().unwrap();
            assert_eq!(preview["name"], "native_preview_query");
            assert!(preview["inputSchema"]["required"]
                .as_array()
                .unwrap()
                .contains(&json!("site_id")));
            assert_eq!(preview["inputSchema"]["additionalProperties"], false);
            assert_eq!(
                initialize(Some(base), "2025-06-18"),
                initialize(Some(extended), "2025-06-18")
            );
        }
    }

    #[test]
    fn page_unresponsive_and_private_effect_quiescence_are_not_success() {
        let unavailable = error_contract(
            "BROWSER_UNAVAILABLE",
            &json!({"reason":"page_unresponsive"}),
        )
        .unwrap();
        assert_eq!(unavailable["class"], "unavailable");
        assert_eq!(unavailable["retry"], "after_wait");
        assert_eq!(
            error_contract("BROWSER_UNAVAILABLE", &json!({})).unwrap()["retry"],
            "after_observe"
        );
        for status in [
            "NATIVE_EFFECT_QUIESCED",
            "NATIVE_CREATION_RECEIPT",
            "NATIVE_MANUAL_ACK",
            "ACKNOWLEDGED_UNVERIFIED",
        ] {
            let effect = error_contract(status, &json!({})).unwrap();
            assert_eq!(effect["class"], "effect_unverified");
            assert_eq!(effect["retry"], "never");
        }
    }

    #[test]
    fn catalog_and_error_hashes_match_frozen_contract() {
        let frozen: Value = serde_json::from_str(include_str!(
            "../../../../mcp/contract/tool_catalog.snapshot.json"
        ))
        .unwrap();
        assert_eq!(hash(native_catalog_json()), frozen["native_catalog_sha256"]);
        assert_eq!(
            hash(FIXTURE["statuses"].to_string()),
            frozen["status"]["contracts_sha256"]
        );
        let mut remaining = frozen["tools"].clone();
        for (profile, listed) in FIXTURE["profiles"].as_object().unwrap() {
            for tool in listed.as_array().unwrap() {
                let name = tool["name"].as_str().unwrap();
                let frozen_tool = remaining[name]
                    .as_object_mut()
                    .unwrap()
                    .remove(profile)
                    .unwrap();
                let mut schema = serde_json::Map::new();
                for key in ["name", "inputSchema", "outputSchema", "annotations"] {
                    if let Some(value) = tool.get(key) {
                        schema.insert(key.to_owned(), value.clone());
                    }
                }
                assert_eq!(
                    hash(Value::Object(schema).to_string()),
                    frozen_tool["sha256"],
                    "{profile}/{name}"
                );
                assert_eq!(
                    hash(tool["description"].as_str().unwrap_or("")),
                    frozen_tool["description_sha256"],
                    "{profile}/{name}"
                );
            }
        }
        assert!(remaining
            .as_object()
            .unwrap()
            .values()
            .all(|profiles| profiles.as_object().unwrap().is_empty()));
    }
}
