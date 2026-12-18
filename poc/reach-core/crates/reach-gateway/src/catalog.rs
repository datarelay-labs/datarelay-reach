//! Profile-specific MCP tool definitions and the public native operation catalog.
//!
//! The frozen contract (`gateway_catalog.json`, generated from the Node gateway's definitions) is served as it is, with
//! one extension that belongs to this gateway alone: the work session. Every tool that acts on a browser, a page or an
//! artifact accepts an optional `work_session`, and the profiles that serve such tools also serve `work_open`,
//! `work_close` and `work_list`. The extension adds to the frozen definitions and changes none of their other fields
//! (a test holds that), so the frozen snapshot stays what the Node gateway and the contract tests pin.
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::LazyLock};

/// The frozen contract, parsed once. The profiles are *moved* into their served form (the frozen tool definitions with
/// the work session extension) and are not kept besides it: a parsed profile list is several megabytes of `Value`, so a
/// copy kept next to its extended clone would double what the Core holds for the catalog (measured: 8 MB of heap more
/// than before the extension, all of it at the first tools/list).
struct Catalog {
    /// Everything of the contract but the profiles (handshakes, the native catalog, statuses, special cases).
    rest: Value,
    profiles: BTreeMap<String, Vec<Value>>,
}

static CATALOG: LazyLock<Catalog> = LazyLock::new(|| {
    let mut rest: Value =
        serde_json::from_str(include_str!("../../../contract/gateway_catalog.json"))
            .expect("generated gateway catalog");
    let Value::Object(listed) = rest["profiles"].take() else {
        panic!("catalog profiles");
    };
    let mut listed = listed;
    let preview = listed["registered_native_workspace"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "native_preview_query")
        .unwrap()
        .clone();
    for (base, name) in [
        (
            "registered_workspace_with_public_context",
            "registered_workspace_with_native_preview",
        ),
        ("desktop", "desktop_with_native_preview"),
    ] {
        let mut tools = listed[base].as_array().unwrap().clone();
        let mut tool = preview.clone();
        let schema = &mut tool["inputSchema"];
        schema["properties"]["site_id"] = json!({"type":"string","maxLength":36,"description":"Registered DP site ID from site_list"});
        schema["properties"]["page_id"] = json!({"type":"string","maxLength":128,"description":"Page ID, required if more than one page is open"});
        schema["required"]
            .as_array_mut()
            .unwrap()
            .push(json!("site_id"));
        tools.push(tool);
        tools.push(
            serde_json::from_str(include_str!("../../../../mcp/contract/work_operation.json"))
                .expect("Work operation schema"),
        );
        listed.insert(name.to_owned(), json!(tools));
    }
    let profiles = listed
        .into_iter()
        .map(|(name, tools)| {
            let Value::Array(tools) = tools else {
                panic!("profile tools");
            };
            (name, extended(tools))
        })
        .collect();
    Catalog { rest, profiles }
});

/// The argument that names the work session a call belongs to.
pub const WORK_ARGUMENT: &str = "work_session";

const WORK_TOOLS: [&str; 3] = ["work_open", "work_close", "work_list"];

/// Whether a call to the tool belongs to a work session: its browser, pages, references, artifacts and sign-in state
/// are the work session's own. The sign-out (`logout`), the registry (`site_add`, `site_update`, `site_remove`), the
/// remaining member-level tools are the member's or the site's, not one job's.
pub fn work_scoped(name: &str) -> bool {
    name.starts_with("desktop_")
        || name.starts_with("browser_")
        || name.starts_with("artifact_")
        || matches!(
            name,
            "file_put"
                | "authenticate"
                | "auth_status"
                | "site_list"
                | "site_login"
                | "site_close"
                | "site_request_control"
                | "native_preview_query"
                | "execute_operation"
        )
}

/// Whether the name is one of the work session tools.
pub fn is_work_tool(name: &str) -> bool {
    WORK_TOOLS.contains(&name)
}

const WORK_DESCRIPTION: &str = "The work session this call belongs to, as work_open returned it. Pass the same value on every call of one job; calls without it use this connection's default work session";

fn work_tools() -> Vec<Value> {
    let own = |title: &str, read_only: bool, destructive: bool| {
        json!({"title": title, "readOnlyHint": read_only, "destructiveHint": destructive,
            "idempotentHint": read_only || destructive, "openWorldHint": false})
    };
    vec![
        json!({"name": "work_open",
            "description": "Start a work session for one job and get its work_session identifier. Its browsers, pages, references, captures and downloads are its own: nothing another job does in the same sites changes them. Call it once at the start of a job, pass the identifier as work_session on every browser, page, artifact and site call of that job, and call work_close when the job is done",
            "inputSchema": {"type": "object", "properties": {
                "label": {"type": "string", "minLength": 1, "maxLength": 64, "description": "A short name for the job, for the person to recognise it by"}},
                "required": [], "additionalProperties": false},
            "annotations": own("Open a work session", false, false)}),
        json!({"name": "work_close",
            "description": "End a work session: its browsers, pages and artifacts are released. Saved sign-ins stay, and other work sessions are not touched",
            "inputSchema": {"type": "object", "properties": {
                "work_session": {"type": "string", "pattern": "^ws_[0-9a-f]{32}$"}},
                "required": ["work_session"], "additionalProperties": false},
            "annotations": own("Close a work session", false, true)}),
        json!({"name": "work_list",
            "description": "List this connection's work sessions with the sites each one has open and when it was last used",
            "inputSchema": {"type": "object", "properties": {}, "required": [], "additionalProperties": false},
            "annotations": own("List work sessions", true, false)}),
    ]
}

fn add_argument(schema: &mut Value) {
    if let Some(properties) = schema.get_mut("properties").and_then(Value::as_object_mut) {
        properties.insert(
            WORK_ARGUMENT.to_owned(),
            json!({"type": "string", "pattern": "^ws_[0-9a-f]{32}$", "description": WORK_DESCRIPTION}),
        );
    }
    // A tool whose forms are the whole schema (site_login signs in a site or a new origin) takes the argument in each
    // form; where the schema has its own properties, the forms only constrain them.
    if schema.get("properties").is_none() {
        if let Some(forms) = schema.get_mut("oneOf").and_then(Value::as_array_mut) {
            forms.iter_mut().for_each(add_argument);
        }
    }
}

/// The profile's tools with the work session extension, in place: a tool that takes the argument gains it, and a profile
/// that has any such tool also serves the work session tools.
fn extended(mut tools: Vec<Value>) -> Vec<Value> {
    let mut any = false;
    for tool in &mut tools {
        if tool["name"].as_str().is_some_and(work_scoped) {
            add_argument(&mut tool["inputSchema"]);
            any = true;
        }
    }
    if any {
        tools.extend(work_tools());
    }
    tools
}

pub fn tools(profile: &str) -> Option<&'static [Value]> {
    CATALOG.profiles.get(profile).map(Vec::as_slice)
}

/// What the AI is told once, when the connection starts, about work sessions.
const WORK_INSTRUCTIONS: &str = " Each job you run in the browser is a work session: call work_open once when the job starts, pass the returned work_session on every browser, page, artifact and site call of that job, and call work_close when it is done. Other jobs of the same person, in this chat or another, have work sessions of their own, so what they open, search or select never changes yours, and a page, reference or artifact belongs to the work session that returned it. A call without work_session is either refused (work_session_required: nothing was done, call work_open and pass its work_session) or served by this connection's default work session, which every such call on the connection shares: never rely on it for a job that runs beside another.";

pub fn initialize(profile: Option<&str>, protocol_version: &str) -> Value {
    let handshake = profile.and_then(|profile| {
        CATALOG.rest["handshakes"].get(match profile {
            "registered_workspace_with_native_preview" => {
                "registered_workspace_with_public_context"
            }
            "desktop_with_native_preview" => "desktop",
            other => other,
        })
    });
    let mut result = json!({
        "protocolVersion": protocol_version,
        "serverInfo": {"name": "isoc-private-http-poc", "version": handshake.and_then(|h| h["server"]["version"].as_str()).unwrap_or("0.0.1")},
        "capabilities": handshake.map_or_else(|| json!({"tools": {}}), |h| h["capabilities"].clone()),
    });
    if let Some(instructions) = handshake.and_then(|h| h.get("instructions")) {
        result["instructions"] = match (instructions.as_str(), profile.and_then(tools)) {
            (Some(text), Some(listed)) if listed.iter().any(|tool| tool["name"] == "work_open") => {
                json!(format!("{text}{WORK_INSTRUCTIONS}"))
            }
            _ => instructions.clone(),
        };
    }
    result
}

pub fn native_catalog_json() -> &'static str {
    CATALOG.rest["nativeCatalog"]
        .as_str()
        .expect("native catalog")
}

pub fn error_contract(status: &str, data: &Value) -> Option<&'static Value> {
    if CATALOG.rest["okLike"]
        .as_array()?
        .iter()
        .any(|value| value == status)
    {
        return None;
    }
    let special = &CATALOG.rest["special"];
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
        status => CATALOG.rest["statuses"].get(status).unwrap_or_else(|| {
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

    /// The contract as frozen, parsed afresh: the served catalog keeps no copy of the frozen profiles.
    fn frozen_profiles() -> Value {
        let mut all: Value =
            serde_json::from_str(include_str!("../../../contract/gateway_catalog.json")).unwrap();
        all["profiles"].take()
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
            assert_eq!(native.len(), ordinary.len() + 2);
            let preview = native
                .iter()
                .find(|t| t["name"] == "native_preview_query")
                .unwrap();
            assert_eq!(
                native
                    .iter()
                    .filter(
                        |t| t["name"] != "native_preview_query" && t["name"] != "execute_operation"
                    )
                    .collect::<Vec<_>>(),
                ordinary.iter().collect::<Vec<_>>()
            );
            assert!(preview["inputSchema"]["properties"]
                .get("work_session")
                .is_some());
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
        assert!(work_scoped("execute_operation"));
        let mut expected = frozen["work_operation"].clone();
        add_argument(&mut expected["inputSchema"]);
        assert!(tools("desktop_with_native_preview")
            .unwrap()
            .contains(&expected));
        assert_eq!(hash(native_catalog_json()), frozen["native_catalog_sha256"]);
        assert_eq!(
            hash(CATALOG.rest["statuses"].to_string()),
            frozen["status"]["contracts_sha256"]
        );
        let mut remaining = frozen["tools"].clone();
        for (profile, listed) in frozen_profiles().as_object().unwrap() {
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

    /// Takes the work argument out of the schema (every form of it); whether it was there.
    fn remove_argument(schema: &mut Value) -> bool {
        let mut found = schema
            .get_mut("properties")
            .and_then(Value::as_object_mut)
            .is_some_and(|properties| properties.remove(WORK_ARGUMENT).is_some());
        if schema.get("properties").is_none() {
            if let Some(forms) = schema.get_mut("oneOf").and_then(Value::as_array_mut) {
                let each: Vec<bool> = forms.iter_mut().map(remove_argument).collect();
                // Every form takes it or none does.
                assert!(each.iter().all(|taken| *taken) || !each.iter().any(|taken| *taken));
                found |= each.iter().any(|taken| *taken);
            }
        }
        found
    }

    #[test]
    fn the_work_session_extension_only_adds() {
        for (profile, frozen) in frozen_profiles().as_object().unwrap() {
            let frozen = frozen.as_array().unwrap();
            let served = tools(profile).unwrap();
            let has_scoped = frozen
                .iter()
                .any(|tool| work_scoped(tool["name"].as_str().unwrap()));
            assert_eq!(
                served.len(),
                frozen.len() + if has_scoped { WORK_TOOLS.len() } else { 0 },
                "{profile}"
            );
            for (frozen, served) in frozen.iter().zip(served) {
                let name = frozen["name"].as_str().unwrap();
                assert_eq!(served["name"], frozen["name"], "{profile}/{name}");
                assert_eq!(served["description"], frozen["description"]);
                assert_eq!(served["annotations"], frozen["annotations"]);
                let mut without = served["inputSchema"].clone();
                let takes = remove_argument(&mut without);
                assert_eq!(takes, work_scoped(name), "{profile}/{name}");
                assert_eq!(without, frozen["inputSchema"], "{profile}/{name}");
            }
            let extra: Vec<_> = served[frozen.len()..]
                .iter()
                .map(|tool| tool["name"].as_str().unwrap())
                .collect();
            assert_eq!(
                extra,
                if has_scoped {
                    WORK_TOOLS.to_vec()
                } else {
                    vec![]
                }
            );
        }
    }

    #[test]
    fn every_scoped_tool_a_profile_serves_takes_the_argument_and_nothing_else_does() {
        let tools = tools("registered_workspace").unwrap();
        for tool in tools {
            let name = tool["name"].as_str().unwrap();
            let takes = remove_argument(&mut tool["inputSchema"].clone());
            assert_eq!(takes, work_scoped(name) || name == "work_close", "{name}");
        }
        for name in ["logout", "site_add", "site_update", "site_remove"] {
            assert!(!work_scoped(name), "{name}");
        }
        assert!(is_work_tool("work_open") && !is_work_tool("site_close"));
    }

    #[test]
    fn the_handshake_tells_the_ai_to_open_a_work_session_where_the_tools_exist() {
        let with = initialize(Some("registered_workspace"), "2025-06-18");
        let text = with["instructions"].as_str().unwrap();
        assert!(text.contains("work_open") && text.contains("work_session"));
        let native = initialize(Some("native"), "2025-06-18");
        assert!(!native["instructions"]
            .as_str()
            .unwrap_or_default()
            .contains("work_open"));
    }
}
