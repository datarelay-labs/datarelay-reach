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
        schema["properties"]["selected_tenant_id"] = json!({"type":"string","pattern":"^[A-Za-z0-9_-]{1,128}$",
            "description":"The tenant to count in. Without it, the one this Work already reads"});
        schema["properties"]["id"]["description"] = json!("The id query.inventory lists for a saved_query, the 24 hex id ath.inventory lists for an ath");
        schema["properties"]["start"]["description"] = json!("Milliseconds since 1970, UTC");
        schema["properties"]["end"]["description"] =
            json!("Milliseconds since 1970, UTC. At most 7 days after start and not ahead of now");
        schema["required"]
            .as_array_mut()
            .unwrap()
            .push(json!("site_id"));
        // For a tenant it counts more than the fixed account's own preview, and says how it did.
        tool["description"] = json!("Count the events a saved query matches in a window of up to 7 days, or what an ATH would have found, held against its minimum. It reads and changes nothing. The window is counted as a whole and again in parts: completeness is verified when both agree, counted_by_segments when the product cannot count the whole at once, differs when they do not agree, partial when something is missing. gaps names what was not counted. With next_start, call again from there and add the numbers. Counted by event time; an ATH runs by the time the product stored the event.");
        tools.push(tool);
        tools.push(rest["work_operation"].clone());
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

/// The schema as a client is shown it: an object with its fields. Several clients and model interfaces refuse a schema whose top
/// level holds `oneOf`, `allOf`, `not` or `if`, or turn it into a sentence nobody can read ("exactly one of (limit, links, …)").
/// What those say is told where it is needed: a field that only some calls take says which. The whole schema stays the one that
/// arguments are judged by, and a refusal names the field and why (`attach_invalid_field`).
pub(crate) fn plain(schema: &mut Value) {
    plain_fields(schema);
    if let Some(fields) = schema["properties"].as_object_mut() {
        fields.values_mut().for_each(plain_inside);
    }
}

/// The same inside a field. A client that hands its model a type for the arguments (the code mode of Codex does) turns a field
/// with `allOf` into `unknown & unknown`, and the steps of a batch, one large form for each `op`, into a list of `unknown`: a
/// model that was tried with it asked for views that do not exist and never sent a batch.
fn plain_inside(schema: &mut Value) {
    if schema["oneOf"][0]["properties"]["op"].is_object() {
        *schema = plain_step(schema["oneOf"].as_array().unwrap());
        return;
    }
    let Some(object) = schema.as_object_mut() else {
        return;
    };
    // `match` and its like: a pattern that only sharpens a string.
    if object.contains_key("type") {
        plain_fields(schema);
    }
    if let Some(fields) = schema.get_mut("properties").and_then(Value::as_object_mut) {
        fields.values_mut().for_each(plain_inside);
    }
    if let Some(items) = schema.get_mut("items") {
        plain_inside(items);
    }
}

/// One step of a batch as a client is shown it: `op`, and one object with what the steps take, where each field names the steps
/// that take it. What a tool of its own already tells at length is not told again.
fn plain_step(forms: &[Value]) -> Value {
    let named = |form: &Value| form["properties"]["op"]["enum"][0].clone();
    let mut args = serde_json::Map::new();
    let mut taken: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for form in forms {
        let mut own = form["properties"]["args"].clone();
        plain(&mut own);
        for (name, rule) in own["properties"].as_object().into_iter().flatten() {
            let rule = match name.as_str() {
                "expect" => {
                    json!({"type": "object", "description": "As expect of browser_act_ref"})
                }
                "witnesses" => {
                    json!({"type": "array", "items": {"type": "object"}, "description": "As witnesses of browser_ready"})
                }
                _ => rule.clone(),
            };
            match args.get_mut(name) {
                None => {
                    args.insert(name.clone(), rule);
                }
                Some(known) => either(known, &rule),
            }
            taken
                .entry(name.clone())
                .or_default()
                .push(named(form).as_str().unwrap_or_default().to_owned());
        }
    }
    for (name, ops) in taken {
        let rule = args[&name].as_object_mut().expect("field rule");
        let more = rule
            .get("description")
            .and_then(Value::as_str)
            .map_or_else(String::new, |said| format!(". {said}"));
        rule.insert(
            "description".into(),
            json!(format!("For {}{more}", ops.join(", "))),
        );
    }
    let mut before = forms[0]["properties"]["expect"].clone();
    plain_inside(&mut before);
    before["description"] = json!("Where the page must be before the step is sent");
    json!({
        "type": "object",
        "properties": {
            "op": {"type": "string", "enum": forms.iter().map(named).collect::<Vec<_>>()},
            "args": {"type": "object", "properties": args, "additionalProperties": false,
                "description": "What browser_<op> takes, with the same meaning. act_target takes target {role, name} and kind in place of a ref"},
            "expect": before,
        },
        "required": ["op", "args"],
        "additionalProperties": false,
    })
}

/// Widens a rule by another one for a field of the same name: every value and every field that one of the two takes.
fn either(rule: &mut Value, other: &Value) {
    if let (Some(values), Some(more)) = (rule["enum"].as_array().cloned(), other["enum"].as_array())
    {
        let mut values = values;
        values.extend(
            more.iter()
                .filter(|v| !values.contains(v))
                .cloned()
                .collect::<Vec<_>>(),
        );
        rule["enum"] = json!(values);
    }
    if let Some(more) = other["properties"].as_object() {
        let needed = other["required"].as_array().cloned().unwrap_or_default();
        if let Some(required) = rule.get_mut("required").and_then(Value::as_array_mut) {
            required.retain(|name| needed.contains(name));
        }
        for (name, more) in more {
            match rule["properties"].get_mut(name) {
                Some(known) => either(known, more),
                None => rule["properties"][name] = more.clone(),
            }
        }
    }
    let Some(rule) = rule.as_object_mut() else {
        return;
    };
    // A bound that the two do not share is no bound of both, and a note of one of them does not hold for the other.
    for key in [
        "minimum",
        "maximum",
        "minLength",
        "maxLength",
        "pattern",
        "description",
    ] {
        if rule.get(key) != other.get(key) {
            rule.remove(key);
        }
    }
}

fn plain_fields(schema: &mut Value) {
    let Some(object) = schema.as_object_mut() else {
        return;
    };
    let forms = object.remove("oneOf");
    let clauses = object.remove("allOf");
    let alone = json!({"if": object.remove("if"), "else": object.remove("else")});
    for key in ["not", "then"] {
        object.remove(key);
    }
    let forms = forms.as_ref().and_then(Value::as_array);
    if let (None, Some(forms)) = (object.get("properties"), forms) {
        let mut properties = serde_json::Map::new();
        for form in forms {
            for (name, rule) in form["properties"].as_object().into_iter().flatten() {
                properties
                    .entry(name.clone())
                    .or_insert_with(|| rule.clone());
            }
        }
        let mut required: Vec<Value> = forms[0]["required"].as_array().cloned().unwrap_or_default();
        required.retain(|name| {
            forms.iter().all(|form| {
                form["required"]
                    .as_array()
                    .is_some_and(|names| names.contains(name))
            })
        });
        let ways: Vec<String> = forms
            .iter()
            .filter_map(|form| form["required"][0].as_str())
            .map(|name| format!("`{name}`"))
            .collect();
        object.insert("type".into(), json!("object"));
        object.insert("properties".into(), Value::Object(properties));
        object.insert("required".into(), json!(required));
        object.insert("additionalProperties".into(), json!(false));
        object.insert(
            "description".into(),
            json!(format!("Give one of {}", ways.join(" or "))),
        );
        return;
    }
    let Some(properties) = object.get_mut("properties").and_then(Value::as_object_mut) else {
        return;
    };
    let mut note = |name: &str, text: String| {
        if let Some(rule) = properties.get_mut(name).and_then(Value::as_object_mut) {
            let said = rule.get("description").and_then(Value::as_str);
            let text = said.map_or_else(|| text.clone(), |said| format!("{said}. {text}"));
            rule.insert("description".into(), json!(text));
        }
    };
    // Forms told apart by the one value they fix (`view`): a field some of them rule out says which take it.
    let kinds: Option<Vec<(&str, &Value)>> = forms.and_then(|forms| {
        forms
            .iter()
            .map(|form| Some((form["properties"]["view"]["const"].as_str()?, form)))
            .collect()
    });
    if let Some(kinds) = kinds {
        let fields: std::collections::BTreeSet<&String> = kinds
            .iter()
            .filter_map(|(_, form)| form["properties"].as_object())
            .flat_map(|fields| fields.iter())
            .filter(|(_, rule)| **rule == Value::Bool(false))
            .map(|(name, _)| name)
            .collect();
        for field in fields {
            let taken: Vec<&str> = kinds
                .iter()
                .filter(|(_, form)| form["properties"][field.as_str()] != Value::Bool(false))
                .map(|(kind, _)| *kind)
                .collect();
            note(field, format!("Only for view {}", taken.join(", ")));
        }
    }
    let clauses = clauses.as_ref().and_then(Value::as_array);
    for clause in clauses.into_iter().flatten().chain([&alone]) {
        // `if` one field has one of these values, `else` those others may not be there.
        let Some((told, condition)) = clause["if"]["properties"]
            .as_object()
            .and_then(|fields| fields.iter().next())
        else {
            continue;
        };
        let values: Vec<&str> = match condition["enum"].as_array() {
            Some(values) => values.iter().filter_map(Value::as_str).collect(),
            None => condition["const"].as_str().into_iter().collect(),
        };
        let ruled_out = clause["else"]["properties"].as_object();
        for (name, _) in ruled_out
            .into_iter()
            .flatten()
            .filter(|(_, rule)| !values.is_empty() && **rule == Value::Bool(false))
        {
            note(name, format!("Only for {told} {}", values.join(", ")));
        }
    }
}

/// The argument that names the work session a call belongs to.
pub const WORK_ARGUMENT: &str = "work_session";

const WORK_TOOLS: [&str; 3] = ["work_open", "work_close", "work_list"];

/// Whether a call to the tool belongs to a work session: its browser, pages, references, artifacts and sign-in state
/// are the work session's own. A `logout` ends the browser of the one that calls, as `site_close` does; only the one that
/// says so ends them all (`for_every_work`). The registry (`site_add`, `site_update`, `site_remove`) and the remaining
/// member-level tools are the member's or the site's, not one job's.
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
                | "logout"
                | "site_request_control"
                | "native_preview_query"
                | "execute_operation"
        )
}

/// A call that is for every work session of the member, and so for none of them.
pub fn for_every_work(name: &str, arguments: &Value) -> bool {
    name == "logout" && arguments["all_work_sessions"] == true
}

/// Whether the name is one of the work session tools.
pub fn is_work_tool(name: &str) -> bool {
    WORK_TOOLS.contains(&name)
}

const WORK_DESCRIPTION: &str = "The work session this call belongs to, as work_open returned it. Pass the same value on every call of one job; a call without it is refused where the deployment asks for one, and shares this connection's default work session elsewhere";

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
            "description": "List this connection's open work sessions with the sites each one has open and when it was last used",
            "inputSchema": {"type": "object", "properties": {
                "include_closed": {"type": "boolean", "description": "Also list the work sessions closed within the last day"}},
                "required": [], "additionalProperties": false},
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
const WORK_INSTRUCTIONS: &str = " Each job you run in the browser is a work session: call work_open once when the job starts, pass the returned work_session on every browser, page, artifact and site call of that job, and call work_close when it is done. Other jobs of the same person, in this chat or another, have work sessions of their own, so what they open, search or select never changes yours, and a page, reference or artifact belongs to the work session that returned it. For kept evidence from ended Works, call artifact_list, artifact_view or artifact_fetch without work_session. Any other Work call without work_session is either refused (work_session_required: nothing was done, call work_open and pass its work_session) or served by this connection's default work session, which every such call on the connection shares: never rely on it for a job that runs beside another.";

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
        "WRITE_NOT_ENABLED" | "REQUEST_ID_IN_USE" => &CATALOG.rest["statuses"]["FORBIDDEN"],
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
        "STILL_LOADING" if data["reason"] == "page_busy" => &special["pageBusy"],
        "OUTCOME_UNVERIFIED" if data["reason"] == "page_busy" => &special["pageBusyAfterAction"],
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

/// Which argument made a call INVALID_INPUT, found by reading the call's arguments against the schema the tool was listed with.
/// It answers "which field, and what is wrong with it" for the caller; it never repeats a value, and a name that is not a
/// plain identifier is not echoed either. Only the keywords the listed schemas use are read (type, enum, required,
/// additionalProperties, bounds, the `if`/`then`/`else` of `allOf`); anything else is left to the worker, which stays
/// the authority: a rejection this cannot explain is returned as the worker gave it.
pub fn diagnose_arguments(schema: &Value, arguments: &Value) -> Option<(String, &'static str)> {
    diagnose_value(schema, arguments, "")
}

fn plain_name(name: &str) -> bool {
    let mut chars = name.chars();
    name.len() <= 48
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn joined(prefix: &str, name: &str) -> String {
    let name = if plain_name(name) {
        name
    } else {
        "(unsafe_name)"
    };
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}.{name}")
    }
}

fn diagnose_value(schema: &Value, value: &Value, path: &str) -> Option<(String, &'static str)> {
    let found = |reason: &'static str| Some((path.to_owned(), reason));
    if let Some(kind) = schema["type"].as_str() {
        let fits = match kind {
            "object" => value.is_object(),
            "array" => value.is_array(),
            "string" => value.is_string(),
            "boolean" => value.is_boolean(),
            "integer" => value.is_i64() || value.is_u64(),
            "number" => value.is_number(),
            _ => true,
        };
        if !fits {
            return found("wrong_type");
        }
    }
    if let Some(allowed) = schema["enum"].as_array() {
        if !allowed.contains(value) {
            return found("not_allowed_value");
        }
    }
    if let Some(text) = value.as_str() {
        let length = text.chars().count() as u64;
        if schema["maxLength"].as_u64().is_some_and(|max| length > max) {
            return found("too_long");
        }
        if schema["minLength"].as_u64().is_some_and(|min| length < min) {
            return found("too_short");
        }
    }
    if let Some(number) = value.as_f64().filter(|_| value.is_number()) {
        let below = schema["minimum"].as_f64().is_some_and(|min| number < min);
        let above = schema["maximum"].as_f64().is_some_and(|max| number > max);
        if below || above {
            return found("out_of_range");
        }
    }
    if let Some(items) = value.as_array() {
        if schema["maxItems"]
            .as_u64()
            .is_some_and(|max| items.len() as u64 > max)
            || schema["minItems"]
                .as_u64()
                .is_some_and(|min| (items.len() as u64) < min)
        {
            return found("out_of_range");
        }
        if schema["items"].is_object() {
            for (index, item) in items.iter().enumerate() {
                let at = format!("{path}[{index}]");
                if let Some(found) = diagnose_value(&schema["items"], item, &at) {
                    return Some(found);
                }
            }
        }
    }
    let fields = value.as_object()?;
    // One of several shapes, told apart by a property that each shape fixes to one value (a batch step's `op`).
    // Only when the schema is nothing but those alternatives: one that also lists properties of its own is read by them.
    let alternatives = schema["oneOf"]
        .as_array()
        .or_else(|| schema["anyOf"].as_array());
    if let Some(shapes) = alternatives.filter(|_| !schema["properties"].is_object()) {
        let mut chosen = shapes
            .iter()
            .filter(|shape| discriminators_hold(shape, fields));
        return match (chosen.next(), chosen.next()) {
            (Some(shape), None) => diagnose_value(shape, value, path),
            (None, _) => shared_discriminator(shapes).map(|name| {
                let reason = if fields.contains_key(name) {
                    "not_allowed_value"
                } else {
                    "missing"
                };
                (joined(path, name), reason)
            }),
            _ => None,
        };
    }
    let properties = schema["properties"].as_object();
    // The conditional parts that apply to this object: what they additionally require and what they rule out.
    let mut required: Vec<&str> = schema["required"]
        .as_array()
        .map(|names| names.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let mut ruled_out: Vec<&str> = Vec::new();
    for clause in schema["allOf"].as_array().into_iter().flatten() {
        if !clause["if"].is_object() {
            continue;
        }
        let branch = if condition_holds(&clause["if"], fields) {
            &clause["then"]
        } else {
            &clause["else"]
        };
        required.extend(
            branch["required"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str),
        );
        for (name, rule) in branch["properties"].as_object().into_iter().flatten() {
            if rule == &Value::Bool(false) {
                ruled_out.push(name);
            }
        }
    }
    if schema["additionalProperties"] == Value::Bool(false) {
        for name in fields.keys() {
            if !properties.is_some_and(|known| known.contains_key(name)) {
                return Some((joined(path, name), "unknown_field"));
            }
        }
    }
    for name in &ruled_out {
        if fields.contains_key(*name) {
            return Some((joined(path, name), "not_allowed_here"));
        }
    }
    for (name, member) in fields {
        let Some(rule) = properties.and_then(|known| known.get(name)) else {
            continue;
        };
        if let Some(found) = diagnose_value(rule, member, &joined(path, name)) {
            return Some(found);
        }
    }
    required
        .into_iter()
        .find(|name| !fields.contains_key(*name))
        .map(|name| (joined(path, name), "missing"))
}

/// The properties a shape fixes to exactly one value (`{"enum":["observe"]}`), with that value.
fn fixed_values(shape: &Value) -> impl Iterator<Item = (&String, &Value)> {
    shape["properties"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(name, rule)| {
            rule["enum"]
                .as_array()
                .filter(|allowed| allowed.len() == 1)
                .map(|allowed| (name, &allowed[0]))
        })
}

fn discriminators_hold(shape: &Value, fields: &serde_json::Map<String, Value>) -> bool {
    let mut any = false;
    for (name, only) in fixed_values(shape) {
        any = true;
        if fields.get(name) != Some(only) {
            return false;
        }
    }
    any
}

/// The name of the property that every shape fixes to one value, if there is one.
fn shared_discriminator(shapes: &[Value]) -> Option<&str> {
    let first = shapes.first()?;
    fixed_values(first)
        .map(|(name, _)| name.as_str())
        .find(|name| {
            shapes
                .iter()
                .all(|shape| fixed_values(shape).any(|(other, _)| other == name))
        })
}

/// Whether an `if` of the listed schemas holds: every property it names is present and one of the values it allows. A
/// property that is absent does not hold the condition, so a missing discriminator is reported as missing and not as
/// whatever the vacuous branch would require.
fn condition_holds(condition: &Value, fields: &serde_json::Map<String, Value>) -> bool {
    condition["properties"].as_object().is_some_and(|named| {
        named.iter().all(|(name, rule)| {
            fields.get(name).is_some_and(|value| {
                rule["enum"].as_array().map_or_else(
                    || rule.get("const").is_none_or(|only| only == value),
                    |allowed| allowed.contains(value),
                )
            })
        })
    })
}

/// Names the argument behind an INVALID_INPUT answer. The worker's own detail is never replaced, and a rejection the
/// schema cannot explain stays as it was.
pub fn attach_invalid_field(result: &mut Value, tool: &Value, arguments: &Value) {
    if result["status"] != "INVALID_INPUT" || result["data"].get("field").is_some() {
        return;
    }
    let Some((field, reason)) = diagnose_arguments(&tool["inputSchema"], arguments) else {
        return;
    };
    if !result["data"].is_object() {
        result["data"] = json!({});
    }
    if matches!(reason, "missing" | "not_allowed_value") {
        // The values are those of the listed schema, never what was sent. A step of a batch is not looked up: its form hangs on `op`.
        let rule = field
            .split('.')
            .try_fold(&tool["inputSchema"], |rule, name| {
                rule.get("properties")?.get(name)
            });
        if let Some(values) = rule.and_then(|rule| rule.get("enum")) {
            result["data"]["allowed"] = values.clone();
        }
    }
    if reason == "not_allowed_here" {
        if let Some((told, values)) = taken_only_for(&tool["inputSchema"], arguments, &field) {
            result["data"]["only_for"] = json!({ told: values });
        }
    }
    result["data"]["field"] = json!(field);
    result["data"]["reason"] = json!(reason);
}

/// A call that would have been taken, beside a refused one: what was wrong with it is said by `field` and `reason`, and how it looks
/// when it is right by this. The words are fixed here and never those of the caller.
pub fn attach_example(result: &mut Value, tool: &str, arguments: &Value) {
    if result["status"] != "INVALID_INPUT" || result["data"].get("example").is_some() {
        return;
    }
    let (revision, reference) = ("<revision of the observation>", "<ref from it>");
    let example = match tool {
        // An address inside a registered application is given as its path: the whole address may be of another one.
        "browser_navigate" if arguments.get("site_id").is_some() => {
            json!({"site_id":"<site_id>","path":"/cases"})
        }
        "browser_navigate" => json!({"url":"https://www.example.com/page"}),
        "browser_observe" => match arguments["view"].as_str() {
            Some("rows") => {
                json!({"view":"rows","table_name":"Alerts","match":{"column":"Name","value":"Port Scan"}})
            }
            Some("target") => json!({"view":"target","target":{"role":"button","name":"Search"}}),
            Some("region") => json!({"view":"region","revision":revision,"ref":reference}),
            _ => json!({"view":"interactive"}),
        },
        "browser_act_ref" => match arguments["kind"].as_str() {
            Some(kind @ ("fill" | "type" | "choose")) => {
                json!({"revision":revision,"ref":reference,"kind":kind,"text":"value"})
            }
            Some("press") => {
                json!({"revision":revision,"ref":reference,"kind":"press","key":"Enter"})
            }
            _ => json!({"revision":revision,"ref":reference,"kind":"click"}),
        },
        "browser_act_point" => json!({"revision":revision,"x":100,"y":200,"kind":"click"}),
        "browser_scroll" => json!({"pixels":600}),
        "browser_ready" => {
            json!({"target":{"surface":"page"},"witnesses":[{"role":"heading","name":"Cases"}],"wait_ms":10000})
        }
        "browser_capture" => json!({"kind":"viewport"}),
        "browser_batch" => {
            json!({"steps":[{"op":"observe","args":{"view":"interactive"}},{"op":"act_target","args":{"target":{"role":"button","name":"Search"},"kind":"click"}}]})
        }
        _ => return,
    };
    if !result["data"].is_object() {
        result["data"] = json!({});
    }
    result["data"]["example"] = example;
}

/// The field, and its values, on which one hangs that a call may not have as it is: `text` is only for kind type, fill or choose.
/// Read from the listed schema; in a batch from the form of the step.
fn taken_only_for(schema: &Value, arguments: &Value, field: &str) -> Option<(String, Value)> {
    if let Some(rest) = field.strip_prefix("steps[") {
        let (at, name) = rest.split_once("].args.")?;
        let step = &arguments["steps"][at.parse::<usize>().ok()?];
        let form = schema["properties"]["steps"]["items"]["oneOf"]
            .as_array()?
            .iter()
            .find(|form| form["properties"]["op"]["enum"][0] == step["op"])?;
        return taken_only_for(&form["properties"]["args"], &step["args"], name);
    }
    if let Some((outer, name)) = field.split_once('.') {
        return taken_only_for(&schema["properties"][outer], &arguments[outer], name);
    }
    schema["allOf"].as_array()?.iter().find_map(|clause| {
        let (told, condition) = clause["if"]["properties"].as_object()?.iter().next()?;
        (clause["else"]["properties"][field] == Value::Bool(false))
            .then(|| condition.get("enum").cloned())
            .flatten()
            .map(|values| (told.clone(), values))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn hash(bytes: impl AsRef<[u8]>) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }

    #[test]
    fn a_client_is_shown_plain_objects_that_say_which_calls_take_a_field() {
        for (profile, tools) in &CATALOG.profiles {
            for tool in tools {
                let mut shown = tool["inputSchema"].clone();
                plain(&mut shown);
                let name = format!("{profile}/{}", tool["name"]);
                assert_eq!(shown["type"], "object", "{name}");
                for key in ["oneOf", "anyOf", "allOf", "not", "if", "then", "else"] {
                    assert!(shown.get(key).is_none(), "{name} {key}");
                }
                // Nothing that was a field, or always needed, is lost.
                if let Some(fields) = tool["inputSchema"]["properties"].as_object() {
                    assert!(fields
                        .keys()
                        .all(|field| shown["properties"][field].is_object()));
                    assert_eq!(shown["required"], tool["inputSchema"]["required"], "{name}");
                }
            }
        }
        let shown = |name: &str| {
            let tool = tools("registered_workspace_with_public_context")
                .unwrap()
                .iter()
                .find(|tool| tool["name"] == name)
                .unwrap();
            let mut schema = tool["inputSchema"].clone();
            plain(&mut schema);
            schema
        };
        let login = shown("site_login");
        assert_eq!(login["description"], "Give one of `site_id` or `origin`");
        assert_eq!(login["required"], json!([]));
        for field in ["site_id", "origin", "alias", "force", WORK_ARGUMENT] {
            assert!(login["properties"][field].is_object(), "{field}");
        }
        let act = shown("browser_act_ref");
        assert_eq!(
            act["properties"]["text"]["description"],
            "Only for kind type, fill, choose, select"
        );
        assert_eq!(act["properties"]["text"]["maxLength"], 10_000);
        assert_eq!(
            shown("browser_observe")["properties"]["row_cursor"]["description"]
                .as_str()
                .unwrap()
                .split(". ")
                .last(),
            Some("Only for view rows")
        );
    }

    /// Fields that hold a form of their own, and the steps of a batch, are readable too: no client is left with a type that says
    /// nothing.
    #[test]
    fn what_lies_inside_a_field_is_plain_as_well() {
        fn walk(rule: &Value, path: &str) {
            if let Some(object) = rule.as_object() {
                for key in ["oneOf", "allOf", "not", "if", "then", "else"] {
                    assert!(!object.contains_key(key), "{path} {key}");
                }
                assert!(
                    object.contains_key("type")
                        || object.contains_key("anyOf")
                        || object.contains_key("enum")
                        || object.contains_key("const"),
                    "{path} says no type"
                );
            }
            for (name, rule) in rule["properties"].as_object().into_iter().flatten() {
                walk(rule, &format!("{path}.{name}"));
            }
            if rule.get("items").is_some() {
                walk(&rule["items"], &format!("{path}[]"));
            }
        }
        for (profile, tools) in &CATALOG.profiles {
            for tool in tools {
                let mut shown = tool["inputSchema"].clone();
                plain(&mut shown);
                walk(&shown, &format!("{profile}/{}", tool["name"]));
            }
        }
        let shown = |name: &str| {
            let tool = tools("registered_workspace_with_public_context")
                .unwrap()
                .iter()
                .find(|tool| tool["name"] == name)
                .unwrap();
            let mut schema = tool["inputSchema"].clone();
            plain(&mut schema);
            (schema, tool["inputSchema"].clone())
        };
        let then = &shown("browser_act_ref").0["properties"]["then_observe"];
        assert_eq!(
            then["properties"]["view"]["enum"],
            json!([
                "interactive",
                "compact",
                "content",
                "rows",
                "preview",
                "changes"
            ])
        );
        assert_eq!(then["required"], json!(["view"]));
        assert_eq!(
            then["properties"]["match"]["description"],
            "Only for view rows"
        );
        assert_eq!(
            then["properties"]["wait_ms"]["description"],
            "Only for view preview, changes"
        );
        let (batch, judged) = shown("browser_batch");
        let step = &batch["properties"]["steps"]["items"];
        assert_eq!(batch["properties"]["steps"]["maxItems"], 12);
        assert_eq!(step["required"], json!(["op", "args"]));
        let args = &step["properties"]["args"]["properties"];
        // Every step and every field of every step is there.
        for form in judged["properties"]["steps"]["items"]["oneOf"]
            .as_array()
            .unwrap()
        {
            let op = &form["properties"]["op"]["enum"][0];
            assert!(
                step["properties"]["op"]["enum"]
                    .as_array()
                    .unwrap()
                    .contains(op),
                "{op}"
            );
            for (name, rule) in form["properties"]["args"]["properties"]
                .as_object()
                .unwrap()
            {
                let said = args[name]["description"].as_str().unwrap_or_default();
                assert!(said.contains(op.as_str().unwrap()), "{op} {name}: {said}");
                for value in rule["enum"].as_array().into_iter().flatten() {
                    assert!(
                        args[name]["enum"].as_array().unwrap().contains(value),
                        "{op} {name} {value}"
                    );
                }
            }
        }
        for name in ["role", "name", "path", "surface"] {
            assert!(
                args["target"]["properties"][name].is_object(),
                "target {name}"
            );
        }
        assert_eq!(args["key"]["anyOf"].as_array().map(Vec::len), Some(2));
        // What the two are for: the whole form is read by the model in one look.
        let size = serde_json::to_string(&batch).unwrap().len();
        assert!(size < 10_000, "{size}");
    }

    #[test]
    fn a_refusal_names_the_values_a_field_takes() {
        let tool = tools("registered_workspace_with_public_context")
            .unwrap()
            .iter()
            .find(|tool| tool["name"] == "browser_navigate")
            .unwrap();
        for (then, reason) in [
            (json!({}), "missing"),
            (json!({"view": "controls"}), "not_allowed_value"),
        ] {
            let mut answer = json!({"status": "INVALID_INPUT", "data": {}});
            attach_invalid_field(
                &mut answer,
                tool,
                &json!({"path": "/cases", "then_observe": then}),
            );
            assert_eq!(answer["data"]["field"], "then_observe.view");
            assert_eq!(answer["data"]["reason"], reason);
            assert_eq!(
                answer["data"]["allowed"],
                json!([
                    "interactive",
                    "compact",
                    "content",
                    "rows",
                    "preview",
                    "changes"
                ])
            );
            assert!(!answer.to_string().contains("controls"));
        }
        // And one that a call may not have as it is says with what it would be taken.
        let listed = tools("registered_workspace_with_public_context").unwrap();
        let named = |name: &str| listed.iter().find(|tool| tool["name"] == name).unwrap();
        let click = json!({"revision": "00000000-0000-4000-8000-000000000001", "ref": "00000000-0000-4000-8000-000000000002",
            "kind": "click", "text": "High"});
        for (name, arguments, field) in [
            ("browser_act_ref", click.clone(), "text"),
            (
                "browser_batch",
                json!({"steps": [{"op": "scroll", "args": {"pixels": 5}}, {"op": "act_ref", "args": click}]}),
                "steps[1].args.text",
            ),
        ] {
            let mut answer = json!({"status": "INVALID_INPUT", "data": {}});
            attach_invalid_field(&mut answer, named(name), &arguments);
            assert_eq!(answer["data"]["field"], field);
            assert_eq!(answer["data"]["reason"], "not_allowed_here");
            assert_eq!(
                answer["data"]["only_for"],
                json!({"kind": ["type", "fill", "choose", "select"]})
            );
        }
        let mut answer = json!({"status": "INVALID_INPUT", "data": {}});
        attach_invalid_field(&mut answer, tool, &json!({"path": 5}));
        assert!(answer["data"].get("allowed").is_none());
    }

    /// The contract as frozen, parsed afresh: the served catalog keeps no copy of the frozen profiles.
    fn frozen_profiles() -> Value {
        let mut all: Value =
            serde_json::from_str(include_str!("../../../contract/gateway_catalog.json")).unwrap();
        all["profiles"].take()
    }

    #[test]
    fn all_catalog_tools_have_object_inputs() {
        for (profile, listed) in &CATALOG.profiles {
            for tool in listed {
                let name = tool["name"].as_str().unwrap();
                let schema = &tool["inputSchema"];
                assert_eq!(schema["type"], "object", "{profile}/{name}");
            }
        }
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
            // CoreRuntime serves these two base/extended pairs. The frozen Node
            // native profiles have a separate tool with the same name.
            assert!(ordinary.iter().all(|t| t["name"] != "execute_operation"));
            let operation = native
                .iter()
                .find(|t| t["name"] == "execute_operation")
                .unwrap();
            let schema = &operation["inputSchema"];
            for key in ["oneOf", "anyOf", "allOf"] {
                assert!(
                    schema.get(key).is_none(),
                    "{extended}/execute_operation/{key}"
                );
            }
            assert_eq!(schema["additionalProperties"], false);
            // The page may be left out: a Work that starts with a read has none to name yet.
            assert_eq!(
                schema["required"],
                json!(["site_id", "operation_id", "parameters"])
            );
            assert_eq!(schema["properties"]["page_id"]["type"], "string");
            assert_eq!(
                schema["properties"]["parameters"],
                json!({"type":"object","additionalProperties":true})
            );
            assert_eq!(
                schema["properties"]["operation_id"]["enum"],
                json!([
                    "work.tenant.verify",
                    "work.tenant.lookup",
                    "work.tenant.list",
                    "work.tenant.current",
                    "ath.inventory",
                    "ath.detail",
                    "ath.lifecycle",
                    "ath.create.plan",
                    "ath.create",
                    "query.inventory",
                    "query.detail",
                    "alert_type.inventory",
                    "change.plan",
                    "change.apply",
                    "soc.original_reference",
                    "soc.case.list",
                    "soc.case.inventory",
                    "soc.alert.list",
                    "soc.alert.detail",
                    "soc.case.evidence",
                    "soc.analysis.admit",
                    "soc.case.comment.plan",
                    "soc.case.comment.write"
                ])
            );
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
            assert_eq!(
                preview["inputSchema"]["properties"]["selected_tenant_id"]["type"],
                "string"
            );
            assert!(!preview["inputSchema"]["required"]
                .as_array()
                .unwrap()
                .contains(&json!("selected_tenant_id")));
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
        // A page that is still computing is waited for, and nobody is told to open it again.
        for (status, class) in [
            ("STILL_LOADING", "loading"),
            ("OUTCOME_UNVERIFIED", "effect_unverified"),
        ] {
            let busy = error_contract(status, &json!({"reason":"page_busy"})).unwrap();
            assert_eq!(busy["class"], class);
            assert_eq!(busy["retry"], "after_wait");
            assert!(busy["next"].as_str().unwrap().contains("Do not reload"));
        }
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
    fn unsupported_build_has_no_login_action() {
        let mut reply = json!({"status":"UNSUPPORTED_BUILD"});
        attach_error(&mut reply);
        assert_eq!(
            reply,
            json!({"status":"UNSUPPORTED_BUILD","error":{
                "class":"unsupported_build","retry":"never","next":"This build is not supported by the Native API."
            }})
        );
    }

    #[test]
    fn unavailable_operation_has_no_login_action() {
        let mut reply = json!({"status":"OPERATION_UNAVAILABLE_ON_BUILD"});
        attach_error(&mut reply);
        assert_eq!(
            reply,
            json!({"status":"OPERATION_UNAVAILABLE_ON_BUILD","error":{
                "class":"operation_unavailable_on_build","retry":"never","next":"This operation is not available on this product build. Other approved read operations remain available."
            }})
        );
    }

    #[test]
    fn catalog_and_error_hashes_match_frozen_contract() {
        let frozen: Value = serde_json::from_str(include_str!(
            "../../../../mcp/contract/tool_catalog.snapshot.json"
        ))
        .unwrap();
        assert!(work_scoped("execute_operation"));
        for code in [
            "WRITE_NOT_ENABLED",
            "REQUEST_ID_IN_USE",
            "DEFINITION_UNSUPPORTED",
        ] {
            assert_eq!(error_contract(code, &json!({})).unwrap()["retry"], "never");
        }
        assert_eq!(CATALOG.rest["work_operation"], frozen["work_operation"]);
        assert_eq!(
            frozen["work_operation"]["annotations"]["readOnlyHint"],
            false
        );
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
        for name in ["site_add", "site_update", "site_remove"] {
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

    // ---- the argument that made a call INVALID_INPUT is named -------------------------------------------------------

    fn capture_tool() -> &'static Value {
        [
            "registered_native_workspace",
            "desktop",
            "registered_workspace_with_public_context",
        ]
        .iter()
        .find_map(|profile| {
            tools(profile)?
                .iter()
                .find(|tool| tool["name"] == "browser_capture")
        })
        .expect("browser_capture is listed")
    }

    fn diagnosis(arguments: Value) -> Option<(String, &'static str)> {
        diagnose_arguments(&capture_tool()["inputSchema"], &arguments)
    }

    #[test]
    fn the_argument_that_failed_validation_is_named_without_its_value() {
        let named = |arguments: Value, field: &str, reason: &str| {
            assert_eq!(
                diagnosis(arguments.clone()),
                Some((field.to_owned(), reason_of(reason))),
                "{arguments}"
            );
        };
        fn reason_of(reason: &str) -> &'static str {
            [
                "unknown_field",
                "missing",
                "wrong_type",
                "not_allowed_value",
                "out_of_range",
                "not_allowed_here",
                "too_long",
            ]
            .into_iter()
            .find(|known| *known == reason)
            .expect("a known reason")
        }
        named(
            json!({"kind":"viewport","colour":"red"}),
            "colour",
            "unknown_field",
        );
        named(json!({}), "kind", "missing");
        named(json!({"kind":5}), "kind", "wrong_type");
        named(json!({"kind":"page"}), "kind", "not_allowed_value");
        named(json!({"kind":"region"}), "rect", "missing");
        named(
            json!({"kind":"viewport","rect":{"x":0,"y":0,"width":1,"height":1}}),
            "rect",
            "not_allowed_here",
        );
        named(
            json!({"kind":"region","rect":{"x":0,"y":0,"width":0,"height":5}}),
            "rect.width",
            "out_of_range",
        );
        named(
            json!({"kind":"region","rect":{"x":0,"y":0,"width":5}}),
            "rect.height",
            "missing",
        );
        named(
            json!({"kind":"element","revision":"x".repeat(40),"ref":"y"}),
            "revision",
            "too_long",
        );
        assert_eq!(
            diagnosis(json!({"kind":"region","rect":{"x":0,"y":0,"width":3,"height":4}})),
            None
        );
    }

    #[test]
    fn an_unusable_argument_name_is_not_echoed_and_values_never_are() {
        let (field, reason) =
            diagnosis(json!({"kind":"viewport","token abc=SECRET":"SECRET"})).unwrap();
        assert_eq!((field.as_str(), reason), ("(unsafe_name)", "unknown_field"));
        let (field, _) = diagnosis(json!({"kind":"viewport","a".repeat(80):1})).unwrap();
        assert_eq!(field, "(unsafe_name)");
    }

    #[test]
    fn invalid_input_answers_carry_the_field_and_other_answers_are_left_alone() {
        let tool = capture_tool();
        let mut invalid = json!({"status":"INVALID_INPUT"});
        attach_invalid_field(
            &mut invalid,
            tool,
            &json!({"kind":"viewport","colour":"red"}),
        );
        assert_eq!(
            invalid["data"],
            json!({"field":"colour","reason":"unknown_field"})
        );
        assert!(!invalid.to_string().contains("red"));
        // The worker stays authoritative: a rejection the schema cannot explain stays bare, and nothing it already said is replaced.
        let mut bare = json!({"status":"INVALID_INPUT"});
        attach_invalid_field(&mut bare, tool, &json!({"kind":"viewport"}));
        assert_eq!(bare, json!({"status":"INVALID_INPUT"}));
        let mut said = json!({"status":"INVALID_INPUT","data":{"field":"worker_field"}});
        attach_invalid_field(&mut said, tool, &json!({"kind":"viewport","colour":"red"}));
        assert_eq!(said["data"], json!({"field":"worker_field"}));
        let mut other = json!({"status":"AUTH_REQUIRED"});
        attach_invalid_field(&mut other, tool, &json!({"kind":"viewport","colour":"red"}));
        assert_eq!(other, json!({"status":"AUTH_REQUIRED"}));
    }

    fn batch_diagnosis(arguments: Value) -> Option<(String, &'static str)> {
        let tool = [
            "registered_native_workspace",
            "desktop",
            "registered_workspace_with_public_context",
        ]
        .iter()
        .find_map(|profile| {
            tools(profile)?
                .iter()
                .find(|tool| tool["name"] == "browser_batch")
        })
        .expect("browser_batch is listed");
        diagnose_arguments(&tool["inputSchema"], &arguments)
    }

    // UAT 2026-12-31 (I2): site_id with a whole address was refused without a word on which of the two is meant. Every tool of the
    // browser gives a call that would be taken, and each of these is one: read against the schema of its tool nothing is wrong with it.
    #[test]
    fn a_refused_call_comes_with_one_that_would_be_taken() {
        let tools = CATALOG
            .profiles
            .values()
            .flatten()
            .filter(|tool| {
                tool["name"]
                    .as_str()
                    .is_some_and(|name| name.starts_with("browser_"))
            })
            .collect::<Vec<_>>();
        let mut seen = std::collections::BTreeSet::new();
        for tool in tools {
            let name = tool["name"].as_str().unwrap();
            for sent in [
                json!({"site_id":"a","url":"https://other.example/x"}),
                json!({"view":"rows"}),
                json!({"view":"region"}),
                json!({"view":"target"}),
                json!({"kind":"fill"}),
                json!({"kind":"press"}),
                json!({}),
            ] {
                let mut answer = json!({"status":"INVALID_INPUT","data":{"field":"url","reason":"not_on_this_site"}});
                attach_example(&mut answer, name, &sent);
                assert_eq!(answer["data"]["field"], "url", "what was said stays");
                let Some(example) = answer["data"].get("example") else {
                    continue;
                };
                seen.insert(name.to_owned());
                let mut example = example.clone();
                // An ID is shown by what it is.
                example.as_object_mut().unwrap().remove("site_id");
                if let Some(found) = diagnose_arguments(&tool["inputSchema"], &example) {
                    assert!(
                        matches!(found.1, "too_long") || found.0 == "work_session",
                        "{name} {found:?}"
                    );
                }
            }
        }
        assert!(seen.len() >= 8, "{seen:?}");
        let mut fine = json!({"status":"OK"});
        attach_example(&mut fine, "browser_scroll", &json!({}));
        assert_eq!(fine, json!({"status":"OK"}));
    }

    // Real use (2026-12-19): an INVALID_INPUT from a browser_batch step still carried no field name, because a step is one of
    // several shapes (oneOf) chosen by its `op`.
    #[test]
    fn a_batch_step_is_read_against_the_shape_its_op_names() {
        let named = |arguments: Value, field: &str, reason: &'static str| {
            assert_eq!(
                batch_diagnosis(arguments.clone()),
                Some((field.to_owned(), reason)),
                "{arguments}"
            );
        };
        named(
            json!({"steps":[{"op":"observe","args":{"view":"nope"}}]}),
            "steps[0].args.view",
            "not_allowed_value",
        );
        named(
            json!({"steps":[{"op":"observe","args":{"bogus":1}}]}),
            "steps[0].args.bogus",
            "unknown_field",
        );
        named(
            json!({"steps":[{"op":"observe","args":{"view":"text"}},{"op":"teleport"}]}),
            "steps[1].op",
            "not_allowed_value",
        );
        named(json!({"steps":[]}), "steps", "out_of_range");
        // The two shapes of a ready step that a caller gets wrong most: no witness, and no wait.
        let target = json!({"surface":"page"});
        named(
            json!({"steps":[{"op":"ready","args":{"target":target,"wait_ms":3000}}]}),
            "steps[0].args.witnesses",
            "missing",
        );
        named(
            json!({"steps":[{"op":"ready","args":{"target":target,"witnesses":[],"wait_ms":3000}}]}),
            "steps[0].args.witnesses",
            "out_of_range",
        );
        named(
            json!({"steps":[{"op":"ready","args":{"target":target,"witnesses":[{"role":"heading","name":"Cases"}]}}]}),
            "steps[0].args.wait_ms",
            "missing",
        );
        assert_eq!(
            batch_diagnosis(json!({"steps":[{"op":"observe","args":{"view":"text"}}]})),
            None
        );
    }
}
