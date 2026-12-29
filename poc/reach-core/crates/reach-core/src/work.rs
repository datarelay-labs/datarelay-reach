//! Work sessions at the tool boundary: which work session a call belongs to, the tools that open, close and list them,
//! and what an answer carries back so that nothing in it can be used from another work session.
use crate::tools::Plane;
use reach_gateway::{catalog, mcp::BindingReply};
use reach_lease::work::{self, Error, Record, Refusal, WorkRegistry};
use serde_json::{json, Value};

const ARTIFACT_SCHEME: &str = "isoc-artifact://";

/// Takes the `work_session` argument out of the call's arguments. `Ok(None)` when the call names none; an answer when it
/// names something that is not a work session identifier (the arguments are then not forwarded anywhere).
pub(crate) fn take_argument(arguments: &mut Value) -> Result<Option<String>, Value> {
    let Some(object) = arguments.as_object_mut() else {
        return Ok(None);
    };
    match object.remove(catalog::WORK_ARGUMENT) {
        None => Ok(None),
        Some(Value::String(id)) if work::valid_id(&id) => Ok(Some(id)),
        Some(_) => Err(refused("INVALID_INPUT", "work_session_malformed")),
    }
}

fn refused(status: &str, reason: &str) -> Value {
    json!({"status": status, "data": {"reason": reason, "effect": "none"}})
}

/// The answer to a call that names no work session where the deployment requires one: nothing was done, and the answer
/// says what to do.
pub(crate) fn required() -> Value {
    json!({"status": "INVALID_INPUT", "data": {
        "reason": "work_session_required",
        "effect": "none",
        "next": "Call work_open once at the start of this job, pass the returned work_session on every browser, page, artifact and site call of the job, and call work_close when it is done.",
    }})
}

/// The answer to a refused work session. None of them says whether another member's identifier exists.
pub(crate) fn refusal(error: &Error) -> Value {
    match error {
        Error::State(_) => json!({"status": "ROUTE_UNAVAILABLE"}),
        Error::Refused(Refusal::Unknown) => refused("NOT_FOUND", "work_session_unknown"),
        Error::Refused(Refusal::Closed) => refused("NOT_FOUND", "work_session_closed"),
        Error::Refused(Refusal::Forbidden) => refused("FORBIDDEN", "work_session_forbidden"),
        Error::Refused(Refusal::Capacity) => refused("LIMIT_EXCEEDED", "work_session_limit"),
        Error::Refused(Refusal::InvalidLabel) => refused("INVALID_INPUT", "work_session_label"),
    }
}

/// The work session a call belongs to: the one it names, or the connection's own default one. A named work session
/// belongs to the member and connection that opened it and to nobody else.
pub(crate) fn resolve(
    works: &WorkRegistry,
    member: &str,
    connection: &str,
    given: Option<&str>,
) -> Result<Record, Value> {
    match given {
        Some(id) => works.resolve(member, connection, id),
        None => works.default_for(member, connection),
    }
    .map_err(|error| refusal(&error))
}

/// An artifact URI without the work session the Core put in it: what the artifact store knows it by.
pub(crate) fn without_work(uri: &str) -> String {
    let Some(rest) = uri.strip_prefix(ARTIFACT_SCHEME) else {
        return uri.to_owned();
    };
    let Some((kind, path)) = rest.split_once('/') else {
        return uri.to_owned();
    };
    match path.split_once('/') {
        Some((first, tail)) if work::valid_id(first) => format!("{ARTIFACT_SCHEME}{kind}/{tail}"),
        _ => uri.to_owned(),
    }
}

/// The URI inside the work session: `kind/ws_…/site/id`.
fn with_work(uri: &str, work: &str) -> String {
    let Some(rest) = uri.strip_prefix(ARTIFACT_SCHEME) else {
        return uri.to_owned();
    };
    let Some((kind, path)) = rest.split_once('/') else {
        return uri.to_owned();
    };
    if path
        .split('/')
        .next()
        .is_some_and(|first| first.starts_with("ws_"))
    {
        return uri.to_owned();
    }
    format!("{ARTIFACT_SCHEME}{kind}/{work}/{path}")
}

fn stamp_value(value: &mut Value, work: &str) {
    match value {
        Value::Object(object) => {
            for (key, inner) in object.iter_mut() {
                match inner {
                    Value::String(uri) if matches!(key.as_str(), "uri" | "resource_uri") => {
                        *uri = with_work(uri, work);
                    }
                    other => stamp_value(other, work),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|item| stamp_value(item, work)),
        _ => {}
    }
}

/// An answer's body labelled with the work session it came from, and every artifact it names kept inside it.
fn stamp_body(body: &mut Value, work: &str) {
    stamp_value(body, work);
    if let Some(object) = body.as_object_mut() {
        object.insert(catalog::WORK_ARGUMENT.to_owned(), json!(work));
    }
}

/// Labels a tool's answer with its work session, in whichever form the answer has: a status body, or content whose
/// text is a status body and whose resources are artifacts.
pub(crate) fn ended(work: &str) -> Value {
    json!({"status":"OUTCOME_UNKNOWN","data":{"effect":"unknown","reason":"work_session_ended","work_session":work}})
}

pub(crate) fn stamp(reply: BindingReply, work: &str) -> BindingReply {
    match reply {
        BindingReply::Status(mut body) => {
            stamp_body(&mut body, work);
            BindingReply::Status(body)
        }
        BindingReply::Result(mut result) => {
            if let Some(content) = result.get_mut("content").and_then(Value::as_array_mut) {
                for item in content {
                    if item["type"] == "text" {
                        let stamped = item["text"]
                            .as_str()
                            .and_then(|text| serde_json::from_str::<Value>(text).ok())
                            .filter(Value::is_object)
                            .map(|mut body| {
                                stamp_body(&mut body, work);
                                body.to_string()
                            });
                        if let Some(text) = stamped {
                            item["text"] = json!(text);
                        }
                    } else {
                        stamp_value(item, work);
                    }
                }
            }
            if let Some(structured) = result.get_mut("structuredContent") {
                stamp_body(structured, work);
            }
            BindingReply::Result(result)
        }
    }
}

fn record_json(record: &Record) -> Value {
    json!({
        "work_session": record.id,
        "label": record.label,
        "generation": record.generation,
        "last_used_ms": record.last_used_ms,
    })
}

/// Writes a work session's opening or closing to the journal. The connection and the work session are named by the start
/// of their identifiers only, so a line shows which connection did it and cannot be used as a credential.
fn note(kind: &str, connection: &str, work: &str) {
    let connection: String = connection.chars().take(8).collect();
    let work: String = work.chars().skip(3).take(8).collect();
    crate::observe::event(kind, &[("connection", &connection), ("work", &work)]);
}

/// `work_open`, `work_close` and `work_list`: the AI's own job lifecycle. A work session is bound to the member and to
/// the connection that opened it.
pub(crate) async fn tool(
    works: &WorkRegistry,
    plane: Option<&dyn Plane>,
    member: &str,
    connection: &str,
    name: &str,
    arguments: Value,
) -> Value {
    let Value::Object(mut arguments) = arguments else {
        return refused("INVALID_INPUT", "arguments");
    };
    match name {
        "work_open" => {
            let label = match arguments.remove("label") {
                None => String::new(),
                Some(Value::String(label)) => label,
                Some(_) => return refused("INVALID_INPUT", "work_session_label"),
            };
            if !arguments.is_empty() {
                return refused("INVALID_INPUT", "arguments");
            }
            match works.open(member, connection, &label) {
                Ok(record) => {
                    note("work_opened", connection, &record.id);
                    let mut data = record_json(&record);
                    data["state"] = json!("open");
                    data["limit"] = json!(works.limit());
                    json!({"status": "OK", "data": data})
                }
                Err(error) => refusal(&error),
            }
        }
        "work_close" => {
            let Some(id) = arguments
                .remove(catalog::WORK_ARGUMENT)
                .and_then(|id| id.as_str().map(str::to_owned))
                .filter(|id| work::valid_id(id) && arguments.is_empty())
            else {
                return refused("INVALID_INPUT", "work_session_malformed");
            };
            let closed = match works.close(member, connection, &id) {
                Ok(_) => false,
                // Closing what is closed is not a failure: the work session is as the caller wants it.
                Err(Error::Refused(Refusal::Closed)) => true,
                Err(error) => return refusal(&error),
            };
            if !closed {
                note("work_closed", connection, &id);
            }
            let clean = match plane {
                Some(plane) => plane.close_work(member, &id).await,
                None => true,
            };
            let mut data = json!({"work_session": id, "state": "closed", "already_closed": closed});
            if clean {
                return json!({"status": "OK", "data": data});
            }
            // Nobody gets to anything of it any more. That is not all a caller asked for, so it is not called done.
            data["cleanup"] = json!("pending");
            data["note"] = json!("The Work is closed and cannot be used any more. Something it had open is still being cleaned up, which goes on by itself; a sign-in it had may not have been saved. Close it again to see whether it is done.");
            json!({"status": "OUTCOME_UNKNOWN", "data": data})
        }
        "work_list" => {
            let with_closed = match (arguments.len(), arguments.get("include_closed")) {
                (0, None) => false,
                (1, Some(Value::Bool(asked))) => *asked,
                _ => return refused("INVALID_INPUT", "arguments"),
            };
            let records = match works.list(member, connection) {
                Ok(records) => records,
                Err(error) => return refusal(&error),
            };
            let mut listed = Vec::new();
            for record in records {
                let open = record.state == work::State::Open;
                if !open && !with_closed {
                    continue;
                }
                let mut item = record_json(&record);
                item["state"] = json!(if open { "open" } else { "closed" });
                item["default"] = json!(record.kind == work::Kind::Default);
                if open {
                    let scoped = match plane {
                        Some(plane) => plane.scoped(&record.id),
                        None => None,
                    };
                    let sites: Vec<Value> = match scoped.as_deref().or(plane) {
                        Some(plane) => plane
                            .lives(member)
                            .await
                            .into_iter()
                            // Another work session's pending sign-in is not a site this one has open.
                            .filter(|live| !live.elsewhere)
                            .map(|live| json!({"site_id": live.site, "ready": live.ready}))
                            .collect(),
                        None => Vec::new(),
                    };
                    item["sites"] = json!(sites);
                }
                listed.push(item);
            }
            json!({"status": "OK", "data": {"work_sessions": listed, "limit": works.limit()}})
        }
        _ => json!({"status": "ROUTE_UNAVAILABLE"}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORK: &str = "ws_0123456789abcdef0123456789abcdef";
    const OTHER: &str = "ws_fedcba9876543210fedcba9876543210";
    const SITE: &str = "11111111-1111-4111-8111-111111111111";
    const FILE: &str = "22222222-2222-4222-8222-222222222222";

    #[test]
    fn an_artifact_uri_carries_its_work_session_and_gives_it_back() {
        let plain = format!("isoc-artifact://capture/{SITE}/{FILE}");
        let inside = with_work(&plain, WORK);
        assert_eq!(
            inside,
            format!("isoc-artifact://capture/{WORK}/{SITE}/{FILE}")
        );
        assert_eq!(without_work(&inside), plain);
        // Stamping twice, or stamping what another work session stamped, changes nothing.
        assert_eq!(with_work(&inside, WORK), inside);
        assert_eq!(with_work(&inside, OTHER), inside);
        // A site-less URI and an offset are kept.
        let bare = format!("isoc-artifact://download/{FILE}?offset=4096");
        assert_eq!(
            without_work(&with_work(&bare, WORK)),
            bare,
            "{}",
            with_work(&bare, WORK)
        );
        // What is not an artifact URI is left alone.
        assert_eq!(
            with_work("https://example.com/x", WORK),
            "https://example.com/x"
        );
        assert_eq!(
            without_work("https://example.com/x"),
            "https://example.com/x"
        );
    }

    #[test]
    fn an_answer_names_its_work_session_and_every_artifact_in_it() {
        let uri = format!("isoc-artifact://capture/{SITE}/{FILE}");
        let BindingReply::Status(body) = stamp(
            BindingReply::Status(json!({
                "status": "OK", "resource_uri": uri,
                "data": {"uri": uri, "tiles": [{"uri": uri}], "other": "isoc-artifact://not-a-uri-key"},
            })),
            WORK,
        ) else {
            panic!("a status stays a status");
        };
        let inside = with_work(&uri, WORK);
        assert_eq!(body["work_session"], WORK);
        assert_eq!(body["resource_uri"], json!(inside));
        assert_eq!(body["data"]["uri"], json!(inside));
        assert_eq!(body["data"]["tiles"][0]["uri"], json!(inside));
        assert_eq!(body["data"]["other"], "isoc-artifact://not-a-uri-key");
    }

    #[test]
    fn a_result_with_text_and_resources_is_stamped_throughout() {
        let uri = format!("isoc-artifact://download/{SITE}/{FILE}");
        let inside = with_work(&uri, WORK);
        let BindingReply::Result(result) = stamp(
            BindingReply::Result(json!({
                "isError": false,
                "content": [
                    {"type": "text", "text": json!({"status": "OK", "uri": uri}).to_string()},
                    {"type": "resource", "resource": {"uri": uri, "text": "x"}},
                    {"type": "resource_link", "uri": uri, "name": "f"},
                    {"type": "text", "text": "plain words, not json"},
                ],
                "structuredContent": {"uri": uri},
            })),
            WORK,
        ) else {
            panic!("a result stays a result");
        };
        let text: Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            (text["uri"].clone(), text["work_session"].clone()),
            (json!(inside), json!(WORK))
        );
        assert_eq!(result["content"][1]["resource"]["uri"], json!(inside));
        assert_eq!(result["content"][2]["uri"], json!(inside));
        assert_eq!(result["content"][3]["text"], "plain words, not json");
        assert_eq!(result["structuredContent"]["uri"], json!(inside));
        assert_eq!(result["structuredContent"]["work_session"], WORK);
    }

    #[test]
    fn the_argument_is_taken_out_and_only_a_work_session_identifier_is_accepted() {
        let mut arguments = json!({"work_session": WORK, "site_id": "x"});
        assert_eq!(
            take_argument(&mut arguments).unwrap().as_deref(),
            Some(WORK)
        );
        assert_eq!(arguments, json!({"site_id": "x"}));
        assert_eq!(take_argument(&mut json!({"site_id": "x"})).unwrap(), None);
        for bad in [
            json!(null),
            json!(1),
            json!("ws_1"),
            json!("../x"),
            json!({}),
        ] {
            let refused = take_argument(&mut json!({"work_session": bad})).unwrap_err();
            assert_eq!(refused["status"], "INVALID_INPUT");
        }
    }
}
