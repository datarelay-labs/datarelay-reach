//! The member's page tools: what a connector may do in the browser of a registered site.
//!
//! This is the Rust form of the registered-site page routing of `poc/mcp/browser_mcp_server.mjs`
//! (`callRegistered`, `annotate`): a page tool names a site (or a page, which belongs to exactly one open browser),
//! the person must have control returned and be signed in, the operation runs in the member's one browser for that
//! site, and its result is stamped with the site and page it came from. The Core never touches the page itself: the
//! worker runs the operation and the Core routes, bounds and labels it.
use crate::publicweb::{public_web_url, registered_site, Plan};
use crate::tools::{
    activation_status, alias_length, invalid, opened, select, status, ArtifactAnswer, ArtifactOp,
    Plane, ALIAS_LIMIT,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use reach_compose::{Lending, Lent};
use reach_gateway::{catalog, mcp::BindingReply, member::console::SiteActivation};
use serde_json::{json, Map, Value};
use std::{collections::HashMap, time::Instant};
use tokio_util::sync::CancellationToken;

/// The page operations a connector reaches, as the worker names them (`browser_<operation>`).
const OPERATIONS: [&str; 12] = [
    "navigate",
    "observe",
    "ready",
    "act_ref",
    "act_point",
    "batch",
    "scroll",
    "inspect_ref",
    "snapshot",
    "dialog",
    "capture",
    "preview",
];

/// What a worker keeps for itself when a call is given a deadline: time to answer before the call's own deadline.
const MARGIN_MS: u64 = 1_100;
const PREVIEW_LIMIT: usize = 512 * 1024;

pub(crate) fn is_page_tool(name: &str) -> bool {
    name.strip_prefix("browser_")
        .is_some_and(|operation| OPERATIONS.contains(&operation))
}

/// The call's own bounds: when it must be over and what ends it early.
#[derive(Clone)]
pub(crate) struct Bounds {
    pub(crate) deadline: Instant,
    pub(crate) cancellation: CancellationToken,
}

fn reply(body: Value) -> BindingReply {
    BindingReply::Status(body)
}

fn read_only(name: &str, operation: &str, input: &Map<String, Value>) -> bool {
    operation == "dialog" && input.get("action") == Some(&json!("status"))
        || catalog::tools("registered_workspace")
            .and_then(|tools| tools.iter().find(|tool| tool["name"] == name))
            .is_some_and(|tool| tool["annotations"]["readOnlyHint"] == true)
}

fn qualify(uri: &str, site: &str) -> String {
    for scheme in ["capture", "download", "upload"] {
        let prefix = format!("isoc-artifact://{scheme}/");
        if let Some(rest) = uri.strip_prefix(&prefix) {
            return format!("{prefix}{site}/{rest}");
        }
    }
    uri.to_owned()
}

/// An artifact the result names must stay inside the site it came from.
fn stamp_artifact(item: &mut Value, site: &str, page: Option<&str>) {
    let Some(object) = item.as_object_mut() else {
        return;
    };
    let Some(uri) = object
        .get("uri")
        .and_then(Value::as_str)
        .filter(|uri| uri.starts_with("isoc-artifact://"))
        .map(|uri| qualify(uri, site))
    else {
        return;
    };
    object.insert("uri".into(), json!(uri));
    object.insert("site_id".into(), json!(site));
    if let Some(page) = page {
        object.insert("page_id".into(), json!(page));
    }
}

fn stamp_list(value: &mut Value, key: &str, site: &str, page: Option<&str>) {
    if let Some(items) = value.get_mut(key).and_then(Value::as_array_mut) {
        for item in items {
            stamp_artifact(item, site, page);
        }
    }
}

/// Labels a tool result with the site and page it came from and keeps every artifact it names inside that site.
pub(crate) fn annotate(mut body: Value, site: &str, page: Option<&str>) -> Value {
    if let Some(data) = body.get_mut("data") {
        stamp_artifact(data, site, page);
        for key in ["tiles", "artifacts", "downloads"] {
            stamp_list(data, key, site, page);
        }
        if let Some(steps) = data.get_mut("results").and_then(Value::as_array_mut) {
            for step in steps {
                if let Some(step_data) = step.get_mut("data") {
                    stamp_artifact(step_data, site, page);
                    for key in ["tiles", "downloads"] {
                        stamp_list(step_data, key, site, page);
                    }
                }
            }
        }
    }
    let Some(object) = body.as_object_mut() else {
        return body;
    };
    if let Some(uri) = object.get("resource_uri").and_then(Value::as_str) {
        let uri = qualify(uri, site);
        object.insert("resource_uri".into(), json!(uri));
    }
    if let Some(continuation) = object
        .get_mut("continuation")
        .and_then(Value::as_object_mut)
    {
        continuation.insert("site_id".into(), json!(site));
    }
    object.insert("site_id".into(), json!(site));
    if let Some(page) = page {
        object.insert("page_id".into(), json!(page));
    }
    body
}

/// A capture or a download the worker holds, as the result describes it: its artifact id, when the URI is the worker's own.
fn worker_artifact(item: &Value) -> Option<String> {
    let id = item["id"].as_str()?;
    let uri = item["uri"].as_str()?;
    ["capture", "download"]
        .iter()
        .any(|kind| uri == format!("isoc-artifact://{kind}/{id}"))
        .then(|| id.to_owned())
}

/// Where a result names artifacts (JSON pointers): the result's data, its tiles, artifacts and downloads, and the same for
/// each step of a batch.
fn artifact_places(body: &Value) -> Vec<String> {
    let mut places = Vec::new();
    let mut scan = |base: String, data: &Value| {
        if worker_artifact(data).is_some() {
            places.push(base.clone());
        }
        for key in ["tiles", "artifacts", "downloads"] {
            let items = data.get(key).and_then(Value::as_array);
            for (at, item) in items.into_iter().flatten().enumerate() {
                if worker_artifact(item).is_some() {
                    places.push(format!("{base}/{key}/{at}"));
                }
            }
        }
    };
    if let Some(data) = body.get("data") {
        scan("/data".into(), data);
        let steps = data.get("results").and_then(Value::as_array);
        for (at, step) in steps.into_iter().flatten().enumerate() {
            if let Some(data) = step.get("data") {
                scan(format!("/data/results/{at}/data"), data);
            }
        }
    }
    places
}

/// The Core takes over every capture and download a result names: the bytes move as a verified file into the member's
/// store, which issues the identity, size, digest and expiry the client sees. What the Core could not take over is not named to
/// the client; the place where it stood says why. The rest of the result stays: what was done on the page was done.
///
/// `Err` when nothing but the one artifact was asked for, which is what a capture is.
async fn adopt(
    plane: &dyn Plane,
    member: &str,
    site: &str,
    operation: &str,
    body: &mut Value,
) -> Result<(), Value> {
    let mut adopted: HashMap<String, Result<Map<String, Value>, &'static str>> = HashMap::new();
    let mut failed = 0;
    let mut capacity = None;
    for place in artifact_places(body) {
        let Some(id) = body.pointer(&place).and_then(worker_artifact) else {
            continue;
        };
        if !adopted.contains_key(&id) {
            let take = ArtifactOp::Adopt {
                worker_artifact: id.clone(),
            };
            let described = match plane.artifact(member, site, take).await {
                Some(ArtifactAnswer::Reply(reply)) if reply.status == "OK" => reply
                    .data
                    .and_then(|data| data.as_object().cloned())
                    .ok_or("ARTIFACT_UNAVAILABLE"),
                Some(ArtifactAnswer::Reply(reply))
                    if reply.status == "CAPTURE_STORE_FULL"
                        && matches!(operation, "capture" | "preview") =>
                {
                    return Err(json!({"status":reply.status,"data":reply.data}))
                }
                Some(ArtifactAnswer::Reply(reply)) => Err(reply.status),
                _ => Err("ARTIFACT_UNAVAILABLE"),
            };
            if let (Err(code), "capture" | "preview") = (&described, operation) {
                return Err(json!({"status":code}));
            }
            if let Ok(item) = &described {
                if let Some(room) = item.get("room") {
                    capacity = Some((room.clone(), item.get("will_remove_next").cloned()));
                }
            }
            adopted.insert(id.clone(), described);
        }
        if let Some(item) = body.pointer_mut(&place).and_then(Value::as_object_mut) {
            match &adopted[&id] {
                Ok(described) => {
                    for (key, value) in described {
                        item.insert(key.clone(), value.clone());
                    }
                }
                Err(code) => {
                    // Only what says how the step went stays of it.
                    item.retain(|key, _| {
                        matches!(key.as_str(), "effect" | "page_id" | "revision" | "name")
                    });
                    item.insert("artifact_status".into(), json!(code));
                    failed += 1;
                }
            }
        }
    }
    if let (Some((room, next)), Some(data)) = (
        capacity,
        body.get_mut("data").and_then(Value::as_object_mut),
    ) {
        data.insert("room".into(), room);
        data.remove("will_remove_next");
        if let Some(next) = next {
            data.insert("will_remove_next".into(), next);
        }
    }
    if failed > 0 {
        body["data"]["artifacts_not_kept"] = json!(failed);
    }
    Ok(())
}

/// The browser answered and has ended meanwhile, or was taken over: its answer may show what the caller must not see any more.
/// Whether something was done on the page is told all the same, so that nobody does it a second time. `None`: nothing was.
fn ended(effect: &str, body: &Value) -> Option<Value> {
    (effect != "none" && body["data"]["effect"] != "none").then(|| {
        json!({"status": "OUTCOME_UNKNOWN",
            "data": {"effect": "dispatched", "reason": "browser_ended", "reported_status": body["status"]}})
    })
}

/// A person who has to sign in gets the stable link.
fn sign_in_required(plane: &dyn Plane, site: &str) -> BindingReply {
    reply(json!({"status": "AUTH_REQUIRED", "site_id": site, "login_url": plane.link(site)}))
}

/// The site asked for a sign-in the browser could not honour: opening it again says whether the person must sign in.
async fn requires_login(plane: &dyn Plane, member: &str, site: &str) -> BindingReply {
    match plane.open(member, site, false).await {
        SiteActivation::Ready | SiteActivation::Login(_) | SiteActivation::AuthRequired => {
            sign_in_required(plane, site)
        }
        SiteActivation::Unconfirmed => reply(crate::tools::unconfirmed(site)),
        other => {
            let mut refusal = status(activation_status(&other));
            refusal["site_id"] = json!(site);
            reply(refusal)
        }
    }
}

/// The sign-in ended in the moment of an action. Whether that was done is not known, and it is told with the link.
fn after_action(mut asked: BindingReply, body: &Value) -> BindingReply {
    if body["data"]["effect"] == "unknown" {
        if let BindingReply::Status(said) = &mut asked {
            said["data"] = json!({"effect": "unknown",
                "recovery": "Sign in and look at the page before the action is repeated."});
        }
    }
    asked
}

/// The site is open and the AI may act in it: while the person has the browser it does not, a closed site is opened (a
/// restored sign-in continues, otherwise the person is asked to sign in), and anything else the open refuses is passed on.
pub(crate) async fn ready_site(
    plane: &dyn Plane,
    member: &str,
    site: &reach_gateway::sites::Site,
) -> Result<(), BindingReply> {
    let id = site.site_id.to_string();
    let id = id.as_str();
    let live = plane.live_site(member, id).await;
    if let Some(state) = live.as_ref().filter(|live| !live.ready || live.taking) {
        return Err(reply(json!({
            "status": "HUMAN_CONTROL", "site_id": id, "control_url": state.human_link(plane),
            "next": "Wait until the person returns control. Nothing was sent, and browser_ready or another try does not change that. Then observe the page anew.",
        })));
    }
    if live.is_none() {
        // The site is closed: opening it restores a saved sign-in, otherwise the person is asked to sign in.
        match plane.open(member, id, false).await {
            SiteActivation::Ready => {}
            SiteActivation::Login(_) | SiteActivation::AuthRequired => {
                return Err(sign_in_required(plane, id));
            }
            other => return Err(reply(opened(plane, member, site, other).await)),
        }
    }
    Ok(())
}

/// Answers a page tool for the member, or `None` when `name` is not one of them.
pub(crate) async fn page_tool(
    plane: &dyn Plane,
    member: &str,
    name: &str,
    arguments: Value,
    bounds: Bounds,
) -> Option<BindingReply> {
    let operation = name
        .strip_prefix("browser_")
        .filter(|operation| OPERATIONS.contains(operation))?;
    let Value::Object(mut input) = arguments else {
        return Some(reply(invalid()));
    };
    let site_id = match input.remove("site_id") {
        None => None,
        Some(Value::String(id)) if alias_length(&id) <= ALIAS_LIMIT => Some(id),
        Some(_) => return Some(reply(invalid())),
    };
    let page_id = match input.remove("page_id") {
        None => None,
        Some(Value::String(id)) => Some(id),
        Some(_) => return Some(reply(invalid())),
    };
    // A registered site's browser or the public Web context's: the URL, the names and what is open decide.
    let site_id = match crate::publicweb::plan(
        plane,
        member,
        operation,
        &mut input,
        site_id.as_deref(),
        page_id.as_deref(),
    )
    .await
    {
        Plan::Refused(refusal) => return Some(reply(refusal)),
        Plan::Public { context, page } => {
            return Some(
                public_call(plane, member, name, operation, input, context, page, bounds).await,
            )
        }
        Plan::Registered { site: Some(site) } => Some(site),
        Plan::Registered { site: None } => site_id,
    };
    let sites = match plane.sites(member) {
        Ok(sites) => sites,
        Err(code) => return Some(reply(status(code))),
    };
    // A page belongs to exactly one open browser, so a page alone names its site.
    let site = match (&site_id, &page_id) {
        (None, Some(page)) => {
            let owner = async {
                for live in plane.lives(member).await {
                    if plane
                        .pages(member, &live.site)
                        .await
                        .is_some_and(|pages| pages.contains(page))
                    {
                        return Some(live.site);
                    }
                }
                None
            }
            .await;
            match owner.and_then(|id| sites.iter().find(|site| site.site_id.to_string() == id)) {
                Some(site) => site.clone(),
                None => return Some(reply(status("ROUTE_UNAVAILABLE"))),
            }
        }
        _ => match select(&sites, site_id.as_deref()) {
            Ok(site) => site,
            Err(refusal) => return Some(reply(refusal)),
        },
    };
    let id = site.site_id.to_string();
    let unavailable = || reply(json!({"status": "ROUTE_UNAVAILABLE", "site_id": id}));

    if let Err(answer) = ready_site(plane, member, &site).await {
        return Some(answer);
    }
    let Some(pages) = plane.pages(member, &id).await else {
        return Some(unavailable());
    };
    let page = match &page_id {
        Some(page) if pages.contains(page) => page.clone(),
        None if pages.len() == 1 => pages[0].clone(),
        _ => return Some(unavailable()),
    };

    let effect = if read_only(name, operation, &input) {
        "none"
    } else {
        "unknown"
    };
    let scoped = |body: Value| reply(annotate(body, &id, Some(&page)));

    // A file the browser is to upload is one the Core holds: the browser is lent its own copy for the call and gives it
    // back afterwards, and what it says about the copy is said about the Core's file.
    let mut wanted: Vec<String> = Vec::new();
    for ids in upload_lists(operation, &mut input) {
        for entry in ids.iter() {
            let Some(file) = entry.as_str() else {
                return Some(reply(invalid()));
            };
            if !wanted.iter().any(|known| known == file) {
                wanted.push(file.to_owned());
            }
        }
    }
    let mut lent: Option<Lent> = None;
    let mut names: Vec<(String, String)> = Vec::new();
    if !wanted.is_empty() {
        let given = match plane
            .artifact(
                member,
                &id,
                ArtifactOp::Lend {
                    ids: wanted.clone(),
                },
            )
            .await
        {
            Some(ArtifactAnswer::Lending(Lending::Lent(given))) => given,
            Some(ArtifactAnswer::Lending(Lending::Status(code))) => {
                return Some(scoped(json!({"status":code})))
            }
            _ => return Some(unavailable()),
        };
        let own: Vec<Option<&str>> = given.files.iter().map(|file| file["id"].as_str()).collect();
        if own.len() != wanted.len() || own.iter().any(Option::is_none) {
            plane
                .artifact(member, &id, ArtifactOp::Return { lent: given })
                .await;
            return Some(scoped(json!({"status": "UPLOAD_FAILED"})));
        }
        names = own
            .iter()
            .zip(&wanted)
            .map(|(lent, file)| (lent.unwrap().to_owned(), file.clone()))
            .collect();
        for ids in upload_lists(operation, &mut input) {
            for entry in ids.iter_mut() {
                let file = entry.as_str().unwrap_or_default();
                if let Some((lent, _)) = names.iter().find(|(_, own)| own == file) {
                    *entry = json!(lent);
                }
            }
        }
        lent = Some(given);
    }

    let remaining = bounds
        .deadline
        .saturating_duration_since(Instant::now())
        .as_millis() as u64;
    let outcome = plane
        .page_call(
            member,
            &id,
            crate::tools::PageCall {
                operation: operation.to_owned(),
                page: page.clone(),
                input: Value::Object(input),
                deadline_ms: remaining.saturating_sub(MARGIN_MS).max(1),
                cancellation: bounds.cancellation,
            },
        )
        .await;
    use crate::tools::PageOutcome::*;
    // The copies go back once the browser has answered or never started. After a timeout or a cancellation the browser
    // may still be reading them, so they stay until its own expiry or close lets them go.
    if let Some(lent) = lent {
        if !matches!(outcome, Timeout | Cancelled) {
            plane
                .artifact(member, &id, ArtifactOp::Return { lent })
                .await;
        }
    }
    let outcome = match outcome {
        Done { mut body, pages } => {
            restore_names(&mut body, &names);
            Done { body, pages }
        }
        other => other,
    };
    if let Some((by, ms)) = busy_refusal(&outcome) {
        crate::observe::event(
            "page_busy",
            &[
                ("site", &id),
                ("page", &page),
                ("op", &operation),
                ("busy_by", &by),
                ("busy_ms", &ms),
            ],
        );
    }
    Some(match outcome {
        Bare(body) if body["status"] == "AUTH_REQUIRED" => {
            return Some(after_action(
                requires_login(plane, member, &id).await,
                &body,
            ))
        }
        Bare(body) => reply({
            let mut body = body;
            body["site_id"] = json!(id);
            body
        }),
        Timeout => scoped(json!({"status": "OPERATION_TIMEOUT", "data": {"effect": effect}})),
        Cancelled => scoped(json!({"status": "CANCELLED", "data": {"effect": effect}})),
        Busy => scoped(json!({"status": "BROWSER_BUSY"})),
        Gone | NotSent => scoped(json!({"status": "BROWSER_UNAVAILABLE"})),
        Done { body, .. } => {
            if body["status"] == "AUTH_REQUIRED" {
                return Some(after_action(
                    requires_login(plane, member, &id).await,
                    &body,
                ));
            }
            // An answer from a browser that has meanwhile ended or been taken over is not an answer.
            let still = plane
                .live_site(member, &id)
                .await
                .is_some_and(|live| live.ready);
            if !still {
                return Some(ended(effect, &body).map_or_else(unavailable, scoped));
            }
            let mut body = body;
            if let Err(code) = adopt(plane, member, &id, operation, &mut body).await {
                return Some(scoped(code));
            }
            if operation == "preview" {
                return Some(preview(body, &id, &page));
            }
            if body["data"]["stop_reason"] == "AUTH_REQUIRED" {
                body["login_url"] = json!(plane.link(&id));
            }
            scoped(body)
        }
    })
}

/// What a refusal for a held page says about the hold: who holds it (`read`, `action`, `batch`, or `unknown` when the
/// browser did not say) and for how long in milliseconds. `None` for every other outcome.
fn busy_refusal(outcome: &crate::tools::PageOutcome) -> Option<(String, u64)> {
    use crate::tools::PageOutcome::*;
    let body = match outcome {
        Done { body, .. } | Bare(body) => body,
        Busy => return Some(("unknown".to_owned(), 0)),
        _ => return None,
    };
    if body["status"] != "BROWSER_BUSY" {
        return None;
    }
    let data = &body["data"];
    Some((
        data["busy_by"].as_str().unwrap_or("unknown").to_owned(),
        data["busy_ms"].as_u64().unwrap_or(0),
    ))
}

/// The `file_ids` of every upload action in a call: those of an `act_ref` that uploads, and of each such step of a batch.
fn upload_lists<'a>(operation: &str, input: &'a mut Map<String, Value>) -> Vec<&'a mut Vec<Value>> {
    fn list(action: &mut Map<String, Value>) -> Option<&mut Vec<Value>> {
        if action.get("kind").and_then(Value::as_str) != Some("upload") {
            return None;
        }
        match action.get_mut("file_ids") {
            Some(Value::Array(ids)) => Some(ids),
            _ => None,
        }
    }
    match operation {
        "act_ref" => list(input).into_iter().collect(),
        "batch" => match input.get_mut("steps") {
            Some(Value::Array(steps)) => steps
                .iter_mut()
                .filter_map(|step| {
                    let step = step.as_object_mut()?;
                    if step.get("op").and_then(Value::as_str) != Some("act_ref") {
                        return None;
                    }
                    list(step.get_mut("args")?.as_object_mut()?)
                })
                .collect(),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    }
}

/// Puts the Core's own name back wherever the browser named one of the files it was lent.
fn restore_names(value: &mut Value, pairs: &[(String, String)]) {
    match value {
        Value::String(text) => {
            for (lent, own) in pairs {
                if text.contains(lent.as_str()) {
                    *text = text.replace(lent.as_str(), own);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|item| restore_names(item, pairs)),
        Value::Object(map) => map.values_mut().for_each(|item| restore_names(item, pairs)),
        _ => {}
    }
}

/// A call in the member's public Web context: no sign-in, no hand-over of control.
#[allow(clippy::too_many_arguments)]
async fn public_call(
    plane: &dyn Plane,
    member: &str,
    name: &str,
    operation: &str,
    input: Map<String, Value>,
    context: String,
    page: Option<String>,
    bounds: Bounds,
) -> BindingReply {
    let unavailable = || reply(json!({"status": "ROUTE_UNAVAILABLE"}));
    let Some(pages) = plane.pages(member, &context).await else {
        return unavailable();
    };
    let page = match &page {
        Some(page) if pages.contains(page) => page.clone(),
        None if pages.len() == 1 => pages[0].clone(),
        _ => return unavailable(),
    };
    let effect = if read_only(name, operation, &input) {
        "none"
    } else {
        "unknown"
    };
    let remaining = bounds
        .deadline
        .saturating_duration_since(Instant::now())
        .as_millis() as u64;
    // What goes with the address, for the site that takes the page over.
    let beside: Map<String, Value> = ["expect", "then_observe"]
        .into_iter()
        .filter_map(|key| Some((key.to_owned(), input.get(key)?.clone())))
        .collect();
    let outcome = plane
        .page_call(
            member,
            &context,
            crate::tools::PageCall {
                operation: operation.to_owned(),
                page: page.clone(),
                input: Value::Object(input),
                deadline_ms: remaining.saturating_sub(MARGIN_MS).max(1),
                cancellation: bounds.cancellation.clone(),
            },
        )
        .await;
    use crate::tools::PageOutcome::*;
    let scoped = |mut body: Value| {
        let facts = (name == "browser_navigate")
            .then(|| body.get("data").cloned())
            .flatten();
        let mut body = annotate(body.take(), &context, Some(&page));
        body["context_id"] = json!(context);
        if let Some(facts) = facts {
            body["facts"] = facts;
        }
        reply(body)
    };
    match outcome {
        Bare(mut body) => {
            body["site_id"] = json!(context);
            body["context_id"] = json!(context);
            reply(body)
        }
        Timeout => scoped(json!({"status": "OPERATION_TIMEOUT", "data": {"effect": effect}})),
        Cancelled => scoped(json!({"status": "CANCELLED", "data": {"effect": effect}})),
        Busy => scoped(json!({"status": "BROWSER_BUSY"})),
        Gone | NotSent => scoped(json!({"status": "BROWSER_UNAVAILABLE"})),
        Done { body, .. } => {
            // An answer from a context that has meanwhile ended is not an answer.
            if plane.public_context(member).await.as_deref() != Some(context.as_str()) {
                return ended(effect, &body).map_or_else(unavailable, scoped);
            }
            match body["registered_site_id"].as_str() {
                Some(site) => registered_redirect(plane, member, site, &body, beside, bounds).await,
                None => {
                    let mut body = body;
                    if let Err(code) = adopt(plane, member, &context, operation, &mut body).await {
                        return scoped(code);
                    }
                    if operation == "preview" {
                        return preview(body, &context, &page);
                    }
                    scoped(body)
                }
            }
        }
    }
}

/// The public page reached an origin the member has registered: the registered site's own browser takes the page.
async fn registered_redirect(
    plane: &dyn Plane,
    member: &str,
    site: &str,
    body: &Value,
    beside: Map<String, Value>,
    bounds: Bounds,
) -> BindingReply {
    let unavailable = || reply(json!({"status": "ROUTE_UNAVAILABLE"}));
    let Ok(sites) = plane.sites(member) else {
        return unavailable();
    };
    // The browser names one registration of the address. Which of several accounts there is meant is decided here.
    let lives = plane.lives(member).await;
    let open: Vec<&str> = lives.iter().map(|live| live.site.as_str()).collect();
    let named = sites.iter().find(|known| known.site_id.to_string() == site);
    let Some(address) = named.and_then(|site| url::Url::parse(&site.origin).ok()) else {
        return unavailable();
    };
    let chosen = match registered_site(&sites, &address, &open) {
        Ok(Some(chosen)) => chosen,
        Ok(None) => return unavailable(),
        Err(refusal) => return reply(refusal),
    };
    let site = chosen.as_str();
    let Some(record) = sites.iter().find(|known| known.site_id.to_string() == site) else {
        return unavailable();
    };
    let destination = body["registered_url"].as_str().and_then(public_web_url);
    if let Some(url) = destination.filter(|url| url.origin().ascii_serialization() == record.origin)
    {
        let mut arguments = json!({"site_id": site, "surface": "page", "url": url.as_str()});
        for (key, value) in beside {
            arguments[key] = value;
        }
        return Box::pin(page_tool(
            plane,
            member,
            "browser_navigate",
            arguments,
            bounds,
        ))
        .await
        .unwrap_or_else(unavailable);
    }
    if let Err(answer) = ready_site(plane, member, record).await {
        return answer;
    }
    let pages = plane.pages(member, site).await.unwrap_or_default();
    reply(json!({
        "status": "ROUTE_UNAVAILABLE", "site_id": site, "reason": "use_registered_context", "page_ids": pages,
    }))
}

/// A preview is a small JPEG the model can look at, with the facts about it beside it.
fn preview(mut body: Value, site: &str, page: &str) -> BindingReply {
    let image = body
        .as_object_mut()
        .and_then(|object| object.remove("image_base64"));
    if body["status"] != "OK" {
        return reply(annotate(body, site, Some(page)));
    }
    let valid = image
        .as_ref()
        .and_then(Value::as_str)
        .and_then(|encoded| STANDARD.decode(encoded).ok())
        .is_some_and(|bytes| {
            bytes.len() >= 4
                && bytes.len() <= PREVIEW_LIMIT
                && bytes[..2] == [0xff, 0xd8]
                && bytes[bytes.len() - 2..] == [0xff, 0xd9]
        });
    if !valid {
        return reply(annotate(
            json!({"status": "BROWSER_UNAVAILABLE"}),
            site,
            Some(page),
        ));
    }
    let facts = annotate(
        json!({"status": "OK", "data": body.get("data").cloned().unwrap_or(Value::Null)}),
        site,
        Some(page),
    );
    BindingReply::Result(json!({
        "isError": false,
        "content": [
            {"type": "image", "mimeType": "image/jpeg", "data": image.unwrap()},
            {"type": "text", "text": facts.to_string()},
        ],
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::{
        tests::{site, Fake},
        PageOutcome,
    };
    use reach_gateway::sites::Kind;
    use std::time::Duration;

    #[test]
    fn a_refusal_for_a_held_page_says_who_holds_it_and_for_how_long() {
        let held = |data: Value| PageOutcome::Done {
            body: json!({"status": "BROWSER_BUSY", "data": data}),
            pages: vec![],
        };
        assert_eq!(
            busy_refusal(&held(json!({"busy_by": "action", "busy_ms": 31200}))),
            Some(("action".to_owned(), 31200))
        );
        assert_eq!(
            busy_refusal(&held(json!({"hint": "reobserve"}))),
            Some(("unknown".to_owned(), 0)),
            "a browser that does not say is still counted"
        );
        assert_eq!(
            busy_refusal(&PageOutcome::Busy),
            Some(("unknown".to_owned(), 0))
        );
        assert_eq!(
            busy_refusal(&PageOutcome::Bare(json!({"status": "BROWSER_BUSY"}))),
            Some(("unknown".to_owned(), 0))
        );
        for other in [
            PageOutcome::Done {
                body: json!({"status": "OK"}),
                pages: vec![],
            },
            PageOutcome::Timeout,
            PageOutcome::Cancelled,
            PageOutcome::Gone,
        ] {
            assert_eq!(busy_refusal(&other), None);
        }
    }

    fn bounds() -> Bounds {
        Bounds {
            deadline: Instant::now() + Duration::from_secs(30),
            cancellation: CancellationToken::new(),
        }
    }

    async fn call(plane: &Fake, name: &str, arguments: Value) -> Value {
        match page_tool(plane, "alice", name, arguments, bounds())
            .await
            .expect("a page tool")
        {
            BindingReply::Status(value) => value,
            BindingReply::Result(value) => value,
        }
    }

    fn done(body: Value) -> PageOutcome {
        PageOutcome::Done {
            body,
            pages: vec!["p1".into()],
        }
    }

    fn open_site() -> (reach_gateway::sites::Site, Fake) {
        let docs = site("Docs", "https://docs.example", Kind::Generic, None);
        let plane = Fake::new(vec![docs.clone()])
            .with_live(true, false, &docs)
            .with_pages(&["p1"]);
        (docs, plane)
    }

    #[tokio::test]
    async fn only_page_tools_are_answered_here() {
        let plane = Fake::new(vec![]);
        for name in ["site_list", "artifact_fetch", "browser_unknown", "file_put"] {
            assert!(
                page_tool(&plane, "alice", name, json!({}), bounds())
                    .await
                    .is_none(),
                "{name}"
            );
        }
        assert!(is_page_tool("browser_observe") && !is_page_tool("browser_x"));
    }

    #[tokio::test]
    async fn a_result_is_stamped_with_its_site_and_page_and_its_artifacts_stay_inside_the_site() {
        let (docs, plane) = open_site();
        let plane = plane.then(done(json!({
            "status": "OK",
            "data": {
                "uri": "isoc-artifact://capture/abc",
                "tiles": [{"uri": "isoc-artifact://capture/t1"}, {"uri": "https://not-an-artifact"}],
                "downloads": [{"uri": "isoc-artifact://download/d1"}],
                "results": [{"data": {"uri": "isoc-artifact://upload/u1", "downloads": [{"uri": "isoc-artifact://download/d2"}]}}],
            },
            "resource_uri": "isoc-artifact://capture/abc",
            "continuation": {"id": "abc", "offset": 4},
        })));
        let result = call(
            &plane,
            "browser_capture",
            json!({"site_id": "Docs", "mode": "full"}),
        )
        .await;
        let site = docs.site_id.to_string();
        assert_eq!(result["status"], "OK");
        assert_eq!(result["site_id"], json!(site));
        assert_eq!(result["page_id"], "p1");
        assert_eq!(
            result["resource_uri"],
            format!("isoc-artifact://capture/{site}/abc")
        );
        assert_eq!(result["continuation"]["site_id"], json!(site));
        let data = &result["data"];
        assert_eq!(data["uri"], format!("isoc-artifact://capture/{site}/abc"));
        assert_eq!(
            data["tiles"][0]["uri"],
            format!("isoc-artifact://capture/{site}/t1")
        );
        assert_eq!(data["tiles"][0]["site_id"], json!(site));
        assert_eq!(data["tiles"][1]["uri"], "https://not-an-artifact");
        assert!(data["tiles"][1].get("site_id").is_none());
        assert_eq!(
            data["downloads"][0]["uri"],
            format!("isoc-artifact://download/{site}/d1")
        );
        assert_eq!(
            data["results"][0]["data"]["uri"],
            format!("isoc-artifact://upload/{site}/u1")
        );
        assert_eq!(
            data["results"][0]["data"]["downloads"][0]["uri"],
            format!("isoc-artifact://download/{site}/d2")
        );
        // The worker saw the operation, the page and the input without the routing handles.
        let calls = plane.world.lock().unwrap().page_calls.clone();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "capture");
        assert_eq!(calls[0].1, "p1");
        assert_eq!(calls[0].2, json!({"mode": "full"}));
        assert!(calls[0].3 >= 1 && calls[0].3 <= 30_000 - MARGIN_MS);
    }

    #[tokio::test]
    async fn the_site_and_page_a_caller_names_must_exist_and_be_open() {
        let (docs, plane) = open_site();
        let plane = plane.then(done(json!({"status": "OK"})));
        // A page alone names its site; an unknown page does not.
        let by_page = call(
            &plane,
            "browser_observe",
            json!({"page_id": "p1", "view": "overview"}),
        )
        .await;
        assert_eq!(by_page["site_id"], json!(docs.site_id));
        let unknown = call(&plane, "browser_observe", json!({"page_id": "zz"})).await;
        assert_eq!(unknown, json!({"status": "ROUTE_UNAVAILABLE"}));
        let wrong_page = call(
            &plane,
            "browser_observe",
            json!({"site_id": "Docs", "page_id": "zz"}),
        )
        .await;
        assert_eq!(wrong_page["status"], "ROUTE_UNAVAILABLE");
        assert_eq!(wrong_page["site_id"], json!(docs.site_id));
        // Several pages and no page named: the caller must say which.
        let busy = Fake::new(vec![docs.clone()])
            .with_live(true, false, &docs)
            .with_pages(&["a", "b"]);
        assert_eq!(
            call(&busy, "browser_observe", json!({})).await["status"],
            "ROUTE_UNAVAILABLE"
        );
        // Handles of the wrong shape.
        for bad in [
            json!({"site_id": 1}),
            json!({"page_id": 1}),
            json!({"site_id": "x".repeat(301)}),
        ] {
            assert_eq!(
                call(&plane, "browser_observe", bad.clone()).await,
                invalid(),
                "{bad}"
            );
        }
        let nothing = Fake::new(vec![]);
        assert_eq!(
            call(&nothing, "browser_observe", json!({})).await["status"],
            "SITE_REQUIRED"
        );
        assert_eq!(
            call(&nothing, "browser_observe", json!({"site_id": "x"})).await["status"],
            "SITE_UNAVAILABLE"
        );
        assert!(plane.world.lock().unwrap().page_calls.len() == 1);
    }

    #[tokio::test]
    async fn while_the_person_has_the_browser_the_ai_does_not_act() {
        let docs = site("Docs", "https://docs.example", Kind::Generic, None);
        let plane = Fake::new(vec![docs.clone()])
            .with_live(false, false, &docs)
            .with_pages(&["p1"])
            .then(done(json!({"status": "OK"})));
        // To wait or to look is answered in the same way, and at once: the person's control comes before the state of the page.
        for tool in ["browser_ready", "browser_observe", "browser_navigate"] {
            let result = call(&plane, tool, json!({"site_id": "Docs"})).await;
            assert_eq!(result["status"], "HUMAN_CONTROL", "{tool}");
            assert!(result["next"]
                .as_str()
                .unwrap()
                .starts_with("Wait until the person"));
        }
        let result = call(&plane, "browser_act_ref", json!({"site_id": "Docs"})).await;
        assert_eq!(result["status"], "HUMAN_CONTROL");
        assert_eq!(result["site_id"], json!(docs.site_id));
        assert!(result["control_url"].as_str().unwrap().contains("site_id="));
        assert!(plane.world.lock().unwrap().page_calls.is_empty());
        assert!(plane.world.lock().unwrap().opened.is_empty());
    }

    #[tokio::test]
    async fn a_closed_site_is_opened_and_a_person_who_must_sign_in_gets_the_link() {
        let docs = site("Docs", "https://docs.example", Kind::Generic, None);
        // Not signed in: the person gets the stable link and nothing runs.
        let plane = Fake::new(vec![docs.clone()]).answering(SiteActivation::Login("viewer".into()));
        let result = call(
            &plane,
            "browser_navigate",
            json!({"site_id": "Docs", "url": "https://docs.example/x"}),
        )
        .await;
        assert_eq!(result["status"], "AUTH_REQUIRED");
        assert_eq!(
            result["login_url"],
            format!(
                "https://reach.example/native-login/site-add?site_id={}",
                docs.site_id
            )
        );
        assert!(plane.world.lock().unwrap().page_calls.is_empty());
        // The saved sign-in is restored: the site opens ready and the operation runs.
        let plane = Fake::new(vec![docs.clone()])
            .with_pages(&["p1"])
            .then(done(json!({"status": "OK"})));
        assert_eq!(
            call(&plane, "browser_ready", json!({"site_id": "Docs"})).await["status"],
            "OK"
        );
        assert_eq!(plane.world.lock().unwrap().opened.len(), 1);
        assert_eq!(plane.world.lock().unwrap().page_calls.len(), 1);
        // An open site is not opened again.
        let (_, open) = open_site();
        let open = open.then(done(json!({"status": "OK"})));
        call(&open, "browser_ready", json!({})).await;
        assert!(open.world.lock().unwrap().opened.is_empty());
        // A refusal to open is passed on.
        let refused = Fake::new(vec![docs.clone()]).answering(SiteActivation::SiteBusy);
        let result = call(&refused, "browser_observe", json!({"site_id": "Docs"})).await;
        assert_eq!(result["status"], "SITE_BUSY");
        assert_eq!(result["site_id"], json!(docs.site_id));
    }

    #[tokio::test]
    async fn a_page_that_asks_for_a_sign_in_the_browser_cannot_honour_sends_the_person_to_the_link()
    {
        let (docs, plane) = open_site();
        let plane = plane.then(done(json!({"status": "AUTH_REQUIRED"})));
        let result = call(&plane, "browser_observe", json!({"site_id": "Docs"})).await;
        assert_eq!(result["status"], "AUTH_REQUIRED");
        assert!(result["login_url"]
            .as_str()
            .unwrap()
            .ends_with(&docs.site_id.to_string()));
        let (_, bare) = open_site();
        let bare = bare.then(PageOutcome::Bare(json!({"status": "AUTH_REQUIRED"})));
        let result = call(&bare, "browser_observe", json!({})).await;
        assert_eq!(result["status"], "AUTH_REQUIRED");
        assert!(
            result["login_url"].as_str().unwrap().contains("site_id="),
            "{result}"
        );
        let (_, acting) = open_site();
        let acting = acting.then(done(
            json!({"status":"AUTH_REQUIRED","data":{"effect":"unknown","secret":"protected"}}),
        ));
        let result = call(&acting, "browser_scroll", json!({"pixels":100})).await;
        assert_eq!(result["data"]["effect"], "unknown");
        assert!(result["login_url"].is_string());
        assert!(!result.to_string().contains("protected"));
        // Any other bare answer is passed on, labelled with its site.
        let (docs, other) = open_site();
        let other = other.then(PageOutcome::Bare(json!({"status": "INVALID_INPUT"})));
        let result = call(&other, "browser_observe", json!({})).await;
        assert_eq!(
            result,
            json!({"status": "INVALID_INPUT", "site_id": docs.site_id})
        );
    }

    #[tokio::test]
    async fn a_failed_call_is_reported_with_what_it_may_have_done() {
        // A read cannot have changed anything; an action that timed out may have.
        let (_, plane) = open_site();
        let plane = plane.then(PageOutcome::Timeout).then(PageOutcome::Timeout);
        let read = call(&plane, "browser_observe", json!({})).await;
        assert_eq!(read["status"], "OPERATION_TIMEOUT");
        assert_eq!(read["data"]["effect"], "none");
        assert_eq!(read["page_id"], "p1");
        let act = call(&plane, "browser_act_ref", json!({})).await;
        assert_eq!(act["data"]["effect"], "unknown");
        let (_, plane) = open_site();
        let plane = plane
            .then(PageOutcome::Timeout)
            .then(PageOutcome::Busy)
            .then(PageOutcome::Gone)
            .then(PageOutcome::Cancelled);
        let status_check = call(&plane, "browser_dialog", json!({"action": "status"})).await;
        assert_eq!(
            status_check["data"]["effect"], "none",
            "a dialog status is a read"
        );
        assert_eq!(
            call(&plane, "browser_observe", json!({})).await["status"],
            "BROWSER_BUSY"
        );
        assert_eq!(
            call(&plane, "browser_observe", json!({})).await["status"],
            "BROWSER_UNAVAILABLE"
        );
        assert_eq!(
            call(&plane, "browser_act_ref", json!({})).await["status"],
            "CANCELLED"
        );
    }

    #[tokio::test]
    async fn a_missing_download_does_not_discard_other_steps() {
        let (_, plane) = open_site();
        let steps: Vec<_> = ["first", "lost", "last"]
            .map(|id| json!({"data":{"id":id,"uri":format!("isoc-artifact://download/{id}")}}))
            .into();
        let plane = plane
            .with_store()
            .worker_download("first", "one.txt", "text/plain", vec![1])
            .worker_download("last", "two.txt", "text/plain", vec![2])
            .then(done(json!({"status":"OK","data":{"results":steps}})));
        let result = call(&plane, "browser_act_ref", json!({"site_id":"Docs"})).await;
        assert_eq!(result["data"]["artifacts_not_kept"], 1, "{result}");
        let steps = &result["data"]["results"];
        assert_eq!(steps[1]["data"], json!({"artifact_status":"NOT_OBSERVED"}));
        for i in [0, 2] {
            assert!(steps[i]["data"]["sha256"].is_string(), "{result}");
        }
    }

    #[tokio::test]
    async fn a_file_that_could_not_be_taken_over_does_not_take_the_rest_of_the_answer_with_it() {
        let named = |id: &str| json!({"id": id, "uri": format!("isoc-artifact://download/{id}"), "name": "a.txt"});
        let (docs, plane) = open_site();
        let plane = plane
            .with_store()
            .worker_download("d1", "a.txt", "text/plain", b"abc".to_vec())
            .then(done(
                json!({"status": "OK", "data": {"effect": "dispatched",
                "downloads": [named("d1"), named("lost")]}}),
            ));
        let result = call(&plane, "browser_act_ref", json!({"site_id": "Docs"})).await;
        assert_eq!(result["status"], "OK", "{result}");
        assert_eq!(result["data"]["effect"], "dispatched");
        assert_eq!(result["data"]["artifacts_not_kept"], 1);
        let downloads = result["data"]["downloads"].as_array().unwrap();
        assert_eq!(downloads[0]["name"], "a.txt");
        assert!(downloads[0]["uri"]
            .as_str()
            .unwrap()
            .contains(&docs.site_id.to_string()));
        assert_eq!(
            downloads[1],
            json!({"name": "a.txt", "artifact_status": "NOT_OBSERVED"}),
            "no address nobody can open"
        );
        // A capture is nothing but its picture.
        let (_, plane) = open_site();
        let plane = plane.with_store().then(done(json!({"status": "OK", "data":
            {"id": "gone", "uri": "isoc-artifact://capture/gone"}})));
        let result = call(&plane, "browser_capture", json!({"site_id": "Docs"})).await;
        assert_eq!(result["status"], "NOT_OBSERVED", "{result}");
    }

    #[tokio::test]
    async fn an_answer_from_a_browser_that_ended_meanwhile_is_not_delivered() {
        let (docs, plane) = open_site();
        let plane = plane.then(done(json!({"status": "OK", "data": {"secret": 1}})));
        plane.world.lock().unwrap().end_on_call = true;
        let result = call(&plane, "browser_observe", json!({"site_id": "Docs"})).await;
        assert_eq!(
            result,
            json!({"status": "ROUTE_UNAVAILABLE", "site_id": docs.site_id})
        );
        // What was done on the page before it ended is said, without anything the page showed.
        let (docs, plane) = open_site();
        let plane = plane.then(done(
            json!({"status": "OK", "data": {"secret": 1, "effect": "dispatched"}}),
        ));
        plane.world.lock().unwrap().end_on_call = true;
        let result = call(&plane, "browser_act_ref", json!({"site_id": "Docs"})).await;
        assert_eq!(
            result,
            json!({"status": "OUTCOME_UNKNOWN", "site_id": docs.site_id, "page_id": "p1",
                "data": {"effect": "dispatched", "reason": "browser_ended", "reported_status": "OK"}})
        );
    }

    use crate::tools::tests::png;

    #[tokio::test]
    async fn the_core_takes_over_every_capture_and_download_a_result_names_once() {
        let docs = site("Docs", "https://docs.example", Kind::Generic, None);
        let plane = Fake::new(vec![docs.clone()])
            .with_live(true, false, &docs)
            .with_pages(&["p1"])
            .with_store()
            .worker_capture("w1", png(5, 4, 300))
            .worker_capture("w2", png(6, 6, 300))
            .worker_download("d1", "report.csv", "text/csv", b"a,b\n1,2\n".to_vec());
        let plane = plane.then(done(json!({
            "status": "OK",
            "data": {
                "id": "w1", "uri": "isoc-artifact://capture/w1", "bytes": 1,
                "tiles": [{"id": "w2", "uri": "isoc-artifact://capture/w2"}, {"id": "w1", "uri": "isoc-artifact://capture/w1"}],
                "downloads": [{"id": "d1", "uri": "isoc-artifact://download/d1", "name": "report.csv"},
                              {"id": "u9", "uri": "isoc-artifact://upload/u9"},
                              {"uri": "isoc-artifact://download/nameless"}],
                "results": [{"data": {"id": "d1", "uri": "isoc-artifact://download/d1"}}],
            },
        })));
        let result = call(&plane, "browser_capture", json!({"site_id": "Docs"})).await;
        assert_eq!(result["status"], "OK", "{result}");
        let site = docs.site_id.to_string();
        let data = &result["data"];
        let (first, second) = (
            data["id"].as_str().unwrap(),
            data["tiles"][0]["id"].as_str().unwrap(),
        );
        assert!(
            first.starts_with("cccccccc-") && second.starts_with("cccccccc-") && first != second
        );
        // The same worker artifact named twice is one artifact of the Core.
        assert_eq!(data["tiles"][1]["id"], json!(first));
        assert_eq!(data["id"], data["tiles"][1]["id"]);
        assert_eq!(
            data["uri"],
            format!("isoc-artifact://capture/{site}/{first}")
        );
        assert_eq!(
            data["bytes"], 300,
            "size and digest are the store's, not the worker's claim"
        );
        assert!(data["sha256"].is_string() && data["expires_at"].is_string());
        assert_eq!(data["downloads"][0]["id"], data["results"][0]["data"]["id"]);
        assert_eq!(data["downloads"][0]["name"], "report.csv");
        // What is not a capture or a download of the worker stays as it was.
        assert_eq!(
            data["downloads"][1],
            json!({"id": "u9", "uri": format!("isoc-artifact://upload/{site}/u9"), "site_id": site, "page_id": "p1"})
        );
        let calls = plane.store_calls.lock().unwrap().clone();
        let mut taken: Vec<_> = calls
            .iter()
            .filter(|call| call.starts_with("adopt"))
            .cloned()
            .collect();
        taken.sort();
        assert_eq!(taken, ["adopt d1", "adopt w1", "adopt w2"]);
        // And the client can read what the result names, by the Core's own identity.
        let fetched = crate::artifacts::artifact_tool(
            &plane,
            "alice",
            "artifact_fetch",
            json!({"id": first}),
        )
        .await
        .unwrap();
        let BindingReply::Result(fetched) = fetched else {
            panic!("a result")
        };
        assert_eq!(fetched["content"][0]["resource"]["mimeType"], "image/png");
    }

    #[tokio::test]
    async fn a_result_the_core_cannot_take_over_is_not_delivered_as_if_it_could() {
        let docs = site("Docs", "https://docs.example", Kind::Generic, None);
        let named =
            json!({"status": "OK", "data": {"id": "w1", "uri": "isoc-artifact://capture/w1"}});
        // The worker no longer holds it.
        let plane = Fake::new(vec![docs.clone()])
            .with_live(true, false, &docs)
            .with_pages(&["p1"])
            .with_store()
            .then(done(named.clone()));
        let gone = call(&plane, "browser_capture", json!({})).await;
        assert_eq!(gone["status"], "NOT_OBSERVED", "{gone}");
        assert!(gone.get("data").is_none());
        // The Core has no store for the browser.
        let plane = Fake::new(vec![docs.clone()])
            .with_live(true, false, &docs)
            .with_pages(&["p1"])
            .then(done(named));
        assert_eq!(
            call(&plane, "browser_capture", json!({})).await["status"],
            "ARTIFACT_UNAVAILABLE"
        );
    }

    /// A file of the member's, staged in the Core's store as an upload; the store's id for it.
    async fn staged(plane: &Fake, name: &str, content: &[u8]) -> String {
        let upload = format!("11111111-1111-4111-8111-{:012x}", content.len());
        let chunk = json!({
            "upload_id": upload, "name": name, "mime_type": "text/plain", "total_bytes": content.len(),
            "sha256": crate::tools::tests::hex(content), "offset": 0, "data_base64": STANDARD.encode(content),
        });
        let put = crate::artifacts::artifact_tool(plane, "alice", "file_put", chunk)
            .await
            .unwrap();
        let (BindingReply::Status(put) | BindingReply::Result(put)) = put;
        assert_eq!(put["status"], "OK", "{put}");
        put["data"]["id"].as_str().unwrap().to_owned()
    }

    fn upload(files: &[&str]) -> Value {
        json!({"kind": "upload", "revision": "r", "ref": "e", "file_ids": files})
    }

    #[tokio::test]
    async fn a_file_the_browser_uploads_is_lent_for_the_call_and_named_by_the_cores_id_afterwards()
    {
        let (_, plane) = open_site();
        let plane = plane.with_store();
        let first = staged(&plane, "a.txt", b"alpha").await;
        let second = staged(&plane, "bb.txt", b"beta!!").await;
        let (one, two) = (
            crate::tools::tests::lent_id(1),
            crate::tools::tests::lent_id(2),
        );
        let plane = plane.then(done(json!({
            "status": "OK",
            "data": {"outcome": "FILES_ATTACHED", "files": [
                {"id": one, "name": "a.txt", "uri": format!("isoc-artifact://upload/{one}")},
                {"id": two, "name": "bb.txt"}]},
        })));
        let result = call(
            &plane,
            "browser_act_ref",
            upload(&[&first, &second, &first]),
        )
        .await;
        assert_eq!(result["status"], "OK", "{result}");
        // The browser saw its own names for what it was lent, once each; the caller is told the Core's names.
        let seen = plane.world.lock().unwrap().page_calls.clone();
        assert_eq!(seen[0].2["file_ids"], json!([one, two, one]));
        let files = &result["data"]["files"];
        assert_eq!(
            (files[0]["id"].clone(), files[1]["id"].clone()),
            (json!(first), json!(second))
        );
        // The file list is not an artifact list of the result, so (as in the Node server) its URIs are not site-qualified.
        assert_eq!(files[0]["uri"], format!("isoc-artifact://upload/{first}"));
        let calls = plane.store_calls.lock().unwrap().clone();
        let lent: Vec<_> = calls
            .iter()
            .filter(|call| !call.starts_with("put") || call.contains(&one) || call.contains(&two))
            .cloned()
            .collect();
        let lend = lent.iter().filter(|call| call.starts_with("lend")).count();
        assert_eq!(lend, 1, "{calls:?}");
        assert!(
            lent.contains(&format!("lend {first},{second}")),
            "{calls:?}"
        );
        for id in [&one, &two] {
            assert!(
                lent.contains(&format!("put {id}")) && lent.contains(&format!("drop {id}")),
                "{calls:?}"
            );
        }
    }

    #[tokio::test]
    async fn the_uploads_of_each_step_of_a_batch_are_lent_and_an_ordinary_call_lends_nothing() {
        let (_, plane) = open_site();
        let plane = plane.with_store();
        let file = staged(&plane, "a.txt", b"alpha").await;
        let lent = crate::tools::tests::lent_id(1);
        let plane = plane
            .then(done(json!({"status": "OK", "data": {"results": []}})))
            .then(done(json!({"status": "OK"})));
        let steps = json!({"steps": [
            {"op": "act_ref", "args": upload(&[&file])},
            {"op": "act_ref", "args": {"kind": "click", "revision": "r", "ref": "e", "file_ids": ["left-alone"]}},
            {"op": "observe", "args": {"kind": "upload", "file_ids": ["not-an-upload"]}},
        ]});
        assert_eq!(call(&plane, "browser_batch", steps).await["status"], "OK");
        assert_eq!(
            call(
                &plane,
                "browser_act_ref",
                json!({"kind": "click", "revision": "r", "ref": "e"})
            )
            .await["status"],
            "OK"
        );
        let seen = plane.world.lock().unwrap().page_calls.clone();
        assert_eq!(seen[0].2["steps"][0]["args"]["file_ids"], json!([lent]));
        assert_eq!(
            seen[0].2["steps"][1]["args"]["file_ids"],
            json!(["left-alone"]),
            "only an upload names files"
        );
        assert_eq!(
            seen[0].2["steps"][2]["args"]["file_ids"],
            json!(["not-an-upload"]),
            "only an act_ref uploads"
        );
        let calls = plane.store_calls.lock().unwrap().clone();
        assert_eq!(
            calls.iter().filter(|call| call.starts_with("lend")).count(),
            1,
            "{calls:?}"
        );
    }

    #[tokio::test]
    async fn an_upload_that_cannot_be_lent_is_not_attempted() {
        let (_, plane) = open_site();
        let plane = plane.with_store().then(done(json!({"status": "OK"})));
        let file = staged(&plane, "a.txt", b"alpha").await;
        // A file the Core does not hold.
        let unknown = "dddddddd-2222-4222-8222-000000000001";
        let refused = call(&plane, "browser_act_ref", upload(&[&file, unknown])).await;
        assert_eq!(refused["status"], "NOT_OBSERVED", "{refused}");
        // A browser that refuses what it is lent: nothing is left with it and the page is not asked.
        *plane.lend_refused.lock().unwrap() = Some("FILE_HASH_MISMATCH".into());
        let refused = call(&plane, "browser_act_ref", upload(&[&file])).await;
        assert_eq!(refused["status"], "FILE_HASH_MISMATCH", "{refused}");
        *plane.lend_refused.lock().unwrap() = Some("NO_ID".into());
        let nameless = call(&plane, "browser_act_ref", upload(&[&file])).await;
        assert_eq!(nameless["status"], "UPLOAD_FAILED", "{nameless}");
        // Names that are no names.
        let bad = call(
            &plane,
            "browser_act_ref",
            json!({"kind": "upload", "file_ids": [7]}),
        )
        .await;
        assert_eq!(bad, crate::tools::invalid());
        assert!(plane.world.lock().unwrap().page_calls.is_empty());
    }

    #[tokio::test]
    async fn lent_files_stay_with_a_browser_that_may_still_be_reading_them() {
        let (_, plane) = open_site();
        let plane = plane.with_store().then(PageOutcome::Timeout);
        let file = staged(&plane, "a.txt", b"alpha").await;
        let answer = call(&plane, "browser_act_ref", upload(&[&file])).await;
        assert_eq!(answer["status"], "OPERATION_TIMEOUT");
        let calls = plane.store_calls.lock().unwrap().clone();
        assert!(
            calls.iter().all(|call| !call.starts_with("drop")),
            "{calls:?}"
        );
        // Any other end gives them back, a refusal of the page included.
        let plane = plane.then(PageOutcome::Busy);
        let answer = call(&plane, "browser_act_ref", upload(&[&file])).await;
        assert_eq!(answer["status"], "BROWSER_BUSY");
        let calls = plane.store_calls.lock().unwrap().clone();
        assert_eq!(
            calls.iter().filter(|call| call.starts_with("drop")).count(),
            1,
            "{calls:?}"
        );
    }

    fn jpeg(extra: usize) -> String {
        let mut bytes = vec![0xff, 0xd8];
        bytes.extend(std::iter::repeat_n(7u8, extra));
        bytes.extend([0xff, 0xd9]);
        STANDARD.encode(bytes)
    }

    use crate::tools::tests::PUBLIC;

    fn stamped(body: &Value) -> (Value, Value) {
        (body["site_id"].clone(), body["page_id"].clone())
    }

    #[tokio::test]
    async fn a_public_address_opens_the_public_context_and_its_result_is_stamped_with_it() {
        let plane = Fake::new(vec![]).then(done(json!({
            "status": "OK", "data": {"title": "Example", "url": "https://example.org/"},
        })));
        let result = call(
            &plane,
            "browser_navigate",
            json!({"url": "https://example.org/"}),
        )
        .await;
        assert_eq!(result["status"], "OK", "{result}");
        assert_eq!(result["site_id"], PUBLIC);
        assert_eq!(result["context_id"], PUBLIC);
        assert_eq!(result["page_id"], "w1");
        assert_eq!(result["facts"], result["data"]);
        assert_eq!(result["facts"]["title"], "Example");
        let world = plane.world.lock().unwrap();
        assert_eq!(world.public_opened, 1);
        assert!(world.opened.is_empty(), "no registered site is opened");
        let (operation, page, input, _) = &world.page_calls[0];
        assert_eq!((operation.as_str(), page.as_str()), ("navigate", "w1"));
        assert_eq!(
            *input,
            json!({"url": "https://example.org/", "surface": "page"})
        );
    }

    #[tokio::test]
    async fn a_navigation_to_an_address_takes_the_look_that_goes_with_it() {
        let (docs, plane) = open_site();
        let answer = || done(json!({"status": "OK", "data": {}, "observation": {"status": "OK"}}));
        let plane = plane
            .then(answer())
            .then(answer())
            .then(done(json!({"status": "AUTH_REQUIRED",
                "registered_site_id": docs.site_id, "registered_url": "https://docs.example/b"})))
            .then(answer());
        let look = json!({"view": "rows", "limit": 50});
        for (url, site) in [
            ("https://example.org/", json!(PUBLIC)),
            ("https://docs.example/a", json!(docs.site_id)),
            // A public page that leads to a registered site is opened there, and looked at there.
            ("https://example.org/b", json!(docs.site_id)),
        ] {
            let result = call(
                &plane,
                "browser_navigate",
                json!({"url": url, "then_observe": look}),
            )
            .await;
            assert_eq!(result["status"], "OK", "{url} {result}");
            assert_eq!(result["site_id"], site, "{url} {result}");
            assert_eq!(result["observation"]["status"], "OK", "{url} {result}");
        }
        let world = plane.world.lock().unwrap();
        assert_eq!(world.page_calls.len(), 4);
        for (_, _, input, _) in &world.page_calls {
            assert_eq!(input["then_observe"], look, "{input}");
        }
    }

    #[tokio::test]
    async fn only_navigation_carries_facts_and_other_results_keep_their_data() {
        let plane = Fake::new(vec![])
            .with_public(&["w1"])
            .then(done(json!({"status": "OK", "data": {"nodes": 3}})));
        let result = call(&plane, "browser_observe", json!({})).await;
        assert_eq!(stamped(&result), (json!(PUBLIC), json!("w1")));
        assert!(result.get("facts").is_none(), "{result}");
        assert_eq!(result["data"]["nodes"], 3);
    }

    #[tokio::test]
    async fn an_address_of_a_registered_origin_goes_to_the_registered_site() {
        let (docs, plane) = open_site();
        let plane = plane
            .with_public(&["w1"])
            .then(done(json!({"status": "OK", "data": {}})));
        let result = call(
            &plane,
            "browser_navigate",
            json!({"url": "https://docs.example/a?b=1"}),
        )
        .await;
        assert_eq!(result["status"], "OK", "{result}");
        assert_eq!(result["site_id"], json!(docs.site_id));
        assert!(result.get("context_id").is_none());
        {
            let world = plane.world.lock().unwrap();
            assert_eq!(world.public_opened, 0);
            assert_eq!(world.page_calls[0].1, "p1");
        }
        // Another origin that merely contains the registered host is not that site.
        let other = call(
            &plane,
            "browser_navigate",
            json!({"url": "https://docs.example.evil.test/"}),
        )
        .await;
        assert_eq!(other["site_id"], PUBLIC, "{other}");
    }

    #[tokio::test]
    async fn a_batch_is_public_when_it_starts_with_a_public_navigation() {
        let (docs, plane) = open_site();
        let steps_public = json!({"steps": [
            {"op": "navigate", "args": {"url": "https://example.org/"}},
            {"op": "observe", "args": {}},
        ]});
        let plane = plane
            .then(done(json!({"status": "OK", "data": {}})))
            .then(done(json!({"status": "OK", "data": {}})));
        let result = call(&plane, "browser_batch", steps_public).await;
        assert_eq!(result["site_id"], PUBLIC, "{result}");
        let steps_registered = json!({"steps": [
            {"op": "navigate", "args": {"url": "https://docs.example/"}},
        ]});
        let result = call(&plane, "browser_batch", steps_registered).await;
        assert_eq!(result["site_id"], json!(docs.site_id), "{result}");
        // A batch that does not begin with a navigation stays where the browser is open.
        let not_first = json!({"steps": [
            {"op": "observe", "args": {}},
            {"op": "navigate", "args": {"url": "https://example.org/"}},
        ]});
        let plane = Fake::new(vec![]).then(done(json!({"status": "OK"})));
        let result = call(&plane, "browser_batch", not_first).await;
        assert_ne!(result["site_id"], PUBLIC, "{result}");
        assert_eq!(plane.world.lock().unwrap().public_opened, 0);
    }

    #[tokio::test]
    async fn the_names_of_a_call_decide_which_browser_takes_it() {
        let (docs, plane) = open_site();
        let plane = plane
            .with_public(&["w1", "w2"])
            .then(done(json!({"status": "OK"})))
            .then(done(json!({"status": "OK"})))
            .then(done(json!({"status": "OK"})))
            .then(done(json!({"status": "OK"})));
        // A page names its owner.
        let public = call(&plane, "browser_observe", json!({"page_id": "w2"})).await;
        assert_eq!(stamped(&public), (json!(PUBLIC), json!("w2")));
        let registered = call(&plane, "browser_observe", json!({"page_id": "p1"})).await;
        assert_eq!(stamped(&registered), (json!(docs.site_id), json!("p1")));
        // The context's own identifier names it.
        let by_context = call(
            &plane,
            "browser_observe",
            json!({"site_id": PUBLIC, "page_id": "w1"}),
        )
        .await;
        assert_eq!(stamped(&by_context), (json!(PUBLIC), json!("w1")));
        // A page nobody has open is not routed anywhere.
        let nowhere = call(&plane, "browser_observe", json!({"page_id": "zz"})).await;
        assert_eq!(nowhere["status"], "ROUTE_UNAVAILABLE");
        let empty = Fake::new(vec![]);
        let nowhere = call(&empty, "browser_observe", json!({"page_id": "zz"})).await;
        assert_eq!(nowhere["status"], "ROUTE_UNAVAILABLE");
        // A navigation of a named page of the context stays on that page.
        let plane = plane
            .then(done(json!({"status": "OK", "data": {}})))
            .then(done(json!({"status": "OK", "data": {}})));
        let moved = call(
            &plane,
            "browser_navigate",
            json!({"page_id": "w2", "url": "https://example.org/"}),
        )
        .await;
        assert_eq!(stamped(&moved), (json!(PUBLIC), json!("w2")), "{moved}");
        let moved = call(
            &plane,
            "browser_navigate",
            json!({"site_id": PUBLIC, "page_id": "w2", "url": "https://example.org/"}),
        )
        .await;
        assert_eq!(stamped(&moved), (json!(PUBLIC), json!("w2")), "{moved}");
        // When both browsers have a page of that name, the open registered site's page is meant.
        let (docs2, both) = open_site();
        let both = both
            .with_public(&["p1"])
            .then(done(json!({"status": "OK"})));
        let owned = call(&both, "browser_observe", json!({"page_id": "p1"})).await;
        assert_eq!(
            stamped(&owned),
            (json!(docs2.site_id), json!("p1")),
            "{owned}"
        );
        // A context with two pages needs the page named.
        let ambiguous = call(&plane, "browser_observe", json!({"site_id": PUBLIC})).await;
        assert_eq!(ambiguous["status"], "ROUTE_UNAVAILABLE", "{ambiguous}");
        // A page of the other browser is not a page of the one named.
        let crossed = call(
            &plane,
            "browser_observe",
            json!({"site_id": PUBLIC, "page_id": "p1"}),
        )
        .await;
        assert_eq!(crossed["status"], "ROUTE_UNAVAILABLE", "{crossed}");
        let last = call(&plane, "browser_observe", json!({"site_id": "Docs"})).await;
        assert_eq!(stamped(&last), (json!(docs.site_id), json!("p1")));
    }

    #[tokio::test]
    async fn with_nothing_named_and_no_registered_site_open_the_public_context_is_the_browser() {
        let plane = Fake::new(vec![])
            .with_public(&["w1"])
            .then(done(json!({"status": "OK"})));
        let result = call(&plane, "browser_observe", json!({})).await;
        assert_eq!(stamped(&result), (json!(PUBLIC), json!("w1")));
        // With a registered site open, the registered site is.
        let (docs, plane) = open_site();
        let plane = plane
            .with_public(&["w1"])
            .then(done(json!({"status": "OK"})));
        let result = call(&plane, "browser_observe", json!({})).await;
        assert_eq!(stamped(&result), (json!(docs.site_id), json!("p1")));
        // With no context and no site the call is refused as before.
        let none = Fake::new(vec![]);
        assert_eq!(
            call(&none, "browser_observe", json!({})).await["status"],
            "SITE_REQUIRED"
        );
    }

    #[tokio::test]
    async fn an_address_that_is_not_a_public_web_address_is_refused_before_anything_opens() {
        let plane = Fake::new(vec![]);
        for arguments in [
            json!({"url": "ftp://example.org/"}),
            json!({"url": "https://user:pw@example.org/"}),
            json!({"url": "https://example.org/", "surface": "frame"}),
            json!({"url": "https://example.org/", "extra": true}),
            json!({"url": 7}),
        ] {
            let result = call(&plane, "browser_navigate", arguments.clone()).await;
            assert_eq!(result["status"], "INVALID_INPUT", "{arguments}");
        }
        assert_eq!(plane.world.lock().unwrap().public_opened, 0);
        // What opening the context answers is what the caller is told.
        for refusal in ["AUTH_REQUIRED", "LIMIT_EXCEEDED", "BROWSER_UNAVAILABLE"] {
            let plane = Fake::new(vec![]);
            plane.world.lock().unwrap().public_refusal = Some(refusal);
            let result = call(
                &plane,
                "browser_navigate",
                json!({"url": "https://example.org/"}),
            )
            .await;
            assert_eq!(result["status"], refusal);
            assert!(plane.world.lock().unwrap().page_calls.is_empty());
        }
    }

    #[tokio::test]
    async fn a_public_page_that_reaches_a_registered_origin_is_taken_by_the_registered_site() {
        let (docs, plane) = open_site();
        let plane = plane
            .with_public(&["w1"])
            .then(done(json!({
                "status": "REGISTERED_SITE",
                "registered_site_id": docs.site_id.to_string(),
                "registered_url": "https://docs.example/inside",
            })))
            .then(done(
                json!({"status": "OK", "data": {"url": "https://docs.example/inside"}}),
            ));
        let result = call(
            &plane,
            "browser_navigate",
            json!({"site_id": PUBLIC, "page_id": "w1", "url": "https://example.org/hop"}),
        )
        .await;
        assert_eq!(result["status"], "OK", "{result}");
        assert_eq!(result["site_id"], json!(docs.site_id));
        let world = plane.world.lock().unwrap();
        assert_eq!(world.page_calls.len(), 2);
        assert_eq!(world.page_calls[1].0, "navigate");
        assert_eq!(world.page_calls[1].1, "p1");
        assert_eq!(world.page_calls[1].2["url"], "https://docs.example/inside");
    }

    #[tokio::test]
    async fn a_public_page_on_a_registered_origin_without_an_address_asks_for_the_registered_context(
    ) {
        let (docs, plane) = open_site();
        let plane = plane.with_public(&["w1"]).then(done(json!({
            "status": "REGISTERED_SITE",
            "registered_site_id": docs.site_id.to_string(),
        })));
        let result = call(&plane, "browser_observe", json!({"page_id": "w1"})).await;
        assert_eq!(result["status"], "ROUTE_UNAVAILABLE", "{result}");
        assert_eq!(result["reason"], "use_registered_context");
        assert_eq!(result["site_id"], json!(docs.site_id));
        assert_eq!(result["page_ids"], json!(["p1"]));
        // An address that is not on the registered site's origin is not navigated to under that site.
        let (docs, plane) = open_site();
        let plane = plane
            .with_public(&["w1"])
            .then(done(json!({
                "status": "REGISTERED_SITE",
                "registered_site_id": docs.site_id.to_string(),
                "registered_url": "https://elsewhere.example/x",
            })))
            .then(done(json!({"status": "OK", "data": {}})));
        let result = call(&plane, "browser_observe", json!({"page_id": "w1"})).await;
        assert_eq!(result["status"], "ROUTE_UNAVAILABLE", "{result}");
        assert_eq!(result["reason"], "use_registered_context");
        assert_eq!(plane.world.lock().unwrap().page_calls.len(), 1);
        // A registered site that is not a site of the member is not reached.
        let (_, plane) = open_site();
        let plane = plane.with_public(&["w1"]).then(done(json!({
            "status": "REGISTERED_SITE",
            "registered_site_id": "ffffffff-ffff-4fff-8fff-ffffffffffff",
        })));
        let result = call(&plane, "browser_observe", json!({"page_id": "w1"})).await;
        assert_eq!(result["status"], "ROUTE_UNAVAILABLE");
        assert!(result.get("reason").is_none(), "{result}");
    }

    #[tokio::test]
    async fn an_answer_of_a_context_that_ended_meanwhile_is_not_delivered() {
        let plane = Fake::new(vec![])
            .with_public(&["w1"])
            .then(done(json!({"status": "OK", "data": {"secret": 1}})));
        plane.world.lock().unwrap().end_on_call = true;
        let result = call(&plane, "browser_observe", json!({})).await;
        assert_eq!(result["status"], "ROUTE_UNAVAILABLE", "{result}");
        assert!(result.get("data").is_none());
        let plane = Fake::new(vec![])
            .with_public(&["w1"])
            .then(done(json!({"status": "OK", "data": {"secret": 1}})));
        plane.world.lock().unwrap().end_on_call = true;
        let result = call(&plane, "browser_act_ref", json!({})).await;
        assert_eq!(result["status"], "OUTCOME_UNKNOWN", "{result}");
        assert!(result["data"].get("secret").is_none());
    }

    #[tokio::test]
    async fn the_public_outcomes_carry_the_context_and_say_whether_the_page_may_have_changed() {
        let plane = Fake::new(vec![])
            .with_public(&["w1"])
            .then(PageOutcome::Timeout)
            .then(PageOutcome::Cancelled)
            .then(PageOutcome::Busy)
            .then(PageOutcome::Gone)
            .then(PageOutcome::Timeout);
        let timeout = call(&plane, "browser_observe", json!({})).await;
        assert_eq!(timeout["status"], "OPERATION_TIMEOUT");
        assert_eq!(timeout["data"]["effect"], "none");
        assert_eq!(stamped(&timeout), (json!(PUBLIC), json!("w1")));
        let cancelled = call(&plane, "browser_observe", json!({})).await;
        assert_eq!(cancelled["status"], "CANCELLED");
        assert_eq!(
            call(&plane, "browser_observe", json!({})).await["status"],
            "BROWSER_BUSY"
        );
        assert_eq!(
            call(&plane, "browser_observe", json!({})).await["status"],
            "BROWSER_UNAVAILABLE"
        );
        let click = call(
            &plane,
            "browser_act_ref",
            json!({"kind": "click", "ref": "r1", "revision": 1}),
        )
        .await;
        assert_eq!(click["status"], "OPERATION_TIMEOUT", "{click}");
        assert_eq!(click["data"]["effect"], "unknown");
    }

    #[tokio::test]
    async fn a_preview_is_an_image_only_if_it_is_a_small_jpeg() {
        let (docs, plane) = open_site();
        let plane = plane
            .then(done(json!({"status": "OK", "image_base64": jpeg(10), "data": {"width": 4}})))
            .then(done(json!({"status": "OK", "image_base64": STANDARD.encode([1u8, 2, 3, 4, 5])})))
            .then(done(json!({"status": "OK", "image_base64": jpeg(PREVIEW_LIMIT)})))
            .then(done(json!({"status": "OK", "image_base64": STANDARD.encode([0xffu8, 0xd8, 7, 7, 7, 7])})))
            .then(done(json!({"status": "OK"})))
            .then(done(json!({"status": "PREVIEW_TOO_LARGE", "image_base64": jpeg(10)})));
        let good = call(&plane, "browser_preview", json!({"site_id": "Docs"})).await;
        assert_eq!(good["isError"], false);
        assert_eq!(good["content"][0]["type"], "image");
        assert_eq!(good["content"][0]["mimeType"], "image/jpeg");
        let facts: Value =
            serde_json::from_str(good["content"][1]["text"].as_str().unwrap()).unwrap();
        assert_eq!(facts["status"], "OK");
        assert_eq!(facts["data"]["width"], 4);
        assert_eq!(facts["site_id"], json!(docs.site_id));
        for _ in 0..4 {
            let bad = call(&plane, "browser_preview", json!({"site_id": "Docs"})).await;
            assert_eq!(bad["status"], "BROWSER_UNAVAILABLE", "{bad}");
        }
        let refused = call(&plane, "browser_preview", json!({"site_id": "Docs"})).await;
        assert_eq!(refused["status"], "PREVIEW_TOO_LARGE");
        assert!(refused.get("image_base64").is_none());
    }
}
