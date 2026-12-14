//! The member's page tools: what a connector may do in the browser of a registered site.
//!
//! This is the Rust form of the registered-site page routing of `poc/mcp/browser_mcp_server.mjs`
//! (`callRegistered`, `annotate`): a page tool names a site (or a page, which belongs to exactly one open browser),
//! the person must have control returned and be signed in, the operation runs in the member's one browser for that
//! site, and its result is stamped with the site and page it came from. The Core never touches the page itself: the
//! worker runs the operation and the Core routes, bounds and labels it.
use crate::tools::{
    activation_status, alias_length, invalid, opened, select, status, Plane, ALIAS_LIMIT,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use reach_gateway::{catalog, mcp::BindingReply, member::console::SiteActivation};
use serde_json::{json, Map, Value};
use std::time::Instant;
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
        other => {
            let mut refusal = status(activation_status(&other));
            refusal["site_id"] = json!(site);
            reply(refusal)
        }
    }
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
    let sites = match plane.sites(member) {
        Ok(sites) => sites,
        Err(code) => return Some(reply(status(code))),
    };
    // A page belongs to exactly one open browser, so a page alone names its site.
    let site = match (&site_id, &page_id) {
        (None, Some(page)) => {
            let owner = async {
                let live = plane.live(member).await?;
                plane
                    .pages(member, &live.site)
                    .await?
                    .contains(page)
                    .then_some(live.site)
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

    // While the person has the browser, the AI does not act in it.
    let live = plane.live(member).await.filter(|live| live.site == id);
    if live.as_ref().is_some_and(|live| !live.ready) {
        return Some(reply(json!({
            "status": "HUMAN_CONTROL", "site_id": id, "control_url": plane.link(&id),
        })));
    }
    if live.is_none() {
        // The site is closed: opening it restores a saved sign-in, otherwise the person is asked to sign in.
        match plane.open(member, &id, false).await {
            SiteActivation::Ready => {}
            SiteActivation::Login(_) | SiteActivation::AuthRequired => {
                return Some(sign_in_required(plane, &id));
            }
            other => return Some(reply(opened(plane, member, &site, other).await)),
        }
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
    let scoped = |body: Value| reply(annotate(body, &id, Some(&page)));
    Some(match outcome {
        Bare(body) if body["status"] == "AUTH_REQUIRED" => {
            return Some(requires_login(plane, member, &id).await)
        }
        Bare(body) => reply({
            let mut body = body;
            body["site_id"] = json!(id);
            body
        }),
        Timeout => scoped(json!({"status": "OPERATION_TIMEOUT", "data": {"effect": effect}})),
        Cancelled => scoped(json!({"status": "CANCELLED", "data": {"effect": effect}})),
        Busy => scoped(json!({"status": "BROWSER_BUSY"})),
        Gone => scoped(json!({"status": "BROWSER_UNAVAILABLE"})),
        Done { body, .. } => {
            if body["status"] == "AUTH_REQUIRED" {
                return Some(requires_login(plane, member, &id).await);
            }
            // An answer from a browser that has meanwhile ended or been taken over is not an answer.
            let still = plane
                .live(member)
                .await
                .is_some_and(|live| live.site == id && live.ready);
            if !still {
                return Some(unavailable());
            }
            if operation == "preview" {
                return Some(preview(body, &id, &page));
            }
            scoped(body)
        }
    })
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
    async fn an_answer_from_a_browser_that_ended_meanwhile_is_not_delivered() {
        let (docs, plane) = open_site();
        let plane = plane.then(done(json!({"status": "OK", "data": {"secret": 1}})));
        plane.world.lock().unwrap().end_on_call = true;
        let result = call(&plane, "browser_observe", json!({"site_id": "Docs"})).await;
        assert_eq!(
            result,
            json!({"status": "ROUTE_UNAVAILABLE", "site_id": docs.site_id})
        );
    }

    fn jpeg(extra: usize) -> String {
        let mut bytes = vec![0xff, 0xd8];
        bytes.extend(std::iter::repeat_n(7u8, extra));
        bytes.extend([0xff, 0xd9]);
        STANDARD.encode(bytes)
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
