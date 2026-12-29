//! A desktop through the public MCP tools.
//!
//! The tool catalogue is a preserved contract, and it does not forbid a desktop: a client that names a desktop as the
//! `site_id` of a tool it already has drives the desktop with it. No tool is added and no schema changes. A tool call
//! that names no `site_id`, or a `site_id` that is not one of the member's desktops, is not routed here (a desktop is
//! never chosen implicitly, so an input never reaches Windows by accident).
//!
//! | tool                                     | on a desktop                                                    |
//! |------------------------------------------|-----------------------------------------------------------------|
//! | `browser_capture` (`viewport`)           | a frame as an artifact (`resolution` resizes first)             |
//! | `browser_observe`, `browser_snapshot`    | size, controller, a revision, and the one surface to act on     |
//! | `browser_act_point`                      | pointer input (click, hover, double and context click, drag)    |
//! | `browser_act_ref` (`type`, `press`)      | text and key input on the surface                               |
//! | `browser_scroll`                         | wheel input at the middle of the desktop                        |
//! | `artifact_list`, `_fetch`, `_view`       | the frames the session kept                                     |
//! | `auth_status`, `authenticate`, `site_login`, `site_close`, `logout` | state, the Native Login link, close          |
//! | `site_request_control`                   | control to the person, and the link of the native viewer        |
//!
//! Everything else a browser can do has no meaning for a desktop and answers `NOT_IMPLEMENTED`. Control moves to the
//! person with `site_request_control`, which answers with the link of the native viewer; it comes back when the person
//! hands it back there, or when the viewer was left (closed, expired, or the desktop ended).
//!
//! A revision is what the AI saw: the latest frame, the size of the desktop and who controlled it. It stays good for
//! ten minutes, for the last eight observations, until the desktop changes size, or until control has moved.
use super::control::{Actor, Controller, Input, Rejection};
use super::drive::{CaptureRequest, Captured, Delivery, Settled};
use super::frame::{Frame, Rect};
use super::*;
use crate::{
    artifacts,
    pages::annotate,
    tools::{select, ArtifactAnswer, ArtifactOp, ArtifactSource, Plane},
};
use reach_gateway::mcp::BindingReply;
use serde_json::Map;
use std::collections::VecDeque;

/// How many observations a session remembers.
const MAX_REVISIONS: usize = 8;
/// How long an observation stays good.
const REVISION_TTL_MS: u64 = 10 * 60 * 1000;
/// The wheel units one scrolled pixel is worth (one notch is 120 units, a notch is about a hundred pixels).
const WHEEL_UNITS_PER_100_PIXELS: i64 = 120;
const MAX_WHEEL_STEP: i64 = 255;
/// The longest text one call enters, and what one input of it holds.
const MAX_TYPED: usize = 10_000;
const TYPED_AT_ONCE: usize = 512;
/// The longest side of a desktop preview.
const PREVIEW_EDGE: u16 = 1280;
/// A region whose longest side is shorter than this is enlarged so that it reaches about it, at most four times.
const REGION_READABLE_EDGE: u64 = 640;

/// How many times a region of the given longest side is enlarged; `None` when it is left at its own size.
fn region_zoom(longest: u64) -> Option<u8> {
    let times = (REGION_READABLE_EDGE / longest.max(1)).min(4);
    (times >= 2).then_some(times as u8)
}

/// The tools that may name a desktop, and what each does is above. The tools that answer `NOT_IMPLEMENTED` are listed
/// so that a desktop named in them is not looked up as a browser site.
pub(super) const ROUTED: [&str; 25] = [
    "browser_capture",
    "browser_observe",
    "browser_snapshot",
    "browser_act_point",
    "browser_act_ref",
    "browser_scroll",
    "artifact_list",
    "artifact_fetch",
    "artifact_view",
    "artifact_retain",
    "auth_status",
    "authenticate",
    "site_login",
    "site_close",
    "logout",
    "site_request_control",
    "browser_navigate",
    "browser_ready",
    "browser_inspect_ref",
    "browser_dialog",
    "browser_preview",
    "browser_batch",
    "file_put",
    "site_update",
    "site_remove",
];

struct Token {
    id: String,
    width: u32,
    height: u32,
    epoch: u64,
    at: u64,
}

/// What the AI has seen of one desktop session.
#[derive(Default)]
pub(super) struct Observed {
    surface: Option<String>,
    latest: Option<(u32, u32)>,
    tokens: VecDeque<Token>,
}

impl Observed {
    fn record(&mut self, width: u32, height: u32) {
        self.latest = Some((width, height));
    }

    fn surface(&mut self) -> String {
        self.surface
            .get_or_insert_with(|| uuid::Uuid::new_v4().to_string())
            .clone()
    }

    /// A revision of what was seen last, under the controller's epoch.
    fn issue(&mut self, epoch: u64, now: u64) -> Option<String> {
        let (width, height) = self.latest?;
        let id = uuid::Uuid::new_v4().to_string();
        self.tokens.push_back(Token {
            id: id.clone(),
            width,
            height,
            epoch,
            at: now,
        });
        while self.tokens.len() > MAX_REVISIONS {
            self.tokens.pop_front();
        }
        Some(id)
    }

    /// Whether `revision` still describes the desktop: one this session issued, not too old, for the size the desktop
    /// has now and the epoch it is in now.
    fn check(
        &mut self,
        revision: &str,
        now: u64,
        size: (u32, u32),
        epoch: u64,
    ) -> Result<(), &'static str> {
        let Some(position) = self.tokens.iter().position(|token| token.id == revision) else {
            return Err("NOT_OBSERVED");
        };
        let token = &self.tokens[position];
        if now.saturating_sub(token.at) > REVISION_TTL_MS
            || (token.width, token.height) != size
            || token.epoch != epoch
        {
            self.tokens.remove(position);
            return Err("REVISION_CHANGED");
        }
        Ok(())
    }
}

fn status(code: &str) -> BindingReply {
    BindingReply::Status(json!({ "status": code }))
}

/// What a refused step says. A step that failed after the session ended (the worker gave up while the step was
/// under way, so the step found no worker, or one that was not ready) is not a wait and not a fault of the step: the
/// session is gone, so it says so, in the word the session ended with, and every later call says the same instead of
/// `NOT_READY` again. A step that already says why the session is gone keeps its word.
fn refusal(state: &str, last_result: Option<&str>, code: &str) -> BindingReply {
    if state == "disconnected"
        && !matches!(code, "DISCONNECTED_BY_SERVER" | "CANCELLED" | "BAD_CONTROL")
    {
        let mut answer = json!({ "status": "AUTH_REQUIRED" });
        if let Some(cause) = last_result {
            answer["ended_by"] = json!(cause);
        }
        return BindingReply::Status(answer);
    }
    status(public(code))
}

/// A code the desktop session may give, as the one the tool catalogue knows.
fn public(code: &str) -> &'static str {
    match code {
        "NOT_READY" => "NOT_READY",
        "BAD_FRAME" => "BAD_FRAME",
        "BAD_CONTROL" => "BAD_CONTROL",
        "CANCELLED" => "CANCELLED",
        "CONNECT_TIMEOUT" => "CONNECT_TIMEOUT",
        "DISCONNECTED_BY_SERVER" => "DISCONNECTED_BY_SERVER",
        "RETRY_LATER" => "RETRY_LATER",
        "SESSION_BUSY" => "SESSION_BUSY",
        "ARTIFACT_LIMIT" => "ARTIFACT_LIMIT",
        "AUTH_REQUIRED" => "AUTH_REQUIRED",
        "CAPACITY_WAIT" => "CAPACITY_WAIT",
        "SESSION_LIMIT" => "SESSION_LIMIT",
        "VIEWER_UNAVAILABLE" => "VIEWER_UNAVAILABLE",
        _ => "TARGET_UNAVAILABLE",
    }
}

/// The artifacts of one desktop session, as the artifact tools read them.
struct SessionArtifacts<'a> {
    manager: &'a Arc<Manager>,
    row: &'a Arc<Row>,
}

impl ArtifactSource for SessionArtifacts<'_> {
    fn artifact_op<'a>(
        &'a self,
        member: &'a str,
        _site: &'a str,
        operation: ArtifactOp,
    ) -> BoxFuture<'a, Option<ArtifactAnswer>> {
        Box::pin(async move { self.manager.artifact(member, self.row, operation) })
    }
}

impl Manager {
    fn entry(&self, member: &str, row: &Arc<Row>) -> Option<Arc<Entry>> {
        if !self.targets.allows(member, row) {
            return None;
        }
        self.lock()
            .sessions
            .get(&(member.to_owned(), row.key()))
            .cloned()
    }

    /// One operation on the frames of a desktop: the session's own while it lasts, and what the member asked to keep of them
    /// (`Retain`), which moves on into the member's evidence store and is all that is left once the session ended. `None`
    /// while there is nothing of either.
    pub(crate) fn artifact(
        &self,
        member: &str,
        row: &Arc<Row>,
        operation: ArtifactOp,
    ) -> Option<ArtifactAnswer> {
        if !self.targets.allows(member, row) {
            return None;
        }
        let vault = self.evidence();
        let site = row.id.as_str();
        let entry = self
            .lock()
            .sessions
            .get(&(member.to_owned(), row.key()))
            .cloned();
        let mut guard = entry.as_ref().map(|entry| entry.store.lock().unwrap());
        let live = guard.as_mut().and_then(|guard| guard.as_mut());
        match (vault, live) {
            // Files go into a desktop only with the file transfer of the native viewer: such an operation answers nothing.
            (Some(vault), live) => vault
                .serve_work(
                    live,
                    member,
                    site,
                    row.binding
                        .as_ref()
                        .map_or("", |(_, scope)| scope.work.as_str()),
                    operation,
                )
                .unwrap_or_default(),
            (None, None) => None,
            (None, Some(store)) => match operation {
                ArtifactOp::List => Some(ArtifactAnswer::Reply(store.list())),
                ArtifactOp::Read { id, options } => {
                    Some(ArtifactAnswer::Read(store.read(&id, &options)))
                }
                ArtifactOp::Acknowledge {
                    ticket,
                    start,
                    length,
                } => {
                    store.acknowledge(&ticket, start, length);
                    Some(ArtifactAnswer::Done)
                }
                // Without an evidence store a frame is kept for as long as the session lasts.
                ArtifactOp::Retain { id } => {
                    let mut reply = store.retain(&id);
                    if let Some(Value::Object(data)) = reply.data.as_mut() {
                        data.insert("preserved".into(), json!("session"));
                    }
                    Some(ArtifactAnswer::Reply(reply))
                }
                _ => None,
            },
        }
    }

    /// Remembers a frame the AI is about to be told of, and hands out a revision for it.
    fn observed(&self, member: &str, row: &Arc<Row>, frame: Option<&Frame>) -> Option<String> {
        let entry = self.entry(member, row)?;
        let now = (self.clock)();
        let epoch = entry.session().gate.controller()?.epoch;
        let known = {
            let session = entry.session();
            session.gate.is_ready().then(|| session.gate.size())
        };
        let mut observed = entry.observed.lock().unwrap();
        if let Some(frame) = frame {
            observed.record(frame.width, frame.height);
        } else if let (None, Some((width, height))) = (observed.latest, known) {
            observed.record(width, height);
        }
        observed.issue(epoch, now)
    }

    fn surface(&self, member: &str, row: &Arc<Row>) -> Option<String> {
        Some(self.entry(member, row)?.observed.lock().unwrap().surface())
    }

    /// Whether `revision` is still what the desktop looks like to the AI.
    fn revision_holds(
        &self,
        member: &str,
        row: &Arc<Row>,
        revision: &str,
    ) -> Result<(), &'static str> {
        let Some(entry) = self.entry(member, row) else {
            return Err("NOT_READY");
        };
        let now = (self.clock)();
        let (size, epoch) = {
            let session = entry.session();
            let epoch = session.gate.controller().ok_or("NOT_READY")?.epoch;
            (session.gate.size(), epoch)
        };
        let result = entry
            .observed
            .lock()
            .unwrap()
            .check(revision, now, size, epoch);
        result
    }

    fn size(&self, member: &str, row: &Arc<Row>) -> Option<(u32, u32)> {
        let entry = self.entry(member, row)?;
        let session = entry.session();
        session.gate.is_ready().then(|| session.gate.size())
    }

    fn wheel_point(&self, member: &str, row: &Arc<Row>) -> Option<(u64, u64)> {
        let entry = self.entry(member, row)?;
        let session = entry.session();
        session.gate.is_ready().then(|| session.gate.wheel_point())
    }
}

/// The public tool writes a letter or a digit as itself, as for a page; the desktop's keyboard names the key.
fn key_code(key: &str) -> String {
    match key.as_bytes() {
        [letter @ b'a'..=b'z'] => format!("Key{}", char::from(letter.to_ascii_uppercase())),
        [digit @ b'0'..=b'9'] => format!("Digit{}", char::from(*digit)),
        _ => key.to_owned(),
    }
}

fn delivered(outcome: Delivery, controller_now: Option<Controller>) -> Result<(), &'static str> {
    match outcome {
        Delivery::Delivered => Ok(()),
        Delivery::Unknown | Delivery::Partial(_) => Err("OUTCOME_UNKNOWN"),
        Delivery::Rejected(Rejection::Busy) => Err("SESSION_BUSY"),
        Delivery::Rejected(Rejection::NotReady) => Err("NOT_READY"),
        Delivery::Rejected(Rejection::NotController) => match controller_now {
            Some(controller) if controller.owner == Actor::Human => Err("HUMAN_CONTROL"),
            _ => Err("CONTROL_UNAVAILABLE"),
        },
        Delivery::Rejected(Rejection::OutOfBounds | Rejection::Unsupported) => Err("INVALID_INPUT"),
    }
}

fn pointer(action: &str, x: u64, y: u64, button: Option<&str>) -> Option<Input> {
    let mut input = json!({"type": "input_pointer", "action": action, "x": x, "y": y});
    if let Some(button) = button {
        input["button"] = json!(button);
    }
    Input::from_json(&input)
}

/// The points a held button is moved through. An application that starts a drag at a threshold, or follows what the
/// pointer passes, sees nothing of one jump from the start to the end.
fn drag_path(from: (u64, u64), to: (u64, u64)) -> Vec<(u64, u64)> {
    let far = from.0.abs_diff(to.0).max(from.1.abs_diff(to.1));
    let steps = far.div_ceil(48).clamp(1, 10);
    let between = |a: u64, b: u64, step: u64| {
        if b >= a {
            a + (b - a) * step / steps
        } else {
            a - (a - b) * step / steps
        }
    };
    (1..=steps)
        .map(|step| (between(from.0, to.0, step), between(from.1, to.1, step)))
        .collect()
}

/// A text as the inputs that enter it: what fits one input at a time, and a line break as the key a person presses.
/// `None` for a text that is empty, longer than one call takes, or holds a control character that is no line break.
fn typed(text: &str) -> Option<Vec<Input>> {
    let text = text.replace("\r\n", "\n");
    if text.is_empty() || text.chars().count() > MAX_TYPED {
        return None;
    }
    let mut inputs = Vec::new();
    for (index, line) in text.split('\n').enumerate() {
        if index > 0 {
            inputs.push(Input::from_json(
                &json!({"type": "input_key", "action": "press", "key": "Enter", "modifiers": []}),
            )?);
        }
        let characters: Vec<char> = line.chars().collect();
        for part in characters.chunks(TYPED_AT_ONCE) {
            let part: String = part.iter().collect();
            inputs.push(Input::from_json(
                &json!({"type": "input_text", "text": part}),
            )?);
        }
    }
    Some(inputs)
}

#[cfg(test)]
#[test]
fn a_drag_passes_the_way_and_a_text_is_entered_line_by_line() {
    assert_eq!(drag_path((10, 20), (30, 40)), [(30, 40)]);
    let way = drag_path((10, 400), (300, 20));
    assert_eq!((way.len(), way.last()), (8, Some(&(300, 20))));
    assert!(way
        .windows(2)
        .all(|step| step[0].0 < step[1].0 && step[0].1 > step[1].1));
    let shape = |text: &str| -> Option<Vec<String>> {
        Some(
            typed(text)?
                .iter()
                .map(|input| match input {
                    Input::Text(text) => format!("{}", text.chars().count()),
                    _ => "Enter".to_owned(),
                })
                .collect(),
        )
    };
    assert_eq!(shape("dir").unwrap(), ["3"]);
    assert_eq!(
        shape("one\r\ntwo\n\nfour").unwrap(),
        ["3", "Enter", "3", "Enter", "Enter", "4"]
    );
    assert_eq!(shape(&"가".repeat(1100)).unwrap(), ["512", "512", "76"]);
    for refused in ["", "a\u{1b}[2J", &"x".repeat(MAX_TYPED + 1)] {
        assert!(typed(refused).is_none());
    }
}

fn coordinate(value: Option<&Value>) -> Option<u64> {
    value?.as_u64()
}

/// The keys of `map` are all among `allowed`.
fn only(map: &Map<String, Value>, allowed: &[&str]) -> bool {
    map.keys().all(|key| allowed.contains(&key.as_str()))
}

impl Desktop {
    /// A resource read in the member's desktop `site` names. The outer `None` means `site` is not one of the member's
    /// desktops (the read is then the browser's); the inner one that the artifact is not available.
    pub(crate) async fn resource(
        &self,
        member: &str,
        site: &str,
        wanted: &artifacts::ResourceUri,
        uri: &str,
        plane: Option<&dyn Plane>,
    ) -> Option<Option<Value>> {
        let row = self
            .targets
            .resolve(member, site)?
            .bind(self.scope.as_ref());
        if !self
            .auth
            .allows(member, reach_gateway::member::team::Engine::Rdp)
        {
            return Some(None);
        }
        // A name that is a desktop and also a browser site would read from the wrong one.
        if let Some(plane) = plane {
            if plane
                .sites(member)
                .is_ok_and(|sites| select(&sites, Some(site)).is_ok())
            {
                return Some(None);
            }
        }
        let source = SessionArtifacts {
            manager: &self.manager,
            row: &row,
        };
        Some(artifacts::resource(&source, member, &row.id, wanted, uri).await)
    }

    /// Serves a tool for the member's desktop it names, or `None` when it names none (the tool is then the browser's).
    pub(crate) async fn route(
        &self,
        member: &str,
        name: &str,
        arguments: &Value,
        plane: Option<&dyn Plane>,
    ) -> Option<BindingReply> {
        if !ROUTED.contains(&name) {
            return None;
        }
        let map = arguments.as_object()?;
        let selector = map.get("site_id")?.as_str()?;
        let row = self
            .targets
            .resolve(member, selector)?
            .bind(self.scope.as_ref());
        if !self
            .auth
            .allows(member, reach_gateway::member::team::Engine::Rdp)
        {
            return Some(status("ROUTE_UNAVAILABLE"));
        }
        // A name that is a desktop and also a browser site would send an input to the wrong one.
        if let Some(plane) = plane {
            if plane
                .sites(member)
                .is_ok_and(|sites| select(&sites, Some(selector)).is_ok())
            {
                return Some(status("AMBIGUOUS_SITE"));
            }
        }
        let asked = match self.manager.asked(member, &row) {
            Ok(asked) => asked,
            Err(code) => return Some(status(code)),
        };
        // A link also needs admission, but the transfer must not wait for its own request.
        let _asked = asked.filter(|_| name != "site_request_control");
        self.reclaim(member, &row).await;
        let rest: Map<String, Value> = map
            .iter()
            .filter(|(key, _)| key.as_str() != "site_id")
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        Some(match name {
            "browser_capture" => self.capture_tool(member, &row, &rest).await,
            "browser_observe" | "browser_snapshot" => {
                self.observe_tool(member, &row, name, &rest).await
            }
            "browser_preview" => self.preview_tool(member, &row, &rest).await,
            "browser_act_point" => self.point_tool(member, &row, &rest).await,
            "browser_act_ref" => self.ref_tool(member, &row, &rest).await,
            "browser_scroll" => self.scroll_tool(member, &row, &rest).await,
            "artifact_retain" => {
                // A frame is kept in the member's evidence (it outlives the session); the answer says where it is kept.
                let id = rest
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|id| rest.len() == 1 && reach_artifact::text::is_file_id(id));
                BindingReply::Status(match id {
                    None => json!({"status": "INVALID_INPUT"}),
                    Some(id) => match self.manager.artifact(
                        member,
                        &row,
                        ArtifactOp::Retain { id: id.to_owned() },
                    ) {
                        Some(ArtifactAnswer::Reply(kept)) if kept.status == "OK" => {
                            json!({"status": "OK", "data": kept.data.unwrap_or(Value::Null)})
                        }
                        Some(ArtifactAnswer::Reply(refused)) => json!({"status": refused.status}),
                        _ => json!({"status": "ARTIFACT_UNAVAILABLE"}),
                    },
                })
            }
            "artifact_list" | "artifact_fetch" | "artifact_view" => {
                let source = SessionArtifacts {
                    manager: &self.manager,
                    row: &row,
                };
                artifacts::serve(&source, member, Some(row.id.clone()), name, rest).await
            }
            "auth_status" => self.status_tool(member, &row, &rest),
            "authenticate" | "site_login" => self.login_tool(member, &row, &rest).await,
            "site_close" | "logout" => {
                // Both end this work session's desktop. Only a logout that says `all_work_sessions` ends the member's
                // desktop sessions for the target in every work session.
                let everywhere = name == "logout"
                    && rest.len() == 1
                    && rest.get("all_work_sessions") == Some(&Value::Bool(true));
                if !rest.is_empty() && !everywhere {
                    return Some(status("INVALID_INPUT"));
                }
                let mut rows = vec![row.clone()];
                if everywhere {
                    if let Some(registry) = self.targets.works.get() {
                        let Ok(open) = registry.open_of(member) else {
                            return Some(status("ROUTE_UNAVAILABLE"));
                        };
                        rows = open
                            .iter()
                            .map(|record| row.bind(Some(&record.into())))
                            .collect();
                    }
                }
                let mut result = "OK";
                for target in rows {
                    self.login.clear(member, Some(&target.key()));
                    self.view.clear(member, Some(&target.key()));
                    if self.manager.close(member, &target).await != "OK" {
                        result = "CLEANUP_FAILED";
                    }
                }
                BindingReply::Status(json!({"status": result, "site_id": row.id}))
            }
            "site_request_control" => self.control_tool(member, &row, &rest).await,
            _ => BindingReply::Status(json!({"status": "NOT_IMPLEMENTED",
                "data": {"effect": "none", "reason": "not_offered_for_a_desktop"}})),
        })
    }

    /// A desktop the person controls without a viewer they have not left is one nobody is driving: it goes back to
    /// the AI, so that a link that was never opened, or a page that was closed, cannot hold the desktop for good.
    pub(crate) async fn reclaim(&self, member: &str, row: &Arc<Row>) {
        let abandoned = self
            .manager
            .controller(member, row)
            .is_some_and(|controller| controller.owner == Actor::Human)
            && !self.view.holds(member, &row.key());
        if abandoned {
            let _ = self.manager.transfer(member, row, Actor::Ai).await;
            // The person asked for it again while it went back: it is theirs.
            if self.view.holds(member, &row.key()) {
                let _ = self.manager.transfer(member, row, Actor::Human).await;
            }
        }
    }

    /// Hands the desktop to the person and answers with the link where they have it.
    async fn control_tool(
        &self,
        member: &str,
        row: &Arc<Row>,
        rest: &Map<String, Value>,
    ) -> BindingReply {
        if !rest.is_empty() {
            return status("INVALID_INPUT");
        }
        if let Err(refused) = self.active(member, row) {
            return refused;
        }
        let Some((entry, _)) = self.manager.active(member, row) else {
            return status("NOT_READY");
        };
        match self.view.issue(member, row.target(entry.id)).await {
            Ok(issued) => BindingReply::Status(json!({
                "status": "OK", "site_id": row.id, "kind": "desktop", "control": "human",
                "control_url": issued.url,
                // The desktop does not wait for the person longer than it waits for anybody.
                "expires_in_s": issued.expires_in_s.min(self.manager.idle_ms() / 1000),
            })),
            Err(code) => BindingReply::Status(json!({"status": public(code), "site_id": row.id})),
        }
    }

    /// The controller of an active desktop, or the status that says why there is none.
    fn active(&self, member: &str, row: &Arc<Row>) -> Result<Controller, BindingReply> {
        match self.manager.state(member, row).0 {
            "active" => self
                .manager
                .controller(member, row)
                .ok_or_else(|| status("NOT_READY")),
            "connecting" | "authenticating" => Err(status("NOT_READY")),
            _ => Err(status("AUTH_REQUIRED")),
        }
    }

    /// The controller of an active desktop when it is the AI's turn to act.
    fn ai_turn(&self, member: &str, row: &Arc<Row>) -> Result<Controller, BindingReply> {
        let controller = self.active(member, row)?;
        if controller.owner == Actor::Human {
            return Err(status("HUMAN_CONTROL"));
        }
        Ok(controller)
    }

    fn status_tool(&self, member: &str, row: &Arc<Row>, rest: &Map<String, Value>) -> BindingReply {
        if !rest.is_empty() {
            return status("INVALID_INPUT");
        }
        match self.active(member, row) {
            Ok(controller) => BindingReply::Status(json!({
                "status": "OK", "site_id": row.id, "kind": "desktop", "auth_state": "ready",
                "control": controller.owner.name(),
            })),
            Err(refused) => refused,
        }
    }

    async fn login_tool(
        &self,
        member: &str,
        row: &Arc<Row>,
        rest: &Map<String, Value>,
    ) -> BindingReply {
        if !only(rest, &["signed_out", "force"]) || rest.values().any(|value| !value.is_boolean()) {
            return status("INVALID_INPUT");
        }
        let again = rest.values().any(|value| value == &Value::Bool(true));
        if again {
            self.login.clear(member, Some(&row.key()));
            self.manager.close(member, row).await;
        }
        let answer = self.login_target(member, row).await;
        if answer["status"] == "ACTIVE" {
            return BindingReply::Status(json!({
                "status": "OK", "site_id": row.id, "kind": "desktop", "auth_state": "ready",
            }));
        }
        let mut answer = answer;
        answer["site_id"] = json!(row.id);
        BindingReply::Status(answer)
    }

    /// Takes a frame, keeps it as an artifact and says what the AI saw.
    async fn frame(&self, member: &str, row: &Arc<Row>) -> Result<(Value, String), BindingReply> {
        self.frame_of(member, row, CaptureRequest::default()).await
    }

    async fn frame_of(
        &self,
        member: &str,
        row: &Arc<Row>,
        request: CaptureRequest,
    ) -> Result<(Value, String), BindingReply> {
        let before = self.manager.controller(member, row);
        match self.manager.capture(member, row, request).await {
            Captured::Stored {
                frame,
                stored,
                delivery,
            } => {
                // A picture from before control went away and came back shows nothing to act on.
                if self.manager.controller(member, row) != before {
                    return Err(status("NOT_READY"));
                }
                if stored.status != "OK" {
                    return Err(status(public(stored.status)));
                }
                let Some(revision) = self.manager.observed(member, row, Some(&*frame)) else {
                    return Err(status("NOT_READY"));
                };
                let mut data = stored.data.unwrap_or(Value::Null);
                if let Some(fields) = data.as_object_mut() {
                    fields.insert("kind".into(), json!("desktop"));
                    fields.insert("delivery".into(), json!(delivery));
                    fields.insert("desktop_width".into(), json!(frame.width));
                    fields.insert("desktop_height".into(), json!(frame.height));
                }
                Ok((data, revision))
            }
            Captured::NotModified => Err(status("BAD_FRAME")),
            Captured::Failed(code) => {
                let (state, last_result) = self.manager.state(member, row);
                Err(refusal(state, last_result, code))
            }
        }
    }

    async fn capture_tool(
        &self,
        member: &str,
        row: &Arc<Row>,
        rest: &Map<String, Value>,
    ) -> BindingReply {
        let region = rest.get("kind") == Some(&json!("region"));
        if !only(rest, &["kind", "resolution", "rect"])
            || !(rest.get("kind") == Some(&json!("viewport")) || region)
            // A region is named by its rect and is taken at the desktop's own size; a viewport has no rect.
            || region != rest.contains_key("rect")
            || (region && rest.contains_key("resolution"))
        {
            return status("INVALID_INPUT");
        }
        let size = match rest.get("resolution").map(Value::as_str) {
            None => None,
            Some(Some("fhd")) => Some((1920, 1080)),
            Some(Some("qhd")) => Some((2560, 1440)),
            Some(Some("uhd")) => Some((3840, 2160)),
            Some(_) => return status("INVALID_INPUT"),
        };
        let controller = match self.active(member, row) {
            Ok(controller) => controller,
            Err(refused) => return refused,
        };
        let mut applied = None;
        if let Some((width, height)) = size {
            // The desktop's size is the AI's to change, not while the person drives it.
            if controller.owner == Actor::Human {
                return status("HUMAN_CONTROL");
            }
            let taken = match self.manager.resize(member, row, width, height).await {
                Ok(()) => self.manager.settle(member, row, width, height).await,
                Err(code) => Err(code),
            };
            match taken {
                Ok(done) => applied = Some(done),
                Err(code) => {
                    let (state, last_result) = self.manager.state(member, row);
                    return refusal(state, last_result, code);
                }
            }
        }
        if region {
            return self.region_tool(member, row, rest, controller).await;
        }
        match self.frame(member, row).await {
            Ok((mut data, revision)) => BindingReply::Status(annotate(
                {
                    // Whether the desktop has the size that was asked for: the server may keep its own.
                    // and whether it had stopped changing: a picture taken while the server was still repainting may
                    // be incomplete.
                    if let (Some(applied), Some(fields)) = (applied, data.as_object_mut()) {
                        fields.insert("resolution_applied".into(), json!(applied != Settled::Kept));
                        fields.insert(
                            "resolution_painted".into(),
                            json!(applied == Settled::Painted),
                        );
                    }
                    json!({"status": "OK", "revision": revision,
                           "control": controller.owner.name(), "data": data})
                },
                &row.id,
                None,
            )),
            Err(refused) => refused,
        }
    }

    /// A part of the desktop, taken at its own size; a small one is enlarged so that its detail can be read, and the answer
    /// says by how much and where the part lies, so that a point in the picture is a point on the desktop again.
    async fn region_tool(
        &self,
        member: &str,
        row: &Arc<Row>,
        rest: &Map<String, Value>,
        controller: Controller,
    ) -> BindingReply {
        let Some(wanted) = rest
            .get("rect")
            .and_then(Value::as_object)
            .filter(|rect| only(rect, &["x", "y", "width", "height"]))
            .and_then(|rect| {
                Some(Rect {
                    x: coordinate(rect.get("x"))?,
                    y: coordinate(rect.get("y"))?,
                    width: coordinate(rect.get("width"))?,
                    height: coordinate(rect.get("height"))?,
                })
            })
        else {
            return status("INVALID_INPUT");
        };
        // The size of the desktop is known from its first frame.
        if self.manager.size(member, row).is_none() {
            if let Err(refused) = self.frame(member, row).await {
                return refused;
            }
        }
        let Some((width, height)) = self.manager.size(member, row) else {
            return status("NOT_READY");
        };
        if wanted.width == 0
            || wanted.height == 0
            || wanted.x.saturating_add(wanted.width) > u64::from(width)
            || wanted.y.saturating_add(wanted.height) > u64::from(height)
        {
            return status("INVALID_INPUT");
        }
        let zoom = region_zoom(wanted.width.max(wanted.height));
        let request = CaptureRequest {
            region: Some(wanted),
            zoom,
            ..CaptureRequest::default()
        };
        match self.frame_of(member, row, request).await {
            Ok((mut data, revision)) => {
                let times = zoom.map_or(1, u64::from);
                if let Some(fields) = data.as_object_mut() {
                    fields.insert(
                        "region".into(),
                        json!({"x": wanted.x, "y": wanted.y, "width": wanted.width, "height": wanted.height}),
                    );
                    fields.insert("zoom".into(), json!(times));
                    // desktop_x = origin_x + picture_x / divisor
                    fields.insert(
                        "picture_to_desktop".into(),
                        json!({"origin_x": wanted.x, "origin_y": wanted.y, "divisor": times}),
                    );
                }
                BindingReply::Status(annotate(
                    json!({"status": "OK", "revision": revision,
                           "control": controller.owner.name(), "data": data}),
                    &row.id,
                    None,
                ))
            }
            Err(refused) => refused,
        }
    }

    /// The desktop as a picture the model can look at: the whole desktop reduced to a size that is read in one glance, taken
    /// back to the desktop by the factor the answer gives.
    async fn preview_tool(
        &self,
        member: &str,
        row: &Arc<Row>,
        rest: &Map<String, Value>,
    ) -> BindingReply {
        if !rest.is_empty() {
            return status("INVALID_INPUT");
        }
        if let Err(refused) = self.active(member, row) {
            return refused;
        }
        let request = CaptureRequest {
            max_edge: Some(PREVIEW_EDGE),
            ..CaptureRequest::default()
        };
        let (data, _revision) = match self.frame_of(member, row, request).await {
            Ok(frame) => frame,
            Err(refused) => return refused,
        };
        let Some(id) = data.get("id").and_then(Value::as_str) else {
            return status("BAD_FRAME");
        };
        let source = SessionArtifacts {
            manager: &self.manager,
            row,
        };
        let view: Map<String, Value> = [("id".to_owned(), json!(id))].into_iter().collect();
        artifacts::serve(&source, member, Some(row.id.clone()), "artifact_view", view).await
    }

    async fn observe_tool(
        &self,
        member: &str,
        row: &Arc<Row>,
        name: &str,
        rest: &Map<String, Value>,
    ) -> BindingReply {
        let valid = if name == "browser_snapshot" {
            rest.is_empty()
        } else {
            only(rest, &["view"])
                && matches!(
                    rest.get("view").and_then(Value::as_str),
                    Some("compact" | "interactive" | "overview")
                )
        };
        if !valid {
            return status("INVALID_INPUT");
        }
        let controller = match self.active(member, row) {
            Ok(controller) => controller,
            Err(refused) => return refused,
        };
        // The first look at a desktop is a frame: nothing can be done on a desktop whose size is not known.
        if self.manager.size(member, row).is_none() {
            if let Err(refused) = self.frame(member, row).await {
                return refused;
            }
        }
        let Some(revision) = self.manager.observed(member, row, None) else {
            return status("NOT_READY");
        };
        let (Some((width, height)), Some(surface)) = (
            self.manager.size(member, row),
            self.manager.surface(member, row),
        ) else {
            return status("NOT_READY");
        };
        BindingReply::Status(json!({
            "status": "OK", "site_id": row.id, "kind": "desktop", "revision": revision,
            "control": controller.owner.name(), "width": width, "height": height,
            "alias": row.alias,
            "controls": [{
                "ref": surface, "role": "desktop", "name": row.alias,
                "actions": ["click", "dblclick", "contextclick", "hover", "drag", "type", "press", "scroll"],
            }],
            "next": "browser_capture",
        }))
    }

    /// Sends the inputs one after another, and stops at the first one the desktop did not take.
    async fn send(
        &self,
        member: &str,
        row: &Arc<Row>,
        controller: Controller,
        inputs: Vec<Input>,
    ) -> BindingReply {
        let mut held = false;
        let mut last_up = None;
        for (taken, input) in inputs.into_iter().enumerate() {
            let lets_go = matches!(&input, Input::Pointer { action: "up", .. });
            if let Input::Pointer {
                action: "down",
                x,
                y,
                button,
                ..
            } = &input
            {
                held = true;
                last_up = button.map(|button| (button, *x, *y));
            }
            let outcome = self
                .manager
                .input(member, row, Actor::Ai, controller.epoch, input)
                .await;
            if let Delivery::Partial(typed) = outcome {
                return BindingReply::Status(json!({"status": "OUTCOME_UNKNOWN",
                    "data": {"effect": "dispatched", "reason": "text_cut_short",
                        "inputs_delivered": taken, "characters_typed": typed}}));
            }
            // The button is up when the desktop took it, and not when it was to be sent.
            if lets_go && outcome == Delivery::Delivered {
                held = false;
            }
            if let Err(code) = delivered(outcome, self.manager.controller(member, row)) {
                if held {
                    // A button that went down must not stay down.
                    if let Some((button, x, y)) = last_up {
                        if let Some(release) = pointer("up", x, y, Some(button)) {
                            self.manager
                                .input(member, row, Actor::Ai, controller.epoch, release)
                                .await;
                        }
                    }
                }
                if taken > 0 {
                    // Part of it is on the desktop already: the call is not one to repeat as it is.
                    return BindingReply::Status(json!({"status": "OUTCOME_UNKNOWN",
                        "data": {"effect": "dispatched", "reason": code, "inputs_delivered": taken}}));
                }
                return status(code);
            }
        }
        BindingReply::Status(json!({
            "status": "OK", "site_id": row.id, "kind": "desktop", "outcome": "DELIVERED",
        }))
    }

    async fn point_tool(
        &self,
        member: &str,
        row: &Arc<Row>,
        rest: &Map<String, Value>,
    ) -> BindingReply {
        let (Some(revision), Some(x), Some(y), Some(kind)) = (
            rest.get("revision").and_then(Value::as_str),
            coordinate(rest.get("x")),
            coordinate(rest.get("y")),
            rest.get("kind").and_then(Value::as_str),
        ) else {
            return status("INVALID_INPUT");
        };
        let target = match (kind, rest.get("to")) {
            ("drag", Some(to)) => to
                .as_object()
                .filter(|to| to.len() == 2)
                .and_then(|to| Some((coordinate(to.get("x"))?, coordinate(to.get("y"))?))),
            ("drag", None) => None,
            (_, None) => Some((0, 0)),
            (_, Some(_)) => None,
        };
        let Some((to_x, to_y)) = target else {
            return status("INVALID_INPUT");
        };
        if !only(rest, &["revision", "x", "y", "kind", "to"]) {
            return status("INVALID_INPUT");
        }
        let inputs = match kind {
            "hover" => vec![pointer("move", x, y, None)],
            "click" => vec![pointer("click", x, y, Some("left"))],
            "dblclick" => vec![pointer("double_click", x, y, Some("left"))],
            "contextclick" => vec![pointer("click", x, y, Some("right"))],
            "drag" => {
                let mut inputs = vec![
                    pointer("move", x, y, None),
                    pointer("down", x, y, Some("left")),
                ];
                inputs.extend(
                    drag_path((x, y), (to_x, to_y))
                        .into_iter()
                        .map(|(x, y)| pointer("move", x, y, None)),
                );
                inputs.push(pointer("up", to_x, to_y, Some("left")));
                inputs
            }
            _ => return status("INVALID_INPUT"),
        };
        let Some(inputs) = inputs.into_iter().collect::<Option<Vec<_>>>() else {
            return status("INVALID_INPUT");
        };
        let controller = match self.ai_turn(member, row) {
            Ok(controller) => controller,
            Err(refused) => return refused,
        };
        if let Err(code) = self.manager.revision_holds(member, row, revision) {
            return status(code);
        }
        self.send(member, row, controller, inputs).await
    }

    async fn ref_tool(
        &self,
        member: &str,
        row: &Arc<Row>,
        rest: &Map<String, Value>,
    ) -> BindingReply {
        if !only(
            rest,
            &["revision", "ref", "kind", "text", "key", "modifiers"],
        ) {
            return status("INVALID_INPUT");
        }
        let (Some(revision), Some(surface), Some(kind)) = (
            rest.get("revision").and_then(Value::as_str),
            rest.get("ref").and_then(Value::as_str),
            rest.get("kind").and_then(Value::as_str),
        ) else {
            return status("INVALID_INPUT");
        };
        let input = match kind {
            "type" if !rest.contains_key("key") && !rest.contains_key("modifiers") => {
                rest.get("text").and_then(Value::as_str).and_then(typed)
            }
            "press" if !rest.contains_key("text") => {
                let mut modifiers: Vec<String> = match rest.get("modifiers") {
                    None => Vec::new(),
                    Some(Value::Array(items)) => {
                        let names: Option<Vec<String>> = items
                            .iter()
                            .map(|item| item.as_str().map(str::to_owned))
                            .collect();
                        match names {
                            Some(names) => names,
                            None => return status("INVALID_INPUT"),
                        }
                    }
                    Some(_) => return status("INVALID_INPUT"),
                };
                modifiers.sort();
                rest.get("key").and_then(Value::as_str).and_then(|key| {
                    Input::from_json(&json!({"type": "input_key", "action": "press",
                                             "key": key_code(key), "modifiers": modifiers}))
                    .map(|input| vec![input])
                })
            }
            _ => None,
        };
        let Some(inputs) = input else {
            return status("INVALID_INPUT");
        };
        let controller = match self.ai_turn(member, row) {
            Ok(controller) => controller,
            Err(refused) => return refused,
        };
        if let Err(code) = self.manager.revision_holds(member, row, revision) {
            return status(code);
        }
        if self.manager.surface(member, row).as_deref() != Some(surface) {
            return status("STALE_REFERENCE");
        }
        self.send(member, row, controller, inputs).await
    }

    async fn scroll_tool(
        &self,
        member: &str,
        row: &Arc<Row>,
        rest: &Map<String, Value>,
    ) -> BindingReply {
        let pixels = rest
            .get("pixels")
            .and_then(Value::as_i64)
            .filter(|pixels| *pixels != 0 && (-2000..=2000).contains(pixels));
        let (true, Some(pixels)) = (only(rest, &["pixels"]), pixels) else {
            return status("INVALID_INPUT");
        };
        let controller = match self.ai_turn(member, row) {
            Ok(controller) => controller,
            Err(refused) => return refused,
        };
        let Some((x, y)) = self.manager.wheel_point(member, row) else {
            return status("NOT_OBSERVED");
        };
        // Scrolling down turns the wheel towards the user, which is the negative direction.
        let mut remaining = -pixels * WHEEL_UNITS_PER_100_PIXELS / 100;
        let mut inputs = Vec::new();
        while remaining != 0 {
            let step = remaining.clamp(-MAX_WHEEL_STEP, MAX_WHEEL_STEP);
            let input = Input::from_json(&json!({
                "type": "input_pointer", "action": "wheel",
                "x": x, "y": y, "delta": step,
            }));
            let Some(input) = input else {
                return status("INVALID_INPUT");
            };
            inputs.push(input);
            remaining -= step;
        }
        if inputs.is_empty() {
            return status("INVALID_INPUT");
        }
        self.send(member, row, controller, inputs).await
    }
}
