//! What happens inside an active desktop session: input, control hand-over, capture, resize and the session's
//! resource budget (the Node `rdp_session.mjs`, `rdp_control_gate.mjs`, `rdp_v1.mjs` and `rdpWorkerBudget`).
//!
//! These are Core-internal operations for the native viewer and its API. They are not MCP tools: the public tool
//! catalogue is a preserved contract, and Node never offered input or capture to the AI.
//!
//! Every answer that comes from the worker is checked before it is believed. A worker that says something it may not
//! say (a frame that does not match what was asked, a file that is not the announced file, a refusal without a
//! reason) ends the session; there is no recovery that keeps a session whose worker cannot be trusted.
use super::control::{Actor, Controller, Input, Rejection};
use super::frame::{self, Asked, Frame, Rect};
use super::*;
use reach_artifact::{
    store::MAX_CAPTURE_BYTES, RdpEvidence, Reply as StoreReply, Spool, StoreConfig,
};
use reach_supervisor::Dispatched;

#[derive(Clone)]
pub(super) struct AiCall {
    cancel: tokio_util::sync::CancellationToken,
    until: Instant,
    entry: Option<Arc<Entry>>,
    size: Option<(u32, u32)>,
}
tokio::task_local! {pub(super) static AI_CALL:AiCall;}

impl AiCall {
    pub(super) fn new(
        cancel: tokio_util::sync::CancellationToken,
        asked: Option<&super::Asked>,
        time: Duration,
    ) -> Self {
        let entry = asked.map(|guard| guard.0.clone());
        let size = entry.as_ref().map(|entry| entry.session().gate.size());
        Self {
            cancel,
            until: Instant::now() + time,
            entry,
            size,
        }
    }
    fn check(&self) -> Result<(), Rejection> {
        if self
            .entry
            .as_ref()
            .is_some_and(|entry| entry.taking.load(Ordering::SeqCst))
        {
            Err(Rejection::HumanControl)
        } else if self.cancel.is_cancelled() {
            Err(Rejection::Cancelled)
        } else if Instant::now() >= self.until {
            Err(Rejection::Deadline)
        } else {
            Ok(())
        }
    }
    fn remaining(&self, limit: u64) -> u64 {
        limit
            .min(
                self.until
                    .saturating_duration_since(Instant::now())
                    .as_millis() as u64,
            )
            .max(1)
    }
}
pub(super) fn stopped() -> Option<&'static str> {
    AI_CALL
        .try_with(|call| call.check().err().map(Rejection::name))
        .ok()
        .flatten()
}
pub(super) fn running() -> bool {
    stopped().is_none()
}

const INPUT_DEADLINE_MS: u64 = 5_000;
const CONTROL_DEADLINE_MS: u64 = 5_000;
const CAPTURE_DEADLINE_MS: u64 = 15_000;
const RESIZE_DEADLINE_MS: u64 = 10_000;
/// The least time between two resizes of one desktop.
const RESIZE_SPACING_MS: u64 = 1_000;
/// How long a desktop is given to take the size it was asked for: the server answers a resize with its own
/// deactivation and reactivation, which takes a moment, and until then the desktop still has the old size.
#[cfg(not(test))]
const RESIZE_SETTLE_MS: u64 = 10_000;
#[cfg(test)]
const RESIZE_SETTLE_MS: u64 = 1_000;
/// How long the desktop must have gone without a new picture, after it has the size, for it to count as painted:
/// the server repaints the whole screen after a resize over a second or so, and RDP does not say when it is done.
#[cfg(not(test))]
const RESIZE_QUIET_MS: u64 = 500;
#[cfg(test)]
const RESIZE_QUIET_MS: u64 = 100;
const MAX_REVISION: u64 = 1 << 53;
/// How long a capture waits for the first picture of a desktop that has just signed in or taken another size.
#[cfg(not(test))]
const FIRST_PICTURE: Duration = Duration::from_secs(3);
#[cfg(test)]
const FIRST_PICTURE: Duration = Duration::from_millis(200);
/// The longest side of the small look that waits for a resized desktop; a look is not reported as a capture.
const LOOK_EDGE: u16 = 64;

/// How far a desktop got after a resize, within the time given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Settled {
    /// It has the size and the picture has stayed unchanged for the quiet time: the server has repainted.
    Painted,
    /// It has the size but was still being repainted when the time was over: the picture may be incomplete.
    Sized,
    /// It has not the size that was asked for (the server kept its own).
    Kept,
}

/// What became of one input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Delivery {
    /// The desktop took the input.
    Delivered,
    /// It may or may not have reached the desktop (a deadline, a cancellation, a hand-over, the end of the session).
    Unknown,
    /// This many characters of a text are on the desktop, and the rest was not sent.
    Partial(u64),
    /// It did not reach the desktop, and why.
    Rejected(Rejection),
}

/// What a capture asks for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CaptureRequest {
    /// This revision exactly.
    pub(crate) revision: Option<u64>,
    /// Only a frame newer than this revision.
    pub(crate) since: Option<u64>,
    /// Only the part of the picture that changed.
    pub(crate) damage_only: bool,
    /// Only this part of the desktop, in desktop pixels.
    pub(crate) region: Option<Rect>,
    /// The picture is reduced so that its longest side is at most this many pixels (a preview).
    pub(crate) max_edge: Option<u16>,
    /// The picture is enlarged this many times (a closer look at a small region).
    pub(crate) zoom: Option<u8>,
    /// A picture to look at while working: a JPEG where that is smaller. It is never kept as evidence.
    pub(crate) working: bool,
}

impl CaptureRequest {
    /// Whether the request asks for what the worker can do: a region wholly on the largest desktop, one way of changing the
    /// picture's size, and no second crop beside the region.
    fn valid(&self) -> bool {
        self.region.is_none_or(|region| {
            region.width >= 1
                && region.height >= 1
                && region.x + region.width <= 3840
                && region.y + region.height <= 2160
                && !self.damage_only
        }) && self.max_edge.is_none_or(|edge| (64..=3840).contains(&edge))
            && self.zoom.is_none_or(|times| (2..=4).contains(&times))
            && (self.max_edge.is_none() || self.zoom.is_none())
    }
}

/// What became of one capture.
#[derive(Debug)]
pub(crate) enum Captured {
    /// Nothing changed since the revision asked about.
    NotModified,
    /// A verified frame, kept as an artifact (`stored` is the artifact store's answer).
    Stored {
        frame: Box<Frame>,
        stored: StoreReply,
        /// `capture` for a picture held in memory, `file` for one held in the spool.
        delivery: &'static str,
    },
    /// No frame, and the fixed code why.
    Failed(&'static str),
}

/// A status the worker gave when it did not do what was asked, as one of the fixed result codes.
fn failure_code(reply: &reach_supervisor::Reply) -> &'static str {
    match reply.status.as_str() {
        "BUSY" => "NOT_READY",
        "DRAINING" | "CANCELLED" => "CANCELLED",
        "DEADLINE_EXCEEDED" => "CONNECT_TIMEOUT",
        other => fixed(other),
    }
}

/// What one request for a frame came to, before anything is done with the picture.
enum Grabbed {
    NotModified,
    Frame(Box<Frame>, Vec<u8>),
    Failed(&'static str),
}

/// Asks the worker for a frame and checks it against what was asked and against the file it wrote. A worker that
/// answers with anything else ends the session. Blocking.
fn grab(
    manager: &Arc<Manager>,
    entry: &Arc<Entry>,
    live: &Arc<Live>,
    request: CaptureRequest,
    // When it is, if this is a use of the desktop. To look on is not one.
    used: Option<u64>,
    call: Option<&AiCall>,
) -> Grabbed {
    let mut args = json!({"format": if request.working { "working" } else { "png" }});
    if let Some(revision) = request.revision {
        args["revision"] = json!(revision);
    }
    if let Some(since) = request.since {
        args["since_revision"] = json!(since);
    }
    if request.damage_only {
        args["damage_only"] = json!(true);
    }
    if let Some(region) = request.region {
        args["region"] =
            json!({"x": region.x, "y": region.y, "width": region.width, "height": region.height});
    }
    if let Some(edge) = request.max_edge {
        args["max_edge"] = json!(edge);
    }
    if let Some(times) = request.zoom {
        args["zoom"] = json!(times);
    }
    let asked_at = Instant::now();
    let reply = live.handle.request(
        "capture",
        args,
        RequestOptions {
            deadline_ms: call.map_or(CAPTURE_DEADLINE_MS, |c| c.remaining(CAPTURE_DEADLINE_MS)),
            cancel: None,
        },
    );
    let round_us = asked_at.elapsed().as_micros() as u64;
    match reply.status.as_str() {
        "NOT_MODIFIED" if request.since.is_some() => {
            if let Some(now) = used {
                entry.session().touched = now;
            }
            return Grabbed::NotModified;
        }
        "OK" => (),
        "NOT_MODIFIED" => {
            manager.breach(entry, "BAD_FRAME");
            return Grabbed::Failed("BAD_FRAME");
        }
        _ => return Grabbed::Failed(failure_code(&reply)),
    }
    let asked = Asked {
        revision: request.revision,
        since: request.since,
        cropped: request.damage_only,
        region: request.region,
        scaled: request.max_edge.is_some() || request.zoom.is_some(),
        working: request.working,
    };
    let parsed = match (&reply.result, &reply.spool) {
        (Some(result), Some(spool)) => frame::parse(result, spool, live.handle.generation(), asked),
        _ => None,
    };
    let Some(frame) = parsed else {
        manager.breach(entry, "BAD_FRAME");
        return Grabbed::Failed("BAD_FRAME");
    };
    let Some(directory) = live.dir.as_ref() else {
        return Grabbed::Failed("NOT_READY");
    };
    let reading = Instant::now();
    let Ok(png) = frame::read(&directory.join("frames"), &frame.spool) else {
        manager.breach(entry, "BAD_FRAME");
        return Grabbed::Failed("BAD_FRAME");
    };
    if request.max_edge != Some(LOOK_EDGE) {
        // Where the time of one capture went, so that a slow one can be told from a slow desktop, without any pixel.
        let picture = frame.picture();
        let (copy_us, shape_us, encode_us, publish_us) = frame
            .timing
            .map_or((0, 0, 0, 0), |[a, b, c, d]| (a, b, c, d));
        observe::event(
            "desktop_capture",
            &[
                ("desktop", &format!("{}x{}", frame.width, frame.height)),
                ("picture", &format!("{}x{}", picture.0, picture.1)),
                ("bytes", &png.len()),
                ("round_us", &round_us),
                ("worker_copy_us", &copy_us),
                ("worker_shape_us", &shape_us),
                ("worker_encode_us", &encode_us),
                ("worker_publish_us", &publish_us),
                ("read_us", &(reading.elapsed().as_micros() as u64)),
            ],
        );
    }
    Grabbed::Frame(Box::new(frame), png)
}

/// One picture of the desktop for the person's viewer, and who controls the desktop when it was taken.
#[derive(Debug)]
pub(crate) struct Viewed {
    pub(crate) png: Vec<u8>,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) revision: u64,
    pub(crate) controller: Option<Controller>,
}

/// What became of one request for the viewer's picture.
#[derive(Debug)]
pub(crate) enum View {
    NotModified,
    Frame(Viewed),
    Failed(&'static str),
}

/// How long a change of the desktop is waited for, how long it has to rest then, and how long is waited altogether.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Patience {
    pub(crate) change_ms: u64,
    pub(crate) quiet_ms: u64,
    pub(crate) max_ms: u64,
}

impl Patience {
    /// Not at all: only where the desktop stands now.
    pub(crate) const NONE: Self = Self {
        change_ms: 0,
        quiet_ms: 0,
        max_ms: 0,
    };
}

/// What the desktop did while it was watched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Movement {
    Changed,
    Unchanged,
    StillChanging,
}

impl Movement {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Changed => "changed",
            Self::Unchanged => "unchanged",
            Self::StillChanging => "still_changing",
        }
    }
}

/// How the desktop stood when a wait was over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Watched {
    pub(crate) movement: Movement,
    /// The revision of the picture.
    pub(crate) revision: u64,
    /// The last painted frame, including narrow damage.
    pub(crate) painted: u64,
    pub(crate) waited_ms: u64,
    /// Where it changed since the revision asked about.
    pub(crate) damage: Option<Rect>,
    /// With a change: how long it took until the first of it was seen, and how long the desktop had been still at the end.
    pub(crate) first_ms: u64,
    pub(crate) still_ms: u64,
}

/// What the worker may answer to a settle; `None` for anything else.
fn watched(result: &Value) -> Option<Watched> {
    let fields = result.as_object()?;
    let number = |name: &str| fields.get(name)?.as_u64().filter(|n| *n <= MAX_REVISION);
    let movement = match fields.get("state")?.as_str()? {
        "changed" => Movement::Changed,
        "unchanged" => Movement::Unchanged,
        "still_changing" => Movement::StillChanging,
        _ => return None,
    };
    let damage = match fields.get("damage") {
        None => None,
        Some(value) => Some(frame::rect(value).filter(|area| {
            area.width > 0
                && area.height > 0
                && area.x + area.width <= 3840
                && area.y + area.height <= 2160
        })?),
    };
    let (first_ms, still_ms) = match damage {
        None => (0, 0),
        Some(_) => (number("first_ms")?, number("still_ms")?),
    };
    (fields.len() == if damage.is_some() { 7 } else { 4 }
        && (movement == Movement::Unchanged) == damage.is_none())
    .then_some(Watched {
        movement,
        revision: number("revision")?,
        painted: number("painted")?,
        waited_ms: number("waited_ms")?,
        damage,
        first_ms,
        still_ms,
    })
}

/// A picture to look at while working. It is checked like any frame and not kept.
#[derive(Debug)]
pub(crate) struct Picture {
    pub(crate) bytes: Vec<u8>,
    pub(crate) frame: Box<Frame>,
    /// Who had the desktop, and in which epoch, while it was taken.
    pub(crate) held: Option<Controller>,
}

/// A place in the line of inputs in front of a desktop.
struct Waiting(Arc<Entry>);
impl Waiting {
    fn new(entry: &Arc<Entry>) -> Option<Self> {
        let place = Self(entry.clone());
        let before = entry.waiting.fetch_add(1, Ordering::AcqRel);
        (before < super::MAX_PENDING_INPUTS).then_some(place)
    }
}
impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.waiting.fetch_sub(1, Ordering::AcqRel);
    }
}

/// While it lives, inputs that wait for their turn give it up.
pub(super) struct Moving(Arc<Entry>);
impl Moving {
    pub(super) fn new(entry: &Arc<Entry>) -> Self {
        entry.moving.fetch_add(1, Ordering::AcqRel);
        Self(entry.clone())
    }
}
impl Drop for Moving {
    fn drop(&mut self) {
        self.0.moving.fetch_sub(1, Ordering::AcqRel);
    }
}

fn refused_before_dispatch(reply: &reach_supervisor::Reply) -> bool {
    reply.dispatched == Some(Dispatched::No)
}

impl Manager {
    /// The member's active session for the target, with its worker.
    pub(super) fn active(&self, member: &str, row: &Arc<Row>) -> Option<(Arc<Entry>, Arc<Live>)> {
        if !self.enabled() {
            return None;
        }
        let entry = self.entry(member, row)?;
        let live = {
            let session = entry.session();
            if session.state != "active" || session.cancelled {
                return None;
            }
            session.live.clone()?
        };
        Some((entry, live))
    }

    /// Ends a session whose worker can no longer be trusted. Blocking.
    fn breach(self: &Arc<Self>, entry: &Arc<Entry>, code: &'static str) {
        {
            let mut session = entry.session();
            if session.state != "disconnected" {
                transition(&mut session, "disconnected", Some(code));
            }
        }
        entry.notify.notify_one();
        self.retire_entry(entry, true);
    }

    /// Sends one input to the desktop. The input must come from the controller at the epoch the caller saw; an
    /// input that is refused, or that the desktop may not have taken, says so, and is never sent again.
    pub(crate) async fn input(
        self: &Arc<Self>,
        member: &str,
        row: &Arc<Row>,
        actor: Actor,
        epoch: u64,
        input: Input,
    ) -> Delivery {
        let Some((entry, live)) = self.active(member, row) else {
            return Delivery::Rejected(Rejection::NotReady);
        };
        self.input_on((entry, live), actor, epoch, input).await
    }

    pub(super) async fn input_on(
        self: &Arc<Self>,
        (entry, live): (Arc<Entry>, Arc<Live>),
        actor: Actor,
        epoch: u64,
        input: Input,
    ) -> Delivery {
        // One input is with the desktop at a time. Only so many wait behind it; the others are told at once to come again.
        let Some(place) = Waiting::new(&entry) else {
            return Delivery::Rejected(Rejection::Busy);
        };
        // The time is read here, on the caller's thread, and handed to the blocking task.
        let (manager, now) = (self.clone(), (self.clock)());
        let cleanup = matches!(
            input,
            Input::Pointer { action: "up", .. } | Input::ReleaseHeld
        );
        let call = AI_CALL.try_with(Clone::clone).ok();
        let size = call.as_ref().and_then(|c| c.size);
        let call = call.filter(|_| actor == Actor::Ai && !cleanup);
        let lock = entry.order.clone().lock_owned();
        let order = if let Some(call) = call.as_ref() {
            tokio::select! {
                guard=lock=>guard,
                _=call.cancel.cancelled()=>return Delivery::Rejected(Rejection::Cancelled),
                _=tokio::time::sleep_until(call.until.into())=>return Delivery::Rejected(Rejection::Deadline),
            }
        } else {
            lock.await
        };
        let stop = call.as_ref().map(|_| reach_supervisor::CancelToken::new());
        let token = stop.clone();
        let watch = call.clone();
        let mut task = tokio::task::spawn_blocking(move || {
            let _place = place;
            let _order = order;
            if entry.moving.load(Ordering::Acquire) > 0 {
                return Delivery::Rejected(Rejection::NotReady);
            }
            let admission = {
                let mut session = entry.session();
                if let Some(call) = call.as_ref() {
                    if let Err(reason) = call.check() {
                        return Delivery::Rejected(reason);
                    }
                }
                match session.gate.admit(actor, epoch, &input) {
                    Ok(admission) => {
                        session.ai_input = token.clone();
                        admission
                    }
                    Err(reason) => return Delivery::Rejected(reason),
                }
            };
            let mut args = input.args(admission.controller);
            if actor == Actor::Ai && matches!(input, Input::Pointer { .. }) {
                args["desktop_size"] = json!(size.unwrap_or_else(|| entry.session().gate.size()));
            }
            let reply = live.handle.request(
                input.operation(),
                args,
                RequestOptions {
                    deadline_ms: call
                        .as_ref()
                        .map_or(INPUT_DEADLINE_MS, |c| c.remaining(INPUT_DEADLINE_MS)),
                    cancel: token,
                },
            );
            let settled = {
                let mut session = entry.session();
                session.ai_input = None;
                session.touched = now;
                if reply.status == "DELIVERED" {
                    session.gate.delivered(&input);
                }
                session.gate.settle(admission.id)
            };
            // Control moved, or the session ended, while the input was on its way.
            if !settled {
                return Delivery::Unknown;
            }
            match reply.status.as_str() {
                "DELIVERED" => Delivery::Delivered,
                "UNKNOWN" => reply
                    .result
                    .as_ref()
                    .and_then(|result| result["typed"].as_u64())
                    .filter(|typed| matches!(&input, Input::Text(text) if *typed < text.chars().count() as u64))
                    .map_or(Delivery::Unknown, Delivery::Partial),
                "REJECTED" => {
                    let reason = reply
                        .result
                        .as_ref()
                        .and_then(Value::as_object)
                        .filter(|fields| fields.len() == 1)
                        .and_then(|fields| fields.get("reason"))
                        .and_then(Value::as_str)
                        .and_then(Rejection::from_name);
                    match reason {
                        Some(reason) => Delivery::Rejected(reason),
                        None => {
                            manager.breach(&entry, "BAD_CONTROL");
                            Delivery::Unknown
                        }
                    }
                }
                "BUSY" | "DRAINING" if refused_before_dispatch(&reply) => {
                    Delivery::Rejected(Rejection::NotReady)
                }
                _ => Delivery::Unknown,
            }
        });
        if let (Some(call), Some(stop)) = (watch, stop) {
            tokio::select! {
                reply = &mut task => return reply.unwrap_or(Delivery::Unknown),
                _ = call.cancel.cancelled() => {},
                _ = tokio::time::sleep_until(call.until.into()) => {},
            }
            stop.stop_and_wait();
        }
        task.await.unwrap_or(Delivery::Unknown)
    }

    /// Hands control of the desktop to `to`, at the next epoch. The worker learns of it first, so an input of the
    /// old controller is refused by the worker as well as by the gate. Inputs that were waiting end as unknown.
    /// `Err` carries the fixed code why control did not move.
    #[cfg(test)]
    pub(crate) async fn transfer(
        self: &Arc<Self>,
        member: &str,
        row: &Arc<Row>,
        to: Actor,
    ) -> Result<Controller, &'static str> {
        let Some((entry, live)) = self.active(member, row) else {
            return Err("NOT_READY");
        };
        self.transfer_on(member, row, (entry, live), to, None).await
    }

    pub(super) async fn transfer_on(
        self: &Arc<Self>,
        member: &str,
        row: &Arc<Row>,
        (entry, live): (Arc<Entry>, Arc<Live>),
        to: Actor,
        withdraw: Option<tokio_util::sync::CancellationToken>,
    ) -> Result<Controller, &'static str> {
        // The time is read here, on the caller's thread, and handed to the blocking task.
        let (manager, now) = (self.clone(), (self.clock)());
        let moving = Moving::new(&entry);
        let order = entry.order.clone().lock_owned().await;
        let result = tokio::task::spawn_blocking(move || {
            let _moving = moving;
            let _order = order;
            let current = entry.session().gate.controller().ok_or("NOT_READY")?;
            let new_window = withdraw.is_some();
            if withdraw.is_some_and(|token| token.is_cancelled()) {
                return Err("WITHDRAWN");
            }
            if current.owner == to && !new_window {
                return Ok(current);
            }
            let next = Controller {
                owner: to,
                epoch: current.epoch + 1,
            };
            let reply = live.handle.request(
                "set_controller",
                json!({"owner": to.name(), "epoch": next.epoch}),
                RequestOptions {
                    deadline_ms: CONTROL_DEADLINE_MS,
                    cancel: None,
                },
            );
            match reply.status.as_str() {
                "OK" => {
                    let mut session = entry.session();
                    if session.gate.controller() != Some(current) {
                        return Err("NOT_READY");
                    }
                    if new_window {
                        session.gate.advance(to);
                    } else {
                        session.gate.transfer(to);
                    }
                    session.touched = now;
                    Ok(next)
                }
                "BUSY" | "DRAINING" if refused_before_dispatch(&reply) => Err("NOT_READY"),
                "DISCONNECTED_BY_SERVER" => {
                    manager.breach(&entry, "DISCONNECTED_BY_SERVER");
                    Err("DISCONNECTED_BY_SERVER")
                }
                // Whether the worker took the new controller is not known, and a desktop that two parties might
                // both be driving is not a desktop to keep.
                _ => {
                    manager.breach(&entry, "BAD_CONTROL");
                    Err("BAD_CONTROL")
                }
            }
        })
        .await
        .unwrap_or(Err("NOT_READY"));
        // Control moving between the AI and the person is something an operator is asked about ("I pressed return and
        // nothing happened"), so each transfer leaves one line: who, which desktop, to whom and how it ended.
        observe::event(
            "desktop_control",
            &[
                ("member", &member),
                ("target", &row.alias),
                ("to", &to.name()),
                (
                    "result",
                    &result.as_ref().map_or_else(|code| *code, |_| "OK"),
                ),
            ],
        );
        result
    }

    /// Who controls the desktop now, if it takes input.
    pub(crate) fn controller(&self, member: &str, row: &Arc<Row>) -> Option<Controller> {
        let (entry, _) = self.active(member, row)?;
        let controller = entry.session().gate.controller();
        controller
    }

    /// Asks the worker for a frame, checks it against what was asked and against the file it wrote, and keeps it as
    /// an artifact of the session. The first frame is what tells the gate the desktop's size and takes input.
    pub(crate) async fn capture(
        self: &Arc<Self>,
        member: &str,
        row: &Arc<Row>,
        request: CaptureRequest,
    ) -> Captured {
        let revision_ok = request
            .revision
            .is_none_or(|revision| (1..=MAX_REVISION).contains(&revision));
        let since_ok = request.since.is_none_or(|since| since <= MAX_REVISION);
        // What is kept is evidence, and evidence is the pixels as they are.
        if !revision_ok
            || !since_ok
            || request.working
            || !request.valid()
            || (request.revision.is_some() && request.since.is_some())
        {
            return Captured::Failed("BAD_CONTROL");
        }
        let Some((entry, live)) = self.active(member, row) else {
            return Captured::Failed("NOT_READY");
        };
        let (manager, now, row) = (self.clone(), (self.clock)(), row.clone());
        let owner = member.to_owned();
        let zoom = request.zoom;
        tokio::task::spawn_blocking(move || {
            let until = Instant::now() + FIRST_PICTURE;
            let grabbed = loop {
                let grabbed = {
                    let _looking = entry.looking.lock().unwrap();
                    grab(&manager, &entry, &live, request, Some(now),None)
                };
                match grabbed {
                    Grabbed::Failed("NOT_READY")
                        if entry.session().state == "active" && Instant::now() < until =>
                    {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    grabbed => break grabbed,
                }
            };
            let (frame, png) = match grabbed {
                Grabbed::NotModified => return Captured::NotModified,
                Grabbed::Failed(code) => return Captured::Failed(code),
                Grabbed::Frame(frame, png) => (frame, png),
            };
            let Some(directory) = live.dir.as_ref() else {
                return Captured::Failed("NOT_READY");
            };
            let (width, height) = frame.picture();
            // A picture that is not the whole desktop at its own size says which part of the desktop it shows, and by how much it
            // was enlarged, so that a point in it can be taken back to the desktop.
            let shown = frame.region.or_else(|| {
                frame.image.map(|_| Rect {
                    x: 0,
                    y: 0,
                    width: u64::from(frame.width),
                    height: u64::from(frame.height),
                })
            });
            let evidence = RdpEvidence {
                width,
                height,
                sha256: frame.spool.sha256.clone(),
                captured_at: frame.captured_at.clone(),
                region: shown.map(|region| {
                    let mut shown = json!({"x": region.x, "y": region.y, "width": region.width, "height": region.height});
                    if let Some(times) = zoom {
                        shown["zoom"] = json!(times);
                    }
                    shown
                }),
                desktop_width: frame.width,
                desktop_height: frame.height,
            };
            let stored = {
                let mut guard = entry.store.lock().unwrap();
                if guard.is_none() {
                    let (alive, active) = {
                        let session = entry.session();
                        (
                            session.live.is_some() && session.state == "active",
                            session.active.clone(),
                        )
                    };
                    let spool = directory.join("artifacts");
                    if !alive || private_dir(&spool).is_err() {
                        return Captured::Failed("NOT_READY");
                    }
                    let usage = manager.artifact_usage();
                    *guard = Some(
                        ArtifactStore::new(
                            SessionEnv { active },
                            StoreConfig {
                                origin: format!("rdp:{}", row.id),
                                evict_delivered: true,
                                spool: Some(Spool::new(spool, usage.clone())),
                                limits: reach_artifact::Limits {
                                    binding: budget::ARTIFACT_BYTES,
                                    file: budget::ARTIFACT_BYTES,
                                    ..reach_artifact::Limits::default()
                                },
                                shared: usage,
                            },
                        )
                        .with_owner(owner),
                    );
                }
                guard
                    .as_mut()
                    .expect("created above")
                    .store_rdp_evidence(&png, "rdp", &evidence)
            };
            // A picture that is not the picture the worker described is the worker's fault, not the store's.
            if stored.status == "INVALID_CAPTURE" {
                manager.breach(&entry, "BAD_FRAME");
                return Captured::Failed("BAD_FRAME");
            }
            {
                let mut session = entry.session();
                session.touched = now;
                if session.gate.is_ready() {
                    session.gate.set_size(frame.width, frame.height);
                } else {
                    session.gate.mark_ready(frame.width, frame.height);
                }
            }
            let delivery = if png.len() <= MAX_CAPTURE_BYTES {
                "capture"
            } else {
                "file"
            };
            Captured::Stored {
                frame,
                stored,
                delivery,
            }
        })
        .await
        .unwrap_or(Captured::Failed("NOT_READY"))
    }

    /// Watches the desktop until it has changed since `since` and rests, or the patience is over. Inputs, a hand-over of control
    /// and everything else go on meanwhile. `Err` when the worker does not say (it is busy with another watch, or it has ended).
    pub(crate) async fn watch(
        self: &Arc<Self>,
        member: &str,
        row: &Arc<Row>,
        since: Option<u64>,
        patience: Patience,
    ) -> Result<Watched, &'static str> {
        let Some((entry, live)) = self.active(member, row) else {
            return Err("NOT_READY");
        };
        let (manager, now) = (self.clone(), (self.clock)());
        let call = AI_CALL.try_with(Clone::clone).ok();
        let stop = reach_supervisor::CancelToken::new();
        let token = stop.clone();
        let mut task = tokio::task::spawn_blocking(move || {
            let mut patience = patience;
            if let Some(call) = &call {
                call.check().map_err(Rejection::name)?;
                patience.max_ms = patience.max_ms.min(call.remaining(patience.max_ms));
                patience.change_ms = patience.change_ms.min(patience.max_ms);
                patience.quiet_ms = patience.quiet_ms.min(patience.max_ms);
            }
            let mut args = json!({
                "change_ms": patience.change_ms, "quiet_ms": patience.quiet_ms, "max_ms": patience.max_ms,
            });
            if let Some(since) = since {
                args["since_revision"] = json!(since);
            }
            let reply = live.handle.request(
                "settle",
                args,
                RequestOptions {
                    deadline_ms: call
                        .as_ref()
                        .map_or(patience.max_ms + CONTROL_DEADLINE_MS, |c| {
                            c.remaining(patience.max_ms + CONTROL_DEADLINE_MS)
                        }),
                    cancel: Some(token),
                },
            );
            entry.session().touched = now;
            match reply.status.as_str() {
                "OK" => match reply.result.as_ref().and_then(watched) {
                    Some(seen) => Ok(seen),
                    None => {
                        manager.breach(&entry, "BAD_FRAME");
                        Err("BAD_FRAME")
                    }
                },
                _ => Err(failure_code(&reply)),
            }
        });
        if let Ok(call) = AI_CALL.try_with(Clone::clone) {
            tokio::select! {
                reply=&mut task=>return reply.unwrap_or(Err("NOT_READY")),
                _=call.cancel.cancelled()=>{},
                _=tokio::time::sleep_until(call.until.into())=>{},
            }
            stop.stop_and_wait();
            let _ = task.await;
            return Err(call.check().unwrap_err().name());
        }
        task.await.unwrap_or(Err("NOT_READY"))
    }

    /// A picture of the desktop, or of a part of it, to look at while working. A revision for it is the caller's to ask for.
    pub(crate) async fn look(
        self: &Arc<Self>,
        member: &str,
        row: &Arc<Row>,
        request: CaptureRequest,
    ) -> Result<Picture, &'static str> {
        let request = CaptureRequest {
            working: true,
            ..request
        };
        if !request.valid() || request.revision.is_some() || request.since.is_some() {
            return Err("BAD_CONTROL");
        }
        let Some((entry, live)) = self.active(member, row) else {
            return Err("NOT_READY");
        };
        let (manager, now) = (self.clone(), (self.clock)());
        let held = entry.session().gate.controller();
        let call = AI_CALL.try_with(Clone::clone).ok();
        tokio::task::spawn_blocking(move || {
            let until = Instant::now() + FIRST_PICTURE;
            let (frame, bytes) = loop {
                // One picture at a time for everybody who asks, the person's viewer too.
                let grabbed = {
                    let _looking = entry.looking.lock().unwrap();
                    if let Some(call) = &call {
                        call.check().map_err(Rejection::name)?;
                    }
                    grab(&manager, &entry, &live, request, Some(now), call.as_ref())
                };
                match grabbed {
                    Grabbed::Frame(frame, bytes) => break (frame, bytes),
                    Grabbed::NotModified => return Err("BAD_FRAME"),
                    // No picture yet, or the one encoder of the worker has another one in hand.
                    Grabbed::Failed("NOT_READY")
                        if entry.session().state == "active" && Instant::now() < until =>
                    {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Grabbed::Failed(code) => return Err(code),
                }
            };
            let mut session = entry.session();
            session.touched = now;
            if session.gate.is_ready() {
                session.gate.set_size(frame.width, frame.height);
            } else {
                session.gate.mark_ready(frame.width, frame.height);
            }
            // A picture from before control went away and came back shows nothing to act on.
            if session.gate.controller() != held {
                return Err("NOT_READY");
            }
            drop(session);
            Ok(Picture { bytes, frame, held })
        })
        .await
        .unwrap_or(Err("NOT_READY"))
    }

    /// The whole picture of the desktop for the person's viewer; `since` is the revision the viewer already shows.
    /// The picture is checked like any frame and is not kept as an artifact: it is for the person's eyes only.
    pub(super) async fn view(
        self: &Arc<Self>,
        (entry, live): (Arc<Entry>, Arc<Live>),
        since: Option<u64>,
        used: bool,
    ) -> View {
        if since.is_some_and(|since| since > MAX_REVISION) {
            return View::Failed("BAD_CONTROL");
        }
        let (manager, now) = (self.clone(), (self.clock)());
        tokio::task::spawn_blocking(move || {
            let request = CaptureRequest {
                since,
                ..CaptureRequest::default()
            };
            let used = used.then_some(now);
            let before = entry.session().gate.controller();
            let grabbed = match entry.looking.try_lock() {
                Ok(_looking) => grab(&manager, &entry, &live, request, used, None),
                Err(std::sync::TryLockError::WouldBlock) => return View::Failed("BUSY"),
                Err(std::sync::TryLockError::Poisoned(_)) => return View::Failed("NOT_READY"),
            };
            let (frame, png) = match grabbed {
                Grabbed::NotModified => return View::NotModified,
                // The desktop is there and has sent no picture yet, or the worker is busy with another one.
                Grabbed::Failed("NOT_READY") if entry.session().state == "active" => {
                    return View::Failed("WAITING")
                }
                Grabbed::Failed(code) => return View::Failed(code),
                Grabbed::Frame(frame, png) => (frame, png),
            };
            let mut session = entry.session();
            if let Some(now) = used {
                session.touched = now;
            }
            // Control moved while the picture was made: it belongs to neither, and the next one is asked for at once.
            if before.is_some() && session.gate.controller() != before {
                return View::Failed("BUSY");
            }
            if session.gate.is_ready() {
                session.gate.set_size(frame.width, frame.height);
            } else {
                session.gate.mark_ready(frame.width, frame.height);
            }
            View::Frame(Viewed {
                png,
                width: frame.width,
                height: frame.height,
                revision: frame.revision,
                controller: session.gate.controller(),
            })
        })
        .await
        .unwrap_or(View::Failed("NOT_READY"))
    }

    /// Asks for a desktop of another size. At most one resize a second; the gate learns the new size from the next
    /// frame, so an input is never judged against a size the desktop does not have yet.
    pub(crate) async fn resize(
        self: &Arc<Self>,
        member: &str,
        row: &Arc<Row>,
        width: u32,
        height: u32,
    ) -> Result<(), &'static str> {
        if !(640..=3840).contains(&width)
            || !width.is_multiple_of(2)
            || !(480..=2160).contains(&height)
        {
            return Err("BAD_CONTROL");
        }
        let Some((entry, live)) = self.active(member, row) else {
            return Err("NOT_READY");
        };
        let Some(place) = Waiting::new(&entry) else {
            return Err("RETRY_LATER");
        };
        // The time is read here, on the caller's thread, and handed to the blocking task.
        let (manager, now) = (self.clone(), (self.clock)());
        let asked = entry.session().gate.controller();
        let order = entry.order.clone().lock_owned().await;
        tokio::task::spawn_blocking(move || {
            let _place = place;
            let _order = order;
            if entry.moving.load(Ordering::Acquire) > 0 {
                return Err("RETRY_LATER");
            }
            // Somebody else may have got the desktop while this waited. Its size is theirs now.
            if entry.session().gate.controller() != asked {
                return Err("NOT_CONTROLLER");
            }
            {
                let mut session = entry.session();
                if session
                    .last_resize
                    .is_some_and(|at| now.saturating_sub(at) < RESIZE_SPACING_MS)
                {
                    return Err("RETRY_LATER");
                }
                session.last_resize = Some(now);
            }
            let reply = live.handle.request(
                "resize",
                json!({"width": width, "height": height}),
                RequestOptions {
                    deadline_ms: RESIZE_DEADLINE_MS,
                    cancel: None,
                },
            );
            match reply.status.as_str() {
                "OK" => {
                    entry.session().touched = now;
                    Ok(())
                }
                "DISCONNECTED_BY_SERVER" => {
                    manager.breach(&entry, "DISCONNECTED_BY_SERVER");
                    Err("DISCONNECTED_BY_SERVER")
                }
                _ => Err(failure_code(&reply)),
            }
        })
        .await
        .unwrap_or(Err("NOT_READY"))
    }

    /// Waits until the desktop has the size that was asked for and has been painted. A resize is taken when the worker has sent it; the
    /// server then deactivates and reactivates the session at the new size, and until that is done the desktop still
    /// has the old size (or none, while it is being reactivated). `Painted` once the desktop has the size and its
    /// picture has stopped changing, `Sized` when the time given is over while it was still being painted, `Kept` when
    /// it still has not the size (the server may keep its own), and the session's refusal when it ended meanwhile. The
    /// looks it takes are small and are not kept.
    pub(crate) async fn settle(
        self: &Arc<Self>,
        member: &str,
        row: &Arc<Row>,
        width: u32,
        height: u32,
    ) -> Result<Settled, &'static str> {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(RESIZE_SETTLE_MS);
        // The revision the desktop was last seen at, once it had the size, and since when it has stayed there.
        let mut seen: Option<(u64, tokio::time::Instant)> = None;
        let mut sized = false;
        loop {
            let Some((entry, live)) = self.active(member, row) else {
                return Err("NOT_READY");
            };
            let (manager, now) = (self.clone(), (self.clock)());
            let look = CaptureRequest {
                max_edge: Some(LOOK_EDGE),
                ..CaptureRequest::default()
            };
            let grabbed = tokio::task::spawn_blocking(move || {
                grab(&manager, &entry, &live, look, Some(now), None)
            })
            .await
            .map_err(|_| "NOT_READY")?;
            match grabbed {
                Grabbed::Frame(frame, _) if (frame.width, frame.height) == (width, height) => {
                    sized = true;
                    let now = tokio::time::Instant::now();
                    match seen {
                        Some((revision, since))
                            if revision == frame.revision
                                && now - since >= Duration::from_millis(RESIZE_QUIET_MS) =>
                        {
                            return Ok(Settled::Painted);
                        }
                        Some((revision, _)) if revision == frame.revision => (),
                        _ => seen = Some((frame.revision, now)),
                    }
                }
                Grabbed::Frame(..) => {
                    sized = false;
                    seen = None;
                }
                Grabbed::NotModified | Grabbed::Failed("NOT_READY") => (),
                Grabbed::Failed(code) => return Err(code),
            }
            if tokio::time::Instant::now() >= deadline {
                // Still painting at the time given is told as it is: the size is the desktop's, the picture may be
                // incomplete. Without the size, the server kept its own.
                return Ok(if sized { Settled::Sized } else { Settled::Kept });
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Whose desktop sessions a restart would end, by the name of the target.
    pub(crate) fn live_targets(&self) -> Vec<(String, String)> {
        self.lock()
            .sessions
            .values()
            .map(|entry| entry.session())
            .filter(|session| session.state != "disconnected")
            .map(|session| (session.member.clone(), session.alias.clone()))
            .collect()
    }

    /// How many desktop sessions are open or being opened (not disconnected). Each holds a Windows sign-in that no
    /// one saves, so a restart of the Core ends it and the person has to sign in again.
    pub(crate) fn live_count(&self) -> usize {
        self.lock()
            .sessions
            .values()
            .filter(|entry| entry.session().state != "disconnected")
            .count()
    }

    /// Ends the active sessions whose worker or spool went over the session budget.
    pub(crate) async fn enforce_budgets(self: &Arc<Self>) {
        let manager = self.clone();
        let over = tokio::task::spawn_blocking(move || {
            let meter = manager.meter.lock().unwrap().clone();
            let entries: Vec<Arc<Entry>> = manager.lock().sessions.values().cloned().collect();
            let mut over = Vec::new();
            for entry in entries {
                let (live, active) = {
                    let session = entry.session();
                    (session.live.clone(), session.state == "active")
                };
                let (Some(live), true) = (live, active) else {
                    continue;
                };
                let spool: Vec<PathBuf> = live
                    .dir
                    .iter()
                    .flat_map(|dir| [dir.join("frames"), dir.join("artifacts")])
                    .collect();
                if meter.measure(live.pid, &spool).exceeded() {
                    over.push(entry);
                }
            }
            over
        })
        .await
        .unwrap_or_default();
        for entry in over {
            {
                let mut session = entry.session();
                transition(&mut session, "disconnected", Some("SESSION_LIMIT"));
            }
            entry.notify.notify_one();
            self.retire(&entry, true).await;
        }
    }
}
