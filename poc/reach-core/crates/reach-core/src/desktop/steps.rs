//! What the AI does on a desktop, one step or several in one call, and the picture that comes back with the answer.
//!
//! An AI client looks at a desktop after almost everything it does there. A step and a look were two calls, and the look had to
//! guess when the program had answered. `then_observe` puts both into one: the inputs are sent, the desktop is watched until it
//! has changed and rests (or the time is over), and the answer says what became of the inputs and, apart from that, what the
//! desktop did. That the inputs were delivered never says that the program did what was meant; the picture is what shows it.
//!
//! The picture is a working picture: reduced, and a JPEG where a PNG would be large. It is not kept and is no evidence. Evidence is
//! `browser_capture`, which stores the pixels as they are with their digest.
//!
//! `browser_batch` does up to `MAX_STEPS` steps that need no look between them. Each is checked before any is sent, each goes
//! under the same rules as a call of its own (who has control, which epoch, which revision), and the first that is not taken
//! ends the batch. Nothing is ever sent a second time.
use super::control::{Actor, Controller, Input};
use super::drive::{CaptureRequest, Movement, Patience, Picture, Watched};
use super::frame::{Frame, Rect};
use super::mcp::*;
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use reach_gateway::mcp::BindingReply;
use serde_json::Map;

/// How many steps one batch takes, how long it may go on, and how much it types.
pub(super) const MAX_STEPS: usize = 12;
pub(super) const BATCH_TIME: Duration = Duration::from_secs(30);
/// The same for one act. A long text takes that long: what of it is entered by then is told, and the caller goes on from there.
pub(super) const ACT_TIME: Duration = Duration::from_secs(45);
/// More text than one call takes, or a character no key gives: nothing of the call is sent, and the answer says why.
fn text_refusal<'a>(steps: impl Iterator<Item = &'a Map<String, Value>>) -> Option<BindingReply> {
    let (mut characters, mut control) = (0, false);
    for step in steps.filter(|step| step.get("kind").is_some_and(|kind| kind == "type")) {
        let text = step.get("text").and_then(Value::as_str).unwrap_or_default();
        characters += text.chars().count();
        control |= text
            .replace("\r\n", "\n")
            .chars()
            .any(|c| c.is_control() && c != '\n');
    }
    let message = if characters > MAX_TYPED {
        "One call takes 10,000 characters of text, over all its steps."
    } else if control {
        "A line feed presses Enter. For Tab and other keys use a press between two texts, in one batch."
    } else {
        return None;
    };
    Some(BindingReply::Status(
        json!({"status": "INVALID_INPUT", "data": {"effect": "none",
        "characters": characters, "delivered": 0, "most": MAX_TYPED, "message": message}}),
    ))
}

/// What is said of a text that was sent. RDP tells nobody what the program made of it.
fn receipt(mut body: Value, act: &Act) -> Value {
    let characters = act.characters();
    if characters > 0 {
        body["data"] = json!({"characters": characters, "delivered": characters,
            "message": "Sent. Look at the screen for what the program took."});
    }
    body
}

/// How long the desktop has to be still for a picture of it to be worth looking at. A program draws an answer in a few bursts
/// with some tens of milliseconds between them.
const QUIET_MS: u64 = 120;
/// Of that, how long it has to be still before the picture is taken. The rest passes while it is taken, and a desktop that moved
/// meanwhile is waited for and shown again: the wait and the work go on side by side and the desktop was still for as long.
const EARLY_MS: u64 = 50;
/// The same after a step that can set something off (a click, Enter, a shortcut). Programs draw the answer to such a step in two
/// parts: the control at once, and what it did once they are idle. Measured with a spreadsheet, up to 330 milliseconds lay between.
const ACKNOWLEDGED_MS: u64 = 400;
/// Such a program draws in two parts, not in three. Once the second has come (after the desktop was still for `PART_MS`), this much
/// rest is enough. In 465 recorded steps with six programs nothing more was missed than with the longer rest, down to 120.
const SECOND_MS: u64 = 200;
const PART_MS: u64 = 150;
/// Between two steps of a batch that longer rest is only asked for where less than one part in so many of the desktop changed: then it
/// may be only the control that answered (a button that is drawn pressed), and the dialog it closes is still open.
const SMALL_PART: u64 = 50;
const MAX_WAIT_MS: u64 = 10_000;
/// Between two steps of a batch: the first has to have had its effect (a field has the focus, a menu is open) before the next.
const BETWEEN: Patience = Patience {
    change_ms: 250,
    quiet_ms: 80,
    max_ms: 1_500,
};
/// The same when the next step is aimed at a place. A view that is still scrolling would have something else there, and a computer that
/// has much to do pauses between two pictures of one movement: a double click hit the line below the one that was meant.
const BEFORE_AIM: Patience = Patience {
    change_ms: 700,
    quiet_ms: 250,
    max_ms: 3_000,
};
/// Desktop pixels around what changed, so that it is seen where it is.
const MARGIN: u64 = 32;
/// Less than this says too little about where it is.
const LEAST_REGION: (u64, u64) = (320, 160);

/// One step, checked as far as it can be without the desktop.
pub(super) struct Act {
    op: &'static str,
    what: What,
    revision: Option<String>,
    surface: Option<String>,
}

enum What {
    Pointer {
        inputs: Vec<Input>,
        hover: bool,
    },
    Text {
        inputs: Vec<Input>,
        characters: usize,
    },
    Key {
        inputs: Vec<Input>,
        /// A key that can open or close something: what follows has to wait for it.
        opens: bool,
    },
    Wheel {
        pixels: i64,
    },
}

/// Keys that move a caret or change a text and nothing else.
fn stays(key: &str, modifiers: &[&str]) -> bool {
    let moves = key.starts_with("Arrow") || matches!(key, "Home" | "End" | "PageUp" | "PageDown");
    if moves
        && modifiers
            .iter()
            .all(|with| matches!(*with, "Control" | "Shift"))
    {
        return true;
    }
    modifiers.is_empty()
        && (matches!(
            key,
            "Tab"
                | "Backspace"
                | "Delete"
                | "Space"
                | "Home"
                | "End"
                | "PageUp"
                | "PageDown"
                | "Insert"
        ) || key.starts_with("Arrow")
            || key.len() == 1)
}

impl Act {
    pub(super) fn point(rest: &Map<String, Value>) -> Option<Self> {
        if !only(rest, &["revision", "x", "y", "kind", "to"]) {
            return None;
        }
        let revision = rest.get("revision")?.as_str()?.to_owned();
        let (x, y) = (coordinate(rest.get("x"))?, coordinate(rest.get("y"))?);
        let kind = rest.get("kind")?.as_str()?;
        let to = match (kind, rest.get("to")) {
            ("drag", Some(to)) => {
                let to = to.as_object().filter(|to| to.len() == 2)?;
                (coordinate(to.get("x"))?, coordinate(to.get("y"))?)
            }
            ("drag", None) | (_, Some(_)) => return None,
            (_, None) => (0, 0),
        };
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
                    drag_path((x, y), to)
                        .into_iter()
                        .map(|(x, y)| pointer("move", x, y, None)),
                );
                inputs.push(pointer("up", to.0, to.1, Some("left")));
                inputs
            }
            _ => return None,
        };
        Some(Self {
            op: "act_point",
            what: What::Pointer {
                inputs: inputs.into_iter().collect::<Option<Vec<_>>>()?,
                hover: kind == "hover",
            },
            revision: Some(revision),
            surface: None,
        })
    }

    pub(super) fn surface(rest: &Map<String, Value>) -> Option<Self> {
        if !only(
            rest,
            &["revision", "ref", "kind", "text", "key", "modifiers"],
        ) {
            return None;
        }
        let revision = rest.get("revision")?.as_str()?.to_owned();
        let surface = rest.get("ref")?.as_str()?.to_owned();
        let what = match rest.get("kind")?.as_str()? {
            "type" if !rest.contains_key("key") && !rest.contains_key("modifiers") => {
                let text = rest.get("text")?.as_str()?;
                What::Text {
                    inputs: typed(text)?,
                    characters: text.replace("\r\n", "\n").chars().count(),
                }
            }
            "press" if !rest.contains_key("text") => {
                let mut modifiers: Vec<&str> = match rest.get("modifiers") {
                    None => Vec::new(),
                    Some(Value::Array(items)) => {
                        items.iter().map(Value::as_str).collect::<Option<_>>()?
                    }
                    Some(_) => return None,
                };
                modifiers.sort_unstable();
                let key = rest.get("key")?.as_str()?;
                What::Key {
                    inputs: vec![Input::from_json(&json!({
                        "type": "input_key", "action": "press",
                        "key": key_code(key), "modifiers": modifiers,
                    }))?],
                    opens: !stays(key, &modifiers),
                }
            }
            _ => return None,
        };
        Some(Self {
            op: "act_ref",
            what,
            revision: Some(revision),
            surface: Some(surface),
        })
    }

    pub(super) fn wheel(rest: &Map<String, Value>) -> Option<Self> {
        let pixels = rest
            .get("pixels")
            .and_then(Value::as_i64)
            .filter(|pixels| *pixels != 0 && (-2000..=2000).contains(pixels))?;
        // A turn too small for the wheel is no step.
        (only(rest, &["pixels"]) && pixels * WHEEL_UNITS_PER_100_PIXELS / 100 != 0).then_some(
            Self {
                op: "scroll",
                what: What::Wheel { pixels },
                revision: None,
                surface: None,
            },
        )
    }

    fn characters(&self) -> usize {
        match &self.what {
            What::Text { characters, .. } => *characters,
            _ => 0,
        }
    }

    /// Whether `next` has to wait for what this step does. What a keyboard sends arrives in its order, so a text and the keys that
    /// only move in it follow one another at once; whatever can open, close or focus something is waited for.
    fn before(&self, next: &Self) -> bool {
        let keyboard = |act: &Self| matches!(act.what, What::Text { .. } | What::Key { .. });
        match &self.what {
            What::Text { .. } | What::Key { opens: false, .. } => !keyboard(next),
            What::Wheel { .. } => !matches!(next.what, What::Wheel { .. }),
            What::Pointer { .. } | What::Key { opens: true, .. } => true,
        }
    }

    /// Whether it can set off something that shows only after the control itself has answered.
    fn sets_off(&self) -> bool {
        matches!(
            self.what,
            What::Pointer { hover: false, .. } | What::Key { opens: true, .. }
        )
    }

    /// How long its effect is waited for when the caller does not say.
    fn patience(&self) -> Patience {
        let hover = matches!(self.what, What::Pointer { hover: true, .. });
        Patience {
            change_ms: if hover { 300 } else { 700 },
            quiet_ms: if self.sets_off() {
                ACKNOWLEDGED_MS
            } else {
                QUIET_MS
            },
            max_ms: 2_000,
        }
    }
}

/// Which picture comes back.
#[derive(Clone, Copy, PartialEq, Eq)]
enum View {
    /// The whole desktop, reduced.
    Whole,
    /// Only where it changed since the last picture, at its own size.
    Changes,
}

/// The look a caller wants after what it does.
#[derive(Clone, Copy)]
pub(super) struct Then {
    view: View,
    wait_ms: Option<u64>,
    quiet_ms: Option<u64>,
}

fn milliseconds(
    map: &Map<String, Value>,
    name: &str,
    range: std::ops::RangeInclusive<u64>,
) -> Option<Option<u64>> {
    match map.get(name) {
        None => Some(None),
        Some(value) => value.as_u64().filter(|n| range.contains(n)).map(Some),
    }
}

impl Then {
    /// Takes `then_observe` out of the arguments. The outer `None` is an argument that says nothing a desktop knows.
    pub(super) fn take(rest: &mut Map<String, Value>) -> Option<Option<Self>> {
        let Some(value) = rest.remove("then_observe") else {
            return Some(None);
        };
        let map = value.as_object()?;
        if !only(map, &["view", "wait_ms", "quiet_ms"]) {
            return None;
        }
        Some(Some(Self {
            view: match map.get("view")?.as_str()? {
                "preview" => View::Whole,
                "changes" => View::Changes,
                _ => return None,
            },
            wait_ms: milliseconds(map, "wait_ms", 0..=MAX_WAIT_MS)?,
            quiet_ms: milliseconds(map, "quiet_ms", 0..=2_000)?,
        }))
    }

    /// The answer to a look that a desktop does not have. The schema is one for pages and desktops, so it cannot say this.
    fn refusal(rest: &Map<String, Value>) -> BindingReply {
        let view = rest
            .get("then_observe")
            .and_then(|then| then["view"].as_str());
        if matches!(view, Some("interactive" | "compact" | "content" | "rows")) {
            return BindingReply::Status(
                json!({"status": "INVALID_INPUT", "data": {"effect": "none",
                "field": "then_observe.view", "reason": "this_is_a_desktop", "allowed": ["preview", "changes"]}}),
            );
        }
        status("INVALID_INPUT")
    }

    fn patience(self, usual: Patience) -> Patience {
        let mut patience = usual;
        if let Some(wait) = self.wait_ms {
            patience.change_ms = wait;
            patience.max_ms = wait;
        }
        patience.quiet_ms = self
            .quiet_ms
            .unwrap_or(patience.quiet_ms)
            .min(patience.max_ms);
        patience
    }
}

/// What the desktop showed, as the answer says it, and the picture.
struct Seen {
    screen: Value,
    picture: Option<(Vec<u8>, &'static str)>,
}

impl Seen {
    fn unavailable(reason: &str) -> Self {
        Self {
            screen: json!({"state": "unavailable", "reason": reason}),
            picture: None,
        }
    }

    /// `body` with the screen beside it, and the picture for the eye.
    fn with(self, mut body: Value) -> BindingReply {
        body["screen"] = self.screen;
        reach_gateway::catalog::attach_error(&mut body);
        let mut content = Vec::new();
        if let Some((bytes, media)) = self.picture {
            content
                .push(json!({"type": "image", "data": STANDARD.encode(bytes), "mimeType": media}));
        }
        content.push(json!({"type": "text", "text": body.to_string()}));
        BindingReply::Result(json!({"isError": body["status"] != "OK", "content": content}))
    }
}

/// Where a changed part is looked at: a little around it, wholly on the desktop. `None` when that is most of the desktop, or more
/// than a picture is wide: then the whole is shown.
fn around(damage: Rect, (width, height): (u64, u64)) -> Option<Rect> {
    let span = |start: u64, length: u64, least: u64, most: u64| {
        let wanted = (length + 2 * MARGIN).max(least).min(most);
        let middle = start + length / 2;
        (middle.saturating_sub(wanted / 2).min(most - wanted), wanted)
    };
    let (x, w) = span(damage.x, damage.width, LEAST_REGION.0, width);
    let (y, h) = span(damage.y, damage.height, LEAST_REGION.1, height);
    (w * h * 5 <= width * height * 2
        && w <= u64::from(PREVIEW_EDGE)
        && h <= u64::from(PREVIEW_EDGE))
    .then_some(Rect {
        x,
        y,
        width: w,
        height: h,
    })
}

/// What the answer says of a picture: what it measures and how a point in it is a point of the desktop again
/// (`desktop_x = origin_x + picture_x * scale_x`).
fn described(frame: &Frame, bytes: usize) -> (Value, Value) {
    let (width, height) = frame.picture();
    let part = frame.region.unwrap_or(Rect {
        x: 0,
        y: 0,
        width: u64::from(frame.width),
        height: u64::from(frame.height),
    });
    let scale = |whole: u64, shown: u32| {
        (whole as f64 / f64::from(shown) * 1_000_000.0).round() / 1_000_000.0
    };
    let mut picture = json!({
        "width": width, "height": height, "bytes": bytes, "mime_type": frame.spool.media,
    });
    if frame.region.is_some() {
        picture["region"] =
            json!({"x": part.x, "y": part.y, "width": part.width, "height": part.height});
    }
    (
        picture,
        json!({
            "origin_x": part.x, "origin_y": part.y,
            "scale_x": scale(part.width, width), "scale_y": scale(part.height, height),
        }),
    )
}

/// Why a batch did not go on, in words.
fn recovery(reason: &str, uncertain: bool) -> &'static str {
    if uncertain {
        "The step where it stopped may have reached the desktop in part. Look at the picture before you go on, and do not repeat the step blindly."
    } else {
        match reason {
            "HUMAN_CONTROL" => "The person has the desktop now. The steps before this one were delivered. Wait for control to come back, look, and go on from there.",
            "REVISION_CHANGED" | "NOT_OBSERVED" | "STALE_REFERENCE" => "The desktop is no longer the one that was looked at. The steps before this one were delivered. Look again and go on from there.",
            _ => "Nothing of the step where it stopped was sent. The steps before it were delivered. Look at the desktop and go on from there; do not repeat the batch.",
        }
    }
}

impl Desktop {
    /// Whether the step may be sent now: the revision still holds and the surface is this session's.
    fn holds(&self, member: &str, row: &Arc<Row>, act: &Act) -> Result<(), &'static str> {
        if let Some(revision) = act.revision.as_deref() {
            self.manager.revision_holds(member, row, revision)?;
        }
        if act.surface.is_some() && self.manager.surface(member, row) != act.surface {
            return Err("STALE_REFERENCE");
        }
        Ok(())
    }

    /// Sends one step. `Err` is the body that says what became of it.
    async fn act(
        &self,
        member: &str,
        row: &Arc<Row>,
        controller: Controller,
        act: &Act,
    ) -> Result<(), Value> {
        let inputs = match &act.what {
            What::Pointer { inputs, .. } | What::Text { inputs, .. } | What::Key { inputs, .. } => {
                inputs.clone()
            }
            What::Wheel { pixels } => {
                let Some(at) = self.manager.wheel_point(member, row) else {
                    return Err(json!({"status": "NOT_OBSERVED"}));
                };
                wheel_inputs(*pixels, at).ok_or_else(|| json!({"status": "INVALID_INPUT"}))?
            }
        };
        let (began, count) = (Instant::now(), inputs.len());
        let sent = self
            .send(
                member,
                row,
                controller,
                inputs,
                matches!(act.what, What::Text { .. }),
            )
            .await;
        crate::observe::event(
            "desktop_inputs",
            &[
                ("op", &act.op),
                ("inputs", &count),
                ("took_us", &began.elapsed().as_micros()),
                ("taken", &sent.is_ok()),
            ],
        );
        sent
    }

    /// Where the desktop stands before something is done to it, to know afterwards what is new.
    async fn stand(&self, member: &str, row: &Arc<Row>) -> Option<u64> {
        self.manager
            .watch(member, row, None, Patience::NONE)
            .await
            .ok()
            .map(|seen| seen.revision)
    }

    /// Watches the desktop and takes the picture that shows what is new.
    async fn see(
        &self,
        member: &str,
        row: &Arc<Row>,
        since: Option<u64>,
        then: Then,
        usual: Patience,
    ) -> Seen {
        let began = Instant::now();
        let (view, patience) = (then.view, then.patience(usual));
        let mut ask = Patience {
            quiet_ms: patience.quiet_ms.min(EARLY_MS),
            ..patience
        };
        let (mut first_ms, mut taken) = (None, 0u32);
        let mut quiet_ms = patience.quiet_ms;
        loop {
            let mut watched = match self.manager.watch(member, row, since, ask).await {
                Ok(watched) => watched,
                Err(code) => return Seen::unavailable(self.ended(member, row, code)),
            };
            let rested = Instant::now();
            watched.waited_ms = began.elapsed().as_millis() as u64;
            taken += 1;
            if watched.movement != Movement::Unchanged {
                first_ms.get_or_insert(watched.first_ms);
            }
            let left = patience
                .max_ms
                .saturating_sub(began.elapsed().as_millis() as u64);
            // It moved until the time was over, or did not move at all: there is no rest to be made sure of.
            let still = (watched.movement == Movement::Changed && left > 0).then(|| {
                rested + Duration::from_millis(quiet_ms.saturating_sub(ask.quiet_ms).min(left))
            });
            if let Some(seen) = self.picture(member, row, view, watched, still).await {
                // Where the time of a look went: until the desktop answered, until it was still, and until the picture was certain.
                crate::observe::event(
                    "desktop_watch",
                    &[
                        ("state", &watched.movement.name()),
                        ("first_ms", &first_ms.unwrap_or(watched.waited_ms)),
                        ("waited_ms", &watched.waited_ms),
                        ("took_ms", &began.elapsed().as_millis()),
                        ("rest_ms", &quiet_ms),
                        ("looks", &taken),
                    ],
                );
                return seen;
            }
            // It moved again while the picture was made certain. After a pause that is the second part of the answer.
            // Who said how long it has to be still is taken at their word.
            if then.quiet_ms.is_none()
                && watched.still_ms + rested.elapsed().as_millis() as u64 >= PART_MS
            {
                quiet_ms = quiet_ms.min(SECOND_MS);
            }
            let left = patience
                .max_ms
                .saturating_sub(began.elapsed().as_millis() as u64);
            ask = Patience {
                change_ms: 0,
                quiet_ms: ask.quiet_ms.min(left),
                max_ms: left,
            };
        }
    }

    /// Whether what changed is so little of the desktop that it may be only the control that was used.
    fn is_small(&self, member: &str, row: &Arc<Row>, watched: &Watched) -> bool {
        match (watched.damage, self.manager.size(member, row)) {
            (Some(damage), Some((width, height))) => {
                damage.width * damage.height * SMALL_PART < u64::from(width) * u64::from(height)
            }
            _ => false,
        }
    }

    /// Waits between two steps of a batch until what the first set off has come to rest.
    async fn between(
        &self,
        member: &str,
        row: &Arc<Row>,
        since: Option<u64>,
        act: &Act,
        next: &Act,
    ) -> Result<Watched, &'static str> {
        let began = Instant::now();
        let patience = if matches!(next.what, What::Pointer { .. }) {
            BEFORE_AIM
        } else {
            BETWEEN
        };
        let mut seen = self.manager.watch(member, row, since, patience).await?;
        let first_ms = seen.first_ms;
        let small = act.sets_off() && self.is_small(member, row, &seen);
        let mut quiet_ms = ACKNOWLEDGED_MS;
        while seen.movement == Movement::Changed && small && seen.still_ms < quiet_ms {
            let left = patience
                .max_ms
                .saturating_sub(began.elapsed().as_millis() as u64);
            if left == 0 {
                seen.movement = Movement::StillChanging;
                break;
            }
            let rest = (quiet_ms - seen.still_ms).min(left);
            let rest = Patience {
                change_ms: rest,
                quiet_ms: 0,
                max_ms: rest,
            };
            let more = self
                .manager
                .watch(member, row, Some(seen.revision), rest)
                .await?;
            if more.movement == Movement::Unchanged {
                break;
            }
            if seen.still_ms + more.first_ms >= PART_MS {
                quiet_ms = SECOND_MS.max(patience.quiet_ms);
            }
            seen = more;
        }
        crate::observe::event(
            "desktop_between",
            &[
                ("op", &act.op),
                ("state", &seen.movement.name()),
                ("first_ms", &first_ms),
                ("took_ms", &began.elapsed().as_millis()),
                ("small", &small),
            ],
        );
        Ok(seen)
    }

    /// Why a look at the desktop failed, in the word the session ended with if it has ended.
    fn ended(&self, member: &str, row: &Arc<Row>, code: &'static str) -> &'static str {
        match self.manager.state(member, row) {
            ("disconnected", Some(cause)) => cause,
            _ => public(code),
        }
    }

    /// A revision for the picture the AI has already, unless control went away since `held`: then that picture shows nothing to act on.
    fn still_shown(
        &self,
        member: &str,
        row: &Arc<Row>,
        held: Option<Controller>,
    ) -> Option<String> {
        let revision = self.manager.observed(member, row, None)?;
        (self.manager.controller(member, row) == held).then_some(revision)
    }

    /// The picture that shows what is new. `None` when the desktop moved again before `still`, so that it would not.
    async fn picture(
        &self,
        member: &str,
        row: &Arc<Row>,
        view: View,
        watched: Watched,
        still: Option<Instant>,
    ) -> Option<Seen> {
        let mut screen = json!({
            "state": watched.movement.name(), "waited_ms": watched.waited_ms,
        });
        let held = self.manager.controller(member, row);
        let shown = self.manager.last_shown(member, row);
        // The last picture still shows all there is: it is not sent again.
        if shown.is_some_and(|shown| shown.painted >= watched.painted) {
            let Some(revision) = self.still_shown(member, row, held) else {
                return Some(Seen::unavailable("NOT_READY"));
            };
            screen["revision"] = json!(revision);
            screen["ref"] = json!(self.manager.surface(member, row));
            screen["picture"] = Value::Null;
            screen["picture_omitted"] = json!("nothing_new_since_the_last_picture");
            return Some(Seen {
                screen,
                picture: None,
            });
        }
        let crop = match (view, shown, self.manager.size(member, row)) {
            (View::Changes, Some(shown), Some((width, height))) => self
                .manager
                .watch(member, row, Some(shown.frame), Patience::NONE)
                .await
                .ok()
                .and_then(|since| {
                    Some((
                        around(since.damage?, (width.into(), height.into()))?,
                        since.revision,
                    ))
                }),
            _ => None,
        };
        let region = crop.map(|(region, _)| region);
        let request = CaptureRequest {
            region,
            max_edge: region.is_none().then_some(PREVIEW_EDGE),
            ..CaptureRequest::default()
        };
        let picture = match self.manager.look(member, row, request).await {
            Ok(picture) => picture,
            Err(code) => return Some(Seen::unavailable(self.ended(member, row, code))),
        };
        let picture = if crop.is_some_and(|(_, revision)| revision != picture.frame.revision) {
            // Damage was computed before another part of the screen could change.
            match self
                .manager
                .look(
                    member,
                    row,
                    CaptureRequest {
                        max_edge: Some(PREVIEW_EDGE),
                        ..Default::default()
                    },
                )
                .await
            {
                Ok(full) => full,
                Err(code) => return Some(Seen::unavailable(self.ended(member, row, code))),
            }
        } else {
            picture
        };
        if let Some(still) = still {
            let rest = still.saturating_duration_since(Instant::now()).as_millis() as u64;
            let since = Patience {
                change_ms: rest,
                quiet_ms: 0,
                max_ms: rest,
            };
            let moved = self
                .manager
                .watch(member, row, Some(picture.frame.revision), since)
                .await;
            if moved.is_ok_and(|moved| moved.movement != Movement::Unchanged) {
                return None;
            }
        }
        Some(self.hand_out(member, row, picture, screen, Some(watched)))
    }

    /// Says in `screen` what a picture shows, and hands out a revision for it. A part that was asked for by its place, without a
    /// watch, says nothing about the rest of the desktop.
    fn hand_out(
        &self,
        member: &str,
        row: &Arc<Row>,
        picture: Picture,
        mut screen: Value,
        watched: Option<Watched>,
    ) -> Seen {
        let frame = &picture.frame;
        let all = frame.region.is_none() || watched.is_some();
        let painted = match watched {
            Some(watched) if watched.revision == frame.revision => watched.painted,
            _ => frame.revision,
        };
        let Some(revision) = self.manager.observed_as(
            member,
            row,
            Some(frame),
            all.then_some(Shown {
                frame: frame.revision,
                painted,
            }),
        ) else {
            return Seen::unavailable("NOT_READY");
        };
        if self.manager.controller(member, row) != picture.held {
            return Seen::unavailable("NOT_READY");
        }
        let (facts, map) = described(frame, picture.bytes.len());
        screen["revision"] = json!(revision);
        // What a key or a text is given to. A client that has only looked would have to ask for it with a call of its own.
        screen["ref"] = json!(self.manager.surface(member, row));
        screen["control"] = json!(self
            .manager
            .controller(member, row)
            .map(|controller| controller.owner.name()));
        screen["desktop_width"] = json!(frame.width);
        screen["desktop_height"] = json!(frame.height);
        screen["picture"] = facts;
        screen["picture_to_desktop"] = map;
        let media = frame.spool.media;
        Seen {
            screen,
            picture: Some((picture.bytes, media)),
        }
    }

    /// One step in a call of its own, with the look that was asked for.
    pub(super) async fn act_tool(
        &self,
        member: &str,
        row: &Arc<Row>,
        name: &str,
        rest: &Map<String, Value>,
    ) -> BindingReply {
        let refused = Then::refusal(rest);
        let mut rest = rest.clone();
        let Some(then) = Then::take(&mut rest) else {
            return refused;
        };
        if let Some(reply) = text_refusal(std::iter::once(&rest)) {
            return reply;
        }
        let act = match name {
            "browser_act_point" => Act::point(&rest),
            "browser_act_ref" => Act::surface(&rest),
            _ => Act::wheel(&rest),
        };
        let Some(act) = act else {
            return status("INVALID_INPUT");
        };
        let controller = match self.ai_turn(member, row) {
            Ok(controller) => controller,
            Err(refused) => return refused,
        };
        if let Err(code) = self.holds(member, row, &act) {
            return status(code);
        }
        let before = match then {
            Some(_) => self.stand(member, row).await,
            None => None,
        };
        let body = match self.act(member, row, controller, &act).await {
            Ok(()) => receipt(
                json!({"status":"OK","site_id":row.id,"kind":"desktop","outcome":"DELIVERED"}),
                &act,
            ),
            Err(body) => body,
        };
        match then {
            // What was refused before anything was sent changed nothing, so there is nothing to look for.
            Some(then)
                if drive::running()
                    && matches!(
                        body["status"].as_str(),
                        Some("OK" | "OUTCOME_UNKNOWN" | "PARTIAL")
                    ) =>
            {
                self.see(member, row, before, then, act.patience())
                    .await
                    .with(body)
            }
            _ => BindingReply::Status(body),
        }
    }

    /// Several steps that need no look between them.
    pub(super) async fn batch_tool(
        &self,
        member: &str,
        row: &Arc<Row>,
        rest: &Map<String, Value>,
    ) -> BindingReply {
        let refused = Then::refusal(rest);
        let mut rest = rest.clone();
        let (Some(then), Some(steps), true) = (
            Then::take(&mut rest),
            rest.get("steps").and_then(Value::as_array),
            only(&rest, &["steps"]),
        ) else {
            return refused;
        };
        if steps.is_empty() || steps.len() > MAX_STEPS {
            return status("INVALID_INPUT");
        }
        if let Some(reply) = text_refusal(steps.iter().filter_map(|step| step["args"].as_object()))
        {
            return reply;
        }
        // All of them are read before any is sent.
        let mut acts = Vec::with_capacity(steps.len());
        // What a step leaves out is what the step before it said: the client writes it once, and every step is checked with it.
        let mut given: Option<Value> = None;
        let surface = self.manager.surface(member, row);
        for (at, step) in steps.iter().enumerate() {
            let mut unseen = false;
            let act = step
                .as_object()
                .filter(|step| step.len() == 2)
                .and_then(|step| {
                    let mut args = step.get("args")?.as_object()?.clone();
                    let op = step.get("op")?.as_str()?;
                    if matches!(op, "act_point" | "act_ref") {
                        match (args.get("revision"), &given) {
                            (Some(own), _) => given = Some(own.clone()),
                            (None, Some(before)) => {
                                args.insert("revision".into(), before.clone());
                            }
                            (None, None) => {
                                unseen = true;
                                return None;
                            }
                        }
                    }
                    if op == "act_ref" && !args.contains_key("ref") {
                        args.insert("ref".into(), json!(surface.as_ref()?));
                    }
                    match op {
                        "act_point" => Act::point(&args),
                        "act_ref" => Act::surface(&args),
                        "scroll" => Act::wheel(&args),
                        _ => None,
                    }
                });
            let Some(act) = act else {
                return BindingReply::Status(json!({"status": "INVALID_INPUT",
                "data": if unseen {
                    json!({"effect": "none", "step": at, "field": format!("steps[{at}].args.revision"),
                        "reason": "the_first_step_that_acts_names_the_revision"})
                } else {
                    json!({"effect": "none", "step": at,
                        "reason": "a_step_on_a_desktop_is_act_point_act_ref_type_or_press_or_scroll"})
                }}));
            };
            acts.push(act);
        }
        let controller = match self.ai_turn(member, row) {
            Ok(controller) => controller,
            Err(refused) => return refused,
        };
        if let Err(code) = self.holds(member, row, &acts[0]) {
            return status(code);
        }
        let first = self.stand(member, row).await;
        let mut before = first;
        let mut results: Vec<Value> = Vec::with_capacity(acts.len());
        let mut stopped: Option<(String, bool)> = None;
        for (at, act) in acts.iter().enumerate() {
            if at > 0 && drive::running() && acts[at - 1].before(act) {
                let seen = self.between(member, row, before, &acts[at - 1], act).await;
                let movement = seen.map_or("unavailable", |seen| seen.movement.name());
                results[at - 1]["screen"] = json!(movement);
                before = seen.ok().map(|seen| seen.revision).or(before);
            }
            let refused = drive::stopped().or_else(|| self.holds(member, row, act).err());
            if let Some(code) = refused {
                let taken = matches!(
                    self.manager.controller(member, row),
                    Some(controller) if controller.owner == Actor::Human
                );
                let code = if taken { "HUMAN_CONTROL" } else { code };
                results.push(
                    json!({"op": act.op, "status": code, "executed": false, "dispatched": false}),
                );
                stopped = Some((code.to_owned(), false));
                break;
            }
            match self.act(member, row, controller, act).await {
                Ok(()) => results.push(receipt(
                    json!({"op": act.op, "status": "OK", "executed": true,
                    "dispatched": true, "outcome": "DELIVERED"}),
                    act,
                )),
                Err(mut body) => {
                    let code = body["status"].as_str().unwrap_or_default().to_owned();
                    let uncertain = matches!(code.as_str(), "OUTCOME_UNKNOWN" | "PARTIAL");
                    body["op"] = json!(act.op);
                    body["executed"] = json!(uncertain);
                    body["dispatched"] = if code == "PARTIAL" {
                        json!(true)
                    } else if uncertain {
                        json!("unknown")
                    } else {
                        json!(false)
                    };
                    let reason = match body["data"]["reason"].as_str() {
                        Some(
                            reason @ ("HUMAN_CONTROL" | "CANCELLED" | "DEADLINE_REACHED"
                            | "REVISION_CHANGED"),
                        ) => reason.to_owned(),
                        _ => code,
                    };
                    results.push(body);
                    stopped = Some((reason, uncertain));
                    break;
                }
            }
        }
        let sent = results.iter().any(|step| step["dispatched"] != false);
        let mut data = json!({"complete": stopped.is_none()});
        if let Some((reason, uncertain)) = &stopped {
            data["stopped_at"] = json!(results.len() - 1);
            data["stop_reason"] = json!(reason);
            data["not_executed"] = json!(acts.len() - results.len() + usize::from(!uncertain));
            data["recovery"] = json!(recovery(reason, *uncertain));
        }
        let last = &acts[results.len() - 1];
        data["results"] = json!(results);
        let body = json!({"status": if stopped.is_some() {"PARTIAL"}else{"OK"}, "site_id": row.id, "kind": "desktop", "data": data});
        match then {
            Some(then) if sent && drive::running() => {
                // What is waited for is the effect of the last step; what is shown is all that is new.
                self.see(member, row, before, then, last.patience())
                    .await
                    .with(body)
            }
            _ => BindingReply::Status(body),
        }
    }

    /// The desktop as a picture to look at: the whole of it reduced, or a part of it at its own size or larger. With `since` or
    /// `wait_ms` it is watched first, and where nothing is new no picture is sent.
    pub(super) async fn preview_tool(
        &self,
        member: &str,
        row: &Arc<Row>,
        rest: &Map<String, Value>,
    ) -> BindingReply {
        let (true, Some(wait), Some(quiet)) = (
            only(rest, &["rect", "since", "wait_ms", "quiet_ms"]),
            milliseconds(rest, "wait_ms", 0..=MAX_WAIT_MS),
            milliseconds(rest, "quiet_ms", 0..=2_000),
        ) else {
            return status("INVALID_INPUT");
        };
        let rect = match rest.get("rect").map(rect_of) {
            None => None,
            Some(Some(rect)) => Some(rect),
            Some(None) => return status("INVALID_INPUT"),
        };
        if let Err(refused) = self.active(member, row) {
            return refused;
        }
        let held = self.manager.controller(member, row);
        let since = match rest.get("since") {
            None => None,
            Some(token) => match token
                .as_str()
                .and_then(|token| self.manager.frame_of_token(member, row, token))
            {
                Some(frame) => Some(frame),
                None => return status("NOT_OBSERVED"),
            },
        };
        let mut screen = json!({});
        let mut watched = None;
        if since.is_some() || wait.is_some() {
            let max_ms = wait.unwrap_or(0);
            let patience = Patience {
                change_ms: max_ms,
                quiet_ms: quiet.unwrap_or(QUIET_MS).min(max_ms),
                max_ms,
            };
            match self.manager.watch(member, row, since, patience).await {
                Ok(seen) => {
                    screen = json!({"state": seen.movement.name(), "waited_ms": seen.waited_ms});
                    if since.is_some() && seen.movement == Movement::Unchanged {
                        let Some(revision) = self.still_shown(member, row, held) else {
                            return status("NOT_READY");
                        };
                        screen["revision"] = json!(revision);
                        screen["ref"] = json!(self.manager.surface(member, row));
                        screen["picture"] = Value::Null;
                        screen["picture_omitted"] = json!("unchanged_since_that_revision");
                        return Seen {
                            screen,
                            picture: None,
                        }
                        .with(json!({"status": "OK", "site_id": row.id, "kind": "desktop"}));
                    }
                    watched = Some(seen);
                }
                Err(code) => {
                    let (state, last_result) = self.manager.state(member, row);
                    return refusal(state, last_result, code);
                }
            }
        }
        let request = match rect {
            None => CaptureRequest {
                max_edge: Some(PREVIEW_EDGE),
                ..CaptureRequest::default()
            },
            Some(wanted) => {
                watched = None;
                let Some(size) = self.known_size(member, row).await else {
                    return status("NOT_READY");
                };
                if !inside(wanted, size) {
                    return status("INVALID_INPUT");
                }
                let longest = wanted.width.max(wanted.height);
                let zoom = region_zoom(longest);
                CaptureRequest {
                    region: Some(wanted),
                    zoom,
                    ..CaptureRequest::default()
                }
            }
        };
        let seen = match self.manager.look(member, row, request).await {
            Ok(picture) => self.hand_out(member, row, picture, screen, watched),
            Err(code) => Seen::unavailable(self.ended(member, row, code)),
        };
        if seen.picture.is_none() {
            let reason = seen.screen["reason"].as_str().unwrap_or("NOT_READY");
            let (state, last_result) = self.manager.state(member, row);
            return refusal(state, last_result, reason);
        }
        let picture = seen.screen["picture"].clone();
        seen.with(json!({
            "status": "OK", "site_id": row.id, "kind": "desktop",
            "width": picture["width"], "height": picture["height"], "bytes": picture["bytes"],
        }))
    }
}
