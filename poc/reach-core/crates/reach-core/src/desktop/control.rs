//! Who may drive a desktop, and what they may send (the Node `rdp_control_gate.mjs` and the input part of
//! `rdp_worker_protocol.mjs`).
//!
//! Exactly one party controls a session at a time. The controller is `{owner, epoch}`: a session starts with
//! `{ai, 0}`, every hand-over moves to the other party at the next epoch, and an input only counts when its sender
//! names the current owner and epoch. An input that was waiting when control moved ends as `UNKNOWN`: it may or may
//! not have reached the desktop, and it is never replayed.

use serde_json::{json, Map, Value};
use std::collections::HashSet;

/// Who is acting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Actor {
    Ai,
    Human,
}

impl Actor {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Ai => "ai",
            Self::Human => "human",
        }
    }

    #[cfg(test)]
    pub(crate) fn other(self) -> Self {
        match self {
            Self::Ai => Self::Human,
            Self::Human => Self::Ai,
        }
    }
}

/// The party in control and how many hand-overs the session has seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Controller {
    pub(crate) owner: Actor,
    pub(crate) epoch: u64,
}

const MAX_COORDINATE: u64 = 8191;
pub(super) const MAX_TEXT_CODE_POINTS: usize = 512;
const MODIFIERS: [&str; 4] = ["Alt", "Control", "Meta", "Shift"];

/// One input for the desktop. Only the closed vocabulary below exists, and every value was checked when it was
/// built, so a value of this type is always something the worker accepts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Input {
    ReleaseHeld,
    Pointer {
        action: &'static str,
        x: u64,
        y: u64,
        button: Option<&'static str>,
        delta: Option<i64>,
    },
    Key {
        action: &'static str,
        key: String,
        modifiers: Vec<&'static str>,
    },
    Text(String),
}

fn one_of(value: Option<&Value>, allowed: &[&'static str]) -> Option<&'static str> {
    let text = value?.as_str()?;
    allowed.iter().copied().find(|known| *known == text)
}

fn integer(value: Option<&Value>) -> Option<i64> {
    let number = value?.as_number()?;
    number.as_i64().or_else(|| {
        // A whole number written with a fraction (`3.0`) is an integer for JSON consumers.
        let float = number.as_f64()?;
        (float.fract() == 0.0 && float.abs() < 9_007_199_254_740_992.0).then_some(float as i64)
    })
}

fn is_key(key: &str) -> bool {
    let named = [
        "Enter",
        "Tab",
        "Escape",
        "Backspace",
        "Delete",
        "ArrowUp",
        "ArrowDown",
        "ArrowLeft",
        "ArrowRight",
        "Space",
        "Home",
        "End",
        "PageUp",
        "PageDown",
        "Insert",
    ];
    let bytes = key.as_bytes();
    named.contains(&key)
        || (key.len() == 4 && key.starts_with("Key") && bytes[3].is_ascii_uppercase())
        || (key.len() == 6 && key.starts_with("Digit") && bytes[5].is_ascii_digit())
        || key
            .strip_prefix('F')
            .and_then(|rest| rest.parse::<u8>().ok())
            .is_some_and(|number| (1..=12).contains(&number) && number.to_string() == key[1..])
        || ["Alt", "Control", "Meta", "Shift"]
            .iter()
            .any(|name| key == format!("{name}Left") || key == format!("{name}Right"))
}

impl Input {
    /// Builds an input from its JSON form: `{"type":"input_pointer"|"input_key"|"input_text", ...}` with exactly
    /// the fields of that type and no `controller` (who is acting is never the sender's claim here). Anything else
    /// is refused.
    pub(crate) fn from_json(value: &Value) -> Option<Self> {
        let fields = value.as_object()?;
        let exact = |names: &[&str]| {
            fields.len() == names.len() + 1
                && fields.contains_key("type")
                && names.iter().all(|name| fields.contains_key(*name))
        };
        match fields.get("type")?.as_str()? {
            "input_pointer" => {
                let action = one_of(
                    fields.get("action"),
                    &["move", "wheel", "down", "up", "click", "double_click"],
                )?;
                let x = u64::try_from(integer(fields.get("x"))?).ok()?;
                let y = u64::try_from(integer(fields.get("y"))?).ok()?;
                if x > MAX_COORDINATE || y > MAX_COORDINATE {
                    return None;
                }
                match action {
                    "move" => exact(&["action", "x", "y"]).then_some(Self::Pointer {
                        action,
                        x,
                        y,
                        button: None,
                        delta: None,
                    }),
                    "wheel" => {
                        let delta = integer(fields.get("delta"))?;
                        ((-256..=255).contains(&delta)
                            && delta != 0
                            && exact(&["action", "x", "y", "delta"]))
                        .then_some(Self::Pointer {
                            action,
                            x,
                            y,
                            button: None,
                            delta: Some(delta),
                        })
                    }
                    _ => {
                        let button = one_of(fields.get("button"), &["left", "right", "middle"])?;
                        exact(&["action", "x", "y", "button"]).then_some(Self::Pointer {
                            action,
                            x,
                            y,
                            button: Some(button),
                            delta: None,
                        })
                    }
                }
            }
            "input_key" => {
                if !exact(&["action", "key", "modifiers"]) {
                    return None;
                }
                let action = one_of(fields.get("action"), &["press", "down", "up"])?;
                let key = fields.get("key")?.as_str()?;
                let modifiers = fields.get("modifiers")?.as_array()?;
                if !is_key(key) || modifiers.len() > MODIFIERS.len() {
                    return None;
                }
                let mut names = Vec::new();
                for modifier in modifiers {
                    let name = one_of(Some(modifier), &MODIFIERS)?;
                    // Unique and in alphabetical order, so one chord has one spelling.
                    if names.last().is_some_and(|last: &&str| *last >= name) {
                        return None;
                    }
                    names.push(name);
                }
                Some(Self::Key {
                    action,
                    key: key.to_owned(),
                    modifiers: names,
                })
            }
            "input_text" => {
                if !exact(&["text"]) {
                    return None;
                }
                let text = fields.get("text")?.as_str()?;
                // The scalar sequence is kept exactly as sent. Secret entry belongs to Native Login.
                let valid = !text.is_empty()
                    && text.encode_utf16().count() <= MAX_TEXT_CODE_POINTS * 2
                    && text.chars().count() <= MAX_TEXT_CODE_POINTS
                    && !text.chars().any(char::is_control);
                valid.then(|| Self::Text(text.to_owned()))
            }
            _ => None,
        }
    }

    /// The worker operation this input is.
    pub(crate) fn operation(&self) -> &'static str {
        match self {
            Self::ReleaseHeld => "release_held",
            Self::Pointer { .. } => "input_pointer",
            Self::Key { .. } => "input_key",
            Self::Text(_) => "input_text",
        }
    }

    /// The arguments of the worker request, stamped with the controller the gate admitted it under.
    pub(crate) fn args(&self, controller: Controller) -> Value {
        let mut args = Map::new();
        match self {
            Self::ReleaseHeld => {}
            Self::Pointer {
                action,
                x,
                y,
                button,
                delta,
            } => {
                args.insert("action".into(), json!(action));
                args.insert("x".into(), json!(x));
                args.insert("y".into(), json!(y));
                if let Some(button) = button {
                    args.insert("button".into(), json!(button));
                }
                if let Some(delta) = delta {
                    args.insert("delta".into(), json!(delta));
                }
            }
            Self::Key {
                action,
                key,
                modifiers,
            } => {
                args.insert("action".into(), json!(action));
                args.insert("key".into(), json!(key));
                args.insert("modifiers".into(), json!(modifiers));
            }
            Self::Text(text) => {
                args.insert("text".into(), json!(text));
            }
        }
        args.insert(
            "controller".into(),
            json!({"owner": controller.owner.name(), "epoch": controller.epoch}),
        );
        Value::Object(args)
    }
}

/// Why the gate refused an input before it reached the desktop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rejection {
    Busy,
    NotReady,
    NotController,
    OutOfBounds,
    RevisionChanged,
    HumanControl,
    Cancelled,
    Deadline,
    /// The worker cannot do this input (it said so; the gate never says it).
    Unsupported,
}

impl Rejection {
    /// The reason a worker gave, when it is one it may give.
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        [
            Self::NotReady,
            Self::NotController,
            Self::OutOfBounds,
            Self::RevisionChanged,
            Self::Unsupported,
        ]
        .into_iter()
        .find(|reason| reason.name() == name)
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::RevisionChanged => "REVISION_CHANGED",
            Self::HumanControl => "HUMAN_CONTROL",
            Self::Cancelled => "CANCELLED",
            Self::Deadline => "DEADLINE_REACHED",
            Self::Busy => "SESSION_BUSY",
            Self::NotReady => "NOT_READY",
            Self::NotController => "NOT_CONTROLLER",
            Self::OutOfBounds => "OUT_OF_BOUNDS",
            Self::Unsupported => "UNSUPPORTED",
        }
    }
}

/// An input the gate let through. `id` settles it afterwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Admission {
    pub(crate) id: u64,
    pub(crate) controller: Controller,
}

/// The control gate of one session.
#[derive(Debug)]
pub(crate) struct Gate {
    owner: Option<Actor>,
    epoch: u64,
    ready: bool,
    width: u32,
    height: u32,
    /// Where the last delivered input left the pointer.
    pointer: Option<(u64, u64)>,
    next_id: u64,
    pending: HashSet<u64>,
    max_pending: usize,
}

impl Gate {
    pub(crate) fn new(max_pending: usize) -> Self {
        Self {
            owner: Some(Actor::Ai),
            epoch: 0,
            ready: false,
            width: 0,
            height: 0,
            pointer: None,
            next_id: 1,
            pending: HashSet::new(),
            max_pending,
        }
    }

    /// The first frame arrived: the desktop has a size and takes input.
    pub(crate) fn mark_ready(&mut self, width: u32, height: u32) {
        if self.owner.is_none() {
            return;
        }
        self.width = width;
        self.height = height;
        self.ready = true;
    }

    /// The desktop changed size (a resize or a reactivation).
    pub(crate) fn set_size(&mut self, width: u32, height: u32) {
        if self.owner.is_some() {
            self.width = width;
            self.height = height;
        }
    }

    pub(crate) fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// The desktop took this input.
    pub(crate) fn delivered(&mut self, input: &Input) {
        if let Input::Pointer { x, y, .. } = input {
            self.pointer = Some((*x, *y));
        }
    }

    /// Where the wheel turns: at the pointer, or in the middle while nothing has moved it or the desktop has become
    /// smaller than where it was.
    pub(crate) fn wheel_point(&self) -> (u64, u64) {
        let (width, height) = (u64::from(self.width), u64::from(self.height));
        self.pointer
            .filter(|(x, y)| *x < width && *y < height)
            .unwrap_or((width / 2, height / 2))
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.ready && self.owner.is_some()
    }

    pub(crate) fn controller(&self) -> Option<Controller> {
        self.owner.map(|owner| Controller {
            owner,
            epoch: self.epoch,
        })
    }

    #[cfg(test)]
    pub(crate) fn pending(&self) -> usize {
        self.pending.len()
    }

    /// The session ended. Every input still waiting ends as `UNKNOWN`: the ids are returned.
    pub(crate) fn close(&mut self) -> Vec<u64> {
        self.ready = false;
        self.owner = None;
        self.drain()
    }

    fn drain(&mut self) -> Vec<u64> {
        let mut ids: Vec<u64> = self.pending.drain().collect();
        ids.sort_unstable();
        ids
    }

    /// Moves control to `to` at the next epoch. The ids of inputs that were waiting end as `UNKNOWN`.
    pub(crate) fn transfer(&mut self, to: Actor) -> Vec<u64> {
        if self.owner.is_none() || self.owner == Some(to) {
            return Vec::new();
        }
        self.advance(to)
    }

    /// A different window is a different controller even for the same person.
    pub(super) fn advance(&mut self, to: Actor) -> Vec<u64> {
        self.owner = Some(to);
        self.epoch += 1;
        self.drain()
    }

    /// Lets an input through when the session takes input, `actor` is the owner at `epoch`, and a pointer input
    /// lies inside the desktop.
    pub(crate) fn admit(
        &mut self,
        actor: Actor,
        epoch: u64,
        input: &Input,
    ) -> Result<Admission, Rejection> {
        if !self.ready || self.owner.is_none() {
            return Err(Rejection::NotReady);
        }
        if self.owner != Some(actor) || epoch != self.epoch {
            return Err(Rejection::NotController);
        }
        if let Input::Pointer { x, y, .. } = input {
            if *x >= u64::from(self.width) || *y >= u64::from(self.height) {
                return Err(Rejection::OutOfBounds);
            }
        }
        if self.pending.len() >= self.max_pending {
            return Err(Rejection::NotReady);
        }
        let id = self.next_id;
        self.next_id += 1;
        self.pending.insert(id);
        Ok(Admission {
            id,
            controller: Controller {
                owner: actor,
                epoch: self.epoch,
            },
        })
    }

    /// The input is over. `false` when it already ended as `UNKNOWN` (control moved or the session closed).
    pub(crate) fn settle(&mut self, id: u64) -> bool {
        self.pending.remove(&id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pointer(action: &str, extra: Value) -> Value {
        let mut value = json!({"type": "input_pointer", "action": action, "x": 10, "y": 20});
        value
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        value
    }

    fn ready_gate() -> Gate {
        let mut gate = Gate::new(2);
        gate.mark_ready(1920, 1080);
        gate
    }

    fn mv(x: u64, y: u64) -> Input {
        Input::Pointer {
            action: "move",
            x,
            y,
            button: None,
            delta: None,
        }
    }

    #[test]
    fn pointer_inputs_follow_the_closed_vocabulary() {
        assert!(Input::from_json(&pointer("move", json!({}))).is_some());
        assert!(Input::from_json(&pointer("click", json!({"button": "left"}))).is_some());
        assert!(Input::from_json(&pointer("double_click", json!({"button": "middle"}))).is_some());
        assert!(Input::from_json(&pointer("wheel", json!({"delta": -256}))).is_some());
        assert!(Input::from_json(&pointer("wheel", json!({"delta": 255}))).is_some());
        for (name, bad) in [
            ("wheel without delta", pointer("wheel", json!({}))),
            ("zero wheel", pointer("wheel", json!({"delta": 0}))),
            ("wheel too far", pointer("wheel", json!({"delta": 256}))),
            ("fractional delta", pointer("wheel", json!({"delta": 1.5}))),
            ("click without button", pointer("click", json!({}))),
            (
                "unknown button",
                pointer("click", json!({"button": "back"})),
            ),
            (
                "move with button",
                pointer("move", json!({"button": "left"})),
            ),
            ("move with delta", pointer("move", json!({"delta": 1}))),
            ("unknown action", pointer("drag", json!({}))),
            ("x too large", pointer("move", json!({"x": 8192}))),
            ("negative y", pointer("move", json!({"y": -1}))),
            ("string x", pointer("move", json!({"x": "1"}))),
            (
                "claimed controller",
                pointer("move", json!({"controller": {"owner": "ai", "epoch": 0}})),
            ),
            ("unknown field", pointer("move", json!({"extra": 1}))),
        ] {
            assert!(Input::from_json(&bad).is_none(), "{name}");
        }
        assert!(Input::from_json(&pointer("move", json!({"x": 8191, "y": 0}))).is_some());
    }

    /// The closed key vocabulary is one contract file read by every layer that names a key (this one, the RDP worker,
    /// the Node protocol module and its fixture, the person's viewer): a key added to one and not to the others fails.
    #[test]
    fn the_key_vocabulary_is_the_one_in_the_contract_file() {
        let contract: Value =
            serde_json::from_str(include_str!("../../../../contract/desktop_keys.json")).unwrap();
        let names = |field: &str| -> Vec<String> {
            contract[field]
                .as_array()
                .unwrap()
                .iter()
                .map(|name| name.as_str().unwrap().to_owned())
                .collect()
        };
        let (accepted, refused) = (names("accepted"), names("refused"));
        assert!(accepted.len() > 60 && !refused.is_empty());
        let key = |key: &str| json!({"type": "input_key", "action": "press", "key": key, "modifiers": []});
        for name in &accepted {
            assert!(Input::from_json(&key(name)).is_some(), "{name}");
        }
        for name in &refused {
            assert!(Input::from_json(&key(name)).is_none(), "{name:?}");
        }
    }

    #[test]
    fn key_inputs_use_the_fixed_key_subset_and_one_spelling_for_a_chord() {
        let key = |key: &str, modifiers: Value| json!({"type": "input_key", "action": "press", "key": key, "modifiers": modifiers});
        for good in [
            "KeyA",
            "KeyZ",
            "Digit0",
            "Digit9",
            "F1",
            "F12",
            "Enter",
            "Tab",
            "Escape",
            "Backspace",
            "Delete",
            "ArrowUp",
            "ArrowLeft",
            "AltLeft",
            "ControlRight",
            "MetaLeft",
            "ShiftRight",
            // The editing and navigation keys (added 2026-12-16): a checkbox toggles on Space, not on a typed space.
            "Space",
            "Home",
            "End",
            "PageUp",
            "PageDown",
            "Insert",
        ] {
            assert!(Input::from_json(&key(good, json!([]))).is_some(), "{good}");
        }
        for bad in [
            "Keya",
            "Key1",
            "KeyAB",
            "Digit",
            "Digit10",
            "F0",
            "F13",
            "F01",
            "Alt",
            "ShiftMiddle",
            "CapsLock",
            "NumLock",
            "PrintScreen",
            "Numpad1",
            "space",
            "Spacebar",
            "PageUP",
            "",
        ] {
            assert!(Input::from_json(&key(bad, json!([]))).is_none(), "{bad}");
        }
        assert!(Input::from_json(&key("KeyC", json!(["Control"]))).is_some());
        assert!(
            Input::from_json(&key("KeyC", json!(["Alt", "Control", "Meta", "Shift"]))).is_some()
        );
        for bad in [
            json!(["Shift", "Control"]),
            json!(["Control", "Control"]),
            json!(["Ctrl"]),
            json!([1]),
            json!("Control"),
            json!(["Alt", "Control", "Meta", "Shift", "Shift"]),
        ] {
            assert!(
                Input::from_json(&key("KeyC", bad.clone())).is_none(),
                "{bad}"
            );
        }
        assert!(Input::from_json(
            &json!({"type": "input_key", "action": "hold", "key": "KeyA", "modifiers": []})
        )
        .is_none());
        assert!(
            Input::from_json(&json!({"type": "input_key", "action": "press", "key": "KeyA"}))
                .is_none()
        );
    }

    #[test]
    fn text_inputs_keep_the_scalars_and_refuse_control_characters_and_long_text() {
        let text = |text: &str| json!({"type": "input_text", "text": text});
        assert!(Input::from_json(&text("hello")).is_some());
        // Not normalised: the sequence is kept exactly.
        let composed = "e\u{301}";
        match Input::from_json(&text(composed)) {
            Some(Input::Text(kept)) => assert_eq!(kept, composed),
            other => panic!("{other:?}"),
        }
        assert!(Input::from_json(&text(&"a".repeat(512))).is_some());
        assert!(Input::from_json(&text(&"a".repeat(513))).is_none());
        // 512 supplementary characters are 1024 UTF-16 units: allowed. One more is not.
        assert!(Input::from_json(&text(&"😀".repeat(512))).is_some());
        assert!(Input::from_json(&text(&"😀".repeat(513))).is_none());
        for bad in ["", "a\nb", "a\u{0}b", "tab\t", "\u{7f}", "\u{85}"] {
            assert!(Input::from_json(&text(bad)).is_none(), "{bad:?}");
        }
        assert!(Input::from_json(&json!({"type": "input_text", "text": 5})).is_none());
        assert!(
            Input::from_json(&json!({"type": "input_text", "text": "a", "controller": {}}))
                .is_none()
        );
        assert!(Input::from_json(&json!({"type": "connect"})).is_none());
        assert!(Input::from_json(&json!("input_text")).is_none());
    }

    #[test]
    fn the_worker_arguments_carry_the_controller_that_admitted_the_input() {
        let controller = Controller {
            owner: Actor::Human,
            epoch: 3,
        };
        let click = Input::from_json(&pointer("click", json!({"button": "right"}))).unwrap();
        assert_eq!(click.operation(), "input_pointer");
        assert_eq!(
            click.args(controller),
            json!({"action": "click", "x": 10, "y": 20, "button": "right",
                   "controller": {"owner": "human", "epoch": 3}})
        );
        let wheel = Input::from_json(&pointer("wheel", json!({"delta": -3}))).unwrap();
        assert_eq!(wheel.args(controller)["delta"], -3);
        let key = Input::from_json(
            &json!({"type": "input_key", "action": "down", "key": "KeyA", "modifiers": ["Shift"]}),
        )
        .unwrap();
        assert_eq!(key.operation(), "input_key");
        assert_eq!(
            key.args(controller),
            json!({"action": "down", "key": "KeyA", "modifiers": ["Shift"],
                   "controller": {"owner": "human", "epoch": 3}})
        );
        let text = Input::from_json(&json!({"type": "input_text", "text": "x"})).unwrap();
        assert_eq!(text.operation(), "input_text");
        assert_eq!(text.args(controller)["text"], "x");
    }

    #[test]
    fn a_session_takes_input_only_when_ready_and_only_from_the_current_owner() {
        let mut gate = Gate::new(2);
        assert_eq!(
            gate.admit(Actor::Ai, 0, &mv(1, 1)),
            Err(Rejection::NotReady)
        );
        gate.mark_ready(1920, 1080);
        assert!(gate.is_ready());
        assert_eq!(
            gate.controller(),
            Some(Controller {
                owner: Actor::Ai,
                epoch: 0
            })
        );
        // The human does not hold control, and the right owner at the wrong epoch does not either.
        assert_eq!(
            gate.admit(Actor::Human, 0, &mv(1, 1)),
            Err(Rejection::NotController)
        );
        assert_eq!(
            gate.admit(Actor::Ai, 1, &mv(1, 1)),
            Err(Rejection::NotController)
        );
        let admitted = gate.admit(Actor::Ai, 0, &mv(1, 1)).unwrap();
        assert_eq!(admitted.controller.owner, Actor::Ai);
        assert_eq!(gate.pending(), 1);
        assert!(gate.settle(admitted.id));
        assert!(!gate.settle(admitted.id));
        assert_eq!(gate.pending(), 0);
    }

    #[test]
    fn pointer_inputs_must_lie_inside_the_desktop_and_follow_its_size() {
        let mut gate = ready_gate();
        assert!(gate.admit(Actor::Ai, 0, &mv(1919, 1079)).is_ok());
        assert_eq!(
            gate.admit(Actor::Ai, 0, &mv(1920, 0)),
            Err(Rejection::OutOfBounds)
        );
        assert_eq!(
            gate.admit(Actor::Ai, 0, &mv(0, 1080)),
            Err(Rejection::OutOfBounds)
        );
        gate.set_size(800, 600);
        assert_eq!(gate.size(), (800, 600));
        assert_eq!(
            gate.admit(Actor::Ai, 0, &mv(800, 0)),
            Err(Rejection::OutOfBounds)
        );
        let key = Input::from_json(
            &json!({"type": "input_key", "action": "press", "key": "KeyA", "modifiers": []}),
        )
        .unwrap();
        assert!(gate.admit(Actor::Ai, 0, &key).is_ok());
    }

    #[test]
    fn too_many_waiting_inputs_are_refused_not_queued() {
        let mut gate = ready_gate();
        let first = gate.admit(Actor::Ai, 0, &mv(1, 1)).unwrap();
        gate.admit(Actor::Ai, 0, &mv(2, 2)).unwrap();
        assert_eq!(
            gate.admit(Actor::Ai, 0, &mv(3, 3)),
            Err(Rejection::NotReady)
        );
        gate.settle(first.id);
        assert!(gate.admit(Actor::Ai, 0, &mv(3, 3)).is_ok());
    }

    #[test]
    fn a_hand_over_moves_control_to_the_next_epoch_and_ends_waiting_inputs_unknown() {
        let mut gate = ready_gate();
        let waiting = gate.admit(Actor::Ai, 0, &mv(1, 1)).unwrap();
        assert_eq!(gate.transfer(Actor::Human), vec![waiting.id]);
        assert_eq!(
            gate.controller(),
            Some(Controller {
                owner: Actor::Human,
                epoch: 1
            })
        );
        // The waiting input already ended: settling it again says so.
        assert!(!gate.settle(waiting.id));
        // The old owner and the old epoch are refused; the new owner is not.
        assert_eq!(
            gate.admit(Actor::Ai, 0, &mv(1, 1)),
            Err(Rejection::NotController)
        );
        assert_eq!(
            gate.admit(Actor::Ai, 1, &mv(1, 1)),
            Err(Rejection::NotController)
        );
        assert_eq!(
            gate.admit(Actor::Human, 0, &mv(1, 1)),
            Err(Rejection::NotController)
        );
        assert!(gate.admit(Actor::Human, 1, &mv(1, 1)).is_ok());
        // Handing control to the party that already holds it changes nothing.
        assert!(gate.transfer(Actor::Human).is_empty());
        assert_eq!(gate.controller().unwrap().epoch, 1);
        gate.transfer(Actor::Ai);
        assert_eq!(gate.controller().unwrap().epoch, 2);
        assert_eq!(Actor::Ai.other(), Actor::Human);
    }

    #[test]
    fn a_closed_session_refuses_everything_and_a_late_frame_cannot_reopen_it() {
        let mut gate = ready_gate();
        let waiting = gate.admit(Actor::Ai, 0, &mv(1, 1)).unwrap();
        assert_eq!(gate.close(), vec![waiting.id]);
        assert!(!gate.is_ready());
        assert!(gate.controller().is_none());
        assert_eq!(
            gate.admit(Actor::Ai, 0, &mv(1, 1)),
            Err(Rejection::NotReady)
        );
        gate.mark_ready(1920, 1080);
        gate.set_size(10, 10);
        assert_eq!(
            gate.admit(Actor::Ai, 0, &mv(1, 1)),
            Err(Rejection::NotReady)
        );
        assert!(gate.transfer(Actor::Human).is_empty());
        assert!(gate.close().is_empty());
        assert_eq!(Rejection::NotController.name(), "NOT_CONTROLLER");
    }
}
