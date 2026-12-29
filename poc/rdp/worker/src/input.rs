use crate::{Button, Command, KeyAction, Modifier, PointerAction};
use ironrdp::input::{Database, MouseButton, MousePosition, Operation, Scancode};

pub(crate) fn scancode(key: &str) -> Option<Scancode> {
    let code: u16 = match key.as_bytes() {
        [b'K', b'e', b'y', letter @ b'A'..=b'Z'] => [
            0x1e, 0x30, 0x2e, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17, 0x24, 0x25, 0x26, 0x32, 0x31,
            0x18, 0x19, 0x10, 0x13, 0x1f, 0x14, 0x16, 0x2f, 0x11, 0x2d, 0x15, 0x2c,
        ][usize::from(letter - b'A')],
        [b'D', b'i', b'g', b'i', b't', b'0'] => 0x0b,
        [b'D', b'i', b'g', b'i', b't', digit @ b'1'..=b'9'] => u16::from(digit - b'1') + 2,
        [b'F', digit @ b'1'..=b'9'] => u16::from(digit - b'1') + 0x3b,
        _ => match key {
            "F10" => 0x44,
            "F11" => 0x57,
            "F12" => 0x58,
            "Enter" => 0x1c,
            "Space" => 0x39,
            "Home" => 0xe047,
            "End" => 0xe04f,
            "PageUp" => 0xe049,
            "PageDown" => 0xe051,
            "Insert" => 0xe052,
            "Escape" => 0x01,
            "Tab" => 0x0f,
            "Backspace" => 0x0e,
            "Delete" => 0xe053,
            "ArrowUp" => 0xe048,
            "ArrowDown" => 0xe050,
            "ArrowLeft" => 0xe04b,
            "ArrowRight" => 0xe04d,
            "AltLeft" => 0x38,
            "AltRight" => 0xe038,
            "ControlLeft" => 0x1d,
            "ControlRight" => 0xe01d,
            "MetaLeft" => 0xe05b,
            "MetaRight" => 0xe05c,
            "ShiftLeft" => 0x2a,
            "ShiftRight" => 0x36,
            _ => return None,
        },
    };
    Some(Scancode::from_u16(code))
}

pub(crate) fn operations(command: &Command, state: &Database) -> Vec<Operation> {
    use Operation::*;
    match command {
        Command::InputPointer {
            action,
            x,
            y,
            button,
            delta,
            ..
        } => {
            let mut events = vec![MouseMove(MousePosition {
                x: *x as u16,
                y: *y as u16,
            })];
            if let Some(button) = button {
                let button = match button {
                    Button::Left => MouseButton::Left,
                    Button::Right => MouseButton::Right,
                    Button::Middle => MouseButton::Middle,
                };
                match action {
                    PointerAction::Down => events.push(MouseButtonPressed(button)),
                    PointerAction::Up => events.push(MouseButtonReleased(button)),
                    PointerAction::Click => {
                        events.extend([MouseButtonPressed(button), MouseButtonReleased(button)])
                    }
                    PointerAction::DoubleClick => {
                        events.extend([
                            MouseButtonPressed(button),
                            MouseButtonReleased(button),
                            MouseButtonPressed(button),
                            MouseButtonReleased(button),
                        ]);
                    }
                    _ => {}
                }
            }
            if let Some(delta) = delta {
                events.push(WheelRotations(ironrdp::input::WheelRotations {
                    is_vertical: true,
                    rotation_units: *delta as i16,
                }));
            }
            events
        }
        Command::InputKey {
            action,
            key,
            modifiers,
            ..
        } => {
            let key = scancode(key).expect("validated scancode");
            let temporary: Vec<_> = modifiers
                .iter()
                .map(|modifier| {
                    Scancode::from_u16(match modifier {
                        Modifier::Alt => 0x38,
                        Modifier::Control => 0x1d,
                        Modifier::Meta => 0xe05b,
                        Modifier::Shift => 0x2a,
                    })
                })
                .filter(|scan| *scan != key && !state.is_key_pressed(*scan))
                .collect();
            let mut events: Vec<_> = temporary.iter().copied().map(KeyPressed).collect();
            match action {
                KeyAction::Press => events.extend([KeyPressed(key), KeyReleased(key)]),
                KeyAction::Down => events.push(KeyPressed(key)),
                KeyAction::Up => events.push(KeyReleased(key)),
            }
            events.extend(temporary.into_iter().rev().map(KeyReleased));
            events
        }
        Command::InputText { text, .. } => text
            .chars()
            .flat_map(|ch| [UnicodeKeyPressed(ch), UnicodeKeyReleased(ch)])
            .collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ironrdp::pdu::input::fast_path::{FastPathInputEvent, KeyboardFlags};

    #[test]
    fn space_and_the_navigation_keys_are_the_keyboards_own_scancodes() {
        use FastPathInputEvent::KeyboardEvent;
        // (key, scancode, extended): the navigation block is the extended copy of the keypad's keys, as Windows reads it.
        let expected = [
            ("Space", 0x39, false),
            ("Home", 0x47, true),
            ("End", 0x4f, true),
            ("PageUp", 0x49, true),
            ("PageDown", 0x51, true),
            ("Insert", 0x52, true),
        ];
        for (name, code, extended) in expected {
            let mut state = Database::new();
            let command = serde_json::from_str::<Command>(&format!(
                r#"{{"type":"input_key","action":"press","key":"{name}","modifiers":["Shift"]}}"#
            ))
            .unwrap();
            let events = state.apply(operations(&command, &state));
            let flags = if extended {
                KeyboardFlags::EXTENDED
            } else {
                KeyboardFlags::empty()
            };
            assert_eq!(
                events.as_slice(),
                [
                    KeyboardEvent(KeyboardFlags::empty(), 0x2a),
                    KeyboardEvent(flags, code),
                    KeyboardEvent(flags | KeyboardFlags::RELEASE, code),
                    KeyboardEvent(KeyboardFlags::RELEASE, 0x2a),
                ],
                "{name}"
            );
        }
    }

    #[test]
    fn ironrdp_encodes_scancodes_unicode_and_releases_held_input() {
        use FastPathInputEvent::{KeyboardEvent, UnicodeKeyboardEvent};
        let mut state = Database::new();
        let commands = [
            r#"{"type":"input_pointer","action":"wheel","x":2,"y":3,"delta":-120}"#,
            r#"{"type":"input_pointer","action":"down","x":2,"y":3,"button":"right"}"#,
            r#"{"type":"input_key","action":"down","key":"ArrowRight","modifiers":["Control"]}"#,
            r#"{"type":"input_text","text":"한🙂"}"#,
        ];
        let mut groups = Vec::new();
        for json in commands {
            let command = serde_json::from_str::<Command>(json).unwrap();
            let ops = operations(&command, &state);
            groups.push(state.apply(ops));
        }
        assert!(matches!(&groups[0][1], FastPathInputEvent::MouseEvent(pdu)
            if pdu.x_position == 2 && pdu.y_position == 3 && pdu.number_of_wheel_rotation_units == -120));
        assert_eq!(
            groups[2].as_slice(),
            [
                KeyboardEvent(KeyboardFlags::empty(), 0x1d),
                KeyboardEvent(KeyboardFlags::EXTENDED, 0x4d),
                KeyboardEvent(KeyboardFlags::RELEASE, 0x1d),
            ]
        );
        assert_eq!(
            groups[3].as_slice(),
            [
                UnicodeKeyboardEvent(KeyboardFlags::empty(), 0xd55c),
                UnicodeKeyboardEvent(KeyboardFlags::RELEASE, 0xd55c),
                UnicodeKeyboardEvent(KeyboardFlags::empty(), 0xd83d),
                UnicodeKeyboardEvent(KeyboardFlags::empty(), 0xde42),
                UnicodeKeyboardEvent(KeyboardFlags::RELEASE, 0xd83d),
                UnicodeKeyboardEvent(KeyboardFlags::RELEASE, 0xde42),
            ]
        );
        for group in groups {
            assert_eq!(
                ironrdp::session::encode_fastpath_input(&group)
                    .unwrap()
                    .len(),
                1
            );
        }
        let released = state.release_all();
        assert_eq!(released.len(), 2);
        assert!(released.contains(&KeyboardEvent(
            KeyboardFlags::EXTENDED | KeyboardFlags::RELEASE,
            0x4d
        )));
        assert!(
            released
                .iter()
                .any(|event| matches!(event, FastPathInputEvent::MouseEvent(_)))
        );
        assert!(state.release_all().is_empty());
    }
}
