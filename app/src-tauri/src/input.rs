//! Input injection: apply viewer input events to the host OS via `enigo`.
//!
//! Coordinates arrive normalized (0.0..1.0) and are scaled by the host's screen
//! size here — the viewer never needs to know the host resolution, which also
//! transparently handles Retina/HiDPI.
//!
//! A key arrives as `KeyboardEvent.code` (which physical key) and `key` (what
//! it produced on the viewer's layout). Shortcuts and keys that produce what a
//! US keyboard would are pressed as keys; any other character is typed as text,
//! so other layouts, capitals and symbols come out as the viewer typed them.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use enigo::{Axis, Button, Coordinate, Direction, Enigo, Key, Keyboard, Mouse};

pub use crate::guard::Area;
use crate::protocol::Control;

fn direction(down: bool) -> Direction {
    if down {
        Direction::Press
    } else {
        Direction::Release
    }
}

/// Owns the host's `Enigo` and remembers what is currently held down.
///
/// Tracking held state is what makes disconnects safe. A `Press` with no
/// matching `Release` leaves the key physically stuck at the OS level, and the
/// release is exactly what goes missing when a session ends mid-keystroke — the
/// viewer loses focus, the network drops, or the host revokes sharing. A stuck
/// `Meta` or `Ctrl` renders the host machine barely usable, so [`release_all`]
/// runs unconditionally when the input channel closes.
pub struct Injector {
    enigo: Enigo,
    held: Held,
    scroll_x: Scroller,
    scroll_y: Scroller,
}

/// The held-key bookkeeping, split out from `Enigo` so it is testable without a
/// display or Accessibility permission.
#[derive(Default)]
struct Held {
    /// Pressed keys by `KeyboardEvent.code`, with what was pressed for each.
    keys: HashMap<String, Key>,
    buttons: HashSet<u8>,
    /// Codes whose press was typed as text, so there is nothing to release.
    typed: HashSet<String>,
    alt_graph: bool,
}

#[derive(Debug, PartialEq)]
enum Act {
    Key(Key, Direction),
    Text(String),
}

impl Held {
    /// What to do for one key event, remembering what is then held.
    fn key_event(&mut self, code: &str, key: Option<&str>, down: bool) -> Vec<Act> {
        if key == Some("AltGraph") {
            self.alt_graph = down;
        }
        if !down {
            let typed = self.typed.remove(code);
            return match self.keys.remove(code) {
                Some(k) => vec![Act::Key(k, Direction::Release)],
                None if typed => Vec::new(),
                None => map_key(code)
                    .map(|k| Act::Key(k, Direction::Release))
                    .into_iter()
                    .collect(),
            };
        }
        let chord = self
            .keys
            .keys()
            .any(|c| ["Control", "Meta", "Alt"].iter().any(|m| c.starts_with(m)));
        let mut chars = key.unwrap_or_default().chars();
        let produced = match (chars.next(), chars.next()) {
            (Some(c), None) if !c.is_control() => Some(c),
            _ => None,
        };
        let mut pressed = map_key(code);
        match produced {
            // AltGr is how some layouts type, not a shortcut.
            Some(c) if self.alt_graph => {
                let mut acts = self.release_matching(&["Control", "Alt"]);
                self.typed.insert(code.to_string());
                acts.push(Act::Text(c.to_string()));
                return acts;
            }
            // A shortcut follows the letter on the viewer's layout.
            Some(c) if chord => {
                if c.is_ascii_alphabetic() {
                    pressed = Some(Key::Unicode(c.to_ascii_lowercase()));
                }
            }
            Some(c) if us_char(code) != Some(c) => {
                self.typed.insert(code.to_string());
                return vec![Act::Text(c.to_string())];
            }
            Some(_) => {}
            // A dead key or input method: the finished character follows.
            None if !chord && matches!(key, Some("Dead" | "Process")) => {
                self.typed.insert(code.to_string());
                return Vec::new();
            }
            // With Num Lock off the number pad moves the cursor.
            None if code.starts_with("Numpad") => {
                pressed = key.and_then(map_key).or(pressed);
            }
            None => {}
        }
        let Some(k) = pressed else {
            return Vec::new();
        };
        self.keys.insert(code.to_string(), k);
        vec![Act::Key(k, Direction::Press)]
    }

    fn release_matching(&mut self, prefixes: &[&str]) -> Vec<Act> {
        let codes: Vec<String> = self
            .keys
            .keys()
            .filter(|c| prefixes.iter().any(|p| c.starts_with(p)))
            .cloned()
            .collect();
        codes
            .iter()
            .filter_map(|c| self.keys.remove(c))
            .map(|k| Act::Key(k, Direction::Release))
            .collect()
    }

    fn record_button(&mut self, button: u8, down: bool) {
        if down {
            self.buttons.insert(button);
        } else {
            self.buttons.remove(&button);
        }
    }

    /// Take everything held, leaving the set empty.
    fn drain(&mut self) -> (Vec<Key>, HashSet<u8>) {
        self.typed.clear();
        self.alt_graph = false;
        (
            self.keys.drain().map(|(_, k)| k).collect(),
            std::mem::take(&mut self.buttons),
        )
    }
}

/// Wheel travel that makes one scroll step; a mouse notch is about this much.
const STEP: f32 = 100.0;
/// A pause this long starts a new scroll, which moves at least one step.
const SCROLL_PAUSE: Duration = Duration::from_millis(200);

/// Adds up one axis of wheel deltas, so a trackpad's many small ones do not
/// each become a whole step.
#[derive(Default)]
struct Scroller {
    travel: f32,
    last: Option<Instant>,
}

impl Scroller {
    fn steps(&mut self, delta: f32, now: Instant) -> i32 {
        if delta == 0.0 || !delta.is_finite() {
            return 0;
        }
        let fresh = self
            .last
            .is_none_or(|t| now.saturating_duration_since(t) > SCROLL_PAUSE)
            || self.travel * delta < 0.0;
        self.last = Some(now);
        if fresh {
            self.travel = 0.0;
        }
        self.travel += delta.clamp(-2000.0, 2000.0);
        let steps = (self.travel / STEP).trunc();
        if fresh && steps == 0.0 {
            self.travel = 0.0;
            return delta.signum() as i32;
        }
        self.travel -= steps * STEP;
        steps as i32
    }
}

impl Injector {
    pub fn new(enigo: Enigo) -> Self {
        Self {
            enigo,
            held: Held::default(),
            scroll_x: Scroller::default(),
            scroll_y: Scroller::default(),
        }
    }

    /// Apply one control message to the host input devices. Errors are swallowed:
    /// a single bad injection should never tear down the session.
    pub fn apply(&mut self, msg: &Control, area: Area) {
        match msg {
            Control::InputMouseMove { x, y } => {
                let (px, py) = area.point(*x, *y);
                let _ = self.enigo.move_mouse(px, py, Coordinate::Abs);
            }
            Control::InputMouseButton { button, down, x, y } => {
                let (px, py) = area.point(*x, *y);
                let _ = self.enigo.move_mouse(px, py, Coordinate::Abs);
                if let Some(b) = map_button(*button) {
                    let _ = self.enigo.button(b, direction(*down));
                    self.held.record_button(*button, *down);
                }
            }
            Control::InputScroll { dx, dy } => {
                let now = Instant::now();
                let v = self.scroll_y.steps(*dy, now);
                if v != 0 {
                    let _ = self.enigo.scroll(v, Axis::Vertical);
                }
                let h = self.scroll_x.steps(*dx, now);
                if h != 0 {
                    let _ = self.enigo.scroll(h, Axis::Horizontal);
                }
            }
            // A short run at a time, and no control characters.
            Control::InputText { text } => {
                let text: String = text.chars().filter(|c| !c.is_control()).take(200).collect();
                if !text.is_empty() {
                    let _ = self.enigo.text(&text);
                }
            }
            Control::InputKey { code, down, key } => {
                for act in self.held.key_event(code, key.as_deref(), *down) {
                    let _ = match act {
                        Act::Key(k, d) => self.enigo.key(k, d),
                        Act::Text(text) => self.enigo.text(&text),
                    };
                }
            }
            _ => {}
        }
    }

    /// Move the pointer, and give it a moment to get there, so that where it is
    /// can be checked before anything is pressed.
    pub fn move_to(&mut self, x: i32, y: i32) {
        let _ = self.enigo.move_mouse(x, y, Coordinate::Abs);
        let since = Instant::now();
        while self
            .pointer()
            .is_some_and(|(px, py)| (px - x).abs() > 1 || (py - y).abs() > 1)
            && since.elapsed() < Duration::from_millis(30)
        {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    pub fn pointer(&self) -> Option<(i32, i32)> {
        self.enigo.location().ok()
    }

    /// Release everything still held. Idempotent — safe to call on any teardown.
    pub fn release_all(&mut self) {
        let (keys, buttons) = self.held.drain();
        for k in keys {
            let _ = self.enigo.key(k, Direction::Release);
        }
        for b in buttons {
            if let Some(btn) = map_button(b) {
                let _ = self.enigo.button(btn, Direction::Release);
            }
        }
    }
}

impl Drop for Injector {
    fn drop(&mut self) {
        self.release_all();
    }
}

fn map_button(b: u8) -> Option<Button> {
    match b {
        0 => Some(Button::Left),
        1 => Some(Button::Middle),
        2 => Some(Button::Right),
        3 => Some(Button::Back),
        4 => Some(Button::Forward),
        _ => None,
    }
}

/// What this key types unshifted on a US keyboard.
fn us_char(code: &str) -> Option<char> {
    Some(match code {
        "Space" => ' ',
        "NumpadAdd" => '+',
        "NumpadSubtract" => '-',
        "NumpadMultiply" => '*',
        "NumpadDivide" => '/',
        "NumpadDecimal" => '.',
        _ => match map_key(code)? {
            Key::Unicode(c) => c,
            _ => return None,
        },
    })
}

fn function_key(n: u8) -> Option<Key> {
    const KEYS: [Key; 20] = [
        Key::F1,
        Key::F2,
        Key::F3,
        Key::F4,
        Key::F5,
        Key::F6,
        Key::F7,
        Key::F8,
        Key::F9,
        Key::F10,
        Key::F11,
        Key::F12,
        Key::F13,
        Key::F14,
        Key::F15,
        Key::F16,
        Key::F17,
        Key::F18,
        Key::F19,
        Key::F20,
    ];
    KEYS.get(usize::from(n).checked_sub(1)?).copied()
}

/// Map a `KeyboardEvent.code` string to an `enigo::Key`.
pub fn map_key(code: &str) -> Option<Key> {
    // Letters: "KeyA".."KeyZ" -> lowercase char.
    if let Some(rest) = code.strip_prefix("Key") {
        if rest.len() == 1 {
            return Some(Key::Unicode(rest.chars().next()?.to_ascii_lowercase()));
        }
    }
    // Digits: "Digit0".."Digit9" and "Numpad0".."Numpad9" -> the digit char.
    for prefix in ["Digit", "Numpad"] {
        if let Some(rest) = code.strip_prefix(prefix) {
            if rest.len() == 1 {
                let c = rest.chars().next()?;
                if c.is_ascii_digit() {
                    return Some(Key::Unicode(c));
                }
            }
        }
    }

    if let Some(n) = code.strip_prefix('F').and_then(|n| n.parse().ok()) {
        return function_key(n);
    }

    Some(match code {
        "CapsLock" => Key::CapsLock,
        // A Mac keyboard has Help where others have Insert.
        #[cfg(target_os = "macos")]
        "Insert" => Key::Help,
        #[cfg(not(target_os = "macos"))]
        "Insert" => Key::Insert,
        "NumpadAdd" => Key::Add,
        "NumpadSubtract" => Key::Subtract,
        "NumpadMultiply" => Key::Multiply,
        "NumpadDivide" => Key::Divide,
        "NumpadDecimal" => Key::Decimal,
        "NumpadComma" => Key::Unicode(','),
        "NumpadEqual" => Key::Unicode('='),
        "Enter" | "NumpadEnter" => Key::Return,
        "Tab" => Key::Tab,
        "Space" => Key::Space,
        "Backspace" => Key::Backspace,
        "Delete" => Key::Delete,
        "Escape" => Key::Escape,
        "ArrowLeft" => Key::LeftArrow,
        "ArrowRight" => Key::RightArrow,
        "ArrowUp" => Key::UpArrow,
        "ArrowDown" => Key::DownArrow,
        "Home" => Key::Home,
        "End" => Key::End,
        "PageUp" => Key::PageUp,
        "PageDown" => Key::PageDown,
        "ShiftLeft" => Key::LShift,
        "ShiftRight" => Key::RShift,
        "ControlLeft" | "ControlRight" => Key::Control,
        "AltLeft" | "AltRight" => Key::Alt,
        "MetaLeft" | "MetaRight" => Key::Meta,
        "Minus" => Key::Unicode('-'),
        "Equal" => Key::Unicode('='),
        "BracketLeft" => Key::Unicode('['),
        "BracketRight" => Key::Unicode(']'),
        "Backslash" => Key::Unicode('\\'),
        "Semicolon" => Key::Unicode(';'),
        "Quote" => Key::Unicode('\''),
        "Comma" => Key::Unicode(','),
        "Period" => Key::Unicode('.'),
        "Slash" => Key::Unicode('/'),
        "Backquote" => Key::Unicode('`'),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_common_keys() {
        assert!(matches!(map_key("KeyA"), Some(Key::Unicode('a'))));
        assert!(matches!(map_key("Digit5"), Some(Key::Unicode('5'))));
        assert!(matches!(map_key("Enter"), Some(Key::Return)));
        assert!(matches!(map_key("ArrowUp"), Some(Key::UpArrow)));
        assert!(matches!(map_key("ShiftLeft"), Some(Key::LShift)));
        assert!(map_key("F13NopeKey").is_none());
    }

    #[test]
    fn small_wheel_deltas_add_up() {
        let t = Instant::now();
        let mut wheel = Scroller::default();
        // A trackpad swipe: 100 events of 4 is 400 of travel, not 100 steps.
        let total: i32 = (0..100)
            .map(|i| wheel.steps(4.0, t + Duration::from_millis(8 * i)))
            .sum();
        assert!((4..=5).contains(&total), "{total}");
        // Each separate notch or nudge still moves, with its sign.
        let later = t + Duration::from_secs(5);
        assert_eq!(wheel.steps(-5.0, later), -1);
        assert_eq!(wheel.steps(10.0, later + Duration::from_secs(1)), 1);
        assert_eq!(wheel.steps(120.0, later + Duration::from_secs(2)), 1);
        assert_eq!(wheel.steps(0.0, later), 0);
    }

    #[test]
    fn keys_that_used_to_be_dropped_are_mapped() {
        for code in [
            "F1",
            "F5",
            "F12",
            "F20",
            "CapsLock",
            "Insert",
            "NumpadAdd",
            "NumpadSubtract",
            "NumpadMultiply",
            "NumpadDivide",
            "NumpadDecimal",
        ] {
            assert!(map_key(code).is_some(), "{code}");
        }
        assert!(map_key("F0").is_none() && map_key("F99").is_none());
    }

    fn press(key: Key) -> Vec<Act> {
        vec![Act::Key(key, Direction::Press)]
    }

    fn text(t: &str) -> Vec<Act> {
        vec![Act::Text(t.into())]
    }

    #[test]
    fn characters_from_other_layouts_are_typed_as_produced() {
        let mut held = Held::default();
        // French: the key at US "Q" types "a"; German shift+7 types "/".
        assert_eq!(held.key_event("KeyQ", Some("a"), true), text("a"));
        assert!(held.key_event("KeyQ", Some("a"), false).is_empty());
        assert_eq!(held.key_event("Digit7", Some("/"), true), text("/"));
        assert_eq!(held.key_event("KeyE", Some("é"), true), text("é"));
        assert!(held.key_event("BracketLeft", Some("Dead"), true).is_empty());
        // What a US keyboard would type stays a real key, so it can be held.
        assert_eq!(
            held.key_event("KeyW", Some("w"), true),
            press(Key::Unicode('w'))
        );
        // An older viewer sends no `key`.
        assert_eq!(held.key_event("KeyA", None, true), press(Key::Unicode('a')));
    }

    #[test]
    fn shortcuts_are_keys_and_follow_the_viewers_layout() {
        let mut held = Held::default();
        held.key_event("ControlLeft", Some("Control"), true);
        // German Ctrl+Z is on the US "Y" key.
        assert_eq!(
            held.key_event("KeyY", Some("z"), true),
            press(Key::Unicode('z'))
        );
        assert_eq!(
            held.key_event("KeyY", Some("z"), false),
            vec![Act::Key(Key::Unicode('z'), Direction::Release)]
        );
        // A Cyrillic layout has no such letter: the physical key.
        assert_eq!(
            held.key_event("KeyC", Some("с"), true),
            press(Key::Unicode('c'))
        );
    }

    #[test]
    fn alt_gr_types_a_character() {
        let mut held = Held::default();
        held.key_event("ControlLeft", Some("Control"), true);
        held.key_event("AltRight", Some("AltGraph"), true);
        let acts = held.key_event("KeyQ", Some("@"), true);
        assert_eq!(acts.len(), 3, "{acts:?}");
        assert_eq!(acts[2], Act::Text("@".into()));
        assert!(held.drain().0.is_empty());
    }

    #[test]
    fn points_scale_clamp_and_offset() {
        let area = |x, y, width, height| Area {
            x,
            y,
            width,
            height,
        };
        assert_eq!(area(0, 0, 1920, 1080).point(0.5, 0.5), (960, 540));
        assert_eq!(area(0, 0, 100, 100).point(1.5, -0.2), (100, 0)); // clamped
        assert_eq!(area(-1920, 0, 1920, 1080).point(0.5, 0.0), (-960, 0));
    }

    /// The stuck-key scenario: keys go down and the session dies before the
    /// keyups arrive. Everything still held must be recovered for release.
    #[test]
    fn held_keys_survive_for_release_on_teardown() {
        let mut held = Held::default();
        held.key_event("ControlLeft", None, true);
        held.key_event("MetaLeft", None, true);
        held.key_event("KeyC", None, true);
        held.key_event("KeyC", None, false); // this one did get its keyup
        held.record_button(0, true);

        let (keys, buttons) = held.drain();
        assert_eq!(keys.len(), 2, "only un-released keys remain");
        assert!(keys.contains(&Key::Control));
        assert!(keys.contains(&Key::Meta));
        assert_eq!(buttons.len(), 1);
        assert!(buttons.contains(&0));
    }

    #[test]
    fn drain_leaves_nothing_behind() {
        let mut held = Held::default();
        held.key_event("ShiftLeft", None, true);
        held.record_button(2, true);

        let (k, b) = held.drain();
        assert_eq!((k.len(), b.len()), (1, 1));

        // A second teardown pass must be a no-op, not a double release.
        let (k, b) = held.drain();
        assert!(k.is_empty() && b.is_empty(), "release_all is idempotent");
    }

    #[test]
    fn balanced_press_release_leaves_nothing_held() {
        let mut held = Held::default();
        for code in ["KeyA", "ShiftLeft", "Enter"] {
            held.key_event(code, None, true);
            held.key_event(code, None, false);
        }
        held.record_button(1, true);
        held.record_button(1, false);

        let (k, b) = held.drain();
        assert!(k.is_empty() && b.is_empty());
    }

    /// Every code we can press must map back for release — otherwise a key we
    /// pressed could never be released.
    #[test]
    fn every_pressable_code_is_releasable() {
        for code in [
            "KeyA",
            "Digit5",
            "Enter",
            "ShiftLeft",
            "ControlLeft",
            "MetaLeft",
            "AltLeft",
            "Tab",
            "Escape",
            "Space",
            "ArrowUp",
            "Slash",
        ] {
            assert!(map_key(code).is_some(), "{code} must map for release");
        }
    }
}
