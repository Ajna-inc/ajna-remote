//! Keeps a connected viewer's input off this app's own windows, so that only the
//! person at this computer can change what the viewer may do.
//!
//! [`Guard`] only decides; the host reads the windows and the pointer, and does
//! the injecting. Positions are in the units the screens and the input system
//! use: points on macOS, physical pixels elsewhere.

use std::collections::{HashMap, HashSet};

use crate::protocol::Control;

/// Told to the viewer, once a session.
pub const OWN_UI: &str = "Clicks, scrolling and typing aimed at Ajna Remote itself are ignored \
    on that computer: only the person there can change what you may do.";
pub const UNREADABLE: &str = "That computer cannot tell where its Ajna Remote window is, so it \
    is ignoring clicks, scrolling and typing.";

/// Also off limits around a window: resizing starts just outside it.
const MARGIN: i32 = 6;

/// Where a screen sits on the desktop.
#[derive(Debug, Clone, Copy)]
pub struct Area {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

impl Area {
    /// The desktop position of a point given as fractions of this screen.
    pub fn point(&self, x: f32, y: f32) -> (i32, i32) {
        (
            self.x + (x.clamp(0.0, 1.0) * self.width as f32) as i32,
            self.y + (y.clamp(0.0, 1.0) * self.height as f32) as i32,
        )
    }

    /// The reverse of [`Area::point`].
    pub fn fraction(&self, (x, y): (i32, i32)) -> (f32, f32) {
        let part = |at: i32, size: u32| (at as f32 + 0.5) / size.max(1) as f32;
        (part(x - self.x, self.width), part(y - self.y, self.height))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

/// What of this app is on screen right now.
#[derive(Debug, Clone, Default)]
pub struct OwnUi {
    /// Its visible windows, menus and dialogs.
    pub windows: Vec<Rect>,
    /// Keys pressed now would go to this app.
    pub focused: bool,
}

impl OwnUi {
    fn covers(&self, (x, y): (i32, i32)) -> bool {
        self.windows.iter().any(|w| {
            x >= w.x.saturating_sub(MARGIN)
                && y >= w.y.saturating_sub(MARGIN)
                && x < w.x.saturating_add(w.width).saturating_add(MARGIN)
                && y < w.y.saturating_add(w.height).saturating_add(MARGIN)
        })
    }

    /// Somewhere to let go of a button: where it was pressed if that is still
    /// clear, else a clear place on the screen, away from its edges and corners.
    fn clear_point(&self, area: Area, origin: (i32, i32)) -> Option<(i32, i32)> {
        let grid = (1..16u8).flat_map(|row| {
            (1..16u8).map(move |column| area.point(f32::from(column) / 16.0, f32::from(row) / 16.0))
        });
        std::iter::once(origin)
            .chain(grid)
            .find(|p| !self.covers(*p))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Apply,
    /// Drop it without a word.
    Ignore,
    /// Drop it, and the viewer should know why.
    Refuse,
    /// Move there first, then release the button there.
    ReleaseAt(i32, i32),
}

/// One session's memory of what the viewer is holding down.
#[derive(Default)]
pub struct Guard {
    /// Pressed buttons, with where each was pressed.
    buttons: HashMap<u8, (i32, i32)>,
    keys: HashSet<String>,
    /// Where the viewer last sent the pointer.
    aimed: Option<(i32, i32)>,
}

impl Guard {
    /// What to do with one input message. `pointer` is where the pointer is
    /// now; for a button, after it was moved to the message's position. `ui` is
    /// `None` if it could not be read, and then nothing new is let through.
    pub fn judge(
        &mut self,
        input: &Control,
        area: Area,
        ui: Option<&OwnUi>,
        pointer: Option<(i32, i32)>,
    ) -> Verdict {
        match input {
            Control::InputMouseMove { x, y } => {
                self.aimed = Some(area.point(*x, *y));
                Verdict::Apply
            }
            Control::InputMouseButton { button, down, x, y } => {
                let at = area.point(*x, *y);
                self.aimed = Some(at);
                let clear = match (ui, pointer) {
                    (Some(ui), Some(pointer)) => !ui.covers(at) && !ui.covers(pointer),
                    _ => false,
                };
                if *down {
                    if !clear {
                        return Verdict::Refuse;
                    }
                    self.buttons.insert(*button, at);
                    return Verdict::Apply;
                }
                match self.buttons.remove(button) {
                    _ if clear => Verdict::Apply,
                    // Not ours to let go of.
                    None => Verdict::Ignore,
                    // Never leave it stuck, and never end a click or a drag on
                    // this app.
                    Some(origin) => {
                        let (x, y) = match ui {
                            Some(ui) => ui.clear_point(area, origin).unwrap_or(at),
                            None => origin,
                        };
                        Verdict::ReleaseAt(x, y)
                    }
                }
            }
            Control::InputScroll { .. } => match (ui, pointer) {
                (Some(ui), Some(pointer))
                    if !ui.covers(pointer) && !self.aimed.is_some_and(|p| ui.covers(p)) =>
                {
                    Verdict::Apply
                }
                _ => Verdict::Refuse,
            },
            Control::InputKey { code, down, .. } => {
                let elsewhere = ui.is_some_and(|ui| !ui.focused);
                if *down {
                    if !elsewhere {
                        return Verdict::Refuse;
                    }
                    self.keys.insert(code.clone());
                    Verdict::Apply
                } else if self.keys.remove(code) || elsewhere {
                    Verdict::Apply
                } else {
                    Verdict::Ignore
                }
            }
            Control::InputText { .. } => {
                if ui.is_some_and(|ui| !ui.focused) {
                    Verdict::Apply
                } else {
                    Verdict::Refuse
                }
            }
            _ => Verdict::Ignore,
        }
    }

    /// Everything is about to be released. Returns where the pointer has to go
    /// first, if letting go where it is might land on this app.
    pub fn let_go(
        &mut self,
        area: Area,
        ui: Option<&OwnUi>,
        pointer: Option<(i32, i32)>,
    ) -> Option<(i32, i32)> {
        self.keys.clear();
        let origin = self.buttons.drain().map(|(_, at)| at).next()?;
        match ui {
            Some(ui) if pointer.is_some_and(|p| !ui.covers(p)) => None,
            Some(ui) => ui.clear_point(area, origin),
            None => Some(origin),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A screen left of and above the main one.
    const AREA: Area = Area {
        x: -1600,
        y: -200,
        width: 1600,
        height: 1000,
    };

    fn window() -> OwnUi {
        OwnUi {
            windows: vec![Rect {
                x: -1200,
                y: 0,
                width: 400,
                height: 300,
            }],
            focused: false,
        }
    }

    fn button(down: bool, at: (i32, i32)) -> Control {
        let (x, y) = AREA.fraction(at);
        Control::InputMouseButton {
            button: 0,
            down,
            x,
            y,
        }
    }

    fn key(code: &str, down: bool) -> Control {
        Control::InputKey {
            code: code.into(),
            down,
            key: None,
        }
    }

    fn judge(guard: &mut Guard, input: &Control, ui: &OwnUi) -> Verdict {
        let pointer = match input {
            Control::InputMouseButton { x, y, .. } => AREA.point(*x, *y),
            _ => (-1500, -100),
        };
        guard.judge(input, AREA, Some(ui), Some(pointer))
    }

    const INSIDE: (i32, i32) = (-1000, 100);
    const OUTSIDE: (i32, i32) = (-300, 500);

    #[test]
    fn fractions_round_trip_on_any_screen() {
        for at in [(-1600, -200), (-1000, 100), (-1, 799), (-800, 0)] {
            let (x, y) = AREA.fraction(at);
            assert_eq!(AREA.point(x, y), at);
        }
    }

    #[test]
    fn presses_on_our_window_and_its_edge_are_refused() {
        let (mut guard, ui) = (Guard::default(), window());
        for at in [INSIDE, (-1205, 100), (-795, 305)] {
            assert_eq!(judge(&mut guard, &button(true, at), &ui), Verdict::Refuse);
            // And its release is not passed on to the window either.
            assert_eq!(judge(&mut guard, &button(false, at), &ui), Verdict::Ignore);
        }
        assert_eq!(
            judge(&mut guard, &button(true, OUTSIDE), &ui),
            Verdict::Apply
        );
        assert_eq!(
            judge(&mut guard, &button(false, OUTSIDE), &ui),
            Verdict::Apply
        );
    }

    /// The pointer may not have followed the move (as with a second screen).
    #[test]
    fn where_the_pointer_really_is_counts_too() {
        let (mut guard, ui) = (Guard::default(), window());
        let press = button(true, OUTSIDE);
        let verdict = guard.judge(&press, AREA, Some(&ui), Some(INSIDE));
        assert_eq!(verdict, Verdict::Refuse);
        assert_eq!(guard.judge(&press, AREA, Some(&ui), None), Verdict::Refuse);
    }

    #[test]
    fn a_drag_onto_our_window_is_let_go_where_it_started() {
        let (mut guard, ui) = (Guard::default(), window());
        judge(&mut guard, &button(true, OUTSIDE), &ui);
        let verdict = judge(&mut guard, &button(false, INSIDE), &ui);
        assert_eq!(verdict, Verdict::ReleaseAt(OUTSIDE.0, OUTSIDE.1));
        assert_eq!(
            guard.let_go(AREA, Some(&ui), Some(INSIDE)),
            None,
            "none held"
        );
    }

    #[test]
    fn a_window_that_moved_under_a_held_button_does_not_get_the_release() {
        let (mut guard, ui) = (Guard::default(), window());
        judge(&mut guard, &button(true, OUTSIDE), &ui);
        let mut moved = ui.clone();
        moved.windows[0] = Rect {
            x: -500,
            y: 300,
            width: 400,
            height: 400,
        };
        let Verdict::ReleaseAt(x, y) = judge(&mut guard, &button(false, OUTSIDE), &moved) else {
            panic!("released on the window");
        };
        assert!(!moved.covers((x, y)));
    }

    #[test]
    fn releasing_everything_keeps_off_our_window() {
        let (mut guard, ui) = (Guard::default(), window());
        judge(&mut guard, &button(true, OUTSIDE), &ui);
        assert_eq!(guard.let_go(AREA, Some(&ui), Some(INSIDE)), Some(OUTSIDE));
        judge(&mut guard, &button(true, OUTSIDE), &ui);
        assert_eq!(guard.let_go(AREA, Some(&ui), Some(OUTSIDE)), None);
        judge(&mut guard, &button(true, OUTSIDE), &ui);
        assert_eq!(guard.let_go(AREA, None, Some(INSIDE)), Some(OUTSIDE));
    }

    #[test]
    fn scrolling_over_our_window_is_refused() {
        let (mut guard, ui) = (Guard::default(), window());
        let scroll = Control::InputScroll { dx: 0.0, dy: 100.0 };
        let over = guard.judge(&scroll, AREA, Some(&ui), Some(INSIDE));
        assert_eq!(over, Verdict::Refuse);
        assert_eq!(judge(&mut guard, &scroll, &ui), Verdict::Apply);
        // Aimed at the window, though the pointer has not arrived yet.
        let (x, y) = AREA.fraction(INSIDE);
        judge(&mut guard, &Control::InputMouseMove { x, y }, &ui);
        assert_eq!(judge(&mut guard, &scroll, &ui), Verdict::Refuse);
    }

    #[test]
    fn keys_and_text_are_refused_while_we_are_focused_but_held_keys_come_up() {
        let (mut guard, mut ui) = (Guard::default(), window());
        let text = Control::InputText { text: "y".into() };
        assert_eq!(
            judge(&mut guard, &key("ShiftLeft", true), &ui),
            Verdict::Apply
        );
        assert_eq!(judge(&mut guard, &text, &ui), Verdict::Apply);
        ui.focused = true;
        assert_eq!(judge(&mut guard, &key("Space", true), &ui), Verdict::Refuse);
        assert_eq!(
            judge(&mut guard, &key("Space", false), &ui),
            Verdict::Ignore
        );
        assert_eq!(judge(&mut guard, &text, &ui), Verdict::Refuse);
        let up = key("ShiftLeft", false);
        assert_eq!(judge(&mut guard, &up, &ui), Verdict::Apply);
        assert_eq!(judge(&mut guard, &up, &ui), Verdict::Ignore, "once");
    }

    #[test]
    fn unreadable_windows_let_nothing_new_through() {
        let mut guard = Guard::default();
        judge(&mut guard, &button(true, OUTSIDE), &window());
        judge(&mut guard, &key("KeyA", true), &window());
        for input in [
            button(true, OUTSIDE),
            Control::InputScroll { dx: 0.0, dy: 1.0 },
            key("KeyB", true),
            Control::InputText { text: "a".into() },
        ] {
            let verdict = guard.judge(&input, AREA, None, Some(OUTSIDE));
            assert_eq!(verdict, Verdict::Refuse, "{input:?}");
        }
        // What was held can still be let go.
        let up = guard.judge(&key("KeyA", false), AREA, None, None);
        assert_eq!(up, Verdict::Apply);
        let up = guard.judge(&button(false, INSIDE), AREA, None, None);
        assert_eq!(up, Verdict::ReleaseAt(OUTSIDE.0, OUTSIDE.1));
    }
}
