//! The computer being shared: its screens, input, clipboard and files.
//! [`Real`] is this machine; [`Simulated`] is a drawn screen for local testing,
//! which shows the input it receives instead of acting on it and shares only one
//! folder.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::capture::{self, Capture};
use crate::guard::{Area, OwnUi, Rect};
use crate::protocol::Control;

/// Produces frames. Created and used on one thread.
pub trait FrameSource {
    /// `max_edge` caps the longer side of the picture.
    fn next(&mut self, previous_hash: u64, max_edge: u32) -> Result<Capture, String>;
}

/// Applies input. Created and used on one thread.
pub trait InputSink {
    fn apply(&mut self, input: &Control);
    /// The screen that positions in input are fractions of.
    fn area(&self) -> Area;
    /// Move the pointer, to a desktop position.
    fn move_to(&mut self, x: i32, y: i32);
    /// Where the pointer is, on the desktop.
    fn pointer(&mut self) -> Option<(i32, i32)>;
    /// Let go of anything still held down.
    fn release_all(&mut self);
}

pub trait Desktop: Send + Sync + 'static {
    /// Names of the screens, the main one first.
    fn screens(&self) -> Vec<String>;
    fn frames(&self, screen: usize) -> Result<Box<dyn FrameSource>, String>;
    fn input(&self, screen: usize) -> Result<Box<dyn InputSink>, String>;
    /// Where this app's own windows are, which a viewer may not operate. On an
    /// error their clicks and typing are ignored.
    fn own_ui(&self) -> Result<OwnUi, String>;
    fn read_clipboard(&self) -> Result<String, String>;
    fn write_clipboard(&self, text: &str) -> Result<(), String>;
    /// Lock the screen (`Control::Lock`) or restart (`Control::Restart`).
    fn system(&self, action: &Control) -> Result<(), String>;
    /// The only folder that may be browsed, if access is limited to one.
    fn files_root(&self) -> Option<PathBuf>;
    /// Why a viewer allowed to control will find that it does nothing.
    fn control_blocked(&self) -> Option<String> {
        None
    }
    /// Why a viewer will not see all of the screen.
    fn view_blocked(&self) -> Option<String> {
        None
    }
    /// Whether what is on the clipboard was marked as not to be passed on, as
    /// password managers mark passwords. Only macOS is asked so far.
    fn clipboard_private(&self) -> bool {
        false
    }
}

const NO_CONTROL: &str = "You can watch, but your mouse and keyboard will not work there: \
    that computer has not allowed this app under Accessibility in System Settings.";

const NO_VIEW: &str = "You may see only the wallpaper and menu bar there: that computer has \
    not allowed this app under Screen Recording in System Settings.";

pub struct Real;

#[cfg(desktop)]
/// Monitors with the main one first.
fn monitors() -> Result<Vec<xcap::Monitor>, String> {
    let mut all = xcap::Monitor::all().map_err(|e| format!("enumerate monitors: {e}"))?;
    all.sort_by_key(|m| !m.is_primary().unwrap_or(false));
    Ok(all)
}

#[cfg(desktop)]
fn monitor(screen: usize) -> Result<xcap::Monitor, String> {
    let mut all = monitors()?;
    if all.is_empty() {
        return Err("no screen found".into());
    }
    let index = screen.min(all.len() - 1);
    Ok(all.swap_remove(index))
}

#[cfg(desktop)]
struct RealFrames(xcap::Monitor);

#[cfg(desktop)]
impl FrameSource for RealFrames {
    fn next(&mut self, previous_hash: u64, max_edge: u32) -> Result<Capture, String> {
        capture::capture_frame(&self.0, max_edge, previous_hash)
    }
}

#[cfg(desktop)]
struct RealInput {
    injector: crate::input::Injector,
    area: Area,
}

#[cfg(desktop)]
impl InputSink for RealInput {
    fn apply(&mut self, input: &Control) {
        self.injector.apply(input, self.area);
    }

    fn area(&self) -> Area {
        self.area
    }

    fn move_to(&mut self, x: i32, y: i32) {
        self.injector.move_to(x, y);
    }

    fn pointer(&mut self) -> Option<(i32, i32)> {
        self.injector.pointer()
    }

    fn release_all(&mut self) {
        self.injector.release_all();
    }
}

#[cfg(desktop)]
fn clipboard() -> Result<arboard::Clipboard, String> {
    arboard::Clipboard::new().map_err(|e| format!("The clipboard is not available: {e}"))
}

#[cfg(desktop)]
impl Desktop for Real {
    fn screens(&self) -> Vec<String> {
        monitors()
            .unwrap_or_default()
            .iter()
            .enumerate()
            .map(|(i, m)| {
                let size = match (m.width(), m.height()) {
                    (Ok(w), Ok(h)) => format!(" ({w} × {h})"),
                    _ => String::new(),
                };
                format!("Screen {}{size}", i + 1)
            })
            .collect()
    }

    fn frames(&self, screen: usize) -> Result<Box<dyn FrameSource>, String> {
        Ok(Box::new(RealFrames(monitor(screen)?)))
    }

    fn input(&self, screen: usize) -> Result<Box<dyn InputSink>, String> {
        let m = monitor(screen)?;
        let area = Area {
            x: m.x().map_err(|e| e.to_string())?,
            y: m.y().map_err(|e| e.to_string())?,
            width: m.width().map_err(|e| e.to_string())?,
            height: m.height().map_err(|e| e.to_string())?,
        };
        let enigo = enigo::Enigo::new(&enigo::Settings::default())
            .map_err(|e| format!("input control is not available: {e}"))?;
        Ok(Box::new(RealInput {
            injector: crate::input::Injector::new(enigo),
            area,
        }))
    }

    fn own_ui(&self) -> Result<OwnUi, String> {
        crate::own_ui::read()
    }

    fn read_clipboard(&self) -> Result<String, String> {
        clipboard()?
            .get_text()
            .map_err(|_| "There is no text on the clipboard.".to_string())
    }

    fn write_clipboard(&self, text: &str) -> Result<(), String> {
        clipboard()?
            .set_text(text)
            .map_err(|e| format!("Could not set the clipboard: {e}"))
    }

    fn system(&self, action: &Control) -> Result<(), String> {
        let (program, arguments): (&str, &[&str]) = match (action, std::env::consts::OS) {
            (Control::Lock, "macos") => ("pmset", &["displaysleepnow"]),
            (Control::Lock, "windows") => ("rundll32.exe", &["user32.dll,LockWorkStation"]),
            (Control::Lock, _) => ("loginctl", &["lock-session"]),
            (Control::Restart, "macos") => (
                "osascript",
                &["-e", "tell application \"System Events\" to restart"],
            ),
            (Control::Restart, "windows") => ("shutdown", &["/r", "/t", "5"]),
            (Control::Restart, _) => ("systemctl", &["reboot"]),
            _ => return Ok(()),
        };
        let status = std::process::Command::new(program)
            .args(arguments)
            .status()
            .map_err(|e| format!("That could not be done: {e}"))?;
        status
            .success()
            .then_some(())
            .ok_or_else(|| "That computer did not allow it.".into())
    }

    fn files_root(&self) -> Option<PathBuf> {
        None
    }

    fn control_blocked(&self) -> Option<String> {
        (!crate::permissions::input_control_granted()).then(|| NO_CONTROL.into())
    }

    fn view_blocked(&self) -> Option<String> {
        (!crate::permissions::screen_capture_granted()).then(|| NO_VIEW.into())
    }

    #[cfg(target_os = "macos")]
    fn clipboard_private(&self) -> bool {
        marked_private(&objc2_app_kit::NSPasteboard::generalPasteboard())
    }
}

/// The marks of http://nspasteboard.org: concealed (a password), transient and
/// generated by a program, none of which is meant to travel.
#[cfg(target_os = "macos")]
fn marked_private(pasteboard: &objc2_app_kit::NSPasteboard) -> bool {
    const MARKS: [&str; 4] = [
        "org.nspasteboard.ConcealedType",
        "org.nspasteboard.TransientType",
        "org.nspasteboard.AutoGeneratedType",
        "com.agilebits.onepassword",
    ];
    pasteboard.types().is_some_and(|types| {
        types
            .iter()
            .any(|kind| MARKS.contains(&kind.to_string().as_str()))
    })
}

/// Phones and tablets cannot be controlled.
#[cfg(mobile)]
impl Desktop for Real {
    fn screens(&self) -> Vec<String> {
        Vec::new()
    }
    fn frames(&self, _: usize) -> Result<Box<dyn FrameSource>, String> {
        Err(PHONE.into())
    }
    fn input(&self, _: usize) -> Result<Box<dyn InputSink>, String> {
        Err(PHONE.into())
    }
    fn own_ui(&self) -> Result<OwnUi, String> {
        Err(PHONE.into())
    }
    fn read_clipboard(&self) -> Result<String, String> {
        Err(PHONE_CLIPBOARD.into())
    }
    fn write_clipboard(&self, _: &str) -> Result<(), String> {
        Err(PHONE_CLIPBOARD.into())
    }
    fn system(&self, _: &Control) -> Result<(), String> {
        Err(PHONE.into())
    }
    fn files_root(&self) -> Option<PathBuf> {
        None
    }
}

#[cfg(mobile)]
const PHONE: &str = "Phones and tablets cannot be controlled.";
#[cfg(mobile)]
const PHONE_CLIPBOARD: &str = "This app cannot reach the phone's clipboard by itself.";

const WIDTH: usize = 960;
const HEIGHT: usize = 540;

#[derive(Default)]
pub struct SimulatedState {
    pub received: Vec<Control>,
    pub clipboard: String,
    pointer: (f32, f32),
    pub button_down: bool,
    /// Where the pointer was when a held button was last let go of by the app.
    pub pointer_at_release: Option<(f32, f32)>,
    keys: usize,
    /// Pretend that controlling has not been allowed.
    pub no_control: bool,
    /// Pretend that recording the screen has not been allowed.
    pub no_view: bool,
    /// Pretend the clipboard is marked as holding a password.
    pub private_clipboard: bool,
    /// Pretend windows of this app, on the drawn screen.
    pub own_windows: Vec<Rect>,
    /// Pretend this app has the keyboard.
    pub own_focused: bool,
    /// Pretend the windows cannot be read.
    pub own_unreadable: bool,
}

const AREA: Area = Area {
    x: 0,
    y: 0,
    width: WIDTH as u32,
    height: HEIGHT as u32,
};

#[derive(Clone)]
pub struct Simulated {
    pub state: Arc<Mutex<SimulatedState>>,
    /// Draw a moving bar so there is always something changing.
    animated: bool,
    started: Instant,
    files: PathBuf,
}

impl Simulated {
    /// `files` is the one folder this pretend computer shares.
    pub fn new(animated: bool, files: PathBuf) -> Self {
        let _ = std::fs::create_dir_all(&files);
        Self {
            state: Arc::default(),
            animated,
            started: Instant::now(),
            files,
        }
    }

    fn draw(&self, screen: usize) -> Vec<u8> {
        let mut pixels = [28u8, 32, 40, 255].repeat(WIDTH * HEIGHT);
        let mut fill = |x: usize, y: usize, w: usize, h: usize, color: [u8; 3]| {
            for row in y..(y + h).min(HEIGHT) {
                for col in x..(x + w).min(WIDTH) {
                    let i = (row * WIDTH + col) * 4;
                    pixels[i..i + 3].copy_from_slice(&color);
                }
            }
        };
        // A window, so clicks and movement have something to aim at.
        let title = if screen == 0 {
            [70, 110, 220]
        } else {
            [20, 140, 110]
        };
        fill(120, 80, 720, 360, [236, 238, 242]);
        fill(120, 80, 720, 36, title);
        let state = self.state.lock().expect("simulated screen lock");
        // One block per key press received.
        for i in 0..state.keys % 60 {
            fill(
                140 + (i % 30) * 23,
                140 + (i / 30) * 30,
                18,
                22,
                [40, 44, 52],
            );
        }
        if self.animated {
            let x = (self.started.elapsed().as_millis() / 8) as usize % WIDTH;
            fill(x, HEIGHT - 12, 80, 12, [53, 192, 122]);
        }
        let (px, py) = state.pointer;
        let color = if state.button_down {
            [229, 96, 77]
        } else {
            [255, 170, 0]
        };
        fill(
            (px * WIDTH as f32) as usize,
            (py * HEIGHT as f32) as usize,
            14,
            14,
            color,
        );
        pixels
    }
}

struct SimulatedFrames(Simulated, usize);

impl FrameSource for SimulatedFrames {
    fn next(&mut self, previous_hash: u64, max_edge: u32) -> Result<Capture, String> {
        let pixels = self.0.draw(self.1);
        let mut hasher = DefaultHasher::new();
        (pixels.as_slice(), max_edge).hash(&mut hasher);
        let hash = hasher.finish();
        if hash == previous_hash {
            return Ok(Capture::Unchanged);
        }
        let (w, h, pixels) = capture::fit(pixels, WIDTH as u32, HEIGHT as u32, max_edge);
        Ok(Capture::Changed { hash, w, h, pixels })
    }
}

struct SimulatedInput(Simulated);

impl InputSink for SimulatedInput {
    fn apply(&mut self, input: &Control) {
        let mut state = self.0.state.lock().expect("simulated screen lock");
        match input {
            Control::InputMouseMove { x, y } => state.pointer = (*x, *y),
            Control::InputMouseButton { down, x, y, .. } => {
                state.pointer = (*x, *y);
                state.button_down = *down;
            }
            Control::InputKey { down: true, .. } => state.keys += 1,
            _ => {}
        }
        state.received.push(input.clone());
    }

    fn area(&self) -> Area {
        AREA
    }

    fn move_to(&mut self, x: i32, y: i32) {
        if let Ok(mut state) = self.0.state.lock() {
            state.pointer = AREA.fraction((x, y));
        }
    }

    fn pointer(&mut self) -> Option<(i32, i32)> {
        let (x, y) = self.0.state.lock().ok()?.pointer;
        Some(AREA.point(x, y))
    }

    fn release_all(&mut self) {
        if let Ok(mut state) = self.0.state.lock() {
            if std::mem::take(&mut state.button_down) {
                state.pointer_at_release = Some(state.pointer);
            }
        }
    }
}

impl Desktop for Simulated {
    fn screens(&self) -> Vec<String> {
        vec!["Screen 1 (960 × 540)".into(), "Screen 2 (960 × 540)".into()]
    }

    fn frames(&self, screen: usize) -> Result<Box<dyn FrameSource>, String> {
        Ok(Box::new(SimulatedFrames(self.clone(), screen)))
    }

    fn input(&self, _screen: usize) -> Result<Box<dyn InputSink>, String> {
        Ok(Box::new(SimulatedInput(self.clone())))
    }

    fn own_ui(&self) -> Result<OwnUi, String> {
        let state = self.state.lock().map_err(|e| e.to_string())?;
        if state.own_unreadable {
            return Err("pretending the windows cannot be read".into());
        }
        Ok(OwnUi {
            windows: state.own_windows.clone(),
            focused: state.own_focused,
        })
    }

    fn read_clipboard(&self) -> Result<String, String> {
        Ok(self
            .state
            .lock()
            .map_err(|e| e.to_string())?
            .clipboard
            .clone())
    }

    fn write_clipboard(&self, text: &str) -> Result<(), String> {
        self.state.lock().map_err(|e| e.to_string())?.clipboard = text.to_string();
        Ok(())
    }

    /// Only records the request.
    fn system(&self, action: &Control) -> Result<(), String> {
        let mut state = self.state.lock().map_err(|e| e.to_string())?;
        state.received.push(action.clone());
        Ok(())
    }

    fn files_root(&self) -> Option<PathBuf> {
        Some(self.files.clone())
    }

    fn control_blocked(&self) -> Option<String> {
        let blocked = self.state.lock().is_ok_and(|s| s.no_control);
        blocked.then(|| NO_CONTROL.into())
    }

    fn view_blocked(&self) -> Option<String> {
        let blocked = self.state.lock().is_ok_and(|s| s.no_view);
        blocked.then(|| NO_VIEW.into())
    }

    fn clipboard_private(&self) -> bool {
        self.state.lock().is_ok_and(|s| s.private_clipboard)
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use objc2_app_kit::{NSPasteboard, NSPasteboardTypeString};
    use objc2_foundation::{NSArray, NSString};

    /// On a pasteboard of its own: the person's clipboard is not touched.
    #[test]
    fn a_password_manager_mark_keeps_text_at_home() {
        let pasteboard = NSPasteboard::pasteboardWithUniqueName();
        let mark = NSString::from_str("org.nspasteboard.ConcealedType");
        let secret = NSString::from_str("not for sharing");
        // SAFETY: a constant the system provides.
        let plain = unsafe { NSPasteboardTypeString };
        let declare = |types: &[&NSString]| {
            // SAFETY: no owner, so nothing is called back.
            unsafe { pasteboard.declareTypes_owner(&NSArray::from_slice(types), None) };
            assert!(pasteboard.setString_forType(&secret, plain));
        };
        declare(&[plain]);
        assert!(!marked_private(&pasteboard), "ordinary text");
        declare(&[plain, &mark]);
        assert!(marked_private(&pasteboard), "marked as a password");
        pasteboard.clearContents();
    }
}
