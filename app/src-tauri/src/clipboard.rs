//! Automatic clipboard sharing (text only). Each side keeps one of these: it
//! sends what changes here, and remembers what arrived from the other side so
//! that it is not sent straight back.

use std::sync::Mutex;

use crate::desktop::Desktop;
use crate::protocol::MAX_CLIPBOARD_CHARS;

#[derive(Default)]
pub struct Sync {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    on: bool,
    /// What the clipboard held last time it was looked at.
    last: Option<String>,
}

impl Sync {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_on(&self) -> bool {
        self.state().on
    }

    /// Turning it on sends nothing: only what is copied from now on.
    pub fn set(&self, desktop: &dyn Desktop, on: bool) {
        let mut state = self.state();
        if on && !state.on {
            state.last = desktop.read_clipboard().ok();
        }
        state.on = on;
    }

    /// Text newly copied here, to send. Too much text is not sent at all.
    pub fn changed(&self, desktop: &dyn Desktop) -> Option<String> {
        let mut state = self.state();
        if !state.on {
            return None;
        }
        let text = desktop.read_clipboard().ok()?;
        if state.last.as_deref() == Some(text.as_str()) {
            return None;
        }
        state.last = Some(text.clone());
        // Asked after reading, so that the mark is of what was read or newer.
        if desktop.clipboard_private() {
            return None;
        }
        (!text.is_empty() && text.chars().count() <= MAX_CLIPBOARD_CHARS).then_some(text)
    }

    /// Put the other side's text here without it counting as a change.
    pub fn put(&self, desktop: &dyn Desktop, text: &str) -> Result<(), String> {
        if text.chars().count() > MAX_CLIPBOARD_CHARS {
            return Err("That clipboard is too large.".into());
        }
        let mut state = self.state();
        desktop.write_clipboard(text)?;
        // As read back: a system may rewrite line endings.
        state.last = Some(
            desktop
                .read_clipboard()
                .unwrap_or_else(|_| text.to_string()),
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::desktop::Simulated;

    #[test]
    fn only_new_text_is_sent_and_nothing_echoes() {
        let base = std::env::temp_dir().join(format!("clipboard-test-{}", std::process::id()));
        let desktop = Simulated::new(false, base.clone());
        let sync = Sync::default();
        let copy = |text: &str| desktop.write_clipboard(text).unwrap();

        copy("from before the session");
        assert_eq!(sync.changed(&desktop), None, "off");
        sync.set(&desktop, true);
        assert_eq!(sync.changed(&desktop), None, "old text stays private");

        copy("mine");
        assert_eq!(sync.changed(&desktop).as_deref(), Some("mine"));
        assert_eq!(sync.changed(&desktop), None, "once");

        sync.put(&desktop, "theirs").unwrap();
        assert_eq!(sync.changed(&desktop), None, "not sent back");

        desktop.state.lock().unwrap().private_clipboard = true;
        copy("a password");
        assert_eq!(sync.changed(&desktop), None, "marked private");
        desktop.state.lock().unwrap().private_clipboard = false;
        assert_eq!(sync.changed(&desktop), None, "nor later, unmarked");

        copy(&"x".repeat(MAX_CLIPBOARD_CHARS + 1));
        assert_eq!(sync.changed(&desktop), None, "too large");
        assert!(sync
            .put(&desktop, &"y".repeat(MAX_CLIPBOARD_CHARS + 1))
            .is_err());

        sync.set(&desktop, false);
        copy("after switching off");
        assert_eq!(sync.changed(&desktop), None);
        let _ = std::fs::remove_dir_all(base);
    }
}
