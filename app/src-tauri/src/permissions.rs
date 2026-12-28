//! macOS gates screen capture (Screen Recording) and input control
//! (Accessibility). Other desktop systems need neither.

#[cfg(target_os = "macos")]
mod mac {
    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        pub fn CGPreflightScreenCaptureAccess() -> bool;
        pub fn CGRequestScreenCaptureAccess() -> bool;
    }
    #[link(name = "ApplicationServices", kind = "framework")]
    unsafe extern "C" {
        pub fn AXIsProcessTrusted() -> bool;
    }
}

pub fn screen_capture_granted() -> bool {
    #[cfg(target_os = "macos")]
    // SAFETY: no arguments, no state; a plain query of this process's rights.
    unsafe {
        mac::CGPreflightScreenCaptureAccess()
    }
    #[cfg(not(target_os = "macos"))]
    true
}

pub fn input_control_granted() -> bool {
    #[cfg(target_os = "macos")]
    // SAFETY: as above.
    unsafe {
        mac::AXIsProcessTrusted()
    }
    #[cfg(not(target_os = "macos"))]
    true
}

/// Show the system's Screen Recording prompt (only the first time has effect).
pub fn request_screen_capture() {
    #[cfg(target_os = "macos")]
    // SAFETY: as above.
    unsafe {
        mac::CGRequestScreenCaptureAccess();
    }
}

/// The page of System Settings where `which` ("screen" or "input") is allowed.
/// Opening it changes nothing.
pub fn settings_page(which: &str) -> Option<&'static str> {
    match which {
        "screen" => {
            Some("x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture")
        }
        "input" => {
            Some("x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility")
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_two_known_pages_can_be_opened() {
        assert!(settings_page("screen").is_some_and(|p| p.ends_with("ScreenCapture")));
        assert!(settings_page("input").is_some_and(|p| p.ends_with("Accessibility")));
        assert_eq!(settings_page("file:///etc/passwd"), None);
    }
}
