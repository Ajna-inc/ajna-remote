//! Asks the operating system where this app's windows are and whether it has the
//! keyboard. The system's list is used, not the app's own, so that menus, the
//! tray icon's menu and dialogs count too.

use crate::guard::{OwnUi, Rect};

#[cfg(target_os = "macos")]
pub fn read() -> Result<OwnUi, String> {
    use objc2_app_kit::{NSRunningApplication, NSWorkspace};
    use objc2_core_foundation::{CFDictionary, CFNumber, CFString, CGRect};
    use objc2_core_graphics::{
        kCGWindowAlpha, kCGWindowBounds, kCGWindowLayer, kCGWindowOwnerPID,
        CGRectMakeWithDictionaryRepresentation, CGWindowListCopyWindowInfo, CGWindowListOption,
    };

    /// The level menus open at.
    const MENU_LEVEL: i64 = 101;
    const UNREADABLE: &str = "the window list cannot be read";

    fn value<'a, T>(window: &'a CFDictionary, key: &CFString) -> Option<&'a T> {
        let key: *const CFString = key;
        // SAFETY: the window list documents the type stored under each key.
        unsafe { window.value(key.cast()).cast::<T>().as_ref() }
    }

    let ours = std::process::id() as i64;
    let list =
        CGWindowListCopyWindowInfo(CGWindowListOption::OptionOnScreenOnly, 0).ok_or(UNREADABLE)?;
    let mut ui = OwnUi::default();
    let mut menu_open = false;
    for index in 0..list.count() {
        // SAFETY: an array of dictionaries, alive as long as `list`.
        let window = unsafe {
            list.value_at_index(index)
                .cast::<CFDictionary>()
                .as_ref()
                .ok_or(UNREADABLE)?
        };
        // SAFETY: constant strings the system provides.
        let (pid, bounds, alpha, layer) = unsafe {
            (
                kCGWindowOwnerPID,
                kCGWindowBounds,
                kCGWindowAlpha,
                kCGWindowLayer,
            )
        };
        let owner = value::<CFNumber>(window, pid).and_then(CFNumber::as_i64);
        if owner.ok_or(UNREADABLE)? != ours {
            continue;
        }
        if value::<CFNumber>(window, alpha).and_then(CFNumber::as_f64) == Some(0.0) {
            continue;
        }
        let bounds = value::<CFDictionary>(window, bounds).ok_or(UNREADABLE)?;
        let mut rect = CGRect::default();
        // SAFETY: `rect` is a valid place to write to.
        if !unsafe { CGRectMakeWithDictionaryRepresentation(Some(bounds), &mut rect) } {
            return Err(UNREADABLE.into());
        }
        menu_open |=
            value::<CFNumber>(window, layer).and_then(CFNumber::as_i64) == Some(MENU_LEVEL);
        ui.windows.push(Rect {
            x: rect.origin.x.floor() as i32,
            y: rect.origin.y.floor() as i32,
            width: rect.size.width.ceil() as i32,
            height: rect.size.height.ceil() as i32,
        });
    }
    let front = NSWorkspace::sharedWorkspace()
        .frontmostApplication()
        .ok_or("the application in front cannot be read")?;
    ui.focused = menu_open
        || i64::from(front.processIdentifier()) == ours
        || NSRunningApplication::currentApplication().isActive();
    Ok(ui)
}

#[cfg(target_os = "windows")]
pub fn read() -> Result<OwnUi, String> {
    use windows::core::BOOL;
    use windows::Win32::Foundation::{HWND, LPARAM, RECT};
    use windows::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_CLOAKED};
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetForegroundWindow, GetWindowLongPtrW, GetWindowRect,
        GetWindowThreadProcessId, IsIconic, IsWindowVisible, GWL_EXSTYLE, WS_EX_LAYERED,
        WS_EX_TRANSPARENT,
    };

    struct Found {
        windows: Vec<Rect>,
        failed: bool,
    }

    fn owner(window: HWND) -> u32 {
        let mut pid = 0;
        // SAFETY: `pid` is a valid place to write to.
        unsafe { GetWindowThreadProcessId(window, Some(&mut pid)) };
        pid
    }

    unsafe extern "system" fn each(window: HWND, state: LPARAM) -> BOOL {
        // SAFETY: `state` is the `Found` below, used by nothing else meanwhile.
        let found = unsafe { &mut *(state.0 as *mut Found) };
        if owner(window) != std::process::id() {
            return true.into();
        }
        // SAFETY: plain queries on a window handle, writing to local values.
        unsafe {
            if !IsWindowVisible(window).as_bool() || IsIconic(window).as_bool() {
                return true.into();
            }
            // Clicks pass through these.
            let through = (WS_EX_LAYERED.0 | WS_EX_TRANSPARENT.0) as isize;
            if GetWindowLongPtrW(window, GWL_EXSTYLE) & through == through {
                return true.into();
            }
            // On another virtual desktop.
            let mut cloaked = 0u32;
            let size = std::mem::size_of::<u32>() as u32;
            let asked = DwmGetWindowAttribute(
                window,
                DWMWA_CLOAKED,
                (&mut cloaked as *mut u32).cast(),
                size,
            );
            if asked.is_ok() && cloaked != 0 {
                return true.into();
            }
            let mut rect = RECT::default();
            if GetWindowRect(window, &mut rect).is_err() {
                found.failed = true;
            } else if rect.right > rect.left && rect.bottom > rect.top {
                found.windows.push(Rect {
                    x: rect.left,
                    y: rect.top,
                    width: rect.right - rect.left,
                    height: rect.bottom - rect.top,
                });
            }
        }
        true.into()
    }

    let mut found = Found {
        windows: Vec::new(),
        failed: false,
    };
    // SAFETY: `found` outlives the enumeration.
    unsafe { EnumWindows(Some(each), LPARAM(&mut found as *mut Found as isize)) }
        .map_err(|e| e.to_string())?;
    if found.failed {
        return Err("a window's position cannot be read".into());
    }
    // SAFETY: takes no arguments.
    let front = unsafe { GetForegroundWindow() };
    Ok(OwnUi {
        windows: found.windows,
        focused: !front.is_invalid() && owner(front) == std::process::id(),
    })
}

/// X11 only: elsewhere this fails, and remote input is then ignored.
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn read() -> Result<OwnUi, String> {
    let mut ui = OwnUi::default();
    for window in xcap::Window::all().map_err(|e| e.to_string())? {
        // Windows of other programs may come and go while being asked about.
        if window.pid().ok() != Some(std::process::id()) {
            continue;
        }
        let failed = |e: xcap::XCapError| e.to_string();
        ui.focused |= window.is_focused().map_err(failed)?;
        if window.is_minimized().map_err(failed)? {
            continue;
        }
        ui.windows.push(Rect {
            x: window.x().map_err(failed)?,
            y: window.y().map_err(failed)?,
            width: window.width().map_err(failed)? as i32,
            height: window.height().map_err(failed)? as i32,
        });
    }
    Ok(ui)
}
