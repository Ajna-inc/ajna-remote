//! Starting when the person logs in, so that this computer can be reached with
//! nobody here. Off unless switched on. It then starts with no window, only the
//! icon in the menu bar or tray.
//!
//! - macOS: a LaunchAgent in `~/Library/LaunchAgents`.
//! - Linux: a desktop entry in the `autostart` folder.
//! - Windows: a logon task, because the app asks to run elevated and a task can
//!   do that without a prompt.
//! - Windows from the Store (the `store` feature): the package's start-up task,
//!   declared in `packaging/windows/AppxManifest.xml`. That build does not ask
//!   to run elevated, as a start-up task cannot.

use std::path::{Path, PathBuf};

/// Given to the program when it is started at login.
pub const HIDDEN: &str = "--hidden";

#[cfg_attr(not(any(test, target_os = "macos")), allow(dead_code))]
const LABEL: &str = "inc.ajna.remote";

#[cfg_attr(not(any(test, target_os = "macos")), allow(dead_code))]
fn launch_agent(program: &str) -> String {
    let program = xml(program);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array><string>{program}</string><string>{HIDDEN}</string></array>
  <key>RunAtLoad</key><true/>
  <key>ProcessType</key><string>Interactive</string>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
</dict>
</plist>
"#
    )
}

fn xml(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The desktop entry rules quote the program and escape what the quotes do not
/// cover; `%` would start a field code.
#[cfg_attr(not(any(test, target_os = "linux")), allow(dead_code))]
fn desktop_entry(program: &str) -> String {
    let mut quoted = String::new();
    for c in program.chars() {
        match c {
            '"' | '`' | '$' => quoted.extend(['\\', '\\', c]),
            '\\' => quoted.push_str("\\\\\\\\"),
            '%' => quoted.push_str("%%"),
            _ => quoted.push(c),
        }
    }
    format!(
        "[Desktop Entry]\nType=Application\nName=Ajna Remote\n\
         Exec=\"{quoted}\" {HIDDEN}\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"
    )
}

/// A task that runs at this person's logon, elevated, on battery too, and is
/// never stopped for running long (`schtasks` alone would stop it after three
/// days and not start it on battery).
#[cfg_attr(not(any(test, target_os = "windows")), allow(dead_code))]
#[cfg_attr(all(target_os = "windows", feature = "store"), allow(dead_code))]
fn logon_task(program: &str, user: &str) -> String {
    let (program, user) = (xml(program), xml(user));
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId></LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec><Command>{program}</Command><Arguments>{HIDDEN}</Arguments></Exec>
  </Actions>
</Task>
"#
    )
}

/// The program to start: an AppImage is run from a folder that goes away, so
/// the image itself is named.
#[cfg_attr(all(target_os = "windows", feature = "store"), allow(dead_code))]
fn program() -> Result<String, String> {
    let path = match std::env::var_os("APPIMAGE").filter(|_| cfg!(target_os = "linux")) {
        Some(image) => PathBuf::from(image),
        None => std::env::current_exe().map_err(|e| e.to_string())?,
    };
    if temporary(&path) {
        return Err(
            "Move Ajna Remote to your Applications folder first, then open it from there.".into(),
        );
    }
    path.into_os_string()
        .into_string()
        .map_err(|_| "The app's folder has a name that cannot be used.".to_string())
}

/// A disk image, or the copy macOS makes of an app opened from the downloads:
/// neither is there after a restart.
#[cfg_attr(all(target_os = "windows", feature = "store"), allow(dead_code))]
fn temporary(program: &Path) -> bool {
    cfg!(target_os = "macos")
        && (program.starts_with("/Volumes")
            || program.to_string_lossy().contains("/AppTranslocation/"))
}

/// The file that makes it start, on macOS and Linux.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn entry() -> Result<(PathBuf, fn(&str) -> String), String> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or("There is no home folder.")?;
    #[cfg(target_os = "macos")]
    return Ok((
        home.join("Library/LaunchAgents")
            .join(format!("{LABEL}.plist")),
        launch_agent,
    ));
    #[cfg(target_os = "linux")]
    {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| home.join(".config"));
        Ok((config.join("autostart/ajna-remote.desktop"), desktop_entry))
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn write_entry(file: &Path, text: &str) -> Result<(), String> {
    let failed = |e: std::io::Error| format!("Could not change auto-start: {e}");
    if let Some(folder) = file.parent() {
        std::fs::create_dir_all(folder).map_err(failed)?;
    }
    std::fs::write(file, text).map_err(failed)
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn set(on: bool) -> Result<(), String> {
    let (file, text) = entry()?;
    if on {
        return write_entry(&file, &text(&program()?));
    }
    match std::fs::remove_file(file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("Could not change auto-start: {e}"))
        }
        _ => Ok(()),
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn enabled() -> bool {
    entry().is_ok_and(|(file, _)| file.exists())
}

/// Keep what is switched on pointing at the program as it is now, after it was
/// moved or updated.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub fn refresh() {
    let (Ok((file, text)), Ok(program)) = (entry(), program()) else {
        return;
    };
    let wanted = text(&program);
    if std::fs::read_to_string(&file).is_ok_and(|old| old != wanted) {
        let _ = write_entry(&file, &wanted);
    }
}

#[cfg(all(target_os = "windows", not(feature = "store")))]
mod windows_task {
    use std::sync::Mutex;

    const TASK: &str = "ScreenShareUnattended";
    /// The status poll asks every second, and `schtasks` is costly to ask.
    static KNOWN: Mutex<Option<bool>> = Mutex::new(None);

    /// `schtasks` without a console window flashing up.
    fn schtasks() -> std::process::Command {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut command = std::process::Command::new("schtasks");
        command.creation_flags(CREATE_NO_WINDOW);
        command
    }

    fn run(arguments: &[&str]) -> Result<(), String> {
        match schtasks().args(arguments).output() {
            Ok(out) if out.status.success() => Ok(()),
            Ok(out) => Err(format!("Could not change auto-start ({}).", out.status)),
            Err(e) => Err(format!("Could not change auto-start: {e}")),
        }
    }

    pub fn set(on: bool) -> Result<(), String> {
        if on {
            let variable =
                |name| std::env::var(name).map_err(|_| "Could not tell who is signed in.");
            let user = format!("{}\\{}", variable("USERDOMAIN")?, variable("USERNAME")?);
            let text = super::logon_task(&super::program()?, &user);
            // `schtasks` reads UTF-16 with its mark.
            let bytes: Vec<u8> = std::iter::once(0xfeff)
                .chain(text.encode_utf16())
                .flat_map(u16::to_le_bytes)
                .collect();
            let file = std::env::temp_dir().join(format!("ajna-task-{}.xml", std::process::id()));
            std::fs::write(&file, bytes).map_err(|e| e.to_string())?;
            let path = file.to_string_lossy().into_owned();
            let done = run(&["/Create", "/TN", TASK, "/XML", &path, "/F"]);
            let _ = std::fs::remove_file(file);
            done?;
        } else {
            run(&["/Delete", "/TN", TASK, "/F"])?;
        }
        if let Ok(mut known) = KNOWN.lock() {
            *known = Some(on);
        }
        Ok(())
    }

    pub fn enabled() -> bool {
        let ask = || run(&["/Query", "/TN", TASK]).is_ok();
        match KNOWN.lock() {
            Ok(mut known) => *known.get_or_insert_with(ask),
            Err(_) => ask(),
        }
    }
}

#[cfg(all(target_os = "windows", not(feature = "store")))]
pub use windows_task::{enabled, set};

#[cfg(all(target_os = "windows", feature = "store"))]
mod store_task {
    use windows::ApplicationModel::Activation::ActivationKind;
    use windows::ApplicationModel::{AppInstance, StartupTask, StartupTaskState};

    /// The same id as in the package's manifest.
    const TASK: &str = "AjnaRemoteStartup";

    fn task() -> windows::core::Result<StartupTask> {
        StartupTask::GetAsync(&TASK.into())?.join()
    }

    fn on(state: StartupTaskState) -> bool {
        state == StartupTaskState::Enabled || state == StartupTaskState::EnabledByPolicy
    }

    pub fn set(wanted: bool) -> Result<(), String> {
        let failed = |e: windows::core::Error| format!("Could not change auto-start: {e}");
        let task = task().map_err(failed)?;
        if !wanted {
            return task.Disable().map_err(failed);
        }
        let state = task
            .RequestEnableAsync()
            .and_then(|asked| asked.join())
            .map_err(failed)?;
        if on(state) {
            return Ok(());
        }
        // Switched off in Windows' settings, which only the person can undo.
        Err("Windows has start-up switched off for Ajna Remote. Turn it on in Settings, Apps, Startup.".into())
    }

    pub fn enabled() -> bool {
        task().and_then(|t| t.State()).is_ok_and(on)
    }

    /// Whether Windows started the app at login, so it opens with no window.
    pub fn started_it() -> bool {
        AppInstance::GetActivatedEventArgs()
            .and_then(|args| args.Kind())
            .is_ok_and(|kind| kind == ActivationKind::StartupTask)
    }
}

#[cfg(all(target_os = "windows", feature = "store"))]
pub use store_task::{enabled, set};

/// Whether this start is the one at login: no window, only the tray icon.
pub fn started_at_login() -> bool {
    #[cfg(all(target_os = "windows", feature = "store"))]
    if store_task::started_it() {
        return true;
    }
    std::env::args().any(|a| a == HIDDEN)
}

/// The task names the program; switching it off and on again updates it.
#[cfg(target_os = "windows")]
pub fn refresh() {}

/// Phones do not start apps by themselves.
#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
mod none {
    pub fn set(_on: bool) -> Result<(), String> {
        Err("This device cannot start apps by itself.".into())
    }
    pub fn enabled() -> bool {
        false
    }
    pub fn refresh() {}
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
pub use none::{enabled, refresh, set};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_entry_names_the_program_and_starts_it_hidden() {
        let agent = launch_agent("/Applications/A & B.app/Contents/MacOS/app");
        assert!(agent.contains("<string>/Applications/A &amp; B.app/Contents/MacOS/app</string><string>--hidden</string>"));
        let entry = desktop_entry("/opt/my apps/$x/100%/ajna");
        assert!(
            entry.contains(r#"Exec="/opt/my apps/\\$x/100%%/ajna" --hidden"#),
            "{entry}"
        );
        let task = logon_task(r"C:\Program Files\Ajna Remote\app.exe", r"PC\Ann & Bo");
        assert!(task.contains(r"<Command>C:\Program Files\Ajna Remote\app.exe</Command>"));
        assert!(task.contains(r"<UserId>PC\Ann &amp; Bo</UserId>"));
        assert!(task.contains("<Arguments>--hidden</Arguments>"));
        assert!(task.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
    }
}
