fn main() {
    // Embed a Windows manifest that requests administrator elevation, so a single
    // UAC prompt at launch makes the whole app run elevated (required to control
    // elevated windows via input injection). Ignored on non-Windows targets.
    // The Store build runs as the person who opens it: Windows will not start an
    // elevated app at login from a Store package.
    let mut manifest = include_str!("app.manifest").to_string();
    if std::env::var_os("CARGO_FEATURE_STORE").is_some() {
        manifest = manifest.replace("requireAdministrator", "asInvoker");
    }
    let windows = tauri_build::WindowsAttributes::new().app_manifest(manifest);
    tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(windows))
        .expect("failed to run tauri-build");
}
