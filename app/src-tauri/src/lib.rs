//! The window layer: Tauri commands over the core modules.

pub mod auth;
pub mod autostart;
pub mod capture;
pub mod client;
pub mod clipboard;
pub mod config;
pub mod desktop;
pub mod direct;
pub mod directory;
pub mod encode;
pub mod files;
pub mod guard;
pub mod history;
pub mod host;
pub mod identity;
#[cfg(desktop)]
pub mod input;
#[cfg(desktop)]
pub mod nearby;
pub mod net;
#[cfg(desktop)]
pub mod own_ui;
pub mod password;
pub mod permissions;
pub mod pq;
pub mod protocol;
pub mod secrets;
pub mod stream;
pub mod totp;
pub mod video;
pub mod viewer;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use iroh::endpoint::Connection;
use iroh::protocol::Router;
use iroh::Endpoint;
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, oneshot, Mutex};
use tokio_util::sync::CancellationToken;

use config::Store;
use desktop::{Desktop, Real, Simulated};
#[cfg(desktop)]
use host::Handler;
use host::{Host, HostEvents, Keep, Who};
use identity::Identity;
use protocol::{Access, Control};

/// Everything that exists once networking has started.
#[derive(Clone)]
struct Node {
    endpoint: Endpoint,
    router: Router,
    host: Arc<Host>,
    /// This computer's screen, clipboard and files.
    desktop: Arc<dyn Desktop>,
    identity: Arc<Identity>,
    server: Option<net::Server>,
    /// Our transport key, which what we send the server is also signed with.
    key: iroh::SecretKey,
    /// Set while the server has been told this computer is online.
    announced: Arc<AtomicBool>,
    /// Why the server has not given us a number.
    number_problem: Arc<std::sync::Mutex<Option<String>>>,
    /// Our short number, once the server has given us one.
    number: Arc<std::sync::Mutex<Option<String>>>,
    /// Keeps the number registered; stopped when networking restarts.
    registration: CancellationToken,
    /// Answers computers looking on this network, while that is switched on.
    findable: Arc<std::sync::Mutex<Option<CancellationToken>>>,
    /// Why the configured server is not used, while it is not.
    server_error: Option<String>,
}

/// Claim a number, retrying until the server answers, then keep it alive.
async fn keep_registered(node: Node, transport_key: [u8; 32]) {
    let Some(server) = node.server.clone() else {
        return;
    };
    let key = iroh::SecretKey::from_bytes(&transport_key);
    loop {
        let registered = directory::register(&server, &key, &node.identity).await;
        if let Ok(mut problem) = node.number_problem.lock() {
            *problem = registered.as_ref().err().cloned();
        }
        let wait = match registered {
            Ok(number) => {
                if let Ok(mut slot) = node.number.lock() {
                    *slot = Some(number);
                }
                Duration::from_secs(3600)
            }
            Err(_) => Duration::from_secs(5),
        };
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = node.registration.cancelled() => return,
        }
    }
}

/// How often the server is told this computer is still here.
const HEARTBEAT: Duration = Duration::from_secs(60);
/// How often it is looked at whether there is something to tell.
const TICK: Duration = Duration::from_secs(3);

/// Tell the server this computer is online, to the computers it has let in and
/// no others, and notice that it has been asleep.
async fn stay_visible(app: AppHandle, node: Node) {
    let Some(server) = node.server.clone() else {
        return;
    };
    // What the server was last told, when, and how long to leave it alone.
    let mut told: Vec<String> = Vec::new();
    let mut told_at: Option<Instant> = None;
    let mut not_before = Instant::now();
    let mut clock = SystemTime::now();
    loop {
        tokio::select! {
            _ = tokio::time::sleep(TICK) => {}
            _ = node.registration.cancelled() => return,
        }
        // The clock on the wall runs on while the computer sleeps.
        let woke = clock.elapsed().map_or(true, |gone| gone > TICK * 10);
        clock = SystemTime::now();
        if woke {
            node.endpoint.network_change().await;
            told_at = None;
            not_before = Instant::now();
        }
        let numbered = node.number.lock().is_ok_and(|n| n.is_some());
        let Ok(store) = store(&app) else { continue };
        let watchers = store.load().watchers();
        let again = !watchers.is_empty() && told_at.is_none_or(|t| t.elapsed() >= HEARTBEAT);
        if !numbered || Instant::now() < not_before || (watchers == told && !again) {
            continue;
        }
        match directory::announce(&server, &node.key, &node.identity, &watchers).await {
            Ok(()) => {
                node.announced
                    .store(!watchers.is_empty(), Ordering::Relaxed);
                told = watchers;
                told_at = Some(Instant::now());
                // Settings changed one after another are not sent one by one.
                not_before = Instant::now() + TICK;
            }
            Err(_) => not_before = Instant::now() + Duration::from_secs(15),
        }
    }
}

/// On quitting: be seen as offline at once, not in two and a half minutes.
fn say_goodbye(app: &AppHandle) {
    let state = app.state::<AppState>();
    tauri::async_runtime::block_on(async {
        let node = state.node.lock().await.clone();
        let Some(node) = node.filter(|n| n.announced.load(Ordering::Relaxed)) else {
            return;
        };
        node.registration.cancel();
        if let Some(server) = &node.server {
            let goodbye = directory::announce(server, &node.key, &node.identity, &[]);
            let _ = tokio::time::timeout(Duration::from_secs(1), goodbye).await;
        }
    });
}

#[derive(Default)]
struct AppState {
    node: Mutex<Option<Node>>,
    /// Cancels the connection attempt or session this computer started.
    outgoing: std::sync::Mutex<CancellationToken>,
    /// Std mutex so `send_input` stays synchronous; never held across an await.
    input: std::sync::Mutex<Option<tokio::sync::mpsc::UnboundedSender<Control>>>,
    /// The session we started, for file transfers.
    session: std::sync::Mutex<Option<Connection>>,
    /// Set when we asked for their clipboard; anything unasked is ignored.
    wants_clipboard: Arc<AtomicBool>,
    /// The file being recorded into.
    recording: std::sync::Mutex<Option<std::path::PathBuf>>,
    /// Stops the file transfer under way.
    transfer: std::sync::Mutex<CancellationToken>,
    /// Where the code read back to us is typed in, while it is wanted.
    read_back: std::sync::Mutex<Option<mpsc::Sender<(String, oneshot::Sender<bool>)>>>,
    /// Addresses learned from the network, which nothing vouches for.
    heard: std::sync::Mutex<std::collections::HashSet<String>>,
    /// Automatic clipboard sharing for the session we started.
    clip: Arc<clipboard::Sync>,
    /// What the computer we are connected to lets us do.
    granted: std::sync::Mutex<Access>,
}

static SIMULATED: AtomicBool = AtomicBool::new(false);

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

/// Test copies and the simulation keep everything in their own folder, and
/// never touch this computer's keystore.
fn uses_keystore(config_dir: Option<&str>, simulated: Option<&str>) -> bool {
    config_dir.is_none() && simulated.is_none()
}

fn store(app: &AppHandle) -> Result<Store, String> {
    let dir = env("AJNA_REMOTE_CONFIG_DIR");
    let keystore = uses_keystore(dir.as_deref(), env("AJNA_REMOTE_SIM").as_deref());
    let dir = match dir {
        Some(dir) => std::path::PathBuf::from(dir),
        None => app.path().app_config_dir().map_err(|e| e.to_string())?,
    };
    Ok(match secrets::system().filter(|_| keystore) {
        Some(vault) => Store::with_vault(dir, vault),
        None => Store::new(dir),
    })
}

/// Environment, then settings, then the server baked into this build.
fn server_setting(store: &Store) -> Option<String> {
    env("AJNA_REMOTE_SERVER")
        .or_else(|| store.load().server)
        .or_else(|| option_env!("AJNA_REMOTE_DEFAULT_SERVER").map(str::to_string))
        // Release builds only, so development and tests stay off the live server.
        .or_else(|| (!cfg!(debug_assertions)).then(|| net::LIVE_SERVER.to_string()))
}

struct Ui(AppHandle);

#[derive(Clone, serde::Serialize)]
struct Viewer {
    #[serde(flatten)]
    who: Who,
    access: Access,
}

/// A simulated computer's shared folder, with a few things to move around.
fn simulated_files(app: &AppHandle) -> Result<std::path::PathBuf, String> {
    let dir = match env("AJNA_REMOTE_CONFIG_DIR") {
        Some(dir) => std::path::PathBuf::from(dir),
        None => app.path().app_config_dir().map_err(|e| e.to_string())?,
    }
    .join("shared-files");
    if !dir.exists() {
        std::fs::create_dir_all(dir.join("Reports")).map_err(|e| e.to_string())?;
        for (name, text) in [
            ("notes.txt", "Meeting moved to Thursday.\n"),
            ("Reports/october.csv", "item,total\nlaptops,4\n"),
        ] {
            std::fs::write(dir.join(name), text).map_err(|e| e.to_string())?;
        }
    }
    Ok(dir)
}

/// What the page is asked. The check code is left out on purpose: the person
/// accepting types what the viewer reads to them.
#[derive(Clone, serde::Serialize)]
struct Request {
    id: u64,
    #[serde(flatten)]
    who: Who,
}

impl HostEvents for Ui {
    fn request(&self, id: u64, who: &Who, _code: &str) {
        let _ = self.0.emit(
            "request",
            Request {
                id,
                who: who.clone(),
            },
        );
        // Bring the question to the front; it expires.
        #[cfg(desktop)]
        show_window(&self.0);
    }
    fn request_closed(&self, id: u64) {
        let _ = self.0.emit("request-closed", id);
    }
    fn read_back(&self, code: Option<&str>) {
        let _ = self.0.emit("read-back", code);
        #[cfg(desktop)]
        if code.is_some() {
            show_window(&self.0);
        }
    }
    fn connected(&self, who: &Who, access: Access) {
        let _ = self.0.emit(
            "viewer-joined",
            Viewer {
                who: who.clone(),
                access,
            },
        );
        // Whoever is here should see that someone is looking.
        #[cfg(desktop)]
        {
            show_without_focus(&self.0);
            tray_tooltip(&self.0, "Ajna Remote: your screen is being viewed");
        }
    }
    fn chat(&self, text: &str) {
        let _ = self.0.emit("chat", text);
    }
    fn disconnected(&self) {
        let _ = self.0.emit("viewer-left", ());
        #[cfg(desktop)]
        tray_tooltip(&self.0, "Ajna Remote");
    }
    fn problem(&self, message: &str) {
        let _ = self.0.emit("host-problem", message);
    }
}

/// Start networking once; later calls hand back the same node.
async fn node(app: &AppHandle, state: &AppState) -> Result<Node, String> {
    let mut slot = state.node.lock().await;
    if let Some(node) = slot.as_ref() {
        return Ok(node.clone());
    }
    let store = store(app)?;
    let (transport_key, identity_seed) = store.keys()?;
    // A refused address must not lock the person out of the settings, nor send
    // them to somebody else's servers instead.
    let (server, server_error) = match net::parse_server(server_setting(&store).as_deref()) {
        Ok(server) => (server, None),
        Err(e) => (None, Some(e)),
    };
    let identity = Arc::new(Identity::from_seed(identity_seed));
    let endpoint = match server_error {
        None => net::bind(transport_key, &identity, server.as_ref()).await?,
        Some(_) => net::bind_offline(transport_key, &identity).await?,
    };
    let desktop: Arc<dyn Desktop> = if SIMULATED.load(Ordering::Relaxed) {
        Arc::new(Simulated::new(true, simulated_files(app)?))
    } else {
        Arc::new(Real)
    };
    let host = Host::new(
        desktop.clone(),
        Arc::new(Ui(app.clone())),
        store,
        identity.clone(),
        endpoint.id(),
    );
    if let Some(server) = &server {
        host.use_server(server.clone());
    }
    let router = Router::builder(endpoint.clone());
    // Phones only connect out: they accept nothing and take no number.
    #[cfg(desktop)]
    let router = router.accept(protocol::ALPN, Handler(host.clone()));
    let router = router.spawn();
    let node = Node {
        endpoint,
        router,
        host,
        desktop,
        identity,
        server,
        key: iroh::SecretKey::from_bytes(&transport_key),
        announced: Arc::default(),
        number_problem: Arc::default(),
        number: Arc::default(),
        registration: CancellationToken::new(),
        findable: Arc::default(),
        server_error,
    };
    if cfg!(desktop) {
        tauri::async_runtime::spawn(keep_registered(node.clone(), transport_key));
        tauri::async_runtime::spawn(stay_visible(app.clone(), node.clone()));
    }
    #[cfg(desktop)]
    if let Err(e) = be_findable(app, &node) {
        eprintln!("{e}");
    }
    *slot = Some(node.clone());
    Ok(node)
}

/// The network used to look for computers: a simulated one never leaves this
/// computer.
#[cfg(desktop)]
fn nearby_network() -> std::net::Ipv4Addr {
    if SIMULATED.load(Ordering::Relaxed) {
        std::net::Ipv4Addr::LOCALHOST
    } else {
        std::net::Ipv4Addr::UNSPECIFIED
    }
}

/// What this computer is called where others see it.
#[cfg(desktop)]
fn computer_name() -> String {
    env("AJNA_REMOTE_NAME").unwrap_or_else(|| {
        let name = gethostname::gethostname().to_string_lossy().into_owned();
        name.trim_end_matches(".local").to_string()
    })
}

/// Start or stop answering computers that look on this network, as settings say.
#[cfg(desktop)]
fn be_findable(app: &AppHandle, node: &Node) -> Result<(), String> {
    let mut running = node.findable.lock().map_err(|_| "lock poisoned")?;
    let on = store(app)?.load().discoverable;
    if !on {
        if let Some(old) = running.take() {
            old.cancel();
        }
        return Ok(());
    }
    if running.is_some() {
        return Ok(());
    }
    let socket = nearby::listen(nearby::PORT, nearby_network())
        .map_err(|e| format!("This computer cannot be found on the network: {e}"))?;
    let cancel = CancellationToken::new();
    let (app, about, name) = (app.clone(), node.clone(), computer_name());
    let about = move || {
        // Read each time: somebody may have switched connections off.
        let cfg = store(&app).ok()?.load();
        (cfg.discoverable && cfg.accepting).then(|| nearby::Found {
            address: about.identity.address(about.endpoint.id()).to_string(),
            number: about.number.lock().ok().and_then(|n| n.clone()),
            name: name.clone(),
        })
    };
    let stop = cancel.clone();
    tauri::async_runtime::spawn(async move { nearby::answer(socket, about, stop).await });
    *running = Some(cancel);
    Ok(())
}

#[tauri::command]
async fn set_discoverable(
    app: AppHandle,
    state: State<'_, AppState>,
    on: bool,
) -> Result<(), String> {
    #[cfg(desktop)]
    {
        let node = node(&app, &state).await?;
        store(&app)?.update(|c| c.discoverable = on)?;
        if let Err(e) = be_findable(&app, &node) {
            store(&app)?.update(|c| c.discoverable = false)?;
            return Err(e);
        }
        Ok(())
    }
    #[cfg(mobile)]
    {
        let _ = (app, state, on);
        Err("Phones cannot be connected to.".into())
    }
}

/// Computers on this network that let themselves be found, this one left out.
#[tauri::command]
async fn find_nearby(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<serde_json::Value>, String> {
    #[cfg(desktop)]
    {
        let node = node(&app, &state).await?;
        let own = node.identity.address(node.endpoint.id()).to_string();
        let wait = Duration::from_millis(1500);
        let found = nearby::find(nearby::PORT, nearby_network(), wait).await?;
        if let Ok(mut heard) = state.heard.lock() {
            heard.extend(found.iter().map(|f| f.address.clone()));
        }
        found
            .into_iter()
            .filter(|f| f.address != own)
            .map(|f| serde_json::to_value(f).map_err(|e| e.to_string()))
            .collect()
    }
    #[cfg(mobile)]
    {
        let _ = (app, state);
        Err("Looking on the network is not available on phones yet.".into())
    }
}

/// Open the page of System Settings where a permission is given.
#[tauri::command]
fn open_permission_settings(which: String) -> Result<(), String> {
    let page = permissions::settings_page(&which).ok_or("No such settings page.")?;
    #[cfg(target_os = "macos")]
    {
        // Puts this app in the Screen Recording list, so it can be switched on.
        if which == "screen" {
            permissions::request_screen_capture();
        }
        std::process::Command::new("/usr/bin/open")
            .arg(page)
            .status()
            .map_err(|e| format!("Could not open System Settings: {e}"))?;
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = page;
        Err("This computer needs no permission for that.".into())
    }
}

#[derive(serde::Serialize)]
struct Status {
    /// Whether computers on this network may find this one.
    discoverable: bool,
    number: Option<String>,
    number_problem: Option<String>,
    address: String,
    /// What to read out, with the number, to someone connecting the first time.
    computer_code: String,
    online: bool,
    accepting: bool,
    unattended: bool,
    has_password: bool,
    server: String,
    /// Why that server is not used.
    server_error: Option<String>,
    recent: Vec<config::SavedPeerView>,
    access: Access,
    trusted: Vec<String>,
    /// Those of them let in without asking.
    unasked: Vec<String>,
    only_trusted: bool,
    two_factor: bool,
    min_password_len: usize,
    needs_screen_permission: bool,
    needs_input_permission: bool,
    autostart_supported: bool,
    autostart: bool,
    /// Computers let in may see that this one is online.
    show_online: bool,
    simulated: bool,
    mobile: bool,
    /// Debug builds only: a number and password to connect to at start, so a
    /// phone simulator can be tried without tapping.
    autodial: Option<(String, String, String)>,
    /// Why the settings cannot be read, while they cannot. Nobody is let in
    /// then, and `accepting` reads false.
    settings_error: Option<String>,
    blocked: Vec<config::Blocked>,
    /// What each trusted computer is given, by address.
    remembered: std::collections::BTreeMap<String, Access>,
}

#[tauri::command]
async fn status(app: AppHandle, state: State<'_, AppState>) -> Result<Status, String> {
    let node = node(&app, &state).await?;
    let store = store(&app)?;
    let settings_error = store.try_load().err();
    let cfg = store.load();
    let online = tokio::time::timeout(Duration::from_millis(50), node.endpoint.online())
        .await
        .is_ok();
    let simulated = SIMULATED.load(Ordering::Relaxed);
    Ok(Status {
        discoverable: cfg.discoverable,
        number: node.number.lock().ok().and_then(|n| n.clone()),
        number_problem: node.number_problem.lock().ok().and_then(|p| p.clone()),
        address: node.identity.address(node.endpoint.id()).to_string(),
        computer_code: identity::computer_code(&node.identity.address(node.endpoint.id())),
        online,
        accepting: cfg.accepting,
        unattended: cfg.unattended_enabled,
        has_password: cfg.has_unattended_password(),
        server: server_setting(&store).unwrap_or_default(),
        server_error: node.server_error.clone(),
        recent: cfg.saved_peers.iter().rev().map(Into::into).collect(),
        access: cfg.access,
        trusted: cfg.trusted.clone(),
        unasked: cfg
            .trusted
            .iter()
            .filter(|t| cfg.lets_in_alone(t))
            .cloned()
            .collect(),
        only_trusted: cfg.only_trusted,
        two_factor: cfg.two_factor.is_some(),
        min_password_len: config::MIN_PASSWORD_LEN,
        needs_screen_permission: !simulated && !permissions::screen_capture_granted(),
        needs_input_permission: !simulated && !permissions::input_control_granted(),
        autostart_supported: cfg!(desktop) && env("AJNA_REMOTE_CONFIG_DIR").is_none(),
        autostart: env("AJNA_REMOTE_CONFIG_DIR").is_none() && autostart::enabled(),
        show_online: !cfg.hide_online,
        simulated,
        mobile: cfg!(mobile),
        autodial: cfg!(debug_assertions)
            .then(|| env("AJNA_REMOTE_DIAL"))
            .flatten()
            .and_then(|dial| {
                let mut parts = dial.splitn(3, ':').map(str::to_string);
                Some((
                    parts.next()?,
                    parts.next()?,
                    parts.next().unwrap_or_default(),
                ))
            }),
        settings_error,
        blocked: cfg.blocked.clone(),
        remembered: cfg.permissions.clone(),
    })
}

#[tauri::command]
async fn set_accepting(
    app: AppHandle,
    state: State<'_, AppState>,
    accepting: bool,
) -> Result<(), String> {
    store(&app)?.update(|c| c.accepting = accepting)?;
    if !accepting {
        node(&app, &state).await?.host.end_sessions();
    }
    Ok(())
}

#[tauri::command]
async fn set_unattended(
    app: AppHandle,
    enabled: bool,
    password: Option<String>,
) -> Result<(), String> {
    store(&app)?.set_unattended(enabled, password)
}

/// Save the server and restart networking so it takes effect.
#[tauri::command]
async fn set_server(
    app: AppHandle,
    state: State<'_, AppState>,
    server: String,
) -> Result<(), String> {
    net::parse_server(Some(&server))?;
    let server = Some(server.trim().to_string()).filter(|s| !s.is_empty());
    store(&app)?.update(|c| c.server = server)?;
    cancel_outgoing(&state);
    if let Some(old) = state.node.lock().await.take() {
        old.registration.cancel();
        if let Ok(mut running) = old.findable.lock() {
            if let Some(cancel) = running.take() {
                cancel.cancel();
            }
        }
        old.host.end_sessions();
        let _ = old.router.shutdown().await;
    }
    node(&app, &state).await.map(|_| ())
}

fn cancel_outgoing(state: &AppState) -> CancellationToken {
    let fresh = CancellationToken::new();
    cancel_transfer_now(state);
    if let Ok(mut token) = state.outgoing.lock() {
        token.cancel();
        *token = fresh.clone();
    }
    if let Ok(mut input) = state.input.lock() {
        *input = None;
    }
    if let Ok(mut session) = state.session.lock() {
        *session = None;
    }
    fresh
}

#[derive(Clone, serde::Serialize)]
struct Connected {
    access: Access,
    peer: String,
}

async fn dial(
    app: &AppHandle,
    node: &Node,
    to: &client::Dial,
    code: Option<String>,
) -> Result<viewer::Session, String> {
    let state = app.state::<AppState>();
    let (typed, wanted_from) = mpsc::channel(1);
    if let Ok(mut slot) = state.read_back.lock() {
        *slot = Some(typed);
    }
    let asking = app.clone();
    let check = viewer::ReadBack {
        wanted: Box::new(move || {
            let _ = asking.emit("confirm-code", ());
        }),
        typed: wanted_from,
    };
    let waiting = app.clone();
    client::connect(
        &node.endpoint,
        node.server.as_ref(),
        &node.identity,
        &store(app)?,
        to,
        code,
        node.number.lock().ok().and_then(|n| n.clone()),
        Some(check),
        move |code| {
            let _ = waiting.emit("waiting", code);
        },
    )
    .await
}

/// The code the other person read out. Says whether it was right.
#[tauri::command]
async fn confirm_code(state: State<'_, AppState>, code: String) -> Result<bool, String> {
    let over = "That connection is over.";
    let typed = state
        .read_back
        .lock()
        .ok()
        .and_then(|s| s.clone())
        .ok_or(over)?;
    let (say, answer) = oneshot::channel();
    typed.send((code, say)).await.map_err(|_| over)?;
    answer.await.map_err(|_| over.to_string())
}

/// Make `session` the one that input, files and the clipboard go to, unless it
/// was cancelled meanwhile. Returns what the interface needs.
fn adopt(
    app: &AppHandle,
    session: &viewer::Session,
    cancel: &CancellationToken,
) -> Result<Connected, String> {
    let state = app.state::<AppState>();
    {
        let mut input = state.input.lock().map_err(|_| "lock poisoned")?;
        if cancel.is_cancelled() {
            return Err(files::CANCELLED.into());
        }
        *input = Some(session.input.clone());
    }
    *state.session.lock().map_err(|_| "lock poisoned")? = Some(session.conn.clone());
    *state.granted.lock().map_err(|_| "lock poisoned")? = session.access;
    state.wants_clipboard.store(false, Ordering::Relaxed);
    // The connection just made is the newest saved computer.
    let peer = store(app)?
        .load()
        .saved_peers
        .pop()
        .map(|p| p.id)
        .unwrap_or_default();
    Ok(Connected {
        access: session.access,
        peer,
    })
}

/// Text from the other computer's clipboard.
async fn take_clipboard(app: &AppHandle, desktop: &Arc<dyn Desktop>, text: String) {
    let state = app.state::<AppState>();
    let asked = state.wants_clipboard.swap(false, Ordering::SeqCst);
    let allowed = state.granted.lock().is_ok_and(|a| a.clipboard);
    let shared = allowed && state.clip.is_on();
    if !(asked || shared) || text.chars().count() > protocol::MAX_CLIPBOARD_CHARS {
        return;
    }
    // A phone's clipboard is only reachable from the page.
    if cfg!(mobile) {
        let _ = app.emit("clipboard-text", text);
        return;
    }
    let (clip, desktop) = (state.clip.clone(), desktop.clone());
    let done = tokio::task::spawn_blocking(move || clip.put(desktop.as_ref(), &text)).await;
    let text = match done {
        // Sharing by itself stays quiet.
        Ok(Ok(())) if !asked => return,
        Ok(Ok(())) => "Their clipboard is now on yours.".to_string(),
        Ok(Err(e)) => e,
        Err(e) => e.to_string(),
    };
    let _ = app.emit("remote", Control::Notice { text });
}

async fn hear(
    app: AppHandle,
    desktop: Arc<dyn Desktop>,
    mut messages: viewer::Messages,
    cancel: CancellationToken,
) {
    let mut chat = auth::chat_rate();
    loop {
        let message = tokio::select! {
            message = messages.next() => message,
            _ = cancel.cancelled() => None,
        };
        match message {
            Some(Control::ClipboardPut { text }) => take_clipboard(&app, &desktop, text).await,
            // A flood from the other side is dropped, not shown.
            Some(Control::Chat { .. }) if !chat.take(std::time::Instant::now()) => {}
            Some(message) => {
                if let Control::Permissions { allowed } = &message {
                    let state = app.state::<AppState>();
                    if let Ok(mut granted) = state.granted.lock() {
                        *granted = *allowed;
                    }
                    if !allowed.clipboard {
                        state.clip.set(desktop.as_ref(), false);
                    }
                }
                let _ = app.emit("remote", message);
            }
            None => break,
        }
    }
}

/// Send what is copied here while sharing is on. Phones cannot read their
/// clipboard by themselves, so they only receive.
async fn share_copies(app: AppHandle, desktop: Arc<dyn Desktop>, cancel: CancellationToken) {
    if cfg!(mobile) {
        return;
    }
    loop {
        tokio::select! {
            _ = tokio::time::sleep(host::CLIPBOARD_EVERY) => {}
            _ = cancel.cancelled() => return,
        }
        let state = app.state::<AppState>();
        if !state.clip.is_on() || !state.granted.lock().is_ok_and(|a| a.clipboard) {
            continue;
        }
        let (clip, desktop) = (state.clip.clone(), desktop.clone());
        let read = tokio::task::spawn_blocking(move || clip.changed(desktop.as_ref())).await;
        if let Ok(Some(text)) = read {
            if let Ok(Some(tx)) = state.input.lock().map(|i| i.clone()) {
                let _ = tx.send(Control::ClipboardPut { text });
            }
        }
    }
}

#[derive(Clone, serde::Serialize)]
struct Attempt {
    attempt: usize,
    of: usize,
}

/// Pass the session on to the page until it ends, connecting again if it was
/// lost rather than ended.
async fn follow(
    app: AppHandle,
    node: Node,
    to: client::Dial,
    mut session: viewer::Session,
    on_frame: Channel<InvokeResponseBody>,
    cancel: CancellationToken,
) {
    loop {
        let this = cancel.child_token();
        if let Some(messages) = session.messages.take() {
            tokio::spawn(hear(
                app.clone(),
                node.desktop.clone(),
                messages,
                this.clone(),
            ));
        }
        tokio::spawn(share_copies(
            app.clone(),
            node.desktop.clone(),
            this.clone(),
        ));
        loop {
            let frame = tokio::select! {
                frame = session.next_frame() => frame,
                _ = cancel.cancelled() => {
                    session.conn.close(0u32.into(), b"");
                    return;
                }
            };
            let Some((header, jpeg)) = frame else { break };
            let mut bytes = Vec::with_capacity(13 + jpeg.len());
            bytes.extend_from_slice(&protocol::frame_header_bytes(&header, jpeg.len()));
            bytes.extend_from_slice(&jpeg);
            if on_frame.send(InvokeResponseBody::Raw(bytes)).is_err() {
                return;
            }
        }
        this.cancel();
        let ended = session.ended_because().await;
        let lost = session.dropped().await;
        if cancel.is_cancelled() {
            return;
        }
        {
            // Nothing goes to a connection that is over.
            let state = app.state::<AppState>();
            if let Ok(mut input) = state.input.lock() {
                *input = None;
            }
            if let Ok(mut slot) = state.session.lock() {
                *slot = None;
            }
            state.clip.set(node.desktop.as_ref(), false);
            cancel_transfer_now(&state);
        }
        if !lost {
            let _ = app.emit("session-ended", ended);
            return;
        }
        session.conn.close(0u32.into(), b"");
        let of = client::RETRY_AFTER.len();
        let again = client::retry(
            &client::RETRY_AFTER,
            |attempt| {
                let _ = app.emit("reconnecting", Attempt { attempt, of });
            },
            || async {
                // After sleep or a new network, look for the way out again.
                node.endpoint.network_change().await;
                dial(&app, &node, &to, None).await
            },
        );
        let found = tokio::select! {
            found = again => found,
            _ = cancel.cancelled() => return,
        };
        let adopted = found.and_then(|next| Ok((adopt(&app, &next, &cancel)?, next)));
        match adopted {
            Ok((connected, next)) => {
                let _ = app.emit("reconnected", connected);
                session = next;
            }
            Err(reason) => {
                let _ = app.emit("session-ended", format!("Could not reconnect. {reason}"));
                return;
            }
        }
    }
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn connect(
    app: AppHandle,
    state: State<'_, AppState>,
    address: String,
    password: Option<String>,
    code: Option<String>,
    remember: bool,
    ask: bool,
    computer_code: Option<String>,
    on_frame: Channel<InvokeResponseBody>,
) -> Result<Connected, String> {
    let node = node(&app, &state).await?;
    let cancel = cancel_outgoing(&state);
    state.clip.set(node.desktop.as_ref(), false);
    let heard = state.heard.lock().is_ok_and(|h| h.contains(&address));
    let to = client::Dial {
        target: address,
        password,
        remember,
        ask,
        computer_code,
        heard,
    };
    let session = tokio::select! {
        session = dial(&app, &node, &to, code) => session?,
        _ = cancel.cancelled() => return Err(files::CANCELLED.into()),
    };
    let connected = adopt(&app, &session, &cancel)?;
    tokio::spawn(follow(app, node, to, session, on_frame, cancel));
    Ok(connected)
}

/// Switch automatic clipboard sharing on or off for this session.
#[tauri::command]
async fn set_clipboard_sync(
    app: AppHandle,
    state: State<'_, AppState>,
    on: bool,
) -> Result<(), String> {
    let desktop = node(&app, &state).await?.desktop;
    let allowed = state.granted.lock().map_err(|_| "lock poisoned")?.clipboard;
    if on && !allowed {
        return Err("They did not allow the clipboard.".into());
    }
    let clip = state.clip.clone();
    tokio::task::spawn_blocking(move || clip.set(desktop.as_ref(), on))
        .await
        .map_err(|e| e.to_string())?;
    send_input(state, Control::ClipboardSync { on })
}

/// Change what the computer viewing this one may do.
#[tauri::command]
async fn set_session_access(
    app: AppHandle,
    state: State<'_, AppState>,
    access: Access,
) -> Result<(), String> {
    node(&app, &state).await?.host.set_session_access(access)
}

#[tauri::command]
fn forget_password(app: AppHandle, address: String) -> Result<(), String> {
    client::forget_password(&store(&app)?, &address)
}

fn cancel_transfer_now(state: &AppState) {
    if let Ok(token) = state.transfer.lock() {
        token.cancel();
    }
}

#[tauri::command]
fn cancel_transfer(state: State<'_, AppState>) {
    cancel_transfer_now(&state);
}

#[tauri::command]
fn disconnect(state: State<'_, AppState>) {
    cancel_outgoing(&state);
}

#[tauri::command]
fn send_input(state: State<'_, AppState>, event: Control) -> Result<(), String> {
    let input = state.input.lock().map_err(|_| "lock poisoned")?;
    match input.as_ref() {
        Some(tx) => tx.send(event).map_err(|_| "not connected".to_string()),
        None => Err("not connected".into()),
    }
}

/// `access` is `None` to decline. Passing `trust` marks the computer asking as
/// trusted, and `unasked` also lets it in without asking from now on, only if
/// the request is still open. `code` is what was typed.
#[tauri::command]
async fn answer_request(
    app: AppHandle,
    state: State<'_, AppState>,
    id: u64,
    access: Option<Access>,
    trust: Option<String>,
    unasked: bool,
    code: Option<String>,
) -> Result<(), String> {
    let keep = match (unasked, trust) {
        (true, _) => Keep::Unasked,
        (false, Some(_)) => Keep::Trusted,
        (false, None) => Keep::Nothing,
    };
    node(&app, &state)
        .await?
        .host
        .decide(id, access, keep, code.as_deref().unwrap_or_default())
}

/// Who has connected to this computer, newest first.
#[tauri::command]
fn connection_history(app: AppHandle) -> Result<Vec<history::Visit>, String> {
    history::History::new(store(&app)?.dir()).list()
}

#[tauri::command]
fn clear_history(app: AppHandle) -> Result<(), String> {
    history::History::new(store(&app)?.dir()).clear()
}

/// Refuse this computer from now on, and disconnect it.
#[tauri::command]
async fn block_computer(
    app: AppHandle,
    state: State<'_, AppState>,
    address: String,
) -> Result<(), String> {
    node(&app, &state).await?.host.block(&address)
}

#[tauri::command]
async fn unblock_computer(
    app: AppHandle,
    state: State<'_, AppState>,
    address: String,
) -> Result<(), String> {
    node(&app, &state).await?.host.unblock(&address)
}

/// Change or, with `access` null, forget what a trusted computer is given.
#[tauri::command]
async fn set_remembered_access(
    app: AppHandle,
    state: State<'_, AppState>,
    address: String,
    access: Option<Access>,
) -> Result<(), String> {
    node(&app, &state)
        .await?
        .host
        .set_remembered(&address, access)
}

/// Let a trusted computer in without asking from now on, or ask again.
#[tauri::command]
async fn set_unasked(
    app: AppHandle,
    state: State<'_, AppState>,
    address: String,
    on: bool,
) -> Result<(), String> {
    node(&app, &state).await?.host.set_unasked(&address, on)
}

/// Chat from the computer being viewed.
#[tauri::command]
async fn send_chat(app: AppHandle, state: State<'_, AppState>, text: String) -> Result<(), String> {
    node(&app, &state).await?.host.send_chat(&text)
}

/// What to send as our clipboard: `given` by the page, or else read here.
fn outgoing_clipboard(
    given: Option<String>,
    phone: bool,
    read: impl FnOnce() -> Result<String, String>,
) -> Result<String, String> {
    let text = match given {
        Some(text) => text,
        None if phone => {
            return Err("This app cannot read the phone's clipboard by itself. \
                        Allow pasting and try again."
                .into())
        }
        None => read()?,
    };
    if text.is_empty() {
        return Err("There is no text on your clipboard.".into());
    }
    if text.chars().count() > protocol::MAX_CLIPBOARD_CHARS {
        return Err("Your clipboard is too large to send.".into());
    }
    Ok(text)
}

/// `text` is the clipboard as the page read it; phones have to pass it.
#[tauri::command]
async fn send_clipboard(
    app: AppHandle,
    state: State<'_, AppState>,
    text: Option<String>,
) -> Result<(), String> {
    let desktop = node(&app, &state).await?.desktop;
    let text = tokio::task::spawn_blocking(move || {
        outgoing_clipboard(text, cfg!(mobile), || desktop.read_clipboard())
    })
    .await
    .map_err(|e| e.to_string())??;
    send_input(state, Control::ClipboardPut { text })
}

#[tauri::command]
fn get_clipboard(state: State<'_, AppState>) -> Result<(), String> {
    state.wants_clipboard.store(true, Ordering::SeqCst);
    send_input(state, Control::ClipboardGet)
}

fn session(state: &AppState) -> Result<Connection, String> {
    state
        .session
        .lock()
        .map_err(|_| "lock poisoned")?
        .clone()
        .ok_or_else(|| "Not connected.".to_string())
}

#[tauri::command]
async fn list_files(
    app: AppHandle,
    state: State<'_, AppState>,
    remote: bool,
    path: Option<String>,
) -> Result<files::Listing, String> {
    if remote {
        files::remote_list(&session(&state)?, path).await
    } else {
        let root = node(&app, &state).await?.desktop.files_root();
        files::list(root.as_deref(), path.as_deref()).await
    }
}

#[derive(Clone, serde::Serialize)]
struct Progress {
    name: String,
    done: u64,
    total: u64,
}

/// Copy a file or folder: `to` is a folder on the other side. Returns what was
/// done, to show.
#[tauri::command]
async fn transfer(
    app: AppHandle,
    state: State<'_, AppState>,
    upload: bool,
    folder: bool,
    from: String,
    to: String,
) -> Result<String, String> {
    let conn = session(&state)?;
    let root = node(&app, &state).await?.desktop.files_root();
    let cancel = CancellationToken::new();
    *state.transfer.lock().map_err(|_| "lock poisoned")? = cancel.clone();
    // When, and for which file, the last update went out.
    let last = std::sync::Mutex::new((std::time::Instant::now(), String::new()));
    let progress = move |name: &str, done: u64, total: u64| {
        // A few updates a second is plenty for a progress bar.
        let Ok(mut last) = last.lock() else { return };
        if done == total || last.1 != name || last.0.elapsed() > Duration::from_millis(150) {
            *last = (std::time::Instant::now(), name.to_string());
            let name = name.to_string();
            let _ = app.emit("transfer", Progress { name, done, total });
        }
    };
    let job = files::Job {
        progress: &progress,
        cancel,
    };
    let root = root.as_deref();
    if folder {
        let copied = files::copy_folder(&conn, upload, root, &from, &to, &job).await?;
        Ok(copied.to_string())
    } else if upload {
        let name = files::upload(&conn, root, &from, &to, &job).await?;
        Ok(format!("Copied {name}."))
    } else {
        let name = files::download(&conn, &from, root, &to, &job).await?;
        Ok(format!("Copied {name}."))
    }
}

#[tauri::command]
async fn new_folder(
    app: AppHandle,
    state: State<'_, AppState>,
    remote: bool,
    dir: String,
    name: String,
) -> Result<(), String> {
    if remote {
        files::remote_make_dir(&session(&state)?, &dir, &name).await?;
    } else {
        let root = node(&app, &state).await?.desktop.files_root();
        files::make_dir(root.as_deref(), &dir, &name).await?;
    }
    Ok(())
}

/// Changes on their computer only; your own files are managed by your system.
#[tauri::command]
async fn rename_remote(
    state: State<'_, AppState>,
    path: String,
    name: String,
) -> Result<(), String> {
    files::remote_rename(&session(&state)?, &path, &name).await
}

#[tauri::command]
async fn delete_remote(state: State<'_, AppState>, path: String) -> Result<(), String> {
    files::remote_delete(&session(&state)?, &path).await
}

#[tauri::command]
fn set_trust(app: AppHandle, only_trusted: bool, forget: Vec<String>) -> Result<(), String> {
    store(&app)?.update(|c| {
        c.only_trusted = only_trusted;
        for address in &forget {
            c.distrust(address);
        }
    })
}

/// Where screenshots and recordings go: the shared folder when simulating,
/// otherwise Downloads.
async fn capture_file(
    app: &AppHandle,
    state: &AppState,
    kind: &str,
    extension: &str,
) -> Result<std::path::PathBuf, String> {
    let folder = match node(app, state).await?.desktop.files_root() {
        Some(folder) => folder,
        None => app.path().download_dir().map_err(|e| e.to_string())?,
    };
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    Ok(folder.join(format!("{kind}-{stamp}.{extension}")))
}

#[tauri::command]
async fn start_recording(app: AppHandle, state: State<'_, AppState>) -> Result<String, String> {
    let path = capture_file(&app, &state, "recording", "mp4").await?;
    tokio::fs::File::create_new(&path)
        .await
        .map_err(|e| format!("Could not save: {e}"))?;
    *state.recording.lock().map_err(|_| "lock poisoned")? = Some(path.clone());
    Ok(path.to_string_lossy().into_owned())
}

/// The next piece of the recording, as raw bytes.
#[tauri::command]
async fn append_recording(
    state: State<'_, AppState>,
    request: tauri::ipc::Request<'_>,
) -> Result<(), String> {
    let tauri::ipc::InvokeBody::Raw(bytes) = request.body() else {
        return Err("expected bytes".into());
    };
    let path = state.recording.lock().map_err(|_| "lock poisoned")?.clone();
    let path = path.ok_or("not recording")?;
    let save = |e: std::io::Error| format!("Could not save: {e}");
    let mut file = tokio::fs::OpenOptions::new()
        .append(true)
        .open(path)
        .await
        .map_err(save)?;
    file.write_all(bytes).await.map_err(save)?;
    file.flush().await.map_err(save)
}

/// Turn authenticator codes on or off. Turning them on returns the new secret
/// to type into an authenticator app; it is not shown again.
#[tauri::command]
fn set_two_factor(app: AppHandle, on: bool) -> Result<Option<String>, String> {
    let secret = on.then(totp::new_secret);
    let stored = secret.clone();
    store(&app)?.update(|c| c.two_factor = stored)?;
    Ok(secret)
}

#[tauri::command]
fn set_access(app: AppHandle, access: Access) -> Result<(), String> {
    store(&app)?.update(|c| c.access = access)
}

#[tauri::command]
fn rename_peer(app: AppHandle, address: String, name: String) -> Result<(), String> {
    let name: String = name.trim().chars().take(40).collect();
    store(&app)?.update(|c| {
        if let Some(peer) = c.saved_peers.iter_mut().find(|p| p.id == address) {
            peer.name = name;
        }
    })
}

#[tauri::command]
fn favorite_peer(app: AppHandle, address: String, favorite: bool) -> Result<(), String> {
    store(&app)?.update(|c| {
        if let Some(peer) = c.saved_peers.iter_mut().find(|p| p.id == address) {
            peer.favorite = favorite;
        }
    })
}

/// Save a PNG of the remote screen. Returns where it went.
#[tauri::command]
async fn save_screenshot(
    app: AppHandle,
    state: State<'_, AppState>,
    data: Vec<u8>,
) -> Result<String, String> {
    if !data.starts_with(b"\x89PNG") {
        return Err("That is not a picture.".into());
    }
    let path = capture_file(&app, &state, "screenshot", "png").await?;
    tokio::fs::write(&path, data)
        .await
        .map_err(|e| format!("Could not save: {e}"))?;
    Ok(path.to_string_lossy().into_owned())
}

#[tauri::command]
fn set_fullscreen(window: tauri::WebviewWindow, on: bool) -> Result<(), String> {
    #[cfg(desktop)]
    return window.set_fullscreen(on).map_err(|e| e.to_string());
    // A phone screen is already full.
    #[cfg(mobile)]
    {
        let _ = (window, on);
        Ok(())
    }
}

/// Disconnect whoever is viewing this computer.
#[tauri::command]
async fn end_session(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    node(&app, &state).await?.host.end_sessions();
    Ok(())
}

#[tauri::command]
fn forget_peer(app: AppHandle, address: String) -> Result<(), String> {
    store(&app)?.update(|c| c.saved_peers.retain(|p| p.id != address))
}

/// Start when the person logs in, with no window.
#[tauri::command]
fn set_autostart(enabled: bool) -> Result<(), String> {
    if env("AJNA_REMOTE_CONFIG_DIR").is_some() {
        return Err("A test copy does not start by itself.".into());
    }
    autostart::set(enabled)
}

/// Whether the computers let in may see that this one is online.
#[tauri::command]
fn set_show_online(app: AppHandle, on: bool) -> Result<(), String> {
    store(&app)?.update(|c| c.hide_online = !on)
}

/// The saved computers that are online and let this one know, by address.
#[tauri::command]
async fn online_computers(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<String>, String> {
    let node = node(&app, &state).await?;
    let server = node.server.clone().ok_or("No server is set.")?;
    let peers: Vec<(String, String)> = store(&app)?
        .load()
        .saved_peers
        .iter()
        .filter_map(|p| {
            let address = p.id.parse::<identity::Address>().ok()?;
            Some((identity::presence_tag(&address), p.id.clone()))
        })
        .collect();
    let tags: Vec<String> = peers.iter().map(|(tag, _)| tag.clone()).collect();
    if tags.is_empty() {
        return Ok(Vec::new());
    }
    let online = directory::online(&server, &node.key, &node.identity, &tags).await?;
    Ok(peers
        .into_iter()
        .filter(|(tag, _)| online.contains(tag))
        .map(|(_, address)| address)
        .collect())
}

#[cfg(desktop)]
fn show_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        in_dock(app);
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// Started at login the app is only in the menu bar; with a window it is in the
/// Dock as usual.
#[cfg(desktop)]
fn in_dock(app: &AppHandle) {
    #[cfg(target_os = "macos")]
    let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
    #[cfg(not(target_os = "macos"))]
    let _ = app;
}

/// Bring the window into sight without taking the keyboard: while this app has
/// it, a viewer's typing is ignored, and nobody may be here to click away.
#[cfg(desktop)]
fn show_without_focus(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        if !window.is_visible().unwrap_or(false) {
            in_dock(app);
            let _ = window.show();
        }
        let _ = window.request_user_attention(Some(tauri::UserAttentionType::Informational));
    }
}

#[cfg(desktop)]
const TRAY: &str = "main";

#[cfg(desktop)]
fn tray_tooltip(app: &AppHandle, text: &str) {
    if let Some(tray) = app.tray_by_id(TRAY) {
        let _ = tray.set_tooltip(Some(text));
    }
}

/// The icon by the clock, through which a closed window comes back.
#[cfg(desktop)]
fn make_tray(app: &AppHandle) -> tauri::Result<()> {
    use tauri::menu::{Menu, MenuItem};
    use tauri::tray::TrayIconBuilder;

    let open = MenuItem::with_id(app, "open", "Open", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let mut tray = TrayIconBuilder::with_id(TRAY)
        .menu(&Menu::with_items(app, &[&open, &quit])?)
        .tooltip("Ajna Remote")
        .on_menu_event(|app, event| match event.id.as_ref() {
            "open" => show_window(app),
            "quit" => app.exit(0),
            _ => {}
        });
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;
    Ok(())
}

/// The app's settings. On a computer the window starts hidden, so that a start
/// at login shows none; phones keep theirs as it is.
fn context() -> tauri::Context {
    #[allow(unused_mut)]
    let mut context = tauri::generate_context!();
    #[cfg(desktop)]
    for window in &mut context.config_mut().app.windows {
        window.visible = false;
    }
    context
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    SIMULATED.store(env("AJNA_REMOTE_SIM").is_some(), Ordering::Relaxed);
    let builder = tauri::Builder::default();
    // Opening the app again shows the one already running in the background.
    // Test copies, each with its own settings folder, may run side by side.
    #[cfg(desktop)]
    let builder = if env("AJNA_REMOTE_CONFIG_DIR").is_none() {
        builder.plugin(tauri_plugin_single_instance::init(|app, _, _| {
            show_window(app)
        }))
    } else {
        builder
    };
    builder
        .plugin(tauri_plugin_opener::init())
        .manage(AppState::default())
        .setup(|app| {
            if let (Some(name), Some(window)) =
                (env("AJNA_REMOTE_NAME"), app.get_webview_window("main"))
            {
                let _ = window.set_title(&format!("Ajna Remote — {name}"));
            }
            // Without the icon there would be no way back, so closing the
            // window then quits as before.
            // The window starts hidden; only a start at login keeps it so, and
            // only while there is an icon to bring it back with.
            #[cfg(desktop)]
            {
                let tray = make_tray(app.handle());
                if let Err(e) = &tray {
                    eprintln!("no tray icon: {e}");
                }
                if tray.is_ok() && autostart::started_at_login() {
                    #[cfg(target_os = "macos")]
                    app.set_activation_policy(tauri::ActivationPolicy::Accessory);
                } else {
                    show_window(app.handle());
                }
                if env("AJNA_REMOTE_CONFIG_DIR").is_none() {
                    autostart::refresh();
                }
            }
            // Be reachable as soon as the app is open.
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let state = handle.state::<AppState>();
                if let Err(e) = node(&handle, &state).await {
                    eprintln!("could not start networking: {e}");
                }
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            status,
            set_accepting,
            set_unattended,
            set_server,
            connect,
            confirm_code,
            disconnect,
            send_input,
            answer_request,
            end_session,
            forget_peer,
            open_permission_settings,
            set_discoverable,
            find_nearby,
            set_autostart,
            set_show_online,
            online_computers,
            send_chat,
            send_clipboard,
            get_clipboard,
            list_files,
            transfer,
            set_access,
            set_trust,
            set_two_factor,
            new_folder,
            rename_remote,
            delete_remote,
            start_recording,
            append_recording,
            rename_peer,
            favorite_peer,
            save_screenshot,
            set_fullscreen,
            set_clipboard_sync,
            set_session_access,
            forget_password,
            cancel_transfer,
            connection_history,
            clear_history,
            block_computer,
            unblock_computer,
            set_remembered_access,
            set_unasked
        ])
        .on_window_event(|window, event| {
            // Closing the window leaves this computer reachable.
            #[cfg(desktop)]
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                if window.app_handle().tray_by_id(TRAY).is_some() {
                    api.prevent_close();
                    let _ = window.hide();
                    // A session nobody can see is not left running.
                    let _ = window.emit("window-hidden", ());
                }
            }
            #[cfg(mobile)]
            let _ = (window, event);
        })
        .build(context())
        .expect("error while running tauri application")
        .run(|app, event| {
            // Clicking the Dock icon brings the window back.
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen { .. } = event {
                show_window(app);
            }
            if let tauri::RunEvent::Exit = event {
                say_goodbye(app);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_copies_and_the_simulation_leave_the_keystore_alone() {
        assert!(uses_keystore(None, None));
        assert!(!uses_keystore(Some("/tmp/a"), None));
        assert!(!uses_keystore(None, Some("1")));
    }

    #[test]
    fn a_phone_sends_the_clipboard_the_page_read() {
        let never = || panic!("a phone has nothing to read with");
        let sent = outgoing_clipboard(Some("hi".into()), true, never);
        assert_eq!(sent.as_deref(), Ok("hi"));
        let missing = outgoing_clipboard(None, true, never).unwrap_err();
        assert!(missing.contains("phone's clipboard"), "{missing}");
        let desktop = outgoing_clipboard(None, false, || Ok("there".into()));
        assert_eq!(desktop.as_deref(), Ok("there"));
    }
}
