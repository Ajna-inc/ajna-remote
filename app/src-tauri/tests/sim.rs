//! The whole system, simulated on this machine: the real server program, and
//! computers running the app's own code with a drawn screen instead of a real
//! one. Nothing is captured and no input reaches this machine.
//!
//! Build the server first (`scripts/check.sh` does both).

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ajna_remote_lib::config::Store;
use ajna_remote_lib::desktop::Simulated;
use ajna_remote_lib::guard::Rect;
use ajna_remote_lib::host::{Handler, Host, HostEvents, Keep, Who};
use ajna_remote_lib::identity::{self, Address, Identity};
use ajna_remote_lib::protocol::Access;
use ajna_remote_lib::protocol::{Control, ALPN};
use ajna_remote_lib::{client, directory, files, net, viewer};
use iroh::protocol::Router;
use iroh::Endpoint;
use tokio::sync::{mpsc, oneshot};

#[derive(Clone, Debug)]
enum Seen {
    Request(u64, String),
    RequestClosed,
    Connected,
    Disconnected,
    Chat(String),
    Problem(String),
    ReadBack(Option<String>),
}

/// A server's address and the key its answers are signed with.
type At = ajna_remote_lib::net::Server;

/// What happened, and who the host was told was asking.
struct Events(mpsc::UnboundedSender<Seen>, Arc<Mutex<Vec<Who>>>);

impl HostEvents for Events {
    fn request(&self, id: u64, who: &Who, code: &str) {
        self.1.lock().unwrap().push(who.clone());
        let _ = self.0.send(Seen::Request(id, code.to_string()));
    }
    fn request_closed(&self, _id: u64) {
        let _ = self.0.send(Seen::RequestClosed);
    }
    fn read_back(&self, code: Option<&str>) {
        let _ = self.0.send(Seen::ReadBack(code.map(str::to_string)));
    }
    fn connected(&self, _who: &Who, _access: Access) {
        let _ = self.0.send(Seen::Connected);
    }
    fn chat(&self, text: &str) {
        let _ = self.0.send(Seen::Chat(text.to_string()));
    }
    fn disconnected(&self) {
        let _ = self.0.send(Seen::Disconnected);
    }
    fn problem(&self, message: &str) {
        eprintln!("host problem: {message}");
        let _ = self.0.send(Seen::Problem(message.to_string()));
    }
}

/// Our server program, on a free port.
struct Server {
    child: Child,
    port: u16,
    numbers: std::path::PathBuf,
    url: At,
}

impl Server {
    fn run(port: u16, numbers: &std::path::Path) -> (Child, u16, String) {
        let binary = std::env::var("SERVER_BIN").unwrap_or_else(|_| {
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../server/target/release/relay-server"
            )
            .into()
        });
        let mut child = Command::new(&binary)
            .args(["--dev", "--http-port", &port.to_string(), "--directory"])
            .arg(numbers)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("build the server first ({binary}): {e}"));
        let mut out = BufReader::new(child.stdout.take().expect("piped"));
        let (mut key, mut line) = (String::new(), String::new());
        out.read_line(&mut key).expect("server says its key");
        out.read_line(&mut line)
            .expect("server says where it listens");
        let key = key
            .trim()
            .strip_prefix("server key ")
            .expect("its key")
            .to_string();
        let port = line
            .split("127.0.0.1:")
            .nth(1)
            .and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
            .and_then(|p| p.parse().ok())
            .unwrap_or_else(|| panic!("unexpected server output: {line}"));
        (child, port, key)
    }

    fn start() -> Self {
        let numbers = std::env::temp_dir().join(format!(
            "screenshare-numbers-{}",
            iroh::SecretKey::generate().public().fmt_short()
        ));
        let (child, port, key) = Self::run(0, &numbers);
        let url = net::parse_server(Some(&format!("http://127.0.0.1:{port}#{key}")))
            .expect("a server")
            .expect("a server");
        Self {
            child,
            port,
            numbers,
            url,
        }
    }

    fn restart(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.child = Self::run(self.port, &self.numbers).0;
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.numbers);
        let mut key = self.numbers.clone().into_os_string();
        key.push(".key");
        let _ = std::fs::remove_file(key);
    }
}

struct Computer {
    /// The one folder it shares.
    files: std::path::PathBuf,
    key: iroh::SecretKey,
    endpoint: Endpoint,
    identity: Arc<Identity>,
    store: Store,
    host: Arc<Host>,
    screen: Simulated,
    asked_by: Arc<Mutex<Vec<Who>>>,
    events: Mutex<Option<mpsc::UnboundedReceiver<Seen>>>,
    _router: Router,
    dir: std::path::PathBuf,
}

impl Drop for Computer {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn computer(server: &At) -> Computer {
    let dir = std::env::temp_dir().join(format!(
        "screenshare-test-{}",
        iroh::SecretKey::generate().public().fmt_short()
    ));
    computer_in(server, dir).await
}

/// A computer with the settings in `dir`, as after starting the app again.
async fn computer_in(server: &At, dir: std::path::PathBuf) -> Computer {
    let store = Store::new(&dir);
    let (transport, seed) = store.keys().unwrap();
    let identity = Arc::new(Identity::from_seed(seed));
    let endpoint = net::bind(transport, &identity, Some(server)).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), endpoint.online())
        .await
        .expect("reaches the relay");
    let screen = Simulated::new(false, dir.join("shared-files"));
    let (tx, rx) = mpsc::unbounded_channel();
    let asked_by = Arc::new(Mutex::new(Vec::new()));
    let host = Host::new(
        Arc::new(screen.clone()),
        Arc::new(Events(tx, asked_by.clone())),
        store.clone(),
        identity.clone(),
        endpoint.id(),
    );
    host.use_server(server.clone());
    let router = Router::builder(endpoint.clone())
        .accept(ALPN, Handler(host.clone()))
        .spawn();
    Computer {
        files: dir.join("shared-files"),
        key: iroh::SecretKey::from_bytes(&transport),
        endpoint,
        identity,
        store,
        host,
        screen,
        asked_by,
        events: Mutex::new(Some(rx)),
        _router: router,
        dir,
    }
}

impl Computer {
    fn address(&self) -> Address {
        self.identity.address(self.endpoint.id())
    }

    fn events(&self) -> mpsc::UnboundedReceiver<Seen> {
        self.events.lock().unwrap().take().expect("taken once")
    }

    fn allow_password(&self, password: &str) {
        self.store
            .set_unattended(true, Some(password.to_string()))
            .unwrap();
    }

    /// What the app does on start: get a number from the server.
    async fn number(&self, server: &At) -> String {
        directory::register(server, &self.key, &self.identity)
            .await
            .expect("a number")
    }

    /// The code shown under this computer's number.
    fn code(&self) -> String {
        identity::computer_code(&self.address())
    }

    async fn connect_as(
        &self,
        server: &At,
        to: client::Dial,
        check: Option<viewer::ReadBack>,
    ) -> Result<viewer::Session, String> {
        client::connect(
            &self.endpoint,
            Some(server),
            &self.identity,
            &self.store,
            &to,
            None,
            None,
            check,
            |_| {},
        )
        .await
    }

    /// The first time by number: the person also types the code the owner of
    /// that computer gave them.
    async fn first(
        &self,
        server: &At,
        target: &str,
        password: Option<&str>,
        remember: bool,
        computer: &Computer,
    ) -> Result<viewer::Session, String> {
        let to = client::Dial {
            target: target.into(),
            password: password.map(str::to_string),
            remember,
            computer_code: Some(computer.code()),
            ..Default::default()
        };
        self.connect_as(server, to, None).await
    }

    /// Connect the way the Connect button does.
    async fn dial(
        &self,
        server: &At,
        target: &str,
        password: Option<&str>,
        remember: bool,
    ) -> Result<viewer::Session, String> {
        let to = client::Dial {
            target: target.into(),
            password: password.map(str::to_string),
            remember,
            ..Default::default()
        };
        self.connect_as(server, to, None).await
    }

    /// Connect after choosing to have somebody there accept.
    async fn ask(&self, server: &At, target: &str) -> Result<viewer::Session, String> {
        let to = client::Dial {
            target: target.into(),
            ask: true,
            ..Default::default()
        };
        self.connect_as(server, to, None).await
    }
}

async fn connect(
    from: &Computer,
    server: &At,
    address: Address,
    password: Option<&str>,
) -> Result<viewer::Session, String> {
    tokio::time::timeout(
        Duration::from_secs(60),
        viewer::connect(
            &from.endpoint,
            Some(server),
            &from.identity,
            address,
            password.map(str::to_string),
            None,
            None,
            None,
            |_| {},
        ),
    )
    .await
    .expect("connect finishes")
}

async fn next(events: &mut mpsc::UnboundedReceiver<Seen>) -> Seen {
    tokio::time::timeout(Duration::from_secs(20), events.recv())
        .await
        .expect("an event in time")
        .expect("events open")
}

/// Answer the next request.
fn respond(
    host: &Computer,
    mut events: mpsc::UnboundedReceiver<Seen>,
    allow: bool,
) -> tokio::task::JoinHandle<mpsc::UnboundedReceiver<Seen>> {
    let handle = host.host.clone();
    tokio::spawn(async move {
        loop {
            if let Seen::Request(id, code) = next(&mut events).await {
                assert!(handle.answer(id, allow, &code));
                return events;
            }
        }
    })
}

async fn refusal(result: Result<viewer::Session, String>) -> String {
    match result {
        Ok(_) => panic!("should have been refused"),
        Err(reason) => reason,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn allow_then_see_control_and_leave() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let answered = respond(&host, host.events(), true);

    let mut session = connect(&guest, &url, host.address(), None).await.unwrap();
    let (header, jpeg) = session.next_frame().await.expect("a picture");
    assert_eq!((header.w, header.h), (960, 540));
    assert!(jpeg.starts_with(&[0xFF, 0xD8]));

    // Input arrives, and changes what the viewer sees.
    for input in [
        Control::InputMouseMove { x: 0.5, y: 0.5 },
        Control::InputKey {
            code: "KeyA".into(),
            down: true,
            key: None,
        },
        Control::InputKey {
            code: "KeyA".into(),
            down: false,
            key: None,
        },
    ] {
        session.input.send(input).unwrap();
    }
    tokio::time::timeout(Duration::from_secs(10), session.next_frame())
        .await
        .expect("an updated picture")
        .expect("still connected");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(host.screen.state.lock().unwrap().received.len(), 3);

    // Leaving while the screen is still must free the host.
    session.conn.close(0u32.into(), b"");
    let mut events = answered.await.unwrap();
    loop {
        if matches!(next(&mut events).await, Seen::Disconnected) {
            break;
        }
    }
    let answered = respond(&host, events, true);
    connect(&guest, &url, host.address(), None)
        .await
        .expect("can connect again");
    answered.await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn declined_request_shows_nothing() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let answered = respond(&host, host.events(), false);
    let reason = refusal(connect(&guest, &url, host.address(), None).await).await;
    assert!(reason.contains("not accepted"), "{reason}");
    answered.await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn password_access_needs_no_prompt_and_wrong_ones_are_refused() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    let mut events = host.events();

    let reason = refusal(connect(&guest, &url, host.address(), Some("battery staple")).await).await;
    assert!(reason.contains("Wrong password"), "{reason}");

    let mut session = connect(&guest, &url, host.address(), Some("correct horse"))
        .await
        .unwrap();
    session.next_frame().await.expect("a picture");
    assert!(
        matches!(next(&mut events).await, Seen::Connected),
        "no prompt"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn repeated_wrong_passwords_lock_the_guest_out() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    for _ in 0..5 {
        refusal(connect(&guest, &url, host.address(), Some("guess-guess")).await).await;
    }
    let reason = refusal(connect(&guest, &url, host.address(), Some("correct horse")).await).await;
    assert!(reason.contains("Too many"), "{reason}");
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_identity_in_the_address_stops_before_the_password() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    let mut forged = host.address();
    forged.fingerprint[0] ^= 1;
    let reason = refusal(connect(&guest, &url, forged, Some("correct horse")).await).await;
    assert!(reason.contains("not the computer"), "{reason}");
}

#[tokio::test(flavor = "multi_thread")]
async fn not_accepting_and_busy_are_refused() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest, other) = (
        computer(&url).await,
        computer(&url).await,
        computer(&url).await,
    );
    host.allow_password("correct horse");

    host.store.update(|c| c.accepting = false).unwrap();
    let reason = refusal(connect(&guest, &url, host.address(), Some("correct horse")).await).await;
    assert!(reason.contains("not accepting"), "{reason}");

    host.store.update(|c| c.accepting = true).unwrap();
    let _first = connect(&guest, &url, host.address(), Some("correct horse"))
        .await
        .unwrap();
    let reason = refusal(connect(&other, &url, host.address(), Some("correct horse")).await).await;
    assert!(reason.contains("already in a session"), "{reason}");
}

#[tokio::test(flavor = "multi_thread")]
async fn host_disconnect_ends_the_session() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    let mut session = connect(&guest, &url, host.address(), Some("correct horse"))
        .await
        .unwrap();
    session.next_frame().await.expect("a picture");
    host.host.end_sessions();
    tokio::time::timeout(Duration::from_secs(10), async {
        while session.next_frame().await.is_some() {}
    })
    .await
    .expect("stream ends");
}

#[tokio::test(flavor = "multi_thread")]
async fn giving_up_closes_the_prompt() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();
    let attempt = connect(&guest, &url, host.address(), None);
    tokio::select! {
        _ = attempt => panic!("nobody answered"),
        seen = next(&mut events) => assert!(matches!(seen, Seen::Request(..))),
    }
    // Giving up (the attempt is dropped above) takes the question down at once
    // and frees the viewer slot.
    let closed = tokio::time::timeout(Duration::from_secs(5), events.recv()).await;
    assert!(matches!(closed, Ok(Some(Seen::RequestClosed))));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let answered = respond(&host, events, true);
    connect(&guest, &url, host.address(), None)
        .await
        .expect("the slot is free");
    answered.await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn paused_password_sign_in_falls_back_to_asking_but_not_for_trusted() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    let mut events = host.events();
    for _ in 0..ajna_remote_lib::auth::GLOBAL_THRESHOLD {
        host.host
            .gate()
            .record_wrong_password(std::time::Instant::now());
    }
    // Even the right password is not taken: the viewer is told, and only if
    // they then choose to ask is the person at the host asked.
    let said = refusal(connect(&guest, &url, host.address(), Some("correct horse")).await).await;
    assert!(said.contains("did not prove"), "{said}");
    while !matches!(next(&mut events).await, Seen::RequestClosed) {}
    let attempt = connect(&guest, &url, host.address(), None);
    let answer = async {
        let Seen::Request(id, code) = next(&mut events).await else {
            panic!("expected a request");
        };
        host.host.answer(id, true, &code);
    };
    let (session, ()) = tokio::join!(attempt, answer);
    let session = session.expect("accepted by click");
    session.conn.close(0u32.into(), b"");
    while !matches!(next(&mut events).await, Seen::Disconnected) {}

    let viewer = guest.address().to_string();
    host.store.update(|c| c.trusted.push(viewer)).unwrap();
    connect(&guest, &url, host.address(), Some("correct horse"))
        .await
        .expect("a trusted computer needs no click");
    assert!(matches!(next(&mut events).await, Seen::Connected));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_viewer_is_told_when_control_will_not_work() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.screen.state.lock().unwrap().no_control = true;
    let mut events = host.events();
    let mut session = allowed(&url, &host, &guest, &mut events, EVERYTHING).await;
    let mut messages = session.messages.take().unwrap();
    assert!(matches!(
        message(&mut messages).await,
        Control::Screens { .. }
    ));
    let told = message(&mut messages).await;
    assert!(matches!(told, Control::Notice { text } if text.contains("Accessibility")));
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_by_ten_digit_number_and_remember_the_computer() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let number = host.number(&url).await;
    assert_eq!(number.len(), 10, "{number}");
    let answered = respond(&host, host.events(), true);

    let spaced = format!("{} {} {}", &number[..3], &number[3..6], &number[6..]);
    let mut session = guest
        .first(&url, &spaced, None, false, &host)
        .await
        .unwrap();
    session.next_frame().await.expect("a picture");
    let saved = guest.store.load().saved_peers;
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].label, number);
    assert_eq!(saved[0].id, host.address().to_string());
    answered.await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_remembered_password_is_used_next_time() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    let number = host.number(&url).await;
    let mut events = host.events();

    let first = guest
        .first(&url, &number, Some("correct horse"), true, &host)
        .await
        .unwrap();
    first.conn.close(0u32.into(), b"");
    while !matches!(next(&mut events).await, Seen::Disconnected) {}

    guest
        .dial(&url, &number, None, false)
        .await
        .expect("no password typed");
    assert!(
        matches!(next(&mut events).await, Seen::Connected),
        "no prompt"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_number_that_moved_to_another_computer_is_refused() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let number = host.number(&url).await;
    // What the guest remembers: this number was some other computer.
    let other = computer(&url).await;
    guest
        .store
        .update(|c| {
            c.saved_peers.push(ajna_remote_lib::config::SavedPeer {
                id: other.address().to_string(),
                label: number.clone(),
                password: Some("correct horse".into()),
                name: String::new(),
                favorite: false,
            })
        })
        .unwrap();
    let reason = refusal(guest.dial(&url, &number, None, false).await).await;
    assert!(reason.contains("different keys"), "{reason}");
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_numbers_and_password_access_turned_off() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let reason = refusal(guest.dial(&url, "000 000 0000", None, false).await).await;
    assert!(reason.contains("No computer"), "{reason}");

    let number = host.number(&url).await;
    let reason = refusal(
        guest
            .first(&url, &number, Some("correct horse"), false, &host)
            .await,
    )
    .await;
    assert!(reason.contains("turned off"), "{reason}");
}

#[tokio::test(flavor = "multi_thread")]
async fn both_screens_show_the_same_check_code() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();
    let shown = Arc::new(Mutex::new(String::new()));
    let on_viewer = shown.clone();
    let attempt = viewer::connect(
        &guest.endpoint,
        Some(&url),
        &guest.identity,
        host.address(),
        None,
        None,
        None,
        None,
        move |code: &str| *on_viewer.lock().unwrap() = code.to_string(),
    );
    let answer = async {
        let Seen::Request(id, code) = next(&mut events).await else {
            panic!("expected a request");
        };
        host.host.answer(id, true, &code);
        code
    };
    let (session, on_host) = tokio::join!(attempt, answer);
    session.expect("allowed");
    assert_eq!(on_host.len(), 7, "{on_host}");
    assert_eq!(*shown.lock().unwrap(), on_host);
}

#[tokio::test(flavor = "multi_thread")]
async fn held_buttons_are_released_when_the_viewer_vanishes() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    let mut events = host.events();
    let mut session = connect(&guest, &url, host.address(), Some("correct horse"))
        .await
        .unwrap();
    session.next_frame().await.expect("a picture");
    for input in [
        Control::InputMouseButton {
            button: 0,
            down: true,
            x: 0.2,
            y: 0.2,
        },
        Control::InputScroll { dx: 0.0, dy: 120.0 },
    ] {
        session.input.send(input).unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(host.screen.state.lock().unwrap().button_down, "pressed");
    session.conn.close(0u32.into(), b"");
    while !matches!(next(&mut events).await, Seen::Disconnected) {}
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!host.screen.state.lock().unwrap().button_down, "released");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_restart_keeps_numbers_and_new_connections_work() {
    let mut server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    let number = host.number(&url).await;
    server.restart();
    assert_eq!(host.number(&url).await, number);
    // Both reconnect to the relay by themselves.
    tokio::time::sleep(Duration::from_secs(3)).await;
    guest
        .first(&url, &number, Some("correct horse"), false, &host)
        .await
        .expect("connects after the restart");
}

const EVERYTHING: Access = Access {
    control: true,
    clipboard: true,
    files: true,
};
const WATCH_ONLY: Access = Access {
    control: false,
    clipboard: false,
    files: false,
};

/// Connect by asking, and have the person allow exactly `access`.
async fn allowed(
    url: &At,
    host: &Computer,
    guest: &Computer,
    events: &mut mpsc::UnboundedReceiver<Seen>,
    access: Access,
) -> viewer::Session {
    let attempt = connect(guest, url, host.address(), None);
    let answer = async {
        let Seen::Request(id, code) = next(events).await else {
            panic!("expected a request");
        };
        host.host.allow(id, access, &code);
    };
    let (session, ()) = tokio::join!(attempt, answer);
    let session = session.expect("allowed");
    // The prompt closing is reported too.
    while !matches!(next(events).await, Seen::Connected) {}
    session
}

async fn message(messages: &mut viewer::Messages) -> Control {
    tokio::time::timeout(Duration::from_secs(20), messages.next())
        .await
        .expect("a message in time")
        .expect("session open")
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(400)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn files_can_be_browsed_and_copied_both_ways() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();
    std::fs::create_dir_all(host.files.join("Reports")).unwrap();
    let big: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(host.files.join("Reports/big.bin"), &big).unwrap();
    std::fs::write(guest.files.join("hello.txt"), "from the viewer").unwrap();
    let mut session = allowed(&url, &host, &guest, &mut events, EVERYTHING).await;
    session.next_frame().await.expect("a picture");
    let conn = session.conn.clone();

    let top = files::remote_list(&conn, None).await.unwrap();
    assert_eq!(top.entries.len(), 1);
    assert!(top.entries[0].dir && top.parent.is_none());
    let reports = files::remote_list(&conn, Some(top.entries[0].path.clone()))
        .await
        .unwrap();
    let remote = &reports.entries[0];
    assert_eq!(
        (remote.name.as_str(), remote.size),
        ("big.bin", big.len() as u64)
    );

    let mine = files::list(Some(&guest.files), None).await.unwrap();
    let quiet = files::Job::quiet();
    let seen = Arc::new(Mutex::new((0, 0)));
    let record = seen.clone();
    let name = files::download(
        &conn,
        &remote.path,
        Some(&guest.files),
        &mine.path,
        &files::Job {
            progress: &move |_, d, t| *record.lock().unwrap() = (d, t),
            cancel: Default::default(),
        },
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read(guest.files.join(&name)).unwrap(), big);
    assert_eq!(*seen.lock().unwrap(), (3_000_000, 3_000_000));

    let local = guest.files.join("hello.txt").to_string_lossy().into_owned();
    for expected in ["hello.txt", "hello (2).txt"] {
        let name = files::upload(&conn, Some(&guest.files), &local, &reports.path, &quiet)
            .await
            .unwrap();
        assert_eq!(name, expected, "never overwritten");
        assert_eq!(
            std::fs::read_to_string(host.files.join("Reports").join(name)).unwrap(),
            "from the viewer"
        );
    }

    // Neither side can be walked out of its shared folder.
    let outside = std::env::temp_dir().to_string_lossy().into_owned();
    assert!(files::remote_list(&conn, Some(outside.clone()))
        .await
        .is_err());
    assert!(
        files::upload(&conn, Some(&guest.files), &local, &outside, &quiet)
            .await
            .is_err()
    );
    assert!(
        files::download(&conn, "/etc/hosts", Some(&guest.files), &mine.path, &quiet)
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn watch_only_blocks_input_clipboard_and_files() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();
    host.screen.state.lock().unwrap().clipboard = "host secret".into();
    let mut session = allowed(&url, &host, &guest, &mut events, WATCH_ONLY).await;
    assert_eq!(session.access, WATCH_ONLY);
    session.next_frame().await.expect("a picture");

    for message in [
        Control::InputKey {
            code: "KeyA".into(),
            down: true,
            key: None,
        },
        Control::ClipboardPut {
            text: "planted".into(),
        },
        Control::ClipboardGet,
        Control::Chat {
            text: "hello".into(),
        },
    ] {
        session.input.send(message).unwrap();
    }
    // Chat still arrives, and by then the earlier messages were handled.
    assert!(matches!(next(&mut events).await, Seen::Chat(t) if t == "hello"));
    settle().await;
    {
        let state = host.screen.state.lock().unwrap();
        assert!(state.received.is_empty(), "no input");
        assert_eq!(state.clipboard, "host secret");
    }
    let mut messages = session.messages.take().unwrap();
    assert!(matches!(
        message(&mut messages).await,
        Control::Screens { .. }
    ));
    let nothing = tokio::time::timeout(Duration::from_millis(400), messages.next()).await;
    assert!(nothing.is_err(), "their clipboard was not sent");
    let refused = files::remote_list(&session.conn, None).await.unwrap_err();
    assert!(refused.contains("not allowed"), "{refused}");
}

#[tokio::test(flavor = "multi_thread")]
async fn clipboard_chat_screens_and_quality() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();
    let mut session = allowed(&url, &host, &guest, &mut events, EVERYTHING).await;
    let (first, picture) = session.next_frame().await.expect("a picture");
    let mut messages = session.messages.take().unwrap();
    let Control::Screens { names, current } = message(&mut messages).await else {
        panic!("expected the list of screens");
    };
    assert_eq!((names.len(), current), (2, 0));

    session
        .input
        .send(Control::ClipboardPut {
            text: "copied over".into(),
        })
        .unwrap();
    session.input.send(Control::ClipboardGet).unwrap();
    assert!(
        matches!(message(&mut messages).await, Control::ClipboardPut { text } if text == "copied over")
    );
    assert_eq!(host.screen.state.lock().unwrap().clipboard, "copied over");

    session
        .input
        .send(Control::Chat {
            text: "can you see this?".into(),
        })
        .unwrap();
    assert!(matches!(next(&mut events).await, Seen::Chat(t) if t == "can you see this?"));
    host.host.send_chat("yes").unwrap();
    assert!(matches!(message(&mut messages).await, Control::Chat { text } if text == "yes"));

    // A still screen: only the change of screen or quality brings a new picture.
    session
        .input
        .send(Control::SelectScreen { index: 1 })
        .unwrap();
    let (second, other) = session.next_frame().await.expect("the other screen");
    assert!(second.seq > first.seq && other != picture);
    session
        .input
        .send(Control::SelectScreen { index: 9 })
        .unwrap(); // ignored
    session.input.send(Control::Quality { level: 0 }).unwrap();
    let (_, rough) = session.next_frame().await.expect("lower quality");
    assert!(
        rough.len() < other.len(),
        "{} < {}",
        rough.len(),
        other.len()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn lock_and_restart_need_control_permission() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();
    for (access, expected) in [(WATCH_ONLY, 0), (EVERYTHING, 2)] {
        let mut session = allowed(&url, &host, &guest, &mut events, access).await;
        session.next_frame().await.expect("a picture");
        session.input.send(Control::Lock).unwrap();
        session.input.send(Control::Restart).unwrap();
        session
            .input
            .send(Control::Chat {
                text: "done".into(),
            })
            .unwrap();
        assert!(matches!(next(&mut events).await, Seen::Chat(_)));
        settle().await;
        assert_eq!(host.screen.state.lock().unwrap().received.len(), expected);
        session.conn.close(0u32.into(), b"");
        while !matches!(next(&mut events).await, Seen::Disconnected) {}
    }
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread")]
async fn video_is_h264_once_the_viewer_asks_for_it() {
    use ajna_remote_lib::protocol::{H264, KEYFRAME};
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();
    let mut session = allowed(&url, &host, &guest, &mut events, EVERYTHING).await;
    let (first, jpeg) = session.next_frame().await.expect("a picture");
    assert_eq!(first.flags & H264, 0);

    session.input.send(Control::Codec { h264: true }).unwrap();
    let (key, data) = loop {
        let (header, data) = session.next_frame().await.expect("video");
        if header.flags & H264 != 0 {
            break (header, data);
        }
    };
    assert!(key.flags & KEYFRAME != 0, "video starts with a key frame");
    assert_eq!((key.w, key.h), (960, 540));
    assert_eq!(&data[..5], &[0, 0, 0, 1, data[4]]);
    assert_eq!(data[4] & 0x1f, 7);

    // A still screen: a few frames to sharpen it, much smaller than a picture.
    let (next, delta) = session.next_frame().await.expect("a following frame");
    assert!(
        next.flags & KEYFRAME == 0 && delta.len() < jpeg.len() / 4,
        "{}",
        delta.len()
    );

    // Another screen starts with a new key frame.
    session
        .input
        .send(Control::SelectScreen { index: 1 })
        .unwrap();
    loop {
        let (header, _) = session.next_frame().await.expect("the other screen");
        if header.flags & KEYFRAME != 0 {
            break;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn folders_can_be_copied_and_managed() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();
    std::fs::create_dir_all(guest.files.join("Project/notes")).unwrap();
    std::fs::write(guest.files.join("Project/a.txt"), "a").unwrap();
    std::fs::write(guest.files.join("Project/notes/b.txt"), "bb").unwrap();
    let mut session = allowed(&url, &host, &guest, &mut events, EVERYTHING).await;
    session.next_frame().await.expect("a picture");
    let conn = session.conn.clone();
    let quiet = files::Job::quiet();
    let their = files::remote_list(&conn, None).await.unwrap().path;
    let mine = files::list(Some(&guest.files), None).await.unwrap().path;
    let root = Some(guest.files.as_path());

    let count = files::copy_folder(
        &conn,
        true,
        root,
        &format!("{mine}/Project"),
        &their,
        &quiet,
    )
    .await
    .unwrap();
    assert_eq!(count.files, 2);
    let copied = host.files.join("Project/notes/b.txt");
    assert_eq!(std::fs::read_to_string(copied).unwrap(), "bb");

    let back = files::copy_folder(
        &conn,
        false,
        root,
        &format!("{their}/Project"),
        &mine,
        &quiet,
    )
    .await
    .unwrap();
    assert_eq!(back.files, 2);
    assert!(
        guest.files.join("Project (2)/notes/b.txt").exists(),
        "not merged"
    );

    let at = |name: &str| format!("{their}/{name}");
    files::remote_make_dir(&conn, &their, "New").await.unwrap();
    files::remote_rename(&conn, &at("New"), "Renamed")
        .await
        .unwrap();
    assert!(host.files.join("Renamed").is_dir());
    assert!(files::remote_rename(&conn, &at("Renamed"), "Project")
        .await
        .is_err());
    assert!(files::remote_rename(&conn, &at("Renamed"), "../out")
        .await
        .is_err());
    files::remote_delete(&conn, &at("Project")).await.unwrap();
    assert!(!host.files.join("Project").exists());
    // The shared folder itself and anything outside it stay.
    assert!(files::remote_delete(&conn, &their).await.is_err());
    assert!(files::remote_delete(&conn, "/etc/hosts").await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn only_trusted_computers_when_asked_to() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    host.store.update(|c| c.only_trusted = true).unwrap();
    let attempt = connect(&guest, &url, host.address(), Some("correct horse")).await;
    let reason = refusal(attempt).await;
    assert!(reason.contains("already trusts"), "{reason}");
    let viewer = guest.address().to_string();
    host.store.update(|c| c.trusted.push(viewer)).unwrap();
    connect(&guest, &url, host.address(), Some("correct horse"))
        .await
        .expect("trusted and the password");
}

#[tokio::test(flavor = "multi_thread")]
async fn password_access_can_also_need_an_authenticator_code() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    let secret = ajna_remote_lib::totp::new_secret();
    let stored = secret.clone();
    host.store.update(|c| c.two_factor = Some(stored)).unwrap();
    let with_code = |code: Option<String>| {
        viewer::connect(
            &guest.endpoint,
            Some(&url),
            &guest.identity,
            host.address(),
            Some("correct horse".into()),
            code,
            None,
            None,
            |_| {},
        )
    };
    let reason = refusal(with_code(None).await).await;
    assert!(reason.contains("authenticator"), "{reason}");
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    let typed = ajna_remote_lib::totp::current(&secret, now);
    let session = with_code(Some(typed.clone()))
        .await
        .expect("the right code");
    session.conn.close(0u32.into(), b"done");
    tokio::time::sleep(Duration::from_secs(1)).await;
    let reason = refusal(with_code(Some(typed)).await).await;
    assert!(reason.contains("Wrong authenticator code"), "{reason}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_folder_copy_says_what_it_left_out() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();
    std::fs::create_dir_all(host.files.join("Project/.git")).unwrap();
    std::fs::write(host.files.join("Project/a.txt"), "a").unwrap();
    std::fs::write(host.files.join("Project/.env"), "b").unwrap();
    let session = allowed(&url, &host, &guest, &mut events, EVERYTHING).await;
    let their = files::remote_list(&session.conn, None).await.unwrap().path;
    let mine = files::list(Some(&guest.files), None).await.unwrap().path;
    let copied = files::copy_folder(
        &session.conn,
        false,
        Some(&guest.files),
        &format!("{their}/Project"),
        &mine,
        &files::Job::quiet(),
    )
    .await
    .unwrap();
    assert_eq!((copied.files, copied.hidden), (1, 2));
    assert!(copied.to_string().contains("Not copied: 2 hidden"));
}

/// A file big enough to be stopped in the middle.
const BIG: usize = 40_000_000;

/// The names and sizes a job was told about.
type Updates = Arc<Mutex<Vec<(String, u64, u64)>>>;

/// A job that stops itself once something has gone across, and the names and
/// sizes it was told about.
fn stopping() -> (
    impl Fn(&str, u64, u64) + Send + Sync,
    tokio_util::sync::CancellationToken,
    Updates,
) {
    let cancel = tokio_util::sync::CancellationToken::new();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (stop, record) = (cancel.clone(), seen.clone());
    let progress = move |name: &str, done, total| {
        record.lock().unwrap().push((name.to_string(), done, total));
        stop.cancel();
    };
    (progress, cancel, seen)
}

/// Waits for something that happens a moment later on the other side.
async fn until(what: &str, check: impl Fn() -> bool) {
    for _ in 0..100 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{what}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_copy_leaves_no_partial_file_either_way() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();
    std::fs::write(host.files.join("theirs.bin"), vec![7u8; BIG]).unwrap();
    std::fs::write(guest.files.join("mine.bin"), vec![9u8; BIG]).unwrap();
    let session = allowed(&url, &host, &guest, &mut events, EVERYTHING).await;
    let conn = session.conn.clone();
    let their = files::remote_list(&conn, None).await.unwrap().path;
    let mine = files::list(Some(&guest.files), None).await.unwrap().path;

    for sending in [false, true] {
        let (progress, cancel, seen) = stopping();
        let job = files::Job {
            progress: &progress,
            cancel,
        };
        let root = Some(guest.files.as_path());
        let got = if sending {
            files::upload(&conn, root, &format!("{mine}/mine.bin"), &their, &job).await
        } else {
            files::download(&conn, &format!("{their}/theirs.bin"), root, &mine, &job).await
        };
        assert_eq!(got.unwrap_err(), files::CANCELLED);
        let (name, done, total) = seen.lock().unwrap()[0].clone();
        assert_eq!(name, if sending { "mine.bin" } else { "theirs.bin" });
        assert!(done < total && total == BIG as u64, "{done} of {total}");
    }
    assert!(
        !guest.files.join("theirs.bin").exists(),
        "nothing kept here"
    );
    until("nothing kept over there", || {
        !host.files.join("mine.bin").exists()
    })
    .await;
    // The session carries on, and the next copy works.
    files::upload(
        &conn,
        Some(&guest.files),
        &format!("{mine}/mine.bin"),
        &their,
        &files::Job::quiet(),
    )
    .await
    .unwrap();
    assert_eq!(
        std::fs::metadata(host.files.join("mine.bin"))
            .unwrap()
            .len(),
        BIG as u64
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_saved_password_can_be_forgotten_and_is_not_kept_unasked() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    let number = host.number(&url).await;
    let mut events = host.events();
    let mut leave = async |session: viewer::Session| {
        session.conn.close(0u32.into(), b"");
        while !matches!(next(&mut events).await, Seen::Disconnected) {}
    };
    let saved = || guest.store.load().saved_peers[0].password.clone();

    let s = guest
        .first(&url, &number, Some("correct horse"), true, &host)
        .await;
    leave(s.unwrap()).await;
    assert_eq!(saved().as_deref(), Some("correct horse"));

    client::forget_password(&guest.store, &host.address().to_string()).unwrap();
    assert_eq!(guest.store.load().saved_peers.len(), 1, "still listed");
    assert_eq!(saved(), None);

    let s = guest.dial(&url, &number, Some("correct horse"), true).await;
    leave(s.unwrap()).await;
    // Typed again without "Remember": the old one goes too.
    let s = guest
        .dial(&url, &number, Some("correct horse"), false)
        .await;
    leave(s.unwrap()).await;
    assert_eq!(saved(), None);
}

/// The next message of this kind, skipping others.
async fn clipboard_from(messages: &mut viewer::Messages) -> String {
    loop {
        if let Control::ClipboardPut { text } = message(messages).await {
            return text;
        }
    }
}

async fn silent(messages: &mut viewer::Messages) -> bool {
    tokio::time::timeout(Duration::from_secs(2), messages.next())
        .await
        .is_err()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_shared_clipboard_follows_without_echo_and_can_be_switched_off() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();
    let copy = |text: &str| host.screen.state.lock().unwrap().clipboard = text.to_string();
    copy("copied before");
    let mut session = allowed(&url, &host, &guest, &mut events, EVERYTHING).await;
    let mut messages = session.messages.take().unwrap();
    assert!(matches!(
        message(&mut messages).await,
        Control::Screens { .. }
    ));
    session
        .input
        .send(Control::ClipboardSync { on: true })
        .unwrap();
    assert!(silent(&mut messages).await, "old text is not sent");

    copy("copied there");
    assert_eq!(clipboard_from(&mut messages).await, "copied there");
    session
        .input
        .send(Control::ClipboardPut {
            text: "copied here".into(),
        })
        .unwrap();
    assert!(silent(&mut messages).await, "not sent straight back");
    assert_eq!(host.screen.state.lock().unwrap().clipboard, "copied here");

    session
        .input
        .send(Control::ClipboardSync { on: false })
        .unwrap();
    settle().await;
    copy("private again");
    assert!(silent(&mut messages).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn without_the_clipboard_permission_nothing_is_shared() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();
    let mut session = allowed(&url, &host, &guest, &mut events, WATCH_ONLY).await;
    let mut messages = session.messages.take().unwrap();
    assert!(matches!(
        message(&mut messages).await,
        Control::Screens { .. }
    ));
    session
        .input
        .send(Control::ClipboardSync { on: true })
        .unwrap();
    settle().await;
    host.screen.state.lock().unwrap().clipboard = "host secret".into();
    assert!(silent(&mut messages).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn permissions_can_be_changed_while_connected() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();
    assert!(host.host.set_session_access(EVERYTHING).is_err(), "nobody");
    std::fs::write(host.files.join("theirs.bin"), vec![1u8; BIG]).unwrap();
    let mut session = allowed(&url, &host, &guest, &mut events, EVERYTHING).await;
    let mut messages = session.messages.take().unwrap();
    assert!(matches!(
        message(&mut messages).await,
        Control::Screens { .. }
    ));
    let press = Control::InputMouseButton {
        button: 0,
        down: true,
        x: 0.1,
        y: 0.1,
    };
    session.input.send(press.clone()).unwrap();
    session
        .input
        .send(Control::ClipboardSync { on: true })
        .unwrap();
    until("pressed", || host.screen.state.lock().unwrap().button_down).await;

    // A copy that is running when files are taken away.
    let conn = session.conn.clone();
    let mine = files::list(Some(&guest.files), None).await.unwrap().path;
    let their = files::remote_list(&conn, None).await.unwrap().path;
    let taken = host.host.clone();
    let once = std::sync::Once::new();
    let progress = move |_: &str, _, _| {
        once.call_once(|| taken.set_session_access(WATCH_ONLY).unwrap());
    };
    let job = files::Job {
        progress: &progress,
        cancel: Default::default(),
    };
    let got = files::download(
        &conn,
        &format!("{their}/theirs.bin"),
        Some(&guest.files),
        &mine,
        &job,
    )
    .await;
    assert!(got.is_err(), "{got:?}");
    assert!(!guest.files.join("theirs.bin").exists());

    loop {
        if let Control::Permissions { allowed } = message(&mut messages).await {
            assert_eq!(allowed, WATCH_ONLY);
            break;
        }
    }
    until("let go", || !host.screen.state.lock().unwrap().button_down).await;
    let before = host.screen.state.lock().unwrap().received.len();
    session.input.send(press.clone()).unwrap();
    session.input.send(Control::Lock).unwrap();
    session.input.send(Control::ClipboardGet).unwrap();
    session
        .input
        .send(Control::ClipboardPut {
            text: "planted".into(),
        })
        .unwrap();
    host.screen.state.lock().unwrap().clipboard = "host secret".into();
    assert!(silent(&mut messages).await, "no clipboard either way");
    assert_eq!(host.screen.state.lock().unwrap().received.len(), before);
    assert_eq!(host.screen.state.lock().unwrap().clipboard, "host secret");
    let refused = files::remote_list(&conn, None).await.unwrap_err();
    assert!(refused.contains("not allowed"), "{refused}");

    host.host.set_session_access(EVERYTHING).unwrap();
    session.input.send(press).unwrap();
    until("control is back", || {
        host.screen.state.lock().unwrap().button_down
    })
    .await;
    files::remote_list(&conn, None).await.expect("files again");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_host_is_told_who_it_is_only_as_far_as_it_can_check() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest, other) = (
        computer(&url).await,
        computer(&url).await,
        computer(&url).await,
    );
    let (mine, another) = (guest.number(&url).await, other.number(&url).await);
    let address = guest.address().to_string();
    host.store
        .update(|c| {
            c.saved_peers.push(ajna_remote_lib::config::SavedPeer {
                id: address.clone(),
                name: "Sam's laptop".into(),
                ..Default::default()
            })
        })
        .unwrap();
    let mut events = host.events();
    for (claimed, shown) in [(mine.clone(), Some(mine)), (another, None)] {
        let attempt = viewer::connect(
            &guest.endpoint,
            Some(&url),
            &guest.identity,
            host.address(),
            None,
            None,
            Some(claimed),
            None,
            |_| {},
        );
        let answer = async {
            let Seen::Request(id, code) = next(&mut events).await else {
                panic!("expected a request");
            };
            let who = host.asked_by.lock().unwrap().pop().expect("who is asking");
            host.host.answer(id, false, &code);
            assert_eq!((who.number, who.from), (shown, address.clone()));
            assert_eq!(who.name.as_deref(), Some("Sam's laptop"));
        };
        let (refused, ()) = tokio::join!(attempt, answer);
        assert!(refused.is_err());
        while !matches!(next(&mut events).await, Seen::RequestClosed) {}
    }
}

/// The app on the other computer stops without a word, and is started again.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_session_is_found_again_but_never_without_approval() {
    let server = Server::start();
    let url = server.url.clone();
    let guest = computer(&url).await;
    let dir = std::env::temp_dir().join(format!(
        "screenshare-restart-{}",
        iroh::SecretKey::generate().public().fmt_short()
    ));

    let first_run = tokio::runtime::Runtime::new().unwrap();
    let (at, place) = (url.clone(), dir.clone());
    let (old, number) = first_run
        .spawn(async move {
            let host = computer_in(&at, place).await;
            let number = host.number(&at).await;
            (host, number)
        })
        .await
        .unwrap();
    let asked = respond(&old, old.events(), true);
    let to = client::Dial {
        target: number.clone(),
        computer_code: Some(old.code()),
        ..Default::default()
    };
    let mut session = guest.connect_as(&url, to, None).await.unwrap();
    session.next_frame().await.expect("a picture");
    asked.await.unwrap();
    first_run.shutdown_background();
    // Its folder is the one the restarted app uses.
    std::mem::forget(old);

    tokio::time::timeout(Duration::from_secs(90), async {
        while session.next_frame().await.is_some() {}
    })
    .await
    .expect("the silence is noticed");
    assert!(session.dropped().await, "lost, not ended");

    let host = computer_in(&url, dir).await;
    host.number(&url).await;
    let mut events = host.events();
    let waits = [Duration::from_secs(1); 5];
    let again = client::retry(&waits, |_| {}, || guest.dial(&url, &number, None, false));
    let declined = async {
        let Seen::Request(id, code) = next(&mut events).await else {
            panic!("the person there is asked again");
        };
        host.host.answer(id, false, &code);
    };
    let (result, ()) = tokio::join!(again, declined);
    assert!(refusal(result).await.contains("not accepted"), "final");

    // With approval it comes back, and ending it there is not "lost".
    let answered = respond(&host, events, true);
    let mut session = client::retry(&waits, |_| {}, || guest.dial(&url, &number, None, false))
        .await
        .expect("reconnected");
    session.next_frame().await.expect("a picture");
    answered.await.unwrap();
    host.host.end_sessions();
    while session.next_frame().await.is_some() {}
    assert!(!session.dropped().await, "they ended it");
}

// --- A viewer may not operate the app of the computer it is controlling. ---

/// The pretend app window covers the middle of the 960 × 540 screen.
const OWN_WINDOW: Rect = Rect {
    x: 240,
    y: 135,
    width: 480,
    height: 270,
};

fn click(down: bool, x: f32, y: f32) -> Control {
    Control::InputMouseButton {
        button: 0,
        down,
        x,
        y,
    }
}

fn stroke(code: &str, down: bool) -> Control {
    Control::InputKey {
        code: code.into(),
        down,
        key: None,
    }
}

/// The input, other than movement, that reached the pretend computer.
fn applied(host: &Computer) -> Vec<String> {
    let state = host.screen.state.lock().unwrap();
    state
        .received
        .iter()
        .filter(|c| !matches!(c, Control::InputMouseMove { .. }))
        .map(|c| match c {
            Control::InputMouseButton { down, x, y, .. } => {
                let covered = (0.25..0.75).contains(x) && (0.25..0.75).contains(y);
                let place = if covered { "ours" } else { "elsewhere" };
                format!("button {down} {place}")
            }
            Control::InputKey { code, down, .. } => format!("{code} {down}"),
            Control::InputText { text } => format!("text {text}"),
            Control::InputScroll { .. } => "scroll".into(),
            other => format!("{other:?}"),
        })
        .collect()
}

async fn controlled(
    url: &At,
    host: &Computer,
    guest: &Computer,
) -> (viewer::Session, viewer::Messages) {
    host.screen.state.lock().unwrap().own_windows = vec![OWN_WINDOW];
    let mut events = host.events();
    let mut session = allowed(url, host, guest, &mut events, EVERYTHING).await;
    let mut messages = session.messages.take().unwrap();
    assert!(matches!(
        message(&mut messages).await,
        Control::Screens { .. }
    ));
    (session, messages)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_viewer_cannot_click_scroll_or_type_into_this_app() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let (session, mut messages) = controlled(&url, &host, &guest).await;
    let send = |input: Control| session.input.send(input).unwrap();

    // A double click and a scroll over the window.
    for _ in 0..2 {
        send(click(true, 0.5, 0.5));
        send(click(false, 0.5, 0.5));
    }
    send(Control::InputScroll { dx: 0.0, dy: 120.0 });
    let told = message(&mut messages).await;
    assert!(
        matches!(&told, Control::Notice { text } if text.contains("Ajna Remote")),
        "{told:?}"
    );
    assert!(silent(&mut messages).await, "told once");
    assert_eq!(applied(&host), Vec::<String>::new());

    // Elsewhere everything works as before.
    send(click(true, 0.1, 0.1));
    send(click(false, 0.1, 0.1));
    send(stroke("ShiftLeft", true));
    settle().await;

    // With the app in front, only what was held may come up.
    host.screen.state.lock().unwrap().own_focused = true;
    send(stroke("Space", true));
    send(stroke("Space", false));
    send(Control::InputText { text: "y".into() });
    // As a shortcut menu item sends it.
    for (code, down) in [("MetaLeft", true), ("Tab", true), ("Tab", false)] {
        send(stroke(code, down));
    }
    send(stroke("ShiftLeft", false));
    settle().await;
    assert_eq!(
        applied(&host),
        [
            "button true elsewhere",
            "button false elsewhere",
            "ShiftLeft true",
            "ShiftLeft false",
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_held_button_is_always_let_go_but_never_on_this_app() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let (session, _messages) = controlled(&url, &host, &guest).await;
    let send = |input: Control| session.input.send(input).unwrap();
    let down = || host.screen.state.lock().unwrap().button_down;

    // A drag that ends on the window is let go where it started.
    send(click(true, 0.1, 0.1));
    send(Control::InputMouseMove { x: 0.5, y: 0.5 });
    send(click(false, 0.5, 0.5));
    settle().await;
    assert_eq!(
        applied(&host),
        ["button true elsewhere", "button false elsewhere"]
    );
    assert!(!down());

    // The viewer vanishes while holding the button over the window.
    send(click(true, 0.1, 0.1));
    send(Control::InputMouseMove { x: 0.5, y: 0.5 });
    until("pressed", down).await;
    settle().await;
    session.conn.close(0u32.into(), b"");
    until("let go", || !down()).await;
    let state = host.screen.state.lock().unwrap();
    let (x, y) = state.pointer_at_release.expect("released");
    assert!(x < 0.25 || y < 0.25, "released on the app at {x},{y}");
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_pressed_when_the_window_cannot_be_found() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.screen.state.lock().unwrap().own_unreadable = true;
    let (session, mut messages) = controlled(&url, &host, &guest).await;
    for input in [
        click(true, 0.1, 0.1),
        click(false, 0.1, 0.1),
        Control::InputScroll { dx: 0.0, dy: 120.0 },
        stroke("KeyA", true),
        Control::InputText { text: "a".into() },
    ] {
        session.input.send(input).unwrap();
    }
    let told = message(&mut messages).await;
    assert!(
        matches!(&told, Control::Notice { text } if text.contains("cannot tell")),
        "{told:?}"
    );
    settle().await;
    assert_eq!(applied(&host), Vec::<String>::new());
}

// --- Trying to break it. ---

/// Ask to connect, and do `while_asked` before the person there presses Allow.
async fn allowed_after(
    url: &At,
    host: &Computer,
    guest: &Computer,
    while_asked: impl FnOnce(),
) -> Result<viewer::Session, String> {
    let mut events = host.events();
    let attempt = connect(guest, url, host.address(), None);
    let answer = async {
        let Seen::Request(id, code) = next(&mut events).await else {
            panic!("expected a request");
        };
        while_asked();
        host.host.allow(id, EVERYTHING, &code);
    };
    tokio::join!(attempt, answer).0
}

#[tokio::test(flavor = "multi_thread")]
async fn turning_connections_off_withdraws_a_pending_request() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    // What the "accepting" switch does.
    let off = || {
        host.store.update(|c| c.accepting = false).unwrap();
        host.host.end_sessions();
    };
    let result = allowed_after(&url, &host, &guest, off).await;
    assert!(result.is_err(), "connected although not accepting");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_the_host_cannot_read_ends_the_session() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();
    let session = allowed(&url, &host, &guest, &mut events, EVERYTHING).await;
    let huge = "x".repeat(2 << 20);
    session.input.send(Control::Chat { text: huge }).unwrap();
    let closed = tokio::time::timeout(Duration::from_secs(8), session.conn.closed()).await;
    // Fails once the host has stopped reading, which is the point.
    let _ = session.input.send(Control::Chat {
        text: "still there?".into(),
    });
    let heard = tokio::time::timeout(Duration::from_secs(3), events.recv()).await;
    assert!(
        closed.is_ok() || matches!(heard, Ok(Some(Seen::Chat(_)))),
        "the session stays open but the host no longer listens"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_password_nobody_checked_is_not_saved() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    let number = host.number(&url).await;
    for _ in 0..ajna_remote_lib::auth::GLOBAL_THRESHOLD {
        host.host
            .gate()
            .record_wrong_password(std::time::Instant::now());
    }
    let attempt = guest.first(&url, &number, Some("a wrong password"), true, &host);
    let said = refusal(attempt.await).await;
    assert!(said.contains("did not prove"), "{said}");
    let saved = guest.store.load().saved_peers;
    assert!(saved.is_empty(), "an unchecked password was remembered");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_silent_stranger_does_not_shut_everyone_else_out() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let stranger = computer(&url).await;
    host.allow_password("correct horse");
    let held = stranger
        .endpoint
        .connect(net::dial_address(host.endpoint.id(), Some(&url)), ALPN)
        .await
        .unwrap();
    let (mut send, _recv) = held.open_bi().await.unwrap();
    send.write_all(&[0]).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let result = connect(&guest, &url, host.address(), Some("correct horse")).await;
    assert!(result.is_ok(), "{:?}", result.err());
}

#[tokio::test(flavor = "multi_thread")]
async fn garbage_from_strangers_leaves_the_host_usable() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    let not_a_hello = [&13u32.to_be_bytes()[..], br#"{"t":"Waiting"}"#].concat();
    for bytes in [
        u32::MAX.to_be_bytes().to_vec(),
        [&3u32.to_be_bytes()[..], b"{{{"].concat(),
        not_a_hello,
    ] {
        let stranger = computer(&url).await;
        let conn = stranger
            .endpoint
            .connect(net::dial_address(host.endpoint.id(), Some(&url)), ALPN)
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(&bytes).await.unwrap();
        let _ = send.finish();
        // Refused (or cut off), and soon.
        tokio::time::timeout(Duration::from_secs(20), recv.read_to_end(1 << 16))
            .await
            .expect("answered")
            .ok();
        conn.close(0u32.into(), b"");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let result = connect(&guest, &url, host.address(), Some("correct horse")).await;
    assert!(result.is_ok(), "{:?}", result.err());
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_damaged_while_running_let_nobody_in() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    std::fs::write(host.dir.join("config.json"), "{\"accepting\": tr").unwrap();
    let said = refusal(connect(&guest, &url, host.address(), Some("correct horse")).await).await;
    assert!(said.contains("not accepting"), "{said}");
}

/// A drawn screen that counts how often its clipboard is read.
struct Counting(Simulated, Arc<std::sync::atomic::AtomicUsize>);

impl ajna_remote_lib::desktop::Desktop for Counting {
    fn screens(&self) -> Vec<String> {
        self.0.screens()
    }
    fn frames(&self, s: usize) -> Result<Box<dyn ajna_remote_lib::desktop::FrameSource>, String> {
        self.0.frames(s)
    }
    fn input(&self, s: usize) -> Result<Box<dyn ajna_remote_lib::desktop::InputSink>, String> {
        self.0.input(s)
    }
    fn own_ui(&self) -> Result<ajna_remote_lib::guard::OwnUi, String> {
        self.0.own_ui()
    }
    fn read_clipboard(&self) -> Result<String, String> {
        self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.0.read_clipboard()
    }
    fn write_clipboard(&self, text: &str) -> Result<(), String> {
        self.0.write_clipboard(text)
    }
    fn system(&self, action: &Control) -> Result<(), String> {
        self.0.system(action)
    }
    fn files_root(&self) -> Option<std::path::PathBuf> {
        self.0.files_root()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_viewer_that_stops_reading_cannot_pile_up_replies() {
    let server = Server::start();
    let url = server.url.clone();
    let guest = computer(&url).await;
    let mut host = computer(&url).await;
    // The same computer, with a host whose clipboard reads are counted.
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (tx, rx) = mpsc::unbounded_channel();
    let desktop = Counting(host.screen.clone(), reads.clone());
    let counted = Host::new(
        Arc::new(desktop),
        Arc::new(Events(tx, Default::default())),
        host.store.clone(),
        host.identity.clone(),
        host.endpoint.id(),
    );
    host.screen.state.lock().unwrap().clipboard = "x".repeat(100_000);
    let endpoint = net::bind(
        iroh::SecretKey::generate().to_bytes(),
        &host.identity,
        Some(&url),
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(10), endpoint.online())
        .await
        .expect("online");
    host._router = Router::builder(endpoint.clone())
        .accept(ALPN, Handler(counted.clone()))
        .spawn();
    host.endpoint = endpoint;
    host.host = counted;
    host.events = Mutex::new(Some(rx));
    let mut events = host.events();
    // `session.messages` is never read.
    let session = allowed(&url, &host, &guest, &mut events, EVERYTHING).await;
    for _ in 0..1000 {
        session.input.send(Control::ClipboardGet).unwrap();
    }
    tokio::time::sleep(Duration::from_secs(8)).await;
    let read = reads.load(std::sync::atomic::Ordering::SeqCst);
    // 1000 replies of 100 kB are 100 MB; a bounded queue stops far sooner.
    assert!(
        read < 200,
        "{read} replies queued for a viewer reading none"
    );
}

/// Download one folder of theirs into our shared folder.
async fn fetch_folder(
    session: &viewer::Session,
    host: &Computer,
    guest: &Computer,
    name: &str,
) -> Result<files::Copied, String> {
    let from = std::fs::canonicalize(host.files.join(name)).unwrap();
    files::copy_folder(
        &session.conn,
        false,
        Some(&guest.files),
        from.to_str().unwrap(),
        std::fs::canonicalize(&guest.files)
            .unwrap()
            .to_str()
            .unwrap(),
        &files::Job::quiet(),
    )
    .await
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_folder_copy_skips_a_file_it_cannot_open() {
    use std::os::unix::fs::PermissionsExt;
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();
    let folder = host.files.join("docs");
    std::fs::create_dir_all(&folder).unwrap();
    for name in ["a.txt", "locked.txt", "z.txt"] {
        std::fs::write(folder.join(name), name).unwrap();
    }
    std::fs::set_permissions(
        folder.join("locked.txt"),
        std::fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    let session = allowed(&url, &host, &guest, &mut events, EVERYTHING).await;
    let copied = fetch_folder(&session, &host, &guest, "docs").await;
    let copied = copied.expect("the other files still copy");
    assert_eq!((copied.files, copied.unreadable), (2, 1));
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_link_loop_does_not_multiply_or_fail_a_folder_copy() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();
    let folder = host.files.join("project");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("a.txt"), "a").unwrap();
    std::os::unix::fs::symlink(&folder, folder.join("self")).unwrap();
    let session = allowed(&url, &host, &guest, &mut events, EVERYTHING).await;
    let copied = fetch_folder(&session, &host, &guest, "project").await;
    let copied = copied.expect("the loop is skipped");
    assert_eq!(copied.files, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_can_be_renamed_to_change_its_letter_case() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();
    std::fs::write(host.files.join("report.txt"), "x").unwrap();
    let session = allowed(&url, &host, &guest, &mut events, EVERYTHING).await;
    let path = std::fs::canonicalize(host.files.join("report.txt")).unwrap();
    files::remote_rename(&session.conn, path.to_str().unwrap(), "Report.txt")
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn one_damaged_byte_does_not_lose_every_number() {
    use std::io::Write;
    let mut server = Server::start();
    let url = server.url.clone();
    let host = computer(&url).await;
    let number = host.number(&url).await;
    std::fs::OpenOptions::new()
        .append(true)
        .open(&server.numbers)
        .unwrap()
        .write_all(&[0xff, b'\n'])
        .unwrap();
    server.restart();
    let found = directory::lookup(&url, &number).await;
    assert_eq!(found, Ok(host.address()));
    // The copy of the damaged file the server set aside.
    let prefix = format!("{}.damaged-", server.numbers.display());
    for entry in std::fs::read_dir(std::env::temp_dir()).unwrap().flatten() {
        if entry.path().to_string_lossy().starts_with(&prefix) {
            std::fs::remove_file(entry.path()).unwrap();
        }
    }
}

// --- Permissions that are remembered, history and blocking. ---

const FILES_TOO: Access = Access {
    control: true,
    clipboard: false,
    files: true,
};

/// Ask by click, and answer with `access`, trusting the computer or not.
async fn accepted(
    url: &At,
    host: &Computer,
    guest: &Computer,
    events: &mut mpsc::UnboundedReceiver<Seen>,
    access: Access,
    trust: bool,
) -> viewer::Session {
    let attempt = connect(guest, url, host.address(), None);
    let answer = async {
        loop {
            if let Seen::Request(id, code) = next(events).await {
                let keep = if trust { Keep::Trusted } else { Keep::Nothing };
                host.host.decide(id, Some(access), keep, &code).unwrap();
                break;
            }
        }
    };
    tokio::join!(attempt, answer).0.expect("accepted")
}

async fn leave(session: viewer::Session, events: &mut mpsc::UnboundedReceiver<Seen>) {
    session.conn.close(0u32.into(), b"");
    while !matches!(next(events).await, Seen::Disconnected) {}
}

#[tokio::test(flavor = "multi_thread")]
async fn what_was_taken_away_stays_away_on_reconnect() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    let mut events = host.events();
    let password = Some("correct horse");
    let session = connect(&guest, &url, host.address(), password)
        .await
        .unwrap();
    assert_eq!(session.access, Access::default());
    while !matches!(next(&mut events).await, Seen::Connected) {}
    host.host.set_session_access(WATCH_ONLY).unwrap();
    leave(session, &mut events).await;

    let session = connect(&guest, &url, host.address(), password)
        .await
        .unwrap();
    assert_eq!(session.access, WATCH_ONLY);
    leave(session, &mut events).await;

    // Asked by click, what it had is what is preselected.
    let attempt = connect(&guest, &url, host.address(), None);
    let answer = async {
        loop {
            if let Seen::Request(id, code) = next(&mut events).await {
                let who = host.asked_by.lock().unwrap().pop().unwrap();
                assert_eq!((who.trusted, who.remembered), (false, Some(WATCH_ONLY)));
                assert!(host.host.answer(id, true, &code));
                break;
            }
        }
    };
    let session = tokio::join!(attempt, answer).0.unwrap();
    assert_eq!(session.access, WATCH_ONLY);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_trusted_computer_keeps_its_permissions_after_a_restart() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    let mut events = host.events();
    let session = accepted(&url, &host, &guest, &mut events, FILES_TOO, true).await;
    let guest_address = guest.address().to_string();
    let kept = host.store.load();
    assert!(kept.trusted.contains(&guest_address));
    assert_eq!(kept.permissions[&guest_address], FILES_TOO);
    leave(session, &mut events).await;

    // Started again: the same folder, a new run.
    let dir = host.dir.clone();
    let address = host.address();
    host._router.shutdown().await.unwrap();
    host.endpoint.close().await;
    // Not dropped, which would remove the folder.
    std::mem::forget(host);
    let host = computer_in(&url, dir).await;
    assert_eq!(host.address(), address);
    let mut events = host.events();
    let session = connect(&guest, &url, address, Some("correct horse"))
        .await
        .unwrap();
    assert_eq!(session.access, FILES_TOO);
    while !matches!(next(&mut events).await, Seen::Connected) {}
    // Changed while connected, the change is what is kept.
    host.host.set_session_access(WATCH_ONLY).unwrap();
    assert_eq!(host.store.load().permissions[&guest_address], WATCH_ONLY);
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_set_in_settings_replaces_what_a_session_left() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    let mut events = host.events();
    let address = guest.address().to_string();
    assert!(host
        .host
        .set_remembered(&address, Some(EVERYTHING))
        .is_err());
    let session = accepted(&url, &host, &guest, &mut events, EVERYTHING, true).await;
    host.host.set_session_access(WATCH_ONLY).unwrap();
    leave(session, &mut events).await;

    for (set, expected) in [(Some(FILES_TOO), FILES_TOO), (None, Access::default())] {
        host.host.set_remembered(&address, set).unwrap();
        let session = connect(&guest, &url, host.address(), Some("correct horse"))
            .await
            .unwrap();
        assert_eq!(session.access, expected);
        while !matches!(next(&mut events).await, Seen::Connected) {}
        leave(session, &mut events).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn allow_and_trust_on_a_request_that_is_gone_trusts_nobody() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();
    let attempt = connect(&guest, &url, host.address(), None);
    let answer = async {
        let Seen::Request(id, code) = next(&mut events).await else {
            panic!("expected a request");
        };
        host.host.end_sessions();
        assert!(host
            .host
            .decide(id, Some(EVERYTHING), Keep::Trusted, &code)
            .is_err());
    };
    assert!(tokio::join!(attempt, answer).0.is_err());
    let kept = host.store.load();
    assert!(kept.trusted.is_empty() && kept.permissions.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_saved_password_does_not_stop_asking_once_passwords_are_off() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    let number = host.number(&url).await;
    let mut events = host.events();
    let session = guest
        .first(&url, &number, Some("correct horse"), true, &host)
        .await
        .unwrap();
    leave(session, &mut events).await;
    host.store.set_unattended(false, None).unwrap();

    // Typed now, it is still refused: the person expected a password to work.
    let typed = guest.dial(&url, &number, Some("correct horse"), true).await;
    assert!(refusal(typed).await.contains("turned off"));

    // Nor does the saved one turn into a request by itself.
    let said = refusal(guest.dial(&url, &number, None, false).await).await;
    assert!(said.contains("turned off"), "{said}");
    assert!(events.try_recv().is_err(), "nobody was asked");

    let asked = respond(&host, events, true);
    let session = guest.ask(&url, &number).await.expect("asked");
    assert!(!session.proved);
    asked.await.unwrap();
    let kept = guest.store.load().saved_peers[0].password.clone();
    assert_eq!(kept.as_deref(), Some("correct horse"));
}

/// Everything that happened so far; none of it may be a question.
fn nobody_asked(events: &mut mpsc::UnboundedReceiver<Seen>) {
    while let Ok(seen) = events.try_recv() {
        assert!(!matches!(seen, Seen::Request(..)), "somebody was asked");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_trusted_computer_can_be_let_in_with_nobody_there() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();
    let address = guest.address().to_string();
    assert!(host.host.set_unasked(&address, true).is_err(), "a stranger");

    // Ticked in the request. It counts only with the right code.
    let attempt = connect(&guest, &url, host.address(), None);
    let answer = async {
        let Seen::Request(id, code) = next(&mut events).await else {
            panic!("expected a request");
        };
        let decide = |typed: &str| host.host.decide(id, Some(FILES_TOO), Keep::Unasked, typed);
        assert!(decide(&not(&code)).is_err());
        assert!(!host.store.load().lets_in_alone(&address));
        decide(&code).unwrap();
    };
    let session = tokio::join!(attempt, answer).0.expect("accepted");
    assert!(session.asked);
    leave(session, &mut events).await;

    // Now it comes in by itself, with what it was given, and is recorded.
    let mut session = connect(&guest, &url, host.address(), None).await.unwrap();
    assert!(!session.asked && !session.proved);
    assert_eq!(session.access, FILES_TOO);
    session.next_frame().await.expect("a picture");
    leave(session, &mut events).await;
    nobody_asked(&mut events);
    let how = host_history(&host)[0].how;
    assert_eq!(how, ajna_remote_lib::history::How::Unasked);

    // Another computer is still asked about.
    let other = computer(&url).await;
    let attempt = connect(&other, &url, host.address(), None);
    let decline = async {
        let Seen::Request(id, code) = next(&mut events).await else {
            panic!("a stranger is asked about");
        };
        host.host.answer(id, false, &code);
    };
    assert!(tokio::join!(attempt, decline).0.is_err());

    // Taken back, it is asked about again.
    host.host.set_unasked(&address, false).unwrap();
    while events.try_recv().is_ok() {}
    let answered = respond(&host, events, true);
    let session = connect(&guest, &url, host.address(), None).await.unwrap();
    assert!(session.asked);
    let mut events = answered.await.unwrap();
    leave(session, &mut events).await;

    // Connections switched off, or the computer blocked, come first.
    host.host.set_unasked(&address, true).unwrap();
    host.store.update(|c| c.accepting = false).unwrap();
    let said = refusal(connect(&guest, &url, host.address(), None).await).await;
    assert!(said.contains("not accepting"), "{said}");
    host.store.update(|c| c.accepting = true).unwrap();
    host.host.block(&address).unwrap();
    assert!(connect(&guest, &url, host.address(), None).await.is_err());
    host.host.unblock(&address).unwrap();
    assert!(!host.store.load().lets_in_alone(&address));
    nobody_asked(&mut events);
}

fn host_history(host: &Computer) -> Vec<ajna_remote_lib::history::Visit> {
    ajna_remote_lib::history::History::new(host.store.dir())
        .list()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_saved_password_does_not_get_in_the_way_of_coming_in_alone() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    let number = host.number(&url).await;
    let mut events = host.events();
    let session = guest
        .first(&url, &number, Some("correct horse"), true, &host)
        .await
        .unwrap();
    leave(session, &mut events).await;
    let address = guest.address().to_string();
    let secret = ajna_remote_lib::totp::new_secret();
    host.store
        .update(|c| {
            c.trusted.push(address.clone());
            c.two_factor = Some(secret);
        })
        .unwrap();
    let said = refusal(guest.dial(&url, &number, None, false).await).await;
    assert!(said.contains("authenticator"), "{said}");

    // The saved password goes along, and no code is wanted with it.
    host.host.set_unasked(&address, true).unwrap();
    let session = guest.dial(&url, &number, None, false).await.unwrap();
    leave(session, &mut events).await;

    // Passwords off: once the person goes on without one, it is not offered
    // again, so the time after needs nothing.
    host.store.set_unattended(false, None).unwrap();
    assert!(guest.dial(&url, &number, None, false).await.is_err());
    let session = guest.ask(&url, &number).await.unwrap();
    assert!(!session.asked);
    leave(session, &mut events).await;
    assert_eq!(guest.store.load().saved_peers[0].password, None);
    let session = guest.dial(&url, &number, None, false).await.unwrap();
    leave(session, &mut events).await;
    nobody_asked(&mut events);
}

#[tokio::test(flavor = "multi_thread")]
async fn damaged_settings_are_reported_to_the_person_there() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();
    std::fs::write(host.dir.join("config.json"), "{").unwrap();
    let said = refusal(connect(&guest, &url, host.address(), None).await).await;
    assert!(said.contains("not accepting"), "{said}");
    assert!(matches!(next(&mut events).await, Seen::Problem(p) if p.contains("cannot be read")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_flood_of_chat_is_cut_down() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();
    let mut session = allowed(&url, &host, &guest, &mut events, EVERYTHING).await;
    let mut messages = session.messages.take().unwrap();
    for n in 0..200 {
        session
            .input
            .send(Control::Chat {
                text: n.to_string(),
            })
            .unwrap();
    }
    loop {
        if let Control::Notice { text } = message(&mut messages).await {
            assert!(text.contains("too fast"), "{text}");
            break;
        }
    }
    settle().await;
    let mut shown = 0;
    while let Ok(event) = events.try_recv() {
        shown += usize::from(matches!(event, Seen::Chat(_)));
    }
    assert!((10..20).contains(&shown), "{shown}");
}

#[tokio::test(flavor = "multi_thread")]
async fn many_silent_strangers_do_not_shut_everyone_else_out() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    let mut held = Vec::new();
    for _ in 0..24 {
        let anyone = Identity::from_seed([11; 32]);
        let endpoint = net::bind(iroh::SecretKey::generate().to_bytes(), &anyone, Some(&url))
            .await
            .unwrap();
        let conn = endpoint
            .connect(net::dial_address(host.endpoint.id(), Some(&url)), ALPN)
            .await
            .unwrap();
        let (mut send, recv) = conn.open_bi().await.unwrap();
        send.write_all(&[0]).await.unwrap();
        held.push((endpoint, conn, send, recv));
    }
    let result = connect(&guest, &url, host.address(), Some("correct horse")).await;
    assert!(result.is_ok(), "{:?}", result.err());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_host_keeps_a_history_of_who_connected() {
    use ajna_remote_lib::history::{History, How};
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    let history = History::new(host.store.dir());
    let mut events = host.events();

    let session = accepted(&url, &host, &guest, &mut events, WATCH_ONLY, false).await;
    while !matches!(next(&mut events).await, Seen::Connected) {}
    let running = history.list().unwrap().remove(0);
    assert_eq!((running.how, running.ended), (How::Accepted, None));
    assert_eq!(running.allowed, WATCH_ONLY);
    host.host.set_session_access(FILES_TOO).unwrap();
    host.host.set_session_access(WATCH_ONLY).unwrap();
    leave(session, &mut events).await;

    // Taken away during the session, so not given back.
    let session = connect(&guest, &url, host.address(), Some("correct horse"))
        .await
        .unwrap();
    leave(session, &mut events).await;

    let visits = history.list().unwrap();
    assert_eq!(visits.len(), 2);
    assert_eq!(visits[0].how, How::Password);
    let first = &visits[1];
    assert_eq!(first.address, guest.address().to_string());
    assert_eq!(first.allowed, FILES_TOO, "all that was ever allowed");
    assert!(first.ended.unwrap() >= first.started);
    history.clear().unwrap();
    assert!(history.list().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_computer_is_disconnected_and_refused_without_a_prompt() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    let mut events = host.events();
    let address = guest.address().to_string();
    let mut session = accepted(&url, &host, &guest, &mut events, EVERYTHING, true).await;
    session.next_frame().await.expect("a picture");

    assert!(host.host.block("nonsense").is_err());
    host.host.block(&address).unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while session.next_frame().await.is_some() {}
    })
    .await
    .expect("disconnected");
    assert!(!session.dropped().await, "not to be reconnected");
    while !matches!(next(&mut events).await, Seen::Disconnected) {}
    let kept = host.store.load();
    assert_eq!(kept.blocked.len(), 1);
    assert!(kept.trusted.is_empty() && kept.permissions.is_empty());

    for password in [None, Some("correct horse")] {
        let said = refusal(connect(&guest, &url, host.address(), password).await).await;
        assert!(said.contains("from you"), "{said}");
    }
    while let Ok(event) = events.try_recv() {
        assert!(!matches!(event, Seen::Request(..)), "nobody is asked");
    }

    host.host.unblock(&address).unwrap();
    accepted(&url, &host, &guest, &mut events, EVERYTHING, false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn listings_say_when_a_file_was_changed() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let when = std::time::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    std::fs::File::create(host.files.join("old.txt"))
        .unwrap()
        .set_modified(when)
        .unwrap();
    let mut events = host.events();
    let session = allowed(&url, &host, &guest, &mut events, EVERYTHING).await;
    let remote = files::remote_list(&session.conn, None).await.unwrap();
    let local = files::list(Some(&host.files), None).await.unwrap();
    for listing in [remote, local] {
        assert_eq!(listing.entries[0].modified, 1_600_000_000);
    }
}

// --- A password is never given up for a click. ---

/// A computer with the right identity that does not know the password: it says
/// it is asking somebody, then lets the viewer in.
#[derive(Clone)]
struct Impostor(Arc<Identity>);

impl std::fmt::Debug for Impostor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Impostor")
    }
}

impl iroh::protocol::ProtocolHandler for Impostor {
    async fn accept(
        &self,
        conn: iroh::endpoint::Connection,
    ) -> Result<(), iroh::protocol::AcceptError> {
        use ajna_remote_lib::identity::{transcript, Role};
        use ajna_remote_lib::protocol::{read_msg, write_frame, write_msg, PROTO_VER};
        let (mut send, mut recv) = conn.accept_bi().await?;
        let _hello = read_msg(&mut recv).await;
        let ours = self
            .0
            .prove(&transcript(&conn, Role::Host).unwrap())
            .unwrap();
        let proof = Control::HostProof {
            key: ours.key,
            signature: ours.signature,
            nonce: ajna_remote_lib::identity::nonce().0,
            salt: Some("c29tZXNhbHQ".into()),
        };
        let _ = write_msg(&mut send, &proof).await;
        let _auth = read_msg(&mut recv).await;
        let _ = write_msg(&mut send, &Control::Waiting).await;
        let welcome = Control::Welcome {
            ver: PROTO_VER,
            proof: None,
            allowed: EVERYTHING,
        };
        let _ = write_msg(&mut send, &welcome).await;
        if let Ok(mut media) = conn.open_uni().await {
            let _ = write_frame(&mut media, 0, 1, 1, 0, &[0]).await;
            conn.closed().await;
        }
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_that_cannot_prove_the_password_is_not_accepted_on_a_click() {
    let server = Server::start();
    let url = server.url.clone();
    let (mut host, guest) = (computer(&url).await, computer(&url).await);
    let endpoint = net::bind(
        iroh::SecretKey::generate().to_bytes(),
        &host.identity,
        Some(&url),
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(10), endpoint.online())
        .await
        .expect("online");
    host._router = Router::builder(endpoint.clone())
        .accept(ALPN, Impostor(host.identity.clone()))
        .spawn();
    host.endpoint = endpoint;
    let attempt = connect(&guest, &url, host.address(), Some("correct horse")).await;
    let reason = refusal(attempt).await;
    assert!(reason.contains("did not prove"), "{reason}");
}

// --- The check code has to be typed by the person who accepts. ---

/// A six-digit code that is not `code`.
fn not(code: &str) -> String {
    let n: u32 = code.replace(' ', "").parse().unwrap();
    format!("{:06}", (n + 1) % 1_000_000)
}

/// Ask by click, and let `answer` decide what the person there types.
async fn asked(
    url: &At,
    host: &Computer,
    guest: &Computer,
    events: &mut mpsc::UnboundedReceiver<Seen>,
    answer: impl FnOnce(&Host, u64, &str),
) -> Result<viewer::Session, String> {
    let attempt = connect(guest, url, host.address(), None);
    let person = async {
        loop {
            if let Seen::Request(id, code) = next(events).await {
                answer(&host.host, id, &code);
                break;
            }
        }
    };
    tokio::join!(attempt, person).0
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_is_let_in_without_the_code_typed_correctly() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();

    let session = asked(&url, &host, &guest, &mut events, |host, id, code| {
        let allow = |typed: &str| host.decide(id, Some(EVERYTHING), Keep::Trusted, typed);
        for typed in ["", "123", &not(code)] {
            assert!(allow(typed).is_err(), "{typed:?}");
        }
        // However it is spaced.
        allow(&code.replace(' ', "-")).expect("the right code");
    })
    .await
    .expect("accepted");
    leave(session, &mut events).await;

    // Now trusted: no code to type.
    let session = asked(&url, &host, &guest, &mut events, |host, id, _| {
        host.decide(id, Some(EVERYTHING), Keep::Nothing, "")
            .expect("trusted");
    })
    .await
    .expect("accepted");
    leave(session, &mut events).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_few_wrong_codes_decline_the_request() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let mut events = host.events();
    let attempt = asked(&url, &host, &guest, &mut events, |host, id, code| {
        for _ in 0..3 {
            assert!(host
                .decide(id, Some(EVERYTHING), Keep::Trusted, &not(code))
                .is_err());
        }
        let late = host.decide(id, Some(EVERYTHING), Keep::Trusted, code);
        assert!(late.is_err(), "the right code came too late");
    });
    let said = refusal(attempt.await).await;
    assert!(said.contains("not accepted"), "{said}");
    assert!(host.store.load().trusted.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_viewer_is_told_when_the_screen_cannot_be_recorded() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.screen.state.lock().unwrap().no_view = true;
    let mut events = host.events();
    let mut session = allowed(&url, &host, &guest, &mut events, EVERYTHING).await;
    let mut messages = session.messages.take().unwrap();
    assert!(matches!(
        message(&mut messages).await,
        Control::Screens { .. }
    ));
    let told = message(&mut messages).await;
    assert!(matches!(told, Control::Notice { text } if text.contains("Screen Recording")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_private_clipboard_is_not_handed_over_when_asked_for() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    {
        let mut state = host.screen.state.lock().unwrap();
        state.clipboard = "hunter2".into();
        state.private_clipboard = true;
    }
    let mut events = host.events();
    let mut session = allowed(&url, &host, &guest, &mut events, EVERYTHING).await;
    let mut messages = session.messages.take().unwrap();
    assert!(matches!(
        message(&mut messages).await,
        Control::Screens { .. }
    ));
    session.input.send(Control::ClipboardGet).unwrap();
    let told = message(&mut messages).await;
    assert!(
        matches!(told, Control::Notice { text } if text.contains("private")),
        "refused"
    );
}

// --- Downgrade, imitation, changed keys and wrong codes are all refused. ---

/// Where the person connecting types, as the app wires it up.
struct Typing {
    wanted: mpsc::UnboundedReceiver<()>,
    say: mpsc::Sender<(String, oneshot::Sender<bool>)>,
}

impl Typing {
    fn new() -> (viewer::ReadBack, Self) {
        let (say, typed) = mpsc::channel(1);
        let (ask, wanted) = mpsc::unbounded_channel();
        let check = viewer::ReadBack {
            wanted: Box::new(move || {
                let _ = ask.send(());
            }),
            typed,
        };
        (check, Self { wanted, say })
    }

    async fn wanted(&mut self) {
        tokio::time::timeout(Duration::from_secs(20), self.wanted.recv())
            .await
            .expect("asked for the code")
            .expect("still connecting");
    }

    async fn enter(&self, code: &str) -> bool {
        let (say, answer) = oneshot::channel();
        self.say
            .send((code.to_string(), say))
            .await
            .expect("waiting");
        answer.await.expect("an answer")
    }
}

/// Allow the request and give back the code the host then shows.
async fn allow_and_read(host: &Computer, events: &mut mpsc::UnboundedReceiver<Seen>) -> String {
    loop {
        if let Seen::Request(id, code) = next(events).await {
            assert!(host.host.answer(id, true, &code));
            break;
        }
    }
    loop {
        if let Seen::ReadBack(Some(code)) = next(events).await {
            return code;
        }
    }
}

fn nothing_happened(events: &mut mpsc::UnboundedReceiver<Seen>) {
    while let Ok(seen) = events.try_recv() {
        assert!(
            !matches!(seen, Seen::Request(..) | Seen::Connected),
            "{seen:?}"
        );
    }
}

fn number_of(number: &str) -> client::Dial {
    client::Dial {
        target: number.into(),
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_first_time_the_code_is_confirmed_at_both_ends() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let number = host.number(&url).await;
    let mut events = host.events();

    let (check, mut typing) = Typing::new();
    let attempt = guest.connect_as(&url, number_of(&number), Some(check));
    let people = async {
        let back = allow_and_read(&host, &mut events).await;
        typing.wanted().await;
        assert!(
            guest.store.load().saved_peers.is_empty(),
            "nothing kept yet"
        );
        assert!(!typing.enter(&not(&back)).await);
        assert!(typing.enter(&back).await);
    };
    let (session, ()) = tokio::join!(attempt, people);
    let mut session = session.expect("both confirmed");
    session.next_frame().await.expect("a picture");
    // The code leaves their screen once it has been typed.
    while !matches!(next(&mut events).await, Seen::ReadBack(None)) {}
    leave(session, &mut events).await;

    // The keys are remembered: the second time there is nothing to type back.
    let answered = respond(&host, events, true);
    let session = guest.dial(&url, &number, None, false).await;
    session.expect("pinned");
    let mut events = answered.await.unwrap();
    assert!(!matches!(events.try_recv(), Ok(Seen::ReadBack(Some(_)))));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_code_read_back_closes_the_connection() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let number = host.number(&url).await;
    let mut events = host.events();

    let (check, mut typing) = Typing::new();
    let attempt = guest.connect_as(&url, number_of(&number), Some(check));
    let people = async {
        let back = allow_and_read(&host, &mut events).await;
        typing.wanted().await;
        for _ in 0..3 {
            assert!(!typing.enter(&not(&back)).await);
        }
    };
    let (session, ()) = tokio::join!(attempt, people);
    assert_eq!(refusal(session).await, viewer::WRONG_CODE);
    assert!(guest.store.load().saved_peers.is_empty(), "not pinned");
}

/// The server points a number at another computer, which lets anyone in. The
/// person connecting is talking to the owner of the real one.
#[tokio::test(flavor = "multi_thread")]
async fn a_computer_the_server_made_up_is_not_accepted() {
    let server = Server::start();
    let url = server.url.clone();
    let (real, fake, guest) = (
        computer(&url).await,
        computer(&url).await,
        computer(&url).await,
    );
    fake.allow_password("not the owner's password");
    let number = fake.number(&url).await;
    let mut events = fake.events();

    // A password, with no code to say which computer: the impostor does not
    // have it, so it cannot prove it does, and is not remembered.
    let said = refusal(guest.dial(&url, &number, Some("correct horse"), true).await).await;
    assert!(said.to_lowercase().contains("password"), "{said}");
    assert!(guest.store.load().saved_peers.is_empty());
    // With the real computer's code: it is not that one.
    let said = refusal(
        guest
            .first(&url, &number, Some("correct horse"), true, &real)
            .await,
    )
    .await;
    assert_eq!(said, client::WRONG_COMPUTER_CODE);
    nothing_happened(&mut events);

    // Asking: the fake accepts, but the owner has no code to read out, so
    // whatever is typed is a guess, and giving up opens nothing.
    let (check, mut typing) = Typing::new();
    let attempt = guest.connect_as(&url, number_of(&number), Some(check));
    let people = async {
        let back = allow_and_read(&fake, &mut events).await;
        typing.wanted().await;
        assert!(!typing.enter(&not(&back)).await);
        drop(typing);
    };
    let (session, ()) = tokio::join!(attempt, people);
    assert_eq!(refusal(session).await, viewer::NO_CODE);
    assert!(guest.store.load().saved_peers.is_empty());
}

/// Unattended access as people expect it: the number and the password.
#[tokio::test(flavor = "multi_thread")]
async fn a_first_connection_needs_only_the_number_and_password() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse battery");
    let number = host.number(&url).await;
    let mut session = guest
        .dial(&url, &number, Some("correct horse battery"), true)
        .await
        .expect("in");
    session.next_frame().await.expect("a picture");
    assert_eq!(
        guest.store.load().saved_peers.len(),
        1,
        "remembered, keys and all"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_address_only_heard_on_the_network_is_not_taken_at_its_word() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    let to = client::Dial {
        target: host.address().to_string(),
        password: Some("correct horse".into()),
        heard: true,
        ..Default::default()
    };
    let said = refusal(guest.connect_as(&url, to, None).await).await;
    assert_eq!(said, client::NEEDS_COMPUTER_CODE);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_is_not_the_pinned_one_is_not_believed() {
    let (server, other) = (Server::start(), Server::start());
    let url = server.url.clone();
    let host = computer(&url).await;
    let number = host.number(&url).await;
    // The same address answering with other keys, as behind a forged
    // certificate.
    let wrong = At {
        url: url.url.clone(),
        key: other.url.key,
    };
    let said = directory::lookup(&wrong, &number).await.unwrap_err();
    assert_eq!(said, directory::NOT_PROVED);
    let said = directory::register(&wrong, &host.key, &host.identity)
        .await
        .unwrap_err();
    assert_eq!(said, directory::NOT_PROVED);
    let said = refusal(host.ask(&wrong, &number).await).await;
    assert_eq!(said, directory::NOT_PROVED);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_known_computer_with_another_identity_key_is_refused_both_ways() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let number = host.number(&url).await;
    // Each has seen the other with a different ML-DSA key: the same transport
    // key, as after it alone was broken.
    let imposed = |real: &Computer| {
        Identity::from_seed([42; 32])
            .address(real.endpoint.id())
            .to_string()
    };
    let remember = |at: &Computer, id: String, label: &str| {
        let label = label.to_string();
        at.store
            .update(|c| {
                c.saved_peers.push(ajna_remote_lib::config::SavedPeer {
                    id,
                    label,
                    ..Default::default()
                })
            })
            .unwrap();
    };

    // The viewer: by number, and by the computer's full address.
    remember(&guest, imposed(&host), &number);
    let said = refusal(guest.ask(&url, &number).await).await;
    assert_eq!(said, client::MOVED);
    let said = refusal(guest.ask(&url, &host.address().to_string()).await).await;
    assert_eq!(said, client::CHANGED);
    let mut events = host.events();
    nothing_happened(&mut events);
    guest.store.update(|c| c.saved_peers.clear()).unwrap();

    // The host: it trusts the guest, which now shows another key.
    host.store
        .update(|c| c.trusted.push(imposed(&guest)))
        .unwrap();
    let said = refusal(connect(&guest, &url, host.address(), None).await).await;
    assert_eq!(said, ajna_remote_lib::protocol::CHANGED_IDENTITY);
    let Seen::Problem(warning) = next(&mut events).await else {
        panic!("the person there is warned");
    };
    assert!(warning.starts_with("Security warning"), "{warning}");
    nothing_happened(&mut events);
}

/// The server keeps the first ML-DSA key it saw for a computer.
#[tokio::test(flavor = "multi_thread")]
async fn a_number_cannot_be_moved_with_the_transport_key_alone() {
    let server = Server::start();
    let url = server.url.clone();
    let host = computer(&url).await;
    let number = host.number(&url).await;
    let other = Identity::from_seed([42; 32]);
    let said = directory::register(&url, &host.key, &other)
        .await
        .unwrap_err();
    assert!(said.contains("409"), "{said}");
    let found = directory::lookup(&url, &number).await.unwrap();
    assert_eq!(found, host.address());
}

async fn send_raw(send: &mut iroh::endpoint::SendStream, message: &serde_json::Value) {
    let body = serde_json::to_vec(message).unwrap();
    let _ = send.write_all(&(body.len() as u32).to_be_bytes()).await;
    let _ = send.write_all(&body).await;
}

/// A host that leaves out, empties or borrows its ML-DSA proof, and records
/// whether the viewer then said anything more.
#[derive(Clone)]
struct Stripped {
    identity: Arc<Identity>,
    how: &'static str,
    heard: mpsc::UnboundedSender<bool>,
}

impl std::fmt::Debug for Stripped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Stripped")
    }
}

impl iroh::protocol::ProtocolHandler for Stripped {
    async fn accept(
        &self,
        conn: iroh::endpoint::Connection,
    ) -> Result<(), iroh::protocol::AcceptError> {
        use ajna_remote_lib::identity::{transcript, Role};
        use ajna_remote_lib::protocol::read_msg;
        let (mut send, mut recv) = conn.accept_bi().await?;
        let _hello = read_msg(&mut recv).await;
        let role = match self.how {
            "reflected" => Role::Viewer,
            _ => Role::Host,
        };
        let ours = self
            .identity
            .prove(&transcript(&conn, role).unwrap())
            .unwrap();
        let mut proof = serde_json::json!({
            "t": "HostProof",
            "key": ours.key,
            "signature": ours.signature,
            "nonce": ajna_remote_lib::identity::nonce().0,
            "salt": "c29tZXNhbHQ",
        });
        let fields = proof.as_object_mut().unwrap();
        match self.how {
            "no signature" => drop(fields.remove("signature")),
            "no key" => drop(fields.remove("key")),
            "empty signature" => drop(fields.insert("signature".into(), "".into())),
            "straight to welcome" => {
                proof = serde_json::json!({
                    "t": "Welcome", "ver": ajna_remote_lib::protocol::PROTO_VER, "allowed": EVERYTHING,
                })
            }
            "an invented refusal" => {
                proof = serde_json::json!({"t": "Reject", "reason": "Call 555 0100 for help."})
            }
            _ => {}
        }
        send_raw(&mut send, &proof).await;
        let more = read_msg(&mut recv).await.is_ok();
        let _ = self.heard.send(more);
        conn.closed().await;
        Ok(())
    }
}

/// A computer at its own address whose connections `handler` answers.
async fn answered_by(
    server: &At,
    identity: &Identity,
    handler: impl iroh::protocol::ProtocolHandler,
) -> (Endpoint, Router) {
    let endpoint = net::bind(
        iroh::SecretKey::generate().to_bytes(),
        identity,
        Some(server),
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(10), endpoint.online())
        .await
        .expect("online");
    let router = Router::builder(endpoint.clone())
        .accept(ALPN, handler)
        .spawn();
    (endpoint, router)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_without_a_valid_identity_proof_is_told_nothing_more() {
    let server = Server::start();
    let url = server.url.clone();
    let guest = computer(&url).await;
    let identity = Arc::new(Identity::from_seed([7; 32]));
    for how in [
        "no signature",
        "no key",
        "empty signature",
        "reflected",
        "straight to welcome",
        "an invented refusal",
        // Sound in itself, by a key that did not sign the TLS handshake.
        "another key",
    ] {
        let (heard, mut more) = mpsc::unbounded_channel();
        let proving = match how {
            "another key" => Arc::new(Identity::from_seed([9; 32])),
            _ => identity.clone(),
        };
        let handler = Stripped {
            identity: proving.clone(),
            how,
            heard,
        };
        let (endpoint, _router) = answered_by(&url, &identity, handler).await;
        let address = proving.address(endpoint.id());
        let said = refusal(connect(&guest, &url, address, Some("correct horse")).await).await;
        assert!(!said.contains("555"), "{how}: {said}");
        if how != "an invented refusal" {
            assert!(said.starts_with("Security warning"), "{how}: {said}");
        }
        let more = tokio::time::timeout(Duration::from_secs(10), more.recv()).await;
        assert_eq!(more.expect(how), Some(false), "{how}: something was sent");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_viewer_without_a_valid_identity_proof_raises_no_question() {
    use ajna_remote_lib::identity::{transcript, Role};
    use ajna_remote_lib::protocol::{read_msg, BAD_HANDSHAKE, BAD_IDENTITY, PROTO_VER};
    let server = Server::start();
    let url = server.url.clone();
    let host = computer(&url).await;
    host.allow_password("correct horse");
    let mut events = host.events();
    let attacker = Identity::from_seed([8; 32]);
    let endpoint = net::bind(
        iroh::SecretKey::generate().to_bytes(),
        &attacker,
        Some(&url),
    )
    .await
    .unwrap();
    // A proof that was good on another connection.
    let mut earlier: Option<(String, String)> = None;
    for how in [
        "no signature",
        "empty signature",
        "as the host",
        "replayed",
        "straight to auth",
        "another key",
    ] {
        let conn = endpoint
            .connect(net::dial_address(host.endpoint.id(), Some(&url)), ALPN)
            .await
            .unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let role = match how {
            "as the host" => Role::Host,
            _ => Role::Viewer,
        };
        let other = Identity::from_seed([9; 32]);
        let proving = if how == "another key" {
            &other
        } else {
            &attacker
        };
        let proof = proving.prove(&transcript(&conn, role).unwrap()).unwrap();
        let (mut key, mut signature) = (proof.key, proof.signature);
        if how == "replayed" {
            (key, signature) = earlier.clone().expect("one before");
        } else {
            earlier.get_or_insert((key.clone(), signature.clone()));
        }
        let mut hello = serde_json::json!({
            "t": "Hello", "commit": "x", "ver": PROTO_VER, "key": key, "signature": signature,
        });
        match how {
            "no signature" => drop(hello.as_object_mut().unwrap().remove("signature")),
            "empty signature" => hello["signature"] = "".into(),
            "straight to auth" => hello = serde_json::json!({"t": "Auth", "nonce": "x"}),
            _ => {}
        }
        send_raw(&mut send, &hello).await;
        let answer = tokio::time::timeout(Duration::from_secs(10), read_msg(&mut recv))
            .await
            .expect(how)
            .expect(how);
        let Control::Reject { reason } = answer else {
            panic!("{how}: {answer:?}");
        };
        assert!(
            reason == BAD_HANDSHAKE || reason == BAD_IDENTITY,
            "{how}: {reason}"
        );
        conn.close(0u32.into(), b"");
        // Failures slow this computer's next answer down.
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    nothing_happened(&mut events);
}

/// The protocol before this one, without these checks, is not spoken at all.
#[tokio::test(flavor = "multi_thread")]
async fn the_previous_protocol_is_not_spoken() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest) = (computer(&url).await, computer(&url).await);
    let address = net::dial_address(host.endpoint.id(), Some(&url));
    let old = tokio::time::timeout(
        Duration::from_secs(20),
        guest.endpoint.connect(address, b"ajna/screenshare/6"),
    )
    .await;
    assert!(!matches!(old, Ok(Ok(_))));
}

/// The server as it runs for real: registration, lookup and relay over TLS, all
/// against the ML-DSA certificate of the pinned key.
#[tokio::test(flavor = "multi_thread")]
async fn two_computers_meet_through_a_server_over_ml_dsa_tls() {
    let folder = std::env::temp_dir().join(format!(
        "screenshare-tls-{}",
        iroh::SecretKey::generate().public().fmt_short()
    ));
    std::fs::create_dir_all(&folder).unwrap();
    let mut child = Command::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../server/target/release/relay-server"
    ))
    .args(["--https-port", "0", "--http-port", "0", "--quic-port", "0"])
    .args(["--directory", "numbers.txt"])
    .current_dir(&folder)
    .stdout(Stdio::piped())
    .spawn()
    .expect("build the server first");
    let mut out = BufReader::new(child.stdout.take().expect("piped"));
    let (mut key, mut line) = (String::new(), String::new());
    out.read_line(&mut key).expect("its key");
    out.read_line(&mut line).expect("where it listens");
    // Stopped and cleared away however the test ends.
    let _server = Server {
        child,
        port: 0,
        numbers: folder.join("numbers.txt"),
        url: net::parse_server(Some(net::LIVE_SERVER)).unwrap().unwrap(),
    };
    let key = key.trim().strip_prefix("server key ").expect("its key");
    let port: u16 = line
        .split(',')
        .next()
        .and_then(|l| l.rsplit(':').next())
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("unexpected server output: {line}"));
    let url = net::parse_server(Some(&format!("https://localhost:{port}#{key}")))
        .unwrap()
        .unwrap();

    // Going online is a relay connection, so this is the relay's TLS too.
    let (host, guest) = (computer(&url).await, computer(&url).await);
    host.allow_password("correct horse");
    let number = host.number(&url).await;
    let mut session = guest
        .first(&url, &number, Some("correct horse"), false, &host)
        .await
        .unwrap();
    session.next_frame().await.expect("a picture");

    // Expecting another key, neither requests nor the relay get anywhere.
    let other = At {
        url: url.url.clone(),
        key: [7; 32],
    };
    let identity = Identity::from_seed([13; 32]);
    let transport = iroh::SecretKey::generate();
    let said = directory::register(&other, &transport, &identity)
        .await
        .unwrap_err();
    assert_eq!(said, "Could not reach the server.");
    let endpoint = net::bind(transport.to_bytes(), &identity, Some(&other))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(5), endpoint.online())
            .await
            .is_err(),
        "a relay with another key was used"
    );
}

// --- Who is online, and coming back to a session. ---

/// What the app does every minute.
async fn announce(computer: &Computer, server: &At) {
    let watchers = computer.store.load().watchers();
    directory::announce(server, &computer.key, &computer.identity, &watchers)
        .await
        .expect("announced");
}

/// Whether `who` is told that `computer` is online.
async fn sees(who: &Computer, server: &At, computer: &Computer) -> bool {
    let tag = identity::presence_tag(&computer.address());
    directory::online(server, &who.key, &who.identity, std::slice::from_ref(&tag))
        .await
        .expect("an answer signed by the server")
        == [tag]
}

#[tokio::test(flavor = "multi_thread")]
async fn online_is_told_only_to_computers_that_were_let_in() {
    let mut server = Server::start();
    let url = server.url.clone();
    let (host, guest, stranger) = (
        computer(&url).await,
        computer(&url).await,
        computer(&url).await,
    );
    let number = host.number(&url).await;
    // Knowing the number is not enough, before or after.
    announce(&host, &url).await;
    assert!(!sees(&guest, &url, &host).await);

    let mut events = host.events();
    let asked = async {
        let Seen::Request(id, code) = next(&mut events).await else {
            panic!("asked");
        };
        host.host.answer(id, true, &code);
    };
    let (session, ()) = tokio::join!(guest.first(&url, &number, None, false, &host), asked);
    let session = session.expect("let in");
    until("it is noted", || !host.store.load().accepted.is_empty()).await;
    session.conn.close(0u32.into(), b"");

    announce(&host, &url).await;
    assert!(sees(&guest, &url, &host).await);
    assert!(!sees(&stranger, &url, &host).await);
    // Only the one let in, not the other way round.
    assert!(!sees(&host, &url, &guest).await);

    // Switched off, then on; then blocked.
    host.store.update(|c| c.hide_online = true).unwrap();
    announce(&host, &url).await;
    assert!(!sees(&guest, &url, &host).await);
    host.store.update(|c| c.hide_online = false).unwrap();
    announce(&host, &url).await;
    assert!(sees(&guest, &url, &host).await);

    // A restarted server has forgotten, until the next heartbeat.
    server.restart();
    assert!(!sees(&guest, &url, &host).await);
    announce(&host, &url).await;
    assert!(sees(&guest, &url, &host).await);

    host.host.block(&guest.address().to_string()).unwrap();
    assert!(host.store.load().watchers().is_empty());
    announce(&host, &url).await;
    assert!(!sees(&guest, &url, &host).await);
}

/// The viewer comes back while the host still holds its old session, as after
/// sleeping or changing networks.
#[tokio::test(flavor = "multi_thread")]
async fn a_computer_that_comes_back_takes_over_its_own_session_and_nobody_elses() {
    let server = Server::start();
    let url = server.url.clone();
    let (host, guest, other) = (
        computer(&url).await,
        computer(&url).await,
        computer(&url).await,
    );
    host.allow_password("correct horse battery");
    let password = Some("correct horse battery");
    let number = host.number(&url).await;
    let mut old = guest
        .first(&url, &number, password, true, &host)
        .await
        .expect("in");
    old.next_frame().await.expect("a picture");

    let refused = other.first(&url, &number, password, false, &host).await;
    assert!(refusal(refused).await.contains("already in a session"));
    assert!(old.conn.close_reason().is_none(), "still there");

    let mut again = guest
        .dial(&url, &number, None, false)
        .await
        .expect("back in with the saved password");
    again.next_frame().await.expect("a picture");
    tokio::time::timeout(Duration::from_secs(10), async {
        while old.next_frame().await.is_some() {}
    })
    .await
    .expect("the old one ends");

    // By a person's click too, for one with no password.
    let mut events = host.events();
    let clicked = async {
        loop {
            if let Seen::Request(id, code) = next(&mut events).await {
                host.host.answer(id, true, &code);
                break;
            }
        }
    };
    let (third, ()) = tokio::join!(guest.ask(&url, &number), clicked);
    third
        .expect("asked and let back in")
        .next_frame()
        .await
        .expect("a picture");
}
