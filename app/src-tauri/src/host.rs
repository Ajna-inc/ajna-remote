//! Being connected to: verify the viewer, get consent, stream, apply input.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::EndpointId;
use tokio::sync::mpsc::Sender;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::auth::{self, Approvals, AuthGate};
use crate::client;
use crate::clipboard;
use crate::config::{Blocked, Config, Store};
use crate::desktop::{Desktop, InputSink};
use crate::direct;
use crate::directory;
use crate::files;
use crate::guard::{self, Guard, Verdict};
use crate::history::{self, History, How, Visit};
use crate::identity::{self, Address, Identity, Proof, Role};
use crate::net::Server;
use crate::password;
use crate::protocol::{
    self, Access, Control, BAD_HANDSHAKE, BAD_IDENTITY, BLOCKED, BUSY, CHANGED_IDENTITY,
    NOT_ACCEPTED, NOT_ACCEPTING, ONLY_TRUSTED, OTHER_VERSION, PROTO_VER,
};
use crate::stream::{self, Wanted};
use crate::totp;
use crate::viewer::PASSWORD_OFF;

/// File operations one session may have open at once.
const MAX_TRANSFERS: usize = 4;
/// Input waiting to be applied; more than this and the viewer has to wait.
const INPUT_QUEUE: usize = 256;
/// The most characters one typed message can put in.
const MAX_TYPED: usize = 200;
/// How long a peer gets for each step of the handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Computers that may be signing in at once. Past this the oldest is dropped,
/// so that ones saying nothing cannot shut others out.
const MAX_SIGNING_IN: usize = 16;
/// Messages to the viewer waiting to be sent; past this whatever makes them
/// waits, so a viewer that reads nothing cannot fill this computer's memory.
const OUTBOUND_QUEUE: usize = 32;
const PAUSED: &str = "Password sign-in is paused there after many wrong passwords. \
    Try again in 15 minutes.";
const PRIVATE_CLIPBOARD: &str =
    "What is on their clipboard is marked private, like a password, so it was not sent.";
const UNREADABLE_MESSAGE: &str =
    "The session was ended: a message from the other computer could not be read.";
/// Wrong codes typed for one request before it is declined.
pub const CODE_ATTEMPTS: u8 = 3;
/// How long the person has to answer before the request is denied.
pub const APPROVAL_TIMEOUT: Duration = Duration::from_secs(45);

/// How often the clipboard is looked at while it is being shared.
pub const CLIPBOARD_EVERY: Duration = Duration::from_millis(700);
/// How long the server has to confirm the number a viewer says is theirs.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);

/// Who is asking or connected, as far as this computer can tell.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Who {
    /// Their full address: what is verified, and what "trusted" refers to.
    pub from: String,
    /// Their number, only if the server says it belongs to that address.
    pub number: Option<String>,
    /// The name the person here gave that computer, if any.
    pub name: Option<String>,
    /// The person here has marked it as trusted.
    pub trusted: bool,
    /// What it was allowed before, if that is remembered: preselect this.
    pub remembered: Option<Access>,
}

/// What to keep about a computer when it is allowed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keep {
    Nothing,
    /// Trust it: next time it needs no check code, but is still asked about.
    Trusted,
    /// Trust it, and from now on let it in with nobody asked.
    Unasked,
}

/// What the host tells its user interface.
pub trait HostEvents: Send + Sync + 'static {
    /// `code` is what the other screen shows. Do not display it here: the person
    /// accepting has to type it from what the viewer tells them.
    fn request(&self, id: u64, who: &Who, code: &str);
    fn request_closed(&self, id: u64);
    /// The viewer is connecting for the first time: the person here reads this
    /// code back to them. `None` once that is done or over.
    fn read_back(&self, code: Option<&str>);
    fn connected(&self, who: &Who, access: Access);
    fn chat(&self, text: &str);
    fn disconnected(&self);
    fn problem(&self, message: &str);
}

pub struct Host {
    /// The newest authenticator time step used, so a code cannot be replayed.
    last_code: Arc<std::sync::Mutex<u64>>,
    desktop: Arc<dyn Desktop>,
    events: Arc<dyn HostEvents>,
    store: Store,
    identity: Arc<Identity>,
    /// This computer's `EndpointId`.
    id: EndpointId,
    approvals: Approvals<Option<Access>>,
    /// The questions on screen.
    asking: Mutex<HashMap<u64, Asking>>,
    /// Messages to whoever is viewing now.
    outbound: Mutex<Option<Sender<Control>>>,
    gate: AuthGate,
    /// Computers that signed in with the password since the app started; a
    /// pause brought on by strangers does not apply to them.
    known: Mutex<HashSet<String>>,
    busy: AtomicUsize,
    sessions: Mutex<CancellationToken>,
    /// Who holds the viewer slot, and how to disconnect them alone.
    holder: Mutex<Option<(String, CancellationToken)>>,
    signing_in: SigningIn,
    /// The current session; changing its permissions takes effect at once.
    live: Mutex<Option<Live>>,
    /// Permissions changed during a session, kept while the app runs so that
    /// connecting again does not bring back what was taken away.
    changed: Mutex<HashMap<String, Access>>,
    /// Where viewers' numbers are confirmed.
    server: OnceLock<Server>,
}

/// One question on screen: who it is about and what to preselect.
struct Asking {
    viewer: String,
    preselected: Access,
    /// The check code, which the person here has to be told by the viewer.
    code: String,
    wrong: u8,
}

#[derive(Clone)]
struct Live {
    viewer: String,
    access: Arc<watch::Sender<Access>>,
    /// Its entry in the history.
    visit: Option<u64>,
}

/// Connections not yet given the viewer slot, oldest first, one per computer.
#[derive(Default)]
struct SigningIn(Mutex<Queue>);

/// The last ticket given, and who waits: ticket, computer, how to drop it.
type Queue = (u64, Vec<(u64, String, CancellationToken)>);

impl SigningIn {
    /// The token is cancelled if this one has to make way.
    fn enter(&self, peer: String) -> (u64, CancellationToken) {
        let token = CancellationToken::new();
        let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
        inner.1.retain(|(_, other, old)| {
            let same = *other == peer;
            if same {
                old.cancel();
            }
            !same
        });
        if inner.1.len() >= MAX_SIGNING_IN {
            inner.1.remove(0).2.cancel();
        }
        inner.0 += 1;
        let ticket = inner.0;
        inner.1.push((ticket, peer, token.clone()));
        (ticket, token)
    }

    fn leave(&self, ticket: u64) {
        let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
        inner.1.retain(|(t, ..)| *t != ticket);
    }
}

struct Entered<'a>(&'a SigningIn, u64);

impl Drop for Entered<'_> {
    fn drop(&mut self) {
        self.0.leave(self.1);
    }
}

/// A viewer that may see the screen.
struct Admitted<'a> {
    who: Who,
    /// The code to show for the viewer, if it asked.
    read_back: Option<String>,
    proof: Option<String>,
    access: Access,
    how: How,
    _slot: Slot<'a>,
}

/// Holds the single viewer slot; released on drop.
struct Slot<'a>(&'a AtomicUsize);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.store(0, Ordering::SeqCst);
    }
}

/// Stops the capture thread on every exit path.
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Takes the code off the screen when dropped.
struct ReadingBack(Arc<dyn HostEvents>);

impl Drop for ReadingBack {
    fn drop(&mut self) {
        self.0.read_back(None);
    }
}

/// Closes the prompt on every exit path, including a viewer who gives up.
struct Prompt<'a> {
    host: &'a Host,
    id: u64,
}

impl Drop for Prompt<'_> {
    fn drop(&mut self) {
        self.host.approvals.cancel(self.id);
        if let Ok(mut asking) = self.host.asking.lock() {
            asking.remove(&self.id);
        }
        self.host.events.request_closed(self.id);
    }
}

async fn receive(recv: &mut RecvStream) -> Option<Control> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, protocol::read_msg(recv))
        .await
        .ok()?
        .ok()
}

/// Say why, and give the message a moment to arrive before closing.
async fn refuse(conn: &Connection, send: &mut SendStream, reason: &str) {
    let message = Control::Reject {
        reason: reason.to_string(),
    };
    if protocol::write_msg(send, &message).await.is_ok() {
        let _ = send.finish();
        let _ = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
    }
}

impl Host {
    pub fn new(
        desktop: Arc<dyn Desktop>,
        events: Arc<dyn HostEvents>,
        store: Store,
        identity: Arc<Identity>,
        id: EndpointId,
    ) -> Arc<Self> {
        Arc::new(Self {
            last_code: Default::default(),
            desktop,
            events,
            store,
            identity,
            id,
            approvals: Approvals::default(),
            asking: Default::default(),
            outbound: Mutex::new(None),
            gate: AuthGate::default(),
            known: Default::default(),
            busy: AtomicUsize::new(0),
            sessions: Mutex::new(CancellationToken::new()),
            holder: Default::default(),
            signing_in: Default::default(),
            live: Mutex::new(None),
            changed: Default::default(),
            server: OnceLock::new(),
        })
    }

    /// Confirm viewers' numbers with this server.
    pub fn use_server(&self, server: Server) {
        let _ = self.server.set(server);
    }

    /// Change what the computer connected now may do. It applies here at once,
    /// whatever the viewer does with the news.
    pub fn set_session_access(&self, access: Access) -> Result<(), String> {
        const NOBODY: &str = "Nobody is connected.";
        let live = self
            .live
            .lock()
            .ok()
            .and_then(|l| l.clone())
            .ok_or(NOBODY)?;
        // The writer passes the change on to the viewer.
        let before = live.access.send_replace(access);
        if let Ok(mut changed) = self.changed.lock() {
            changed.insert(live.viewer.clone(), access);
        }
        if let Some(visit) = live.visit {
            let widened = self.history().widen(visit, access);
            if let Err(e) = widened {
                self.events.problem(&e);
            }
        }
        if access.control && !before.control {
            let outbound = self.outbound.lock().ok().and_then(|o| o.clone());
            if let (Some(outbound), Some(text)) = (outbound, self.desktop.control_blocked()) {
                let _ = outbound.try_send(Control::Notice { text });
            }
        }
        if self.store.load().trusted.contains(&live.viewer) {
            self.store.update(|c| {
                c.permissions.insert(live.viewer.clone(), access);
            })?;
        }
        Ok(())
    }

    /// The person here sets, or with `None` forgets, what a trusted computer
    /// is given. This replaces what was left to it in an earlier session.
    pub fn set_remembered(&self, address: &str, access: Option<Access>) -> Result<(), String> {
        let trusted = |a: &String| a == address;
        if access.is_some() && !self.store.try_load()?.trusted.iter().any(trusted) {
            return Err("Only trusted computers have remembered permissions.".into());
        }
        self.store.update(|c| match access {
            Some(access) => {
                c.permissions.insert(address.to_string(), access);
            }
            None => {
                c.permissions.remove(address);
            }
        })?;
        if let Ok(mut changed) = self.changed.lock() {
            changed.remove(address);
        }
        Ok(())
    }

    /// Let a trusted computer in without asking from now on, or ask again.
    /// Only for one already trusted: that is where its check code was typed.
    pub fn set_unasked(&self, address: &str, on: bool) -> Result<(), String> {
        let trusted = |a: &String| a == address;
        if on && !self.store.try_load()?.trusted.iter().any(trusted) {
            return Err("Only trusted computers can connect without asking.".into());
        }
        self.store.update(|c| {
            if on {
                c.unasked.insert(address.to_string());
            } else {
                c.unasked.remove(address);
            }
        })
    }

    fn history(&self) -> History {
        History::new(self.store.dir())
    }

    /// What was allowed before, if anything is remembered for this computer.
    fn remembered(&self, cfg: &Config, viewer: &str) -> Option<Access> {
        let changed = self
            .changed
            .lock()
            .ok()
            .and_then(|c| c.get(viewer).copied());
        let kept = cfg
            .trusted
            .iter()
            .any(|t| t == viewer)
            .then(|| cfg.permissions.get(viewer).copied())
            .flatten();
        changed.or(kept)
    }

    /// What coming in with nobody asked gets: the default, or what a trusted
    /// computer was last given, never more than was left to it during a
    /// session since the app started.
    fn unattended_access(&self, cfg: &Config, viewer: &str) -> Access {
        let mut access = cfg
            .trusted
            .iter()
            .any(|t| t == viewer)
            .then(|| cfg.permissions.get(viewer).copied())
            .flatten()
            .unwrap_or(cfg.access);
        if let Some(left) = self
            .changed
            .lock()
            .ok()
            .and_then(|c| c.get(viewer).copied())
        {
            access.control &= left.control;
            access.clipboard &= left.clipboard;
            access.files &= left.files;
        }
        access
    }

    /// Refuse this computer from now on, without asking, and disconnect it.
    pub fn block(&self, address: &str) -> Result<(), String> {
        let computer: Address = address.parse()?;
        let known = self
            .history()
            .list()
            .unwrap_or_default()
            .into_iter()
            .find(|v| v.address == address);
        self.store.update(|c| {
            let name = c
                .saved_peers
                .iter()
                .find(|p| p.id == address)
                .map(|p| p.name.clone())
                .filter(|n| !n.is_empty());
            c.blocked.retain(|b| b.address != address);
            c.blocked.push(Blocked {
                address: address.to_string(),
                number: known.and_then(|v| v.number),
                name,
                since: history::now(),
            });
            c.distrust(address);
        })?;
        if let Ok(holder) = self.holder.lock() {
            if let Some((who, cancel)) = holder.as_ref() {
                let theirs = who
                    .parse::<Address>()
                    .is_ok_and(|a| a.id == computer.id || a.fingerprint == computer.fingerprint);
                if theirs {
                    cancel.cancel();
                }
            }
        }
        Ok(())
    }

    pub fn unblock(&self, address: &str) -> Result<(), String> {
        self.store
            .update(|c| c.blocked.retain(|b| b.address != address))
    }

    async fn who(&self, viewer: &Address, claimed: Option<String>) -> Who {
        let from = viewer.to_string();
        let claimed = claimed.and_then(|n| client::as_number(&n));
        let number = match (claimed, self.server.get()) {
            (Some(number), Some(server)) => {
                let found =
                    tokio::time::timeout(LOOKUP_TIMEOUT, directory::lookup(server, &number)).await;
                matches!(found, Ok(Ok(a)) if a.to_string() == from).then_some(number)
            }
            _ => None,
        };
        let cfg = self.store.load();
        let name = cfg
            .saved_peers
            .iter()
            .find(|p| p.id == from)
            .map(|p| p.name.clone())
            .filter(|n| !n.is_empty());
        Who {
            trusted: cfg.trusted.contains(&from),
            remembered: self.remembered(&cfg, &from),
            from,
            number,
            name,
        }
    }

    /// Whether this computer is known here, by the same transport key, with a
    /// different ML-DSA key: someone may be imitating it, having broken the
    /// classical key alone.
    fn identity_changed(&self, cfg: &Config, viewer: &Address) -> bool {
        let history = self.history().list().unwrap_or_default();
        cfg.trusted
            .iter()
            .map(String::as_str)
            .chain(cfg.saved_peers.iter().map(|p| p.id.as_str()))
            .chain(history.iter().map(|v| v.address.as_str()))
            .filter_map(|a| a.parse::<Address>().ok())
            .any(|known| known.id == viewer.id && known.fingerprint != viewer.fingerprint)
    }

    /// The failed-attempt accounting.
    pub fn gate(&self) -> &AuthGate {
        &self.gate
    }

    /// Answer a pending request, allowing what is preselected for it.
    pub fn answer(&self, id: u64, allow: bool, code: &str) -> bool {
        let preselected = self
            .asking
            .lock()
            .ok()
            .and_then(|a| a.get(&id).map(|q| q.preselected));
        let access = allow.then(|| preselected.unwrap_or_else(|| self.store.load().access));
        self.decide(id, access, Keep::Nothing, code).is_ok()
    }

    /// Answer a pending request with these permissions.
    pub fn allow(&self, id: u64, access: Access, code: &str) -> bool {
        self.decide(id, Some(access), Keep::Nothing, code).is_ok()
    }

    /// Answer a pending request: `access` is `None` to decline, and `keep`
    /// is what to remember about the computer asking. To accept a computer that is
    /// not already trusted, `typed` must be the check code it shows. Nothing is
    /// kept unless the request was still open.
    pub fn decide(
        &self,
        id: u64,
        access: Option<Access>,
        keep: Keep,
        typed: &str,
    ) -> Result<(), String> {
        let expired = || "That request has expired.".to_string();
        let trusted = self.store.load().trusted;
        // Held until the answer is given, so that wrong codes are all counted.
        let mut asking = self.asking.lock().map_err(|_| expired())?;
        let question = asking.get_mut(&id).ok_or_else(expired)?;
        let viewer = question.viewer.clone();
        if access.is_some() && !trusted.contains(&viewer) {
            let digits = |s: &str| {
                s.chars()
                    .filter(|c| !c.is_whitespace() && *c != '-')
                    .collect::<String>()
            };
            let typed = digits(typed);
            if typed.len() != 6 || !typed.bytes().all(|b| b.is_ascii_digit()) {
                return Err("Type the 6-digit code they read to you.".into());
            }
            if typed != digits(&question.code) {
                question.wrong += 1;
                if question.wrong < CODE_ATTEMPTS {
                    return Err("That code does not match. Ask them to read it again.".into());
                }
                asking.remove(&id);
                self.approvals.resolve(id, None);
                return Err("Wrong code too many times. The request was declined.".into());
            }
        }
        if !self.approvals.resolve(id, access) {
            return Err(expired());
        }
        drop(asking);
        let Some(access) = access else {
            return Ok(());
        };
        // The person has just said what it may do.
        if let Ok(mut changed) = self.changed.lock() {
            changed.remove(&viewer);
        }
        if keep != Keep::Nothing || self.store.load().trusted.contains(&viewer) {
            self.store.update(|c| {
                if !c.trusted.contains(&viewer) {
                    c.trusted.push(viewer.clone());
                }
                if keep == Keep::Unasked {
                    c.unasked.insert(viewer.clone());
                }
                c.permissions.insert(viewer, access);
            })?;
        }
        Ok(())
    }

    /// Say something to whoever is viewing.
    pub fn send_chat(&self, text: &str) -> Result<(), String> {
        let text = text.chars().take(protocol::MAX_CHAT_CHARS).collect();
        let outbound = self.outbound.lock().ok().and_then(|o| o.clone());
        let outbound = outbound.ok_or("Nobody is connected.")?;
        outbound
            .try_send(Control::Chat { text })
            .map_err(|_| "That was not sent: the other computer is not keeping up.".to_string())
    }

    /// Disconnect whoever is viewing, and withdraw any request still open.
    pub fn end_sessions(&self) {
        self.approvals.clear();
        if let Ok(mut token) = self.sessions.lock() {
            token.cancel();
            *token = CancellationToken::new();
        }
    }

    fn session_token(&self) -> CancellationToken {
        self.sessions
            .lock()
            .map(|t| t.child_token())
            .unwrap_or_default()
    }

    fn take_slot(&self, viewer: &str, cancel: &CancellationToken) -> Option<Slot<'_>> {
        self.busy
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
            .ok()?;
        if let Ok(mut holder) = self.holder.lock() {
            *holder = Some((viewer.to_string(), cancel.clone()));
        }
        Some(Slot(&self.busy))
    }

    /// Whether the computer now viewing is `viewer`.
    fn held_by(&self, viewer: &str) -> bool {
        self.holder
            .lock()
            .is_ok_and(|h| h.as_ref().is_some_and(|(who, _)| who == viewer))
    }

    /// The viewer slot for a computer that has proved who it is. A session it
    /// still holds is one it has lost (it slept, or changed networks) and is
    /// ended to make way for this one.
    async fn claim_slot(&self, viewer: &str, cancel: &CancellationToken) -> Option<Slot<'_>> {
        if self.busy.load(Ordering::SeqCst) != 0 && self.held_by(viewer) {
            if let Ok(holder) = self.holder.lock() {
                if let Some((_, old)) = holder.as_ref() {
                    old.cancel();
                }
            }
            for _ in 0..100 {
                if self.busy.load(Ordering::SeqCst) == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        self.take_slot(viewer, cancel)
    }

    /// Ask the person at this computer. Ends early if the viewer leaves.
    async fn ask(&self, conn: &Connection, who: &Who, code: &str) -> Option<Access> {
        let (id, answer) = self.approvals.create();
        let _prompt = Prompt { host: self, id };
        let preselected = who.remembered.unwrap_or_else(|| self.store.load().access);
        if let Ok(mut asking) = self.asking.lock() {
            asking.insert(
                id,
                Asking {
                    viewer: who.from.clone(),
                    preselected,
                    code: code.to_string(),
                    wrong: 0,
                },
            );
        }
        self.events.request(id, who, code);
        tokio::select! {
            answer = tokio::time::timeout(APPROVAL_TIMEOUT, answer) => answer.ok()?.ok()?,
            _ = conn.closed() => None,
        }
    }

    /// Handshake and consent. `Ok` means the viewer may see the screen. The
    /// viewer slot is taken only for a person to be asked, or once the
    /// password has been proved: saying nothing holds nothing.
    async fn admit<'a>(
        &'a self,
        conn: &Connection,
        send: &mut SendStream,
        recv: &mut RecvStream,
        cancel: &CancellationToken,
        entered: &Entered<'_>,
    ) -> Result<Admitted<'a>, String> {
        let cfg = match self.store.try_load() {
            Ok(cfg) => cfg,
            Err(e) => {
                // Otherwise the person here only sees "not accepting".
                self.events.problem(&e);
                return Err(NOT_ACCEPTING.into());
            }
        };
        if !cfg.accepting {
            return Err(NOT_ACCEPTING.into());
        }

        // Who is this? A valid post-quantum signature over this very session.
        let Some(Control::Hello {
            commit,
            ver,
            key,
            signature,
        }) = receive(recv).await
        else {
            return Err(BAD_HANDSHAKE.into());
        };
        if ver != PROTO_VER {
            return Err(OTHER_VERSION.into());
        }
        let proof = Proof { key, signature };
        let fingerprint =
            identity::verify_peer(conn, &proof, &identity::transcript(conn, Role::Viewer)?)
                .ok_or(BAD_IDENTITY)?;
        let viewer = Address {
            id: conn.remote_id(),
            fingerprint,
        };

        if cfg.blocks(&viewer) {
            return Err(BLOCKED.into());
        }
        if self.identity_changed(&cfg, &viewer) {
            self.events.problem(
                "Security warning: a computer you know tried to connect with a different \
                 identity key and was refused. It may be an imitation. If you know its \
                 owner reinstalled it, remove it from your trusted computers, saved \
                 computers and history.",
            );
            return Err(CHANGED_IDENTITY.into());
        }
        if cfg.only_trusted && !cfg.trusted.contains(&viewer.to_string()) {
            return Err(ONLY_TRUSTED.into());
        }

        let viewer_binding = identity::transcript(conn, Role::Viewer)?;
        let host_binding = identity::transcript(conn, Role::Host)?;
        let ours = self.identity.prove(&host_binding)?;
        let stored = cfg
            .unattended_password_hash
            .as_deref()
            .filter(|_| cfg.unattended_enabled)
            .and_then(password::stored);
        let (our_nonce, _) = identity::nonce();
        protocol::write_msg(
            send,
            &Control::HostProof {
                nonce: our_nonce.clone(),
                key: ours.key,
                signature: ours.signature,
                salt: stored.as_ref().map(|s| s.salt.clone()),
            },
        )
        .await
        .map_err(|e| e.to_string())?;

        let Some(Control::Auth {
            nonce,
            pake,
            number,
            check_back,
        }) = receive(recv).await
        else {
            return Err(BAD_HANDSHAKE.into());
        };
        if identity::commit(&nonce) != commit {
            return Err(BAD_IDENTITY.into());
        }
        let ourselves = self.identity.address(self.id);
        let codes = identity::check_codes(conn, &nonce, &our_nonce, &viewer, &ourselves)?;

        let peer = conn.remote_id().to_string();
        if let Some(left) = self.gate.locked_for(&peer, Instant::now()) {
            return Err(format!(
                "Too many failed attempts. Try again in {} minutes.",
                left.as_secs() / 60 + 1
            ));
        }

        // Too many wrong passwords from anyone: a stranger may be guessing
        // under new identities. Computers we know still get in; others are put
        // to the person here instead, so nothing is guessed meanwhile.
        let name = viewer.to_string();
        let unknown =
            !cfg.trusted.contains(&name) && !self.known.lock().is_ok_and(|k| k.contains(&name));
        let paused =
            pake.is_some() && unknown && self.gate.password_paused(Instant::now()).is_some();
        let pake = pake.filter(|_| !paused);
        // The person here has said this one needs neither them nor a password.
        // Its identity is proved above, with both of its keys.
        let alone = cfg.lets_in_alone(&name);
        let how = match (&pake, alone) {
            (Some(_), _) => How::Password,
            (None, true) => How::Unasked,
            (None, false) => How::Accepted,
        };
        let mut gave_up = false;
        let who = self.who(&viewer, number).await;
        if self.busy.load(Ordering::SeqCst) != 0 && !self.held_by(&name) {
            return Err(BUSY.into());
        }
        let mut slot = None;

        let allowed = match pake {
            // A password is checked, never turned into a prompt when wrong.
            Some(message) => match stored {
                Some(stored) => {
                    let ends = [viewer.bytes(), ourselves.bytes()];
                    let binding = [&viewer_binding[..], &host_binding, &ends[0], &ends[1]].concat();
                    // One that needs no password needs no code beside it.
                    let second = cfg.two_factor.as_deref().filter(|_| !alone);
                    let checked = self
                        .check_password(
                            send,
                            recv,
                            &stored.secret,
                            &message,
                            &ends,
                            &binding,
                            second,
                            unknown,
                        )
                        .await;
                    // Refused unchecked: nothing was guessed.
                    if checked == Err(PAUSED) {
                        return Err(PAUSED.into());
                    }
                    if checked.is_err() {
                        self.gate.record_wrong_password(Instant::now());
                    }
                    checked.map(|proof| (proof, self.unattended_access(&cfg, &name)))
                }
                None => Err(PASSWORD_OFF),
            },
            None if alone => Ok((None, self.unattended_access(&cfg, &name))),
            None => {
                slot = Some(self.claim_slot(&name, cancel).await.ok_or(BUSY)?);
                // The person is being asked; this one no longer makes way.
                entered.0.leave(entered.1);
                protocol::write_msg(send, &Control::Waiting)
                    .await
                    .map_err(|e| e.to_string())?;
                match self.ask(conn, &who, &codes.ask).await {
                    Some(access) => Ok((None, access)),
                    None => {
                        gave_up = conn.close_reason().is_some();
                        Err(if paused {
                            "Password sign-in is paused there after many wrong passwords, \
                             and nobody accepted the request. Try again in 15 minutes."
                        } else {
                            NOT_ACCEPTED
                        })
                    }
                }
            }
        };

        match allowed {
            Ok((proof, access)) => {
                self.gate.record_success(&peer);
                let slot = match slot {
                    Some(slot) => slot,
                    None => self.claim_slot(&name, cancel).await.ok_or(BUSY)?,
                };
                if how == How::Password {
                    if let Ok(mut known) = self.known.lock() {
                        known.insert(name);
                    }
                }
                Ok(Admitted {
                    who,
                    read_back: (check_back && how != How::Password).then_some(codes.back),
                    proof,
                    access,
                    how,
                    _slot: slot,
                })
            }
            Err(reason) => {
                let now = Instant::now();
                let delay = self.gate.record_failure(&peer, now);
                // Someone who left is not kept waiting for, nor held against
                // others.
                if !gave_up {
                    // New ids are free to make, so failures also slow everyone
                    // down.
                    let delay = delay.max(self.gate.record_failure("*", now));
                    tokio::time::sleep(delay).await;
                }
                Err(reason.into())
            }
        }
    }

    /// The host's half of the password exchange. The viewer proves first.
    #[allow(clippy::too_many_arguments)]
    async fn check_password(
        &self,
        send: &mut SendStream,
        recv: &mut RecvStream,
        secret: &[u8],
        message: &str,
        ends: &[[u8; 64]; 2],
        binding: &[u8],
        two_factor: Option<&str>,
        unknown: bool,
    ) -> Result<Option<String>, &'static str> {
        const WRONG: &str = "Wrong password.";
        let (exchange, reply) = password::start(secret, Role::Host, &ends[0], &ends[1]);
        let key = exchange.finish(message).ok_or(WRONG)?;
        protocol::write_msg(send, &Control::PakeReply { message: reply })
            .await
            .map_err(|_| WRONG)?;
        let Some(Control::Confirm { mac, code }) = receive(recv).await else {
            return Err(WRONG);
        };
        // Others may have used up the guesses while this one was under way.
        if unknown && self.gate.password_paused(Instant::now()).is_some() {
            return Err(PAUSED);
        }
        if !password::verify(&key, Role::Viewer, binding, &mac) {
            return Err(WRONG);
        }
        if let Some(secret) = two_factor {
            self.check_code(secret, code.as_deref())?;
        }
        Ok(Some(password::confirm(&key, Role::Host, binding)))
    }

    /// Only reached with the right password, so it tells a stranger nothing.
    fn check_code(&self, secret: &str, typed: Option<&str>) -> Result<(), &'static str> {
        let typed = typed
            .filter(|t| !t.trim().is_empty())
            .ok_or("That computer also needs the code from its authenticator app.")?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut used = self.last_code.lock().map_err(|_| "Try again.")?;
        *used = totp::verify(secret, typed, now, *used).ok_or("Wrong authenticator code.")?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve(
        &self,
        conn: &Connection,
        mut send: SendStream,
        mut recv: RecvStream,
        proof: Option<String>,
        access: Access,
        cancel: CancellationToken,
        viewer: String,
        visit: Option<u64>,
        read_back: Option<String>,
    ) -> Result<(), String> {
        let welcome = Control::Welcome {
            ver: PROTO_VER,
            proof,
            allowed: access,
        };
        protocol::write_msg(&mut send, &welcome)
            .await
            .map_err(|e| e.to_string())?;
        // Shown until they say it matched, or the session is over.
        let reading = read_back.map(|code| {
            self.events.read_back(Some(&code));
            ReadingBack(self.events.clone())
        });
        let wanted = Arc::new(Wanted::default());
        let live = Arc::new(watch::Sender::new(access));
        let clip = Arc::new(clipboard::Sync::default());

        // Everything we say to the viewer goes through one writer. A change of
        // permissions is passed on by it, ahead of anything queued.
        let (outbound, mut queue) = tokio::sync::mpsc::channel::<Control>(OUTBOUND_QUEUE);
        let _ = outbound.try_send(Control::Screens {
            names: self.desktop.screens(),
            current: 0,
        });
        if let Some(text) = self.desktop.view_blocked() {
            let _ = outbound.try_send(Control::Notice { text });
        }
        if let Some(text) = self.desktop.control_blocked().filter(|_| access.control) {
            let _ = outbound.try_send(Control::Notice { text });
        }
        let mut changed = live.subscribe();
        let writer = AbortOnDrop(tokio::spawn(async move {
            loop {
                let message = tokio::select! {
                    biased;
                    Ok(()) = changed.changed() => Control::Permissions {
                        allowed: *changed.borrow_and_update(),
                    },
                    message = queue.recv() => match message {
                        Some(message) => message,
                        None => break,
                    },
                };
                if protocol::write_msg(&mut send, &message).await.is_err() {
                    break;
                }
            }
        }));
        if let Ok(mut slot) = self.outbound.lock() {
            *slot = Some(outbound.clone());
        }
        if let Ok(mut slot) = self.live.lock() {
            *slot = Some(Live {
                viewer,
                access: live.clone(),
                visit,
            });
        }

        // Set when the session ends.
        let stop = Arc::new(AtomicBool::new(false));
        let _stop = StopOnDrop(stop.clone());

        // Input: a thread owns the sink (it may not be `Send`). The sink is
        // made when first needed, so a watch-only session never makes one.
        // Without control permission nothing is applied.
        let input_tx = {
            let (tx, rx) = std::sync::mpsc::sync_channel::<Control>(INPUT_QUEUE);
            let ended = stop.clone();
            let (desktop, events) = (self.desktop.clone(), self.events.clone());
            let screen = wanted.clone();
            let allowed = live.subscribe();
            let outbound = outbound.clone();
            std::thread::spawn(move || {
                let mut guard = Guard::default();
                let mut told = false;
                let mut current = screen.screen();
                let mut sink: Option<Box<dyn InputSink>> = None;
                let mut failed = false;
                loop {
                    let input = match rx.recv_timeout(Duration::from_millis(100)) {
                        Ok(input) => Some(input),
                        Err(RecvTimeoutError::Timeout) => None,
                        Err(RecvTimeoutError::Disconnected) => break,
                    };
                    // Nothing still queued is applied after the session ends.
                    if ended.load(Ordering::Relaxed) {
                        break;
                    }
                    // Control taken away: let go of everything, apply nothing.
                    if !allowed.borrow().control {
                        if let Some(mut old) = sink.take() {
                            let_go(desktop.as_ref(), &mut guard, old.as_mut());
                        }
                        continue;
                    }
                    let Some(input) = input else { continue };
                    let wanted = screen.screen();
                    if wanted != current || sink.is_none() {
                        match desktop.input(wanted) {
                            Ok(next) => {
                                if let Some(mut old) = sink.replace(next) {
                                    let_go(desktop.as_ref(), &mut guard, old.as_mut());
                                }
                                current = wanted;
                            }
                            // Said once; the session goes on to be watched.
                            Err(e) if sink.is_none() => {
                                if !std::mem::replace(&mut failed, true) {
                                    events.problem(&e);
                                }
                            }
                            Err(_) => {}
                        }
                    }
                    if let Some(sink) = sink.as_mut() {
                        if let Some(why) =
                            inject(desktop.as_ref(), &mut guard, sink.as_mut(), input)
                        {
                            if !std::mem::replace(&mut told, true) {
                                let text = why.to_string();
                                let _ = outbound.try_send(Control::Notice { text });
                            }
                        }
                    }
                }
                if let Some(mut sink) = sink {
                    let_go(desktop.as_ref(), &mut guard, sink.as_mut());
                }
            });
            tx
        };
        let session_messages = Messages {
            input: input_tx,
            desktop: self.desktop.clone(),
            events: self.events.clone(),
            outbound: outbound.clone(),
            wanted: wanted.clone(),
            access: live.subscribe(),
            clip: clip.clone(),
            chat: auth::chat_rate(),
            told: false,
            reading,
        };
        let mut session_messages = session_messages;
        let mut reader = AbortOnDrop(tokio::spawn(async move {
            while let Ok(message) =
                protocol::read_msg_max(&mut recv, protocol::MAX_SESSION_MESSAGE).await
            {
                if !session_messages.handle(message).await {
                    break;
                }
            }
        }));

        // Capture and encode on their own thread. It waits for the network
        // before taking the next picture, so a slow link lowers the frame rate
        // instead of building a backlog.
        let (frame_tx, mut frame_rx) = tokio::sync::mpsc::channel::<stream::Frame>(1);
        let (desktop, events) = (self.desktop.clone(), self.events.clone());
        let stopped = stop.clone();
        std::thread::spawn(move || {
            if let Err(e) = stream::run(desktop.as_ref(), &wanted, &stopped, &frame_tx) {
                events.problem(&e);
            }
        });

        let mut media = conn.open_uni().await.map_err(|e| e.to_string())?;
        let _ = media.set_priority(-1);

        let frames = async {
            while let Some(f) = frame_rx.recv().await {
                if protocol::write_frame(&mut media, f.seq, f.width, f.height, f.flags, &f.data)
                    .await
                    .is_err()
                {
                    break;
                }
            }
        };
        // File streams, each on its own task; dropping the set stops them.
        let mut changes = live.subscribe();
        let transfers = async {
            let mut running = JoinSet::new();
            loop {
                let (send, mut recv) = tokio::select! {
                    // Permission taken away stops what is being copied.
                    Ok(()) = changes.changed() => {
                        if !changes.borrow_and_update().files {
                            running.abort_all();
                        }
                        continue;
                    }
                    stream = conn.accept_bi() => match stream {
                        Ok(stream) => stream,
                        Err(_) => break,
                    },
                };
                while running.try_join_next().is_some() {}
                if running.len() >= MAX_TRANSFERS {
                    let _ = recv.stop(1u32.into());
                    continue;
                }
                let _ = send.set_priority(-2); // the screen matters more
                let files_allowed = changes.borrow().files;
                running.spawn(files::serve(
                    files_allowed,
                    self.desktop.files_root(),
                    self.store.dir(),
                    send,
                    recv,
                ));
            }
            std::future::pending::<()>().await
        };
        // Send what is copied here while the viewer has sharing switched on.
        let mut allowed = live.subscribe();
        let copied = async {
            loop {
                tokio::select! {
                    Ok(()) = allowed.changed() => {
                        // The viewer asks again if it is allowed again.
                        if !allowed.borrow_and_update().clipboard {
                            clip.set(self.desktop.as_ref(), false);
                        }
                        continue;
                    }
                    _ = tokio::time::sleep(CLIPBOARD_EVERY) => {}
                }
                if !clip.is_on() || !allowed.borrow().clipboard {
                    continue;
                }
                let (clip, desktop) = (clip.clone(), self.desktop.clone());
                let read =
                    tokio::task::spawn_blocking(move || clip.changed(desktop.as_ref())).await;
                if let Ok(Some(text)) = read {
                    let _ = outbound.send(Control::ClipboardPut { text }).await;
                }
            }
        };
        // Frames and files go only over a direct path, never through the server.
        let session = async {
            if tokio::time::timeout(direct::PUNCH_TIMEOUT, direct::wait_for(conn, true))
                .await
                .is_err()
            {
                return Some(direct::NO_DIRECT_PATH);
            }
            tokio::select! {
                _ = frames => None,
                _ = transfers => None,
                _ = copied => None,
                _ = direct::wait_for(conn, false) => Some(direct::DIRECT_PATH_LOST),
                // Nothing more will be heard from them. Usually because they
                // are leaving, and the close is a moment behind.
                _ = &mut reader.0 => {
                    let closing = tokio::time::timeout(Duration::from_secs(1), conn.closed());
                    closing.await.is_err().then_some(UNREADABLE_MESSAGE)
                }
            }
        };
        let failure = tokio::select! {
            failure = session => failure,
            _ = cancel.cancelled() => None,
            _ = conn.closed() => None,
        };

        if let Ok(mut slot) = self.outbound.lock() {
            *slot = None;
        }
        if let Ok(mut slot) = self.live.lock() {
            *slot = None;
        }
        stop.store(true, Ordering::Relaxed);
        drop(reader); // ends the input thread, which releases held keys
        drop(writer);
        match failure {
            Some(reason) => {
                let _ = media.reset(1u32.into());
                conn.close(1u32.into(), reason.as_bytes());
                self.events.problem(reason);
            }
            None => {
                let _ = media.finish();
                conn.close(0u32.into(), b"");
            }
        }
        Ok(())
    }
}

/// Apply one input message, unless it would operate this app itself. Returns
/// why not, when the viewer should know.
fn inject(
    desktop: &dyn Desktop,
    guard: &mut Guard,
    sink: &mut dyn InputSink,
    mut input: Control,
) -> Option<&'static str> {
    let area = sink.area();
    // Moving is always allowed; a button is judged once the pointer is there.
    if let Control::InputMouseButton { x, y, .. } = input {
        let (x, y) = area.point(x, y);
        sink.move_to(x, y);
    }
    let ui = match input {
        Control::InputMouseMove { .. } => None,
        _ => desktop.own_ui().ok(),
    };
    let pointer = sink.pointer();
    match guard.judge(&input, area, ui.as_ref(), pointer) {
        Verdict::Apply => sink.apply(&input),
        Verdict::Ignore => {}
        Verdict::Refuse if ui.is_none() => return Some(guard::UNREADABLE),
        Verdict::Refuse => return Some(guard::OWN_UI),
        Verdict::ReleaseAt(px, py) => {
            if let Control::InputMouseButton { x, y, .. } = &mut input {
                (*x, *y) = area.fraction((px, py));
                sink.move_to(px, py);
                sink.apply(&input);
            }
        }
    }
    None
}

/// Release everything the viewer holds, without that landing on this app.
fn let_go(desktop: &dyn Desktop, guard: &mut Guard, sink: &mut dyn InputSink) {
    let ui = desktop.own_ui().ok();
    let pointer = sink.pointer();
    if let Some((x, y)) = guard.let_go(sink.area(), ui.as_ref(), pointer) {
        sink.move_to(x, y);
    }
    sink.release_all();
}

/// Queue input for the thread applying it. When that falls behind, pointer
/// movement and scrolling are dropped (later ones supersede them) and anything
/// else waits, which slows the viewer down. False once nobody is applying.
async fn enqueue(queue: &SyncSender<Control>, mut input: Control) -> bool {
    match &mut input {
        Control::InputKey { code, key, .. } => {
            if code.len() > 32 || key.as_ref().is_some_and(|k| k.len() > 32) {
                return true;
            }
        }
        Control::InputText { text } => {
            if let Some((end, _)) = text.char_indices().nth(MAX_TYPED) {
                text.truncate(end);
                text.shrink_to_fit();
            }
        }
        _ => {}
    }
    let droppable = matches!(
        input,
        Control::InputMouseMove { .. } | Control::InputScroll { .. }
    );
    loop {
        match queue.try_send(input) {
            Ok(()) => return true,
            Err(TrySendError::Disconnected(_)) => return false,
            Err(TrySendError::Full(_)) if droppable => return true,
            Err(TrySendError::Full(back)) => input = back,
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// What a viewer's messages may do in one session.
struct Messages {
    input: SyncSender<Control>,
    desktop: Arc<dyn Desktop>,
    events: Arc<dyn HostEvents>,
    outbound: Sender<Control>,
    wanted: Arc<Wanted>,
    access: watch::Receiver<Access>,
    clip: Arc<clipboard::Sync>,
    chat: auth::Rate,
    /// Whether they have been told that chat was dropped.
    told: bool,
    reading: Option<ReadingBack>,
}

impl Messages {
    /// Returns false when the session can no longer be served.
    async fn handle(&mut self, message: Control) -> bool {
        // As it is now: the person here may have changed it.
        let access = *self.access.borrow();
        match message {
            Control::InputMouseMove { .. }
            | Control::InputMouseButton { .. }
            | Control::InputScroll { .. }
            | Control::InputKey { .. }
            | Control::InputText { .. } => {
                if access.control {
                    return enqueue(&self.input, message).await;
                }
            }
            Control::Chat { text } => {
                if self.chat.take(Instant::now()) {
                    let text: String = text.chars().take(protocol::MAX_CHAT_CHARS).collect();
                    self.events.chat(&text);
                } else if !std::mem::replace(&mut self.told, true) {
                    let text = "Some of your chat messages were too fast and were dropped.";
                    let _ = self
                        .outbound
                        .send(Control::Notice { text: text.into() })
                        .await;
                }
            }
            Control::ClipboardPut { text } if access.clipboard => {
                if text.chars().count() <= protocol::MAX_CLIPBOARD_CHARS {
                    let clip = self.clip.clone();
                    self.clipboard(move |desktop| clip.put(desktop, &text).map(|_| None))
                        .await;
                }
            }
            Control::ClipboardSync { on } if access.clipboard || !on => {
                let clip = self.clip.clone();
                self.clipboard(move |desktop| {
                    clip.set(desktop, on);
                    Ok(None)
                })
                .await;
            }
            Control::ClipboardGet if access.clipboard => {
                self.clipboard(|desktop| {
                    let text = desktop.read_clipboard()?;
                    if desktop.clipboard_private() {
                        return Err(PRIVATE_CLIPBOARD.into());
                    }
                    Ok(Some(text))
                })
                .await;
            }
            Control::Lock | Control::Restart if access.control => {
                let desktop = self.desktop.clone();
                let done = tokio::task::spawn_blocking(move || desktop.system(&message)).await;
                if let Ok(Err(text)) = done {
                    let _ = self.outbound.send(Control::Notice { text }).await;
                }
            }
            Control::SelectScreen { index } => {
                let count = self.desktop.screens().len();
                if (index as usize) < count {
                    self.wanted.set_screen(index as usize);
                }
            }
            Control::Quality { level } => self.wanted.set_quality(level),
            Control::Codec { h264 } => self.wanted.set_h264(h264),
            Control::Confirmed => self.reading = None,
            _ => {}
        }
        true
    }

    async fn clipboard(
        &self,
        action: impl FnOnce(&dyn Desktop) -> Result<Option<String>, String> + Send + 'static,
    ) {
        let desktop = self.desktop.clone();
        let result = tokio::task::spawn_blocking(move || action(desktop.as_ref())).await;
        let reply = match result {
            Ok(Ok(Some(text))) if text.chars().count() <= protocol::MAX_CLIPBOARD_CHARS => {
                Control::ClipboardPut { text }
            }
            Ok(Ok(Some(_))) => Control::Notice {
                text: "Their clipboard is too large to send.".into(),
            },
            Ok(Err(text)) => Control::Notice { text },
            _ => return,
        };
        let _ = self.outbound.send(reply).await;
    }
}

#[derive(Clone)]
pub struct Handler(pub Arc<Host>);

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Handler")
    }
}

impl ProtocolHandler for Handler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let host = &self.0;
        let (ticket, make_way) = host.signing_in.enter(conn.remote_id().to_string());
        let entered = Entered(&host.signing_in, ticket);
        // Taken now, so that "stop accepting" reaches this one from the start.
        let cancel = host.session_token();
        let streams = tokio::select! {
            streams = tokio::time::timeout(HANDSHAKE_TIMEOUT, conn.accept_bi()) => streams,
            _ = make_way.cancelled() => return Ok(()),
        };
        let Ok(streams) = streams else {
            return Ok(());
        };
        let (mut send, mut recv) = streams?;

        // The one viewing may be back after losing its session; who it is gets
        // proved before it is let take that over.
        let holder = host.holder.lock().ok().and_then(|h| h.clone());
        let returning = holder.is_some_and(|(who, _)| {
            who.parse::<Address>()
                .is_ok_and(|a| a.id == conn.remote_id())
        });
        if host.busy.load(Ordering::SeqCst) != 0 && !returning {
            // Drain the greeting so the refusal is not lost to a reset.
            let _ = receive(&mut recv).await;
            refuse(&conn, &mut send, BUSY).await;
            return Ok(());
        }

        let withdrawn = || {
            if host.store.load().accepting {
                NOT_ACCEPTED.to_string()
            } else {
                NOT_ACCEPTING.to_string()
            }
        };
        let admitted = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(withdrawn()),
            _ = make_way.cancelled() => return Ok(()),
            admitted = host.admit(&conn, &mut send, &mut recv, &cancel, &entered) => admitted,
        };
        drop(entered);
        // Settings and blocks may have changed while this was under way.
        let admitted = admitted.and_then(|admitted| {
            let cfg = host.store.load();
            let blocked = admitted.who.from.parse().is_ok_and(|a| cfg.blocks(&a));
            // Taken back meanwhile: this one is to be asked about after all.
            let taken_back = admitted.how == How::Unasked && !cfg.lets_in_alone(&admitted.who.from);
            if blocked {
                Err(BLOCKED.to_string())
            } else if taken_back {
                Err(NOT_ACCEPTED.to_string())
            } else if cancel.is_cancelled() || !cfg.accepting {
                Err(withdrawn())
            } else {
                Ok(admitted)
            }
        });
        let admitted = match admitted {
            Ok(admitted) => admitted,
            Err(reason) => {
                refuse(&conn, &mut send, &reason).await;
                return Ok(());
            }
        };
        let Admitted {
            who,
            proof,
            access,
            how,
            read_back,
            _slot,
        } = admitted;
        // It may now see whether this computer is online.
        if let Err(e) = host.store.update(|c| c.accept(&who.from)) {
            host.events.problem(&e);
        }
        let visit = host.history().start(Visit {
            id: 0,
            address: who.from.clone(),
            number: who.number.clone(),
            name: who.name.clone(),
            started: history::now(),
            ended: None,
            allowed: access,
            how,
        });
        let visit = visit.map_err(|e| host.events.problem(&e)).ok();
        host.events.connected(&who, access);
        let served = host
            .serve(
                &conn, send, recv, proof, access, cancel, who.from, visit, read_back,
            )
            .await;
        if let Err(e) = served {
            host.events.problem(&e);
        }
        if let Some(visit) = visit {
            if let Err(e) = host.history().end(visit) {
                host.events.problem(&e);
            }
        }
        host.events.disconnected();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_full_input_queue_drops_moves_and_holds_back_keys() {
        let (queue, applying) = std::sync::mpsc::sync_channel(2);
        let movement = || Control::InputMouseMove { x: 0.0, y: 0.0 };
        for _ in 0..50 {
            assert!(enqueue(&queue, movement()).await);
        }
        let key = Control::InputKey {
            code: "KeyA".into(),
            down: false,
            key: None,
        };
        let held = tokio::time::timeout(Duration::from_millis(50), enqueue(&queue, key.clone()));
        assert!(held.await.is_err(), "a key waits rather than being lost");
        assert_eq!(applying.try_iter().count(), 2, "bounded");
        assert!(enqueue(&queue, key.clone()).await);
        drop(applying);
        assert!(!enqueue(&queue, key).await);
    }
}
