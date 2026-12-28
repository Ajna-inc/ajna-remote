//! Connecting to another computer.

use std::time::Duration;

use iroh::endpoint::{Connection, ConnectionError, RecvStream};
use iroh::Endpoint;
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::{mpsc, oneshot};

use crate::direct;
use crate::identity::{self, Address, Identity, Proof, Role};
use crate::net::{self, Server};
use crate::password;
use crate::protocol::{self, Access, Control, ALPN, PROTO_VER};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const UNEXPECTED: &str = "The other computer sent an unexpected reply.";
/// A password was given to a computer that does not take one.
pub const PASSWORD_OFF: &str =
    "Password access is turned off on that computer, or paused after wrong passwords.";
/// A password was given, and the other side asks for a click instead of proving
/// that it knows it. That is only ever done when the person connecting says so.
pub const UNPROVEN: &str = "That computer did not prove it knows the password.";
pub const WRONG_CODE: &str = "Security warning: the code read back does not match this \
    connection, so it was closed. You may not be connected to the computer you think.";
pub const NO_CODE: &str = "The code was not typed in, so nothing was opened.";
const UNVERIFIED_HOST: &str = "Security warning: that computer did not prove who it is.";
const BEFORE_PROOF_UNKNOWN: &str = "That computer refused before proving who it is.";

/// How long the person has to type the code read back to them.
const READ_BACK_TIMEOUT: Duration = Duration::from_secs(120);
const READ_BACK_ATTEMPTS: u8 = 3;

/// How the person connecting for the first time types the code the other
/// person reads to them. Nothing is shown or sent until it is right.
pub struct ReadBack {
    /// Called when the code is wanted.
    pub wanted: Box<dyn Fn() + Send + Sync>,
    /// What was typed, and where to say whether it was right.
    pub typed: mpsc::Receiver<(String, oneshot::Sender<bool>)>,
}

/// Wait for the code, a few tries, while the other computer stays there.
async fn read_back(conn: &Connection, mut check: ReadBack, code: &str) -> Result<(), String> {
    let digits = |s: &str| {
        s.chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect::<String>()
    };
    (check.wanted)();
    let typing = async {
        for _ in 0..READ_BACK_ATTEMPTS {
            let Some((typed, say)) = check.typed.recv().await else {
                return Err(NO_CODE.to_string());
            };
            let right = digits(&typed) == digits(code);
            let _ = say.send(right);
            if right {
                return Ok(());
            }
        }
        Err(WRONG_CODE.to_string())
    };
    tokio::select! {
        done = tokio::time::timeout(READ_BACK_TIMEOUT, typing) => {
            done.map_err(|_| NO_CODE.to_string())?
        }
        _ = conn.closed() => Err("The other computer ended the session.".into()),
    }
}

pub struct Session {
    pub conn: Connection,
    pub input: UnboundedSender<Control>,
    /// What the other computer lets us do.
    pub access: Access,
    /// Both sides proved they know the password. False when none was used and
    /// a person there accepted instead.
    pub proved: bool,
    /// Somebody there was asked. False with a password, and when that computer
    /// lets this one in by itself.
    pub asked: bool,
    /// Messages from the other computer; take it to read them separately.
    pub messages: Option<Messages>,
    media: RecvStream,
}

pub struct Messages(RecvStream);

impl Messages {
    pub async fn next(&mut self) -> Option<Control> {
        protocol::read_msg_max(&mut self.0, protocol::MAX_SESSION_MESSAGE)
            .await
            .ok()
    }
}

impl Session {
    /// The next frame, or `None` once the session is over.
    pub async fn next_frame(&mut self) -> Option<(protocol::FrameHeader, Vec<u8>)> {
        protocol::read_frame(&mut self.media).await.ok()
    }

    /// Whether the session was lost rather than ended on purpose, so that
    /// connecting again is what the person would want.
    pub async fn dropped(&self) -> bool {
        match tokio::time::timeout(Duration::from_secs(2), self.conn.closed()).await {
            Ok(reason) => was_lost(&reason),
            Err(_) => false,
        }
    }

    /// Why the session ended, for the person to read.
    pub async fn ended_because(&self) -> String {
        // The stream can end a moment before the close (and its reason) arrives.
        match tokio::time::timeout(Duration::from_secs(1), self.conn.closed()).await {
            Ok(ConnectionError::ApplicationClosed(c)) if !c.reason.is_empty() => {
                String::from_utf8_lossy(&c.reason).into_owned()
            }
            _ => "The other computer ended the session.".to_string(),
        }
    }
}

/// Closing with a code is someone's decision (they pressed Disconnect, turned
/// connections off, or we left); silence, a reset or a broken link is not.
fn was_lost(reason: &ConnectionError) -> bool {
    match reason {
        ConnectionError::LocallyClosed => false,
        ConnectionError::ApplicationClosed(c) => c.reason == direct::DIRECT_PATH_LOST.as_bytes(),
        _ => true,
    }
}

/// Closes the connection if signing in is given up part way, so the other
/// computer takes its question down at once.
struct CloseOnDrop(Option<Connection>);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        if let Some(conn) = self.0.take() {
            conn.close(0u32.into(), b"");
        }
    }
}

/// Connect, verify the host is who the address says, and authenticate.
/// `waiting` runs, with the check code, if a person there is being asked.
///
/// The address is believed: a password is only for one the person has reason
/// to trust. For one they do not yet, give `check` and no password; the session
/// then opens only once the code read back to them has been typed.
#[allow(clippy::too_many_arguments)]
pub async fn connect(
    endpoint: &Endpoint,
    server: Option<&Server>,
    identity: &Identity,
    address: Address,
    password: Option<String>,
    one_time: Option<String>,
    number: Option<String>,
    check: Option<ReadBack>,
    waiting: impl Fn(&str),
) -> Result<Session, String> {
    let password = password.filter(|p| !p.is_empty());
    if check.is_some() && password.is_some() {
        return Err("A password is only given to a computer already verified.".into());
    }
    if address.id == endpoint.id() {
        return Err("That is this computer's own address.".into());
    }
    let unreachable =
        "Could not reach that computer. Check the address, and that the app is open there.";
    let conn = tokio::time::timeout(
        CONNECT_TIMEOUT,
        endpoint.connect(net::dial_address(address.id, server), ALPN),
    )
    .await
    .map_err(|_| unreachable.to_string())?
    .map_err(|_| unreachable.to_string())?;

    let mut unfinished = CloseOnDrop(Some(conn.clone()));
    let lost = |_| "The connection dropped while signing in.".to_string();
    let (mut send, mut recv) = conn.open_bi().await.map_err(|_| unreachable.to_string())?;
    let ours = identity.prove(&identity::transcript(&conn, Role::Viewer)?)?;
    let (our_nonce, commit) = identity::nonce();
    protocol::write_msg(
        &mut send,
        &Control::Hello {
            commit,
            ver: PROTO_VER,
            key: ours.key,
            signature: ours.signature,
        },
    )
    .await
    .map_err(lost)?;

    // A reply that cannot be read, such as one with a part of the proof left
    // out, is a failed proof and not a bad line.
    let first = protocol::read_msg(&mut recv).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::InvalidData {
            UNVERIFIED_HOST.to_string()
        } else {
            lost(e)
        }
    })?;
    let (salt, host_nonce) = match first {
        Control::HostProof {
            key,
            signature,
            nonce,
            salt,
        } => {
            let proof = Proof { key, signature };
            let fingerprint =
                identity::verify_peer(&conn, &proof, &identity::transcript(&conn, Role::Host)?);
            let Some(fingerprint) = fingerprint else {
                conn.close(2u32.into(), b"identity mismatch");
                return Err(UNVERIFIED_HOST.into());
            };
            if fingerprint != address.fingerprint || conn.remote_id() != address.id {
                conn.close(2u32.into(), b"identity mismatch");
                return Err(
                    "Security warning: this is not the computer that address belongs to. Nothing \
                            was sent. Ask them for their address again."
                        .into(),
                );
            }
            (salt, nonce)
        }
        Control::Reject { reason } => {
            return Err(if protocol::BEFORE_PROOF.contains(&reason.as_str()) {
                reason
            } else {
                BEFORE_PROOF_UNKNOWN.into()
            })
        }
        _ => return Err(UNVERIFIED_HOST.into()),
    };

    // Both identities are proved; everything below is bound to the pair.
    let ours = identity.address(endpoint.id());
    let exchange = match password {
        Some(password) => {
            let salt = salt.ok_or(PASSWORD_OFF)?;
            let secret = password::derive(&password, &salt)?;
            Some(password::start(
                &secret,
                Role::Viewer,
                &ours.bytes(),
                &address.bytes(),
            ))
        }
        None => None,
    };
    let (exchange, pake) = match exchange {
        Some((exchange, message)) => (Some(exchange), Some(message)),
        None => (None, None),
    };
    let codes = identity::check_codes(&conn, &our_nonce, &host_nonce, &ours, &address)?;
    let auth = Control::Auth {
        nonce: our_nonce,
        pake,
        number,
        check_back: check.is_some(),
    };
    protocol::write_msg(&mut send, &auth).await.map_err(lost)?;

    // A password is only ever answered by proof that the other side knows it
    // too. Anything else it says is refused: it may not be who was meant.
    let mut proved = false;
    let mut asked = false;
    let access = match exchange {
        Some(exchange) => {
            let binding = [
                &identity::transcript(&conn, Role::Viewer)?[..],
                &identity::transcript(&conn, Role::Host)?,
                &ours.bytes(),
                &address.bytes(),
            ]
            .concat();
            let key = match protocol::read_msg(&mut recv).await.map_err(lost)? {
                Control::PakeReply { message } => exchange.finish(&message).ok_or(UNEXPECTED)?,
                Control::Reject { reason } => return Err(reason),
                _ => return Err(UNPROVEN.into()),
            };
            let mac = password::confirm(&key, Role::Viewer, &binding);
            protocol::write_msg(
                &mut send,
                &Control::Confirm {
                    mac,
                    code: one_time,
                },
            )
            .await
            .map_err(lost)?;
            match protocol::read_msg(&mut recv).await.map_err(lost)? {
                Control::Welcome {
                    proof: Some(p),
                    allowed,
                    ..
                } if password::verify(&key, Role::Host, &binding, &p) => {
                    proved = true;
                    allowed
                }
                Control::Reject { reason } => return Err(reason),
                _ => return Err(UNPROVEN.into()),
            }
        }
        None => loop {
            match protocol::read_msg(&mut recv).await.map_err(lost)? {
                Control::Waiting => {
                    asked = true;
                    waiting(&codes.ask)
                }
                Control::Welcome { allowed, .. } => break allowed,
                Control::Reject { reason } => return Err(reason),
                _ => return Err(UNEXPECTED.into()),
            }
        },
    };

    if let Some(check) = check {
        read_back(&conn, check, &codes.back).await?;
        protocol::write_msg(&mut send, &Control::Confirmed)
            .await
            .map_err(lost)?;
    }

    // Input goes ahead of frame data.
    let _ = send.set_priority(10);
    let (input, mut queued) = tokio::sync::mpsc::unbounded_channel::<Control>();
    tokio::spawn(async move {
        while let Some(message) = queued.recv().await {
            if protocol::write_msg(&mut send, &message).await.is_err() {
                break;
            }
        }
    });

    // The host opens this once it has a direct path and a first frame.
    let media = conn.accept_uni().await.map_err(|e| match e {
        ConnectionError::ApplicationClosed(c) if !c.reason.is_empty() => {
            String::from_utf8_lossy(&c.reason).into_owned()
        }
        _ => "The session ended before any picture arrived.".to_string(),
    })?;

    unfinished.0 = None;
    Ok(Session {
        conn,
        input,
        access,
        proved,
        asked,
        messages: Some(Messages(recv)),
        media,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::endpoint::ApplicationClose;

    #[test]
    fn only_a_lost_session_is_worth_reconnecting() {
        let closed = |reason: &'static [u8]| {
            ConnectionError::ApplicationClosed(ApplicationClose {
                error_code: 0u32.into(),
                reason: reason.into(),
            })
        };
        assert!(was_lost(&ConnectionError::TimedOut));
        assert!(was_lost(&ConnectionError::Reset));
        assert!(was_lost(&closed(direct::DIRECT_PATH_LOST.as_bytes())));
        assert!(!was_lost(&ConnectionError::LocallyClosed));
        assert!(!was_lost(&closed(b"")), "they pressed Disconnect");
    }
}
