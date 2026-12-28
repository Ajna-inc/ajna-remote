//! Wire protocol: a control stream of length-prefixed JSON and a media stream
//! of binary frames.
//!
//! Handshake on the control stream:
//! viewer `Hello` → host `HostProof` → viewer `Auth` → then either
//! host `Waiting` (a person is asked) or `PakeReply` ← viewer `Confirm`
//! (password) → `Welcome` or `Reject`. The first time a person connects, the
//! viewer then waits for the code read back to them and sends `Confirmed`.
//!
//! `Hello` and `HostProof` carry each side's ML-DSA proof. Neither is optional:
//! a message without it does not parse, and nothing else is acted on before it
//! has verified. The one exception is a refusal, and of those only the fixed
//! sentences below are shown.

use std::io;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// ALPN identifying our protocol during the QUIC handshake.
pub const ALPN: &[u8] = b"ajna/screenshare/7";
/// Bump when the control protocol changes incompatibly.
pub const PROTO_VER: u16 = 10;
/// Guard against absurd length prefixes.
const MAX_FRAME: usize = 64 << 10; // control messages; read from strangers
/// Guard for media frames (JPEG can be large at 4K).
const MAX_JPEG: usize = 16 << 20; // 16 MiB

pub const NOT_ACCEPTING: &str = "This computer is not accepting connections.";
pub const NOT_ACCEPTED: &str = "The request was not accepted.";
pub const BLOCKED: &str = "That computer is not accepting connections from you.";
pub const BUSY: &str = "That computer is already in a session.";
pub const ONLY_TRUSTED: &str = "That computer only accepts computers it already trusts.";
pub const OTHER_VERSION: &str = "The two computers run different versions of the app.";
pub const BAD_HANDSHAKE: &str = "Handshake failed.";
pub const BAD_IDENTITY: &str = "Identity check failed.";
pub const CHANGED_IDENTITY: &str = "That computer knows this one by a different identity key, \
    so it refused. The person there can remove this computer from their lists to start again.";

/// What a host may say before it has proved who it is. Anything else from it
/// then is not repeated to the person.
pub const BEFORE_PROOF: [&str; 9] = [
    NOT_ACCEPTING,
    NOT_ACCEPTED,
    BLOCKED,
    BUSY,
    ONLY_TRUSTED,
    OTHER_VERSION,
    BAD_HANDSHAKE,
    BAD_IDENTITY,
    CHANGED_IDENTITY,
];

/// What the viewer may do. The computer being viewed decides and enforces it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Access {
    pub control: bool,
    pub clipboard: bool,
    pub files: bool,
}

impl Default for Access {
    fn default() -> Self {
        Self {
            control: true,
            clipboard: true,
            files: false,
        }
    }
}

/// Control messages after sign-in may carry clipboard text.
pub const MAX_SESSION_MESSAGE: usize = 1 << 20;
pub const MAX_CLIPBOARD_CHARS: usize = 100_000;
pub const MAX_CHAT_CHARS: usize = 2000;

pub const KEYFRAME: u8 = 1;
pub const H264: u8 = 2;

/// Media-plane frame header (13 bytes on the wire) preceding the JPEG payload.
/// Layout: `len:u32 | seq:u32 | w:u16 | h:u16 | flags:u8` (all big-endian).
#[derive(Debug, Clone, Copy)]
pub struct FrameHeader {
    pub seq: u32,
    pub w: u16,
    pub h: u16,
    /// [`KEYFRAME`] and [`H264`] bits; without `H264` the payload is JPEG.
    pub flags: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum Control {
    /// Viewer's post-quantum identity, signed over this session.
    Hello {
        /// Hash of the viewer's check-code nonce, revealed in `Auth`.
        commit: String,
        ver: u16,
        key: String,
        signature: String,
    },
    /// Host's identity. The viewer checks it before sending `Auth`.
    HostProof {
        key: String,
        signature: String,
        /// The host's check-code nonce.
        nonce: String,
        /// Present when password access is on.
        #[serde(default)]
        salt: Option<String>,
    },
    /// A password exchange message, or nothing to ask the person.
    Auth {
        nonce: String,
        #[serde(default)]
        pake: Option<String>,
        /// The viewer's own number, if it has one. The host shows it only after
        /// the server confirms it belongs to this identity.
        #[serde(default)]
        number: Option<String>,
        /// The viewer has not connected to this computer before and wants the
        /// code read back: the host shows it once someone there accepts.
        #[serde(default)]
        check_back: bool,
    },
    /// Viewer → host: the code read back was right.
    Confirmed,
    PakeReply {
        message: String,
    },
    Confirm {
        mac: String,
        /// The authenticator code, if the viewer was given one.
        #[serde(default)]
        code: Option<String>,
    },
    /// The person at the host is being asked.
    Waiting,
    Welcome {
        ver: u16,
        /// The host's proof that it knows the password.
        #[serde(default)]
        proof: Option<String>,
        allowed: Access,
    },
    Reject {
        reason: String,
    },

    // --- During a session, either direction. ---
    Chat {
        text: String,
    },
    /// Put this text on your clipboard.
    ClipboardPut {
        text: String,
    },
    /// Send me your clipboard.
    ClipboardGet,
    /// Viewer → host: send your clipboard whenever it changes (or stop).
    /// Needs clipboard permission.
    ClipboardSync {
        on: bool,
    },
    /// Host → viewer: what you may do has changed.
    Permissions {
        allowed: Access,
    },
    /// Viewer → host: lock the screen, or restart. Needs control permission.
    Lock,
    Restart,
    /// Host → viewer: the screens there are.
    Screens {
        names: Vec<String>,
        current: u32,
    },
    SelectScreen {
        index: u32,
    },
    /// Viewer → host: it can decode H.264 (or wants JPEG again).
    Codec {
        h264: bool,
    },
    /// 0 = fastest, 1 = balanced, 2 = sharpest.
    Quality {
        level: u8,
    },
    /// Host → viewer: something could not be done.
    Notice {
        text: String,
    },

    // --- Input (viewer → host). Coords normalized 0.0..1.0. ---
    InputMouseMove {
        x: f32,
        y: f32,
    },
    /// `button`: 0=left, 1=middle, 2=right, 3=back, 4=forward (DOM order).
    InputMouseButton {
        button: u8,
        down: bool,
        x: f32,
        y: f32,
    },
    /// DOM wheel deltas (host maps to scroll steps).
    InputScroll {
        dx: f32,
        dy: f32,
    },
    /// `code` is the layout-neutral `KeyboardEvent.code` (e.g. "KeyA", "Enter").
    InputKey {
        code: String,
        down: bool,
        /// `KeyboardEvent.key`: what the key produced on the viewer's layout.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key: Option<String>,
    },
    /// Characters typed on a keyboard without physical keys (phones).
    InputText {
        text: String,
    },
}

/// Write one length-prefixed JSON control message.
pub async fn write_msg<W>(w: &mut W, msg: &Control) -> io::Result<()>
where
    W: AsyncWriteExt + Unpin,
{
    let body =
        serde_json::to_vec(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    // Single write (len prefix + body) then flush → fewer stream ops per event,
    // which matters for input responsiveness under rapid typing.
    let mut framed = Vec::with_capacity(4 + body.len());
    framed.extend_from_slice(&(body.len() as u32).to_be_bytes());
    framed.extend_from_slice(&body);
    w.write_all(&framed).await?;
    w.flush().await?;
    Ok(())
}

/// Read one length-prefixed JSON control message.
pub async fn read_msg<R>(r: &mut R) -> io::Result<Control>
where
    R: AsyncReadExt + Unpin,
{
    read_msg_max(r, MAX_FRAME).await
}

/// Like [`read_msg`], with a different size limit.
pub async fn read_msg_max<R>(r: &mut R, max: usize) -> io::Result<Control>
where
    R: AsyncReadExt + Unpin,
{
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let n = u32::from_be_bytes(len) as usize;
    if n > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut body = vec![0u8; n];
    r.read_exact(&mut body).await?;
    serde_json::from_slice(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Write one media frame: 13-byte header + JPEG payload.
pub async fn write_frame<W>(
    w: &mut W,
    seq: u32,
    width: u16,
    height: u16,
    flags: u8,
    data: &[u8],
) -> io::Result<()>
where
    W: AsyncWriteExt + Unpin,
{
    w.write_all(&(data.len() as u32).to_be_bytes()).await?;
    w.write_all(&seq.to_be_bytes()).await?;
    w.write_all(&width.to_be_bytes()).await?;
    w.write_all(&height.to_be_bytes()).await?;
    w.write_all(&[flags]).await?;
    w.write_all(data).await?;
    w.flush().await?;
    Ok(())
}

/// Read one media frame. Returns the header and the JPEG bytes.
pub async fn read_frame<R>(r: &mut R) -> io::Result<(FrameHeader, Vec<u8>)>
where
    R: AsyncReadExt + Unpin,
{
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let n = u32::from_be_bytes(len) as usize;
    if n > MAX_JPEG {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut seq = [0u8; 4];
    r.read_exact(&mut seq).await?;
    let mut wbuf = [0u8; 2];
    r.read_exact(&mut wbuf).await?;
    let mut hbuf = [0u8; 2];
    r.read_exact(&mut hbuf).await?;
    let mut flags = [0u8; 1];
    r.read_exact(&mut flags).await?;
    let mut jpeg = vec![0u8; n];
    r.read_exact(&mut jpeg).await?;
    Ok((
        FrameHeader {
            seq: u32::from_be_bytes(seq),
            w: u16::from_be_bytes(wbuf),
            h: u16::from_be_bytes(hbuf),
            flags: flags[0],
        },
        jpeg,
    ))
}

/// Serialize a `FrameHeader` to its 13-byte wire form (for the raw frame sent
/// to the webview: header bytes followed by the JPEG). Kept in sync with
/// `write_frame`/`read_frame` above so the JS side can parse the same layout.
pub fn frame_header_bytes(header: &FrameHeader, length: usize) -> [u8; 13] {
    let mut hdr = [0u8; 13];
    hdr[0..4].copy_from_slice(&(length as u32).to_be_bytes());
    hdr[4..8].copy_from_slice(&header.seq.to_be_bytes());
    hdr[8..10].copy_from_slice(&header.w.to_be_bytes());
    hdr[10..12].copy_from_slice(&header.h.to_be_bytes());
    hdr[12] = header.flags;
    hdr
}
