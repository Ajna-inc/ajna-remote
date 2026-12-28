//! Which computers are online, told only to those each computer chose. In
//! memory only.
//!
//! Heartbeats and questions are envelopes signed with both of the sender's
//! keys, Ed25519 and ML-DSA-65, and the answer is signed with both of the
//! server's. A computer is named by its **tag**, a hash of both its keys (see
//! [`tag`]), so neither key alone passes for it.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use data_encoding::HEXLOWER;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::directory::{Bucket, CLOCK_SKEW, PerClient, address_key, hex_bytes, now};
use crate::signed::{Envelope, is_hex};
use crate::teams::Teams;

/// An envelope (about 7.5 KiB of keys and signatures) with a full list.
pub const MAX_BODY: usize = 16 * 1024;
/// Without a heartbeat for this long, a computer is offline.
const ONLINE: Duration = Duration::from_secs(150);
const MAX_COMPUTERS: usize = 10_000;
const MAX_PER_ADDRESS: usize = 500;
const MAX_TEAMS: usize = 8;
const MAX_WATCHERS: usize = 100;
const MAX_ASKED: usize = 100;

/// What a computer is known by here: both of its public keys, hashed.
pub fn tag(id: &[u8; 32], fingerprint: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"screenshare/presence-tag/1");
    hash.update(id);
    hash.update(fingerprint);
    hash.finalize().into()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Beat {
    #[serde(rename = "type")]
    kind: String,
    id: String,
    /// The server it is meant for, so no other can be handed it.
    server: String,
    time: u64,
    /// Tags of the computers that may see this one.
    #[serde(default)]
    watchers: Vec<String>,
    #[serde(default)]
    teams: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Question {
    #[serde(rename = "type")]
    kind: String,
    id: String,
    server: String,
    time: u64,
    /// Tags asked about.
    computers: Vec<String>,
}

/// Who signed, with both keys.
struct Caller {
    id: String,
    fingerprint: String,
    tag: [u8; 32],
}

/// Ids as bytes: a third of the memory of their text.
struct Allowed {
    teams: Box<[[u8; 32]]>,
    watchers: Box<[[u8; 32]]>,
}

fn packed(list: &[String]) -> Box<[[u8; 32]]> {
    list.iter().filter_map(|s| hex_bytes(s)).collect()
}

struct Computer {
    seen: Instant,
    /// Time in its last heartbeat; a repeat of an older one is refused.
    time: u64,
    address: Option<u128>,
    allowed: Allowed,
}

struct Inner {
    /// By tag.
    computers: HashMap<[u8; 32], Computer>,
    beats: Bucket,
    client_beats: PerClient,
    queries: Bucket,
    client_queries: PerClient,
}

pub struct Presence {
    inner: Mutex<Inner>,
    /// This server's key, as apps pin it.
    server: String,
}

type Refusal = (u16, String);

fn refused(status: u16, reason: &str) -> Refusal {
    (status, reason.into())
}

/// The document of an envelope, if it is what it says and both signatures are
/// good.
fn open<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<(Envelope, T), Refusal> {
    let bad = || refused(400, "bad request");
    let envelope: Envelope = serde_json::from_slice(body).map_err(|_| bad())?;
    let document = serde_json::from_str(&envelope.document).map_err(|_| bad())?;
    Ok((envelope, document))
}

impl Presence {
    pub fn new(server: String) -> Self {
        Self {
            server,
            inner: Mutex::new(Inner {
                computers: HashMap::new(),
                beats: Bucket::new(200.0),
                client_beats: PerClient::with_burst(5.0, 40.0),
                queries: Bucket::new(100.0),
                client_queries: PerClient::with_burst(2.0, 20.0),
            }),
        }
    }

    /// Both signatures, the time, and that it was meant for this server.
    fn caller(
        &self,
        envelope: &Envelope,
        id: &str,
        server: &str,
        time: u64,
    ) -> Result<Caller, Refusal> {
        if id != envelope.id || !is_hex::<32>(id) || server != self.server {
            return Err(refused(400, "bad request"));
        }
        if now().abs_diff(time) > CLOCK_SKEW {
            return Err(refused(400, "clock is wrong"));
        }
        let signer = envelope
            .verify()
            .ok_or_else(|| refused(403, "bad signature"))?;
        let fingerprint: [u8; 32] = Sha256::digest(&signer.mldsa_key).into();
        Ok(Caller {
            id: id.to_string(),
            fingerprint: HEXLOWER.encode(&fingerprint),
            tag: tag(&signer.id, &fingerprint),
        })
    }

    /// A heartbeat. `registered` says whether an id has a number with that
    /// identity key. With nobody listed the computer is forgotten.
    pub fn beat(
        &self,
        from: Option<IpAddr>,
        body: &[u8],
        registered: impl Fn(&str, &str) -> bool,
    ) -> (u16, String) {
        match self.try_beat(from, body, registered) {
            Ok(()) => (200, "ok".into()),
            Err(refused) => refused,
        }
    }

    fn try_beat(
        &self,
        from: Option<IpAddr>,
        body: &[u8],
        registered: impl Fn(&str, &str) -> bool,
    ) -> Result<(), Refusal> {
        let (envelope, beat) = open::<Beat>(body)?;
        if beat.kind != "screenshare/presence/2"
            || beat.watchers.len() > MAX_WATCHERS
            || beat.teams.len() > MAX_TEAMS
            || !beat
                .watchers
                .iter()
                .chain(&beat.teams)
                .all(|s| is_hex::<32>(s))
        {
            return Err(refused(400, "bad request"));
        }
        let unavailable = |_| refused(500, "unavailable");
        {
            // Before the signatures, which cost more than anything after.
            let mut inner = self.inner.lock().map_err(unavailable)?;
            if !inner.client_beats.take(from) || !inner.beats.take() {
                return Err(refused(429, "busy, try again"));
            }
        }
        let caller = self.caller(&envelope, &beat.id, &beat.server, beat.time)?;
        if !registered(&caller.id, &caller.fingerprint) {
            return Err(refused(403, "register first"));
        }
        let mut inner = self.inner.lock().map_err(|_| refused(500, "unavailable"))?;
        let known = inner.computers.get(&caller.tag);
        if known.is_some_and(|c| beat.time < c.time) {
            return Err(refused(409, "older than the last"));
        }
        if beat.watchers.is_empty() && beat.teams.is_empty() {
            inner.computers.remove(&caller.tag);
            return Ok(());
        }
        let address = from.map(address_key);
        if known.is_none() {
            inner.computers.retain(|_, c| c.seen.elapsed() < ONLINE);
            let here = inner
                .computers
                .values()
                .filter(|c| c.address == address)
                .count();
            if inner.computers.len() >= MAX_COMPUTERS
                || (address.is_some() && here >= MAX_PER_ADDRESS)
            {
                return Err(refused(503, "no room"));
            }
        }
        inner.computers.insert(
            caller.tag,
            Computer {
                seen: Instant::now(),
                time: beat.time,
                address,
                allowed: Allowed {
                    teams: packed(&beat.teams),
                    watchers: packed(&beat.watchers),
                },
            },
        );
        Ok(())
    }

    /// Which of those asked about are online and let the one asking know.
    /// Offline, unknown and not allowed all look the same: left out.
    pub fn query(
        &self,
        from: Option<IpAddr>,
        body: &[u8],
        teams: &Teams,
    ) -> Result<Vec<String>, (u16, String)> {
        let (envelope, question) = open::<Question>(body)?;
        if question.kind != "screenshare/presence-query/2" {
            return Err(refused(400, "bad request"));
        }
        if question.computers.len() > MAX_ASKED {
            return Err(refused(400, "too many"));
        }
        if !question.computers.iter().all(|s| is_hex::<32>(s)) {
            return Err(refused(400, "bad request"));
        }
        {
            let mut inner = self.inner.lock().map_err(|_| refused(500, "unavailable"))?;
            if !inner.client_queries.take(from) || !inner.queries.take() {
                return Err(refused(429, "busy, try again"));
            }
        }
        let caller = self.caller(&envelope, &question.id, &question.server, question.time)?;
        let inner = self.inner.lock().map_err(|_| refused(500, "unavailable"))?;
        Ok(question
            .computers
            .into_iter()
            .filter(|asked| {
                hex_bytes(asked)
                    .and_then(|tag: [u8; 32]| inner.computers.get(&tag))
                    .is_some_and(|c| {
                        c.seen.elapsed() < ONLINE
                            && (c.allowed.watchers.contains(&caller.tag)
                                || c.allowed.teams.iter().any(|t| {
                                    teams.has(&HEXLOWER.encode(t), &caller.id, &caller.fingerprint)
                                }))
                    })
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Signatures and the rest of a heartbeat are tried against the running
    /// server, in `tests/api.rs`.
    fn kept(presence: &Presence, tag: [u8; 32], watcher: [u8; 32], address: Option<u128>) {
        presence.inner.lock().unwrap().computers.insert(
            tag,
            Computer {
                seen: Instant::now(),
                time: 1,
                address,
                allowed: Allowed {
                    teams: Box::new([]),
                    watchers: Box::new([watcher]),
                },
            },
        );
    }

    #[test]
    fn a_tag_depends_on_both_keys() {
        let one = tag(&[1; 32], &[2; 32]);
        assert_ne!(one, tag(&[1; 32], &[3; 32]));
        assert_ne!(one, tag(&[3; 32], &[2; 32]));
    }

    #[test]
    fn malformed_and_oversized_lists_are_refused() {
        let presence = Presence::new("00".repeat(32));
        let many = vec!["11".repeat(32); MAX_WATCHERS + 1];
        let envelope = |document: serde_json::Value| {
            serde_json::json!({"document": document.to_string(), "id": "", "mldsa_key": "",
                "ed25519": "", "mldsa": ""})
            .to_string()
        };
        let beat = envelope(
            serde_json::json!({"type": "screenshare/presence/2", "id": "",
            "server": "", "time": 1, "watchers": many}),
        );
        assert_eq!(presence.beat(None, beat.as_bytes(), |_, _| true).0, 400);
        assert_eq!(presence.beat(None, br#"{"ids":[]}"#, |_, _| true).0, 400);
    }

    fn resident_kib() -> u64 {
        let out = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().parse().unwrap()
    }

    /// `cargo test --release memory -- --ignored --nocapture`
    #[test]
    #[ignore = "a measurement, not a check"]
    fn memory_when_full() {
        let presence = Presence::new("00".repeat(32));
        let before = resident_kib();
        for n in 0..MAX_COMPUTERS {
            let mut tag = [0u8; 32];
            tag[..8].copy_from_slice(&n.to_le_bytes());
            presence.inner.lock().unwrap().computers.insert(
                tag,
                Computer {
                    seen: Instant::now(),
                    time: 1,
                    address: None,
                    allowed: Allowed {
                        teams: vec![tag; MAX_TEAMS].into(),
                        watchers: vec![tag; MAX_WATCHERS].into(),
                    },
                },
            );
        }
        println!(
            "{MAX_COMPUTERS} computers with full lists: {} MiB",
            (resident_kib() - before) / 1024
        );
        kept(&presence, [9; 32], [9; 32], None);
    }
}
