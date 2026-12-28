//! Short numbers, from our server's directory.
//!
//! What a computer registers is signed with both of its keys (Ed25519 and
//! ML-DSA-65), and what the server answers is signed with both of the server's,
//! checked against the key pinned in [`Server`]. The web certificate carries the
//! request there and is not what the answer is believed for.
//!
//! A signature says the pinned server gave the answer, not that the server is
//! honest: see `client` and SECURITY.md for what protects against that.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use argon2::password_hash::rand_core::{OsRng, RngCore};
use data_encoding::{BASE64, HEXLOWER};
use iroh::{EndpointId, SecretKey, Signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::identity::{self, Address, Identity};
use crate::net::Server;

/// What a computer signs under.
const OURS: &[u8] = b"screenshare/signed/1";
/// What the server signs under.
const SERVERS: &[u8] = b"screenshare/server/1";
/// A signed answer is about 8 KiB.
const MAX_ANSWER: usize = 16 * 1024;

pub const NOT_PROVED: &str = "Security warning: the server did not prove it is the one this app \
    expects, so its answer was not used.";

/// A document and its two signatures, as they travel.
#[derive(Serialize, Deserialize)]
struct Envelope {
    document: String,
    /// Ed25519 public key, hex.
    id: String,
    /// ML-DSA-65 public key, base64.
    mldsa_key: String,
    /// Ed25519 signature, hex.
    ed25519: String,
    /// ML-DSA-65 signature, base64.
    mldsa: String,
}

impl Envelope {
    fn sign(
        document: String,
        context: &[u8],
        key: &SecretKey,
        identity: &Identity,
    ) -> Result<Self, String> {
        let message = [context, b"\n", document.as_bytes()].concat();
        Ok(Self {
            id: HEXLOWER.encode(key.public().as_bytes()),
            mldsa_key: BASE64.encode(&identity.public_key()),
            ed25519: HEXLOWER.encode(&key.sign(&message).to_bytes()),
            mldsa: BASE64.encode(&identity.sign(document.as_bytes(), context)?),
            document,
        })
    }
}

/// Which key a server's two public keys make, as pinned by the app.
pub fn server_key(ed25519: &[u8], mldsa: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"screenshare/server-key/1");
    hash.update(ed25519);
    hash.update(mldsa);
    hash.finalize().into()
}

#[derive(Deserialize)]
struct Answer {
    #[serde(rename = "type")]
    kind: String,
    nonce: String,
    number: String,
    id: String,
    fingerprint: String,
}

fn hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    HEXLOWER.decode(s.as_bytes()).ok()?.try_into().ok()
}

/// The document in `body`, only if the pinned server signed it with both keys.
fn signed_by_server(pin: &[u8; 32], body: &[u8]) -> Option<String> {
    let envelope: Envelope = serde_json::from_slice(body).ok()?;
    let ed25519 = hex::<32>(&envelope.id)?;
    let mldsa_key = BASE64.decode(envelope.mldsa_key.as_bytes()).ok()?;
    if server_key(&ed25519, &mldsa_key) != *pin {
        return None;
    }
    let message = [SERVERS, b"\n", envelope.document.as_bytes()].concat();
    EndpointId::from_bytes(&ed25519)
        .ok()?
        .verify(
            &message,
            &Signature::from_bytes(&hex::<64>(&envelope.ed25519)?),
        )
        .ok()?;
    let signature = BASE64.decode(envelope.mldsa.as_bytes()).ok()?;
    if !identity::verify_signature(
        &mldsa_key,
        &signature,
        envelope.document.as_bytes(),
        SERVERS,
    ) {
        return None;
    }
    Some(envelope.document)
}

/// The answer in `body`, only if the pinned server signed it with both keys, it
/// is of the kind asked for, and it answers this request and no earlier one.
fn check(pin: &[u8; 32], body: &[u8], kind: &str, nonce: &str) -> Option<(String, Address)> {
    let answer: Answer = serde_json::from_str(&signed_by_server(pin, body)?).ok()?;
    let ten = answer.number.len() == 10 && answer.number.bytes().all(|b| b.is_ascii_digit());
    if answer.kind != kind || answer.nonce != nonce || !ten {
        return None;
    }
    let address = Address {
        id: EndpointId::from_bytes(&hex::<32>(&answer.id)?).ok()?,
        fingerprint: hex::<32>(&answer.fingerprint)?,
    };
    Some((answer.number, address))
}

fn http(server: &Server) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .tls_backend_preconfigured(crate::pq::server_tls(server.key)?)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| e.to_string())
}

fn url(server: &Server, path: &str) -> String {
    format!("{}{path}", server.url.as_str().trim_end_matches('/'))
}

async fn send(request: reqwest::RequestBuilder) -> Result<(u16, Vec<u8>), String> {
    let unreachable = |_| "Could not reach the server.".to_string();
    let mut response = request.send().await.map_err(unreachable)?;
    let status = response.status().as_u16();
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(unreachable)? {
        if body.len() + chunk.len() > MAX_ANSWER {
            return Err(NOT_PROVED.into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok((status, body))
}

/// A value the answer has to repeat, so that an old one cannot be played back.
fn fresh() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    HEXLOWER.encode(&bytes)
}

/// Claim or refresh this computer's number.
pub async fn register(
    server: &Server,
    key: &SecretKey,
    identity: &Identity,
) -> Result<String, String> {
    let ours = identity.address(key.public());
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let document = serde_json::json!({
        "type": "screenshare/register/2",
        "id": HEXLOWER.encode(ours.id.as_bytes()),
        "fingerprint": HEXLOWER.encode(&ours.fingerprint),
        "time": time,
    });
    let envelope = Envelope::sign(document.to_string(), OURS, key, identity)?;
    let envelope = serde_json::to_vec(&envelope).map_err(|e| e.to_string())?;
    let nonce = fresh();
    let request = http(server)?
        .post(url(server, "/v1/register"))
        .header("x-nonce", &nonce)
        .body(envelope);
    match send(request).await? {
        (200, body) => match check(&server.key, &body, "screenshare/registered/1", &nonce) {
            Some((number, address)) if address == ours => Ok(number),
            _ => Err(NOT_PROVED.into()),
        },
        (status, body) => Err(format!(
            "The server did not give out a number ({status}: {}).",
            String::from_utf8_lossy(&body)
                .chars()
                .take(80)
                .collect::<String>()
        )),
    }
}

pub async fn lookup(server: &Server, number: &str) -> Result<Address, String> {
    let nonce = fresh();
    let request = http(server)?
        .get(url(server, "/v1/lookup"))
        .header("x-number", number)
        .header("x-nonce", &nonce);
    match send(request).await? {
        (200, body) => match check(&server.key, &body, "screenshare/found/1", &nonce) {
            Some((found, address)) if found == number => Ok(address),
            _ => Err(NOT_PROVED.into()),
        },
        (404, _) => Err("No computer has that number. Check it and try again.".into()),
        (429, _) => Err("The server is busy. Try again in a moment.".into()),
        (status, _) => Err(format!("The server could not look that up ({status}).")),
    }
}

/// Most computers in one presence question, and most allowed to see this one.
pub const MAX_PRESENCE: usize = 100;

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// A document of this computer's, signed with both keys, for `server` alone.
fn signed_for(
    server: &Server,
    key: &SecretKey,
    identity: &Identity,
    mut document: serde_json::Value,
) -> Result<Vec<u8>, String> {
    document["id"] = HEXLOWER.encode(key.public().as_bytes()).into();
    document["server"] = HEXLOWER.encode(&server.key).into();
    document["time"] = unix_time().into();
    let envelope = Envelope::sign(document.to_string(), OURS, key, identity)?;
    serde_json::to_vec(&envelope).map_err(|e| e.to_string())
}

/// Say this computer is online, to those with these tags and nobody else. With
/// none it is offline to everyone. Good for 150 seconds.
pub async fn announce(
    server: &Server,
    key: &SecretKey,
    identity: &Identity,
    watchers: &[String],
) -> Result<(), String> {
    let document = serde_json::json!({
        "type": "screenshare/presence/2",
        "watchers": watchers,
    });
    let body = signed_for(server, key, identity, document)?;
    match send(http(server)?.post(url(server, "/v1/presence")).body(body)).await? {
        (200, _) => Ok(()),
        (status, _) => Err(format!("The server did not take that ({status}).")),
    }
}

/// Which of the computers with these tags are online and let this one know.
pub async fn online(
    server: &Server,
    key: &SecretKey,
    identity: &Identity,
    tags: &[String],
) -> Result<Vec<String>, String> {
    #[derive(Deserialize)]
    struct Online {
        #[serde(rename = "type")]
        kind: String,
        nonce: String,
        online: Vec<String>,
    }
    let mut found = Vec::new();
    for some in tags.chunks(MAX_PRESENCE) {
        let document = serde_json::json!({
            "type": "screenshare/presence-query/2",
            "computers": some,
        });
        let body = signed_for(server, key, identity, document)?;
        let nonce = fresh();
        let request = http(server)?
            .post(url(server, "/v1/presence/query"))
            .header("x-nonce", &nonce)
            .body(body);
        let body = match send(request).await? {
            (200, body) => body,
            (status, _) => {
                return Err(format!(
                    "The server could not say who is online ({status})."
                ))
            }
        };
        let answer = signed_by_server(&server.key, &body)
            .and_then(|d| serde_json::from_str::<Online>(&d).ok())
            .filter(|a| a.kind == "screenshare/online/1" && a.nonce == nonce)
            .ok_or(NOT_PROVED)?;
        // Only what was asked about.
        found.extend(answer.online.into_iter().filter(|t| some.contains(t)));
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake(SecretKey, Identity);

    impl Fake {
        fn new(seed: u8) -> Self {
            Self(
                SecretKey::from_bytes(&[seed; 32]),
                Identity::from_seed([seed; 32]),
            )
        }

        fn pin(&self) -> [u8; 32] {
            server_key(self.0.public().as_bytes(), &self.1.public_key())
        }

        fn answer(&self, nonce: &str) -> Envelope {
            let id = SecretKey::from_bytes(&[9; 32]).public();
            let document = serde_json::json!({
                "type": "screenshare/found/1",
                "nonce": nonce,
                "number": "1234567890",
                "id": HEXLOWER.encode(id.as_bytes()),
                "fingerprint": "ab".repeat(32),
            });
            Envelope::sign(document.to_string(), SERVERS, &self.0, &self.1).unwrap()
        }
    }

    fn accepted(pin: &[u8; 32], envelope: &Envelope) -> bool {
        let body = serde_json::to_vec(envelope).unwrap();
        check(pin, &body, "screenshare/found/1", "n1").is_some()
    }

    #[test]
    fn only_the_pinned_server_signing_with_both_keys_is_believed() {
        let (server, fake) = (Fake::new(1), Fake::new(2));
        let pin = server.pin();
        assert!(accepted(&pin, &server.answer("n1")));
        assert!(!accepted(&pin, &fake.answer("n1")), "another server");

        // Either signature alone, the other being somebody else's, as after one
        // of the two algorithms is broken.
        let mut classical_only = server.answer("n1");
        classical_only.mldsa = fake.answer("n1").mldsa;
        assert!(!accepted(&pin, &classical_only));
        let mut quantum_only = server.answer("n1");
        quantum_only.ed25519 = fake.answer("n1").ed25519;
        assert!(!accepted(&pin, &quantum_only));
        // Its Ed25519 key with another ML-DSA key is not the pinned pair.
        let mut swapped =
            Envelope::sign(server.answer("n1").document, SERVERS, &server.0, &fake.1).unwrap();
        assert!(!accepted(&pin, &swapped));
        // Signatures taken off altogether.
        swapped = server.answer("n1");
        swapped.mldsa.clear();
        assert!(!accepted(&pin, &swapped));

        let mut altered = server.answer("n1");
        altered.document = altered.document.replace("1234567890", "1234567891");
        assert!(!accepted(&pin, &altered));
        assert!(!accepted(&pin, &server.answer("n0")), "an earlier answer");
        // Signed as a computer signs, not as a server.
        let as_computer =
            Envelope::sign(server.answer("n1").document, OURS, &server.0, &server.1).unwrap();
        assert!(!accepted(&pin, &as_computer));
        // The old unsigned answer.
        let old = format!("{} {}", "ab".repeat(32), "cd".repeat(32));
        assert!(check(&pin, old.as_bytes(), "screenshare/found/1", "n1").is_none());
    }
}
