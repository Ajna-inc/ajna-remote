//! Documents signed by their owner with both keys, and signed requests.

use data_encoding::{BASE64, HEXLOWER};
use iroh_base::{EndpointId, Signature};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::directory::hex_bytes;

/// Domain separation: ML-DSA context, and the line before the Ed25519 message.
pub const CONTEXT: &[u8] = b"screenshare/signed/1";
/// The same, for what the server signs: neither can pass for the other.
pub const SERVER_CONTEXT: &[u8] = b"screenshare/server/1";

/// A document and its two signatures. Signed exactly as the bytes of
/// `document`, so nothing needs a canonical form.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub document: String,
    /// Ed25519 public key (the computer's id), hex.
    pub id: String,
    /// ML-DSA-65 public key, base64.
    pub mldsa_key: String,
    /// Ed25519 signature, hex.
    pub ed25519: String,
    /// ML-DSA-65 signature, base64.
    pub mldsa: String,
}

/// The keys that signed an envelope which verified.
pub struct Signer {
    pub id: [u8; 32],
    pub mldsa_key: Vec<u8>,
}

impl Envelope {
    pub fn verify(&self) -> Option<Signer> {
        let message = [CONTEXT, b"\n", self.document.as_bytes()].concat();
        let id = verify_ed25519(&self.id, &self.ed25519, &message)?;
        let key = BASE64.decode(self.mldsa_key.as_bytes()).ok()?;
        let signature = BASE64.decode(self.mldsa.as_bytes()).ok()?;
        let encoded_key = EncodedVerifyingKey::<MlDsa65>::try_from(key.as_slice()).ok()?;
        let encoded = EncodedSignature::<MlDsa65>::try_from(signature.as_slice()).ok()?;
        let signature = ml_dsa::Signature::<MlDsa65>::decode(&encoded)?;
        VerifyingKey::<MlDsa65>::decode(&encoded_key)
            .verify_with_context(self.document.as_bytes(), CONTEXT, &signature)
            .then_some(Signer { id, mldsa_key: key })
    }
}

fn verify_ed25519(id: &str, signature: &str, message: &[u8]) -> Option<[u8; 32]> {
    let id = hex_bytes::<32>(id)?;
    let signature = hex_bytes::<64>(signature)?;
    EndpointId::from_bytes(&id)
        .ok()?
        .verify(message, &Signature::from_bytes(&signature))
        .ok()?;
    Some(id)
}

/// The text signed to make a request as a computer.
pub fn request_message(method: &str, path: &str, time: u64, extra: &str, body: &[u8]) -> String {
    let digest = HEXLOWER.encode(&Sha256::digest(body));
    format!("screenshare/request/1\n{method}\n{path}\n{time}\n{extra}\n{digest}")
}

/// Who sent a request: `Some(id)` if the signature and time are good.
pub fn caller(
    id: &str,
    time: u64,
    signature: &str,
    method: &str,
    path: &str,
    extra: &str,
    body: &[u8],
) -> Option<String> {
    if crate::directory::now().abs_diff(time) > crate::directory::CLOCK_SKEW {
        return None;
    }
    let message = request_message(method, path, time, extra, body);
    verify_ed25519(id, signature, message.as_bytes())?;
    Some(id.to_ascii_lowercase())
}

/// Lower-case hex of exactly `N` bytes: one spelling, so it can be a key.
pub fn is_hex<const N: usize>(s: &str) -> bool {
    hex_bytes::<N>(s).is_some()
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
