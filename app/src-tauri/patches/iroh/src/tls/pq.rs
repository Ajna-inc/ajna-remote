//! Added by this project (see `patches/README.md`): an ML-DSA-65 TLS identity
//! for connections between endpoints.
//!
//! The [`EndpointId`] stays the Ed25519 key. The TLS certificate is for the
//! ML-DSA-65 key, which is what signs the handshake, and names the endpoint:
//!
//! - `<id>.ed25519.invalid`, the id in hex;
//! - `<signature>.binding.invalid`, that key's Ed25519 signature over the
//!   certificate's ML-DSA public key.
//!
//! So a peer needs both private keys to be believed for an id.

use std::sync::Arc;

use iroh_base::{EndpointId, PublicKey, SecretKey, Signature};
use rustls::{crypto::WebPkiSupportedAlgorithms, pki_types::CertificateDer, sign::CertifiedKey};

const CONTEXT: &[u8] = b"iroh-pq-patch/binding/1";
const ID_SUFFIX: &str = ".ed25519.invalid";
const BINDING_SUFFIX: &str = ".binding.invalid";

/// What an endpoint authenticates with instead of its raw Ed25519 key. An
/// endpoint with one accepts only peers that have one too.
#[derive(Debug, Clone)]
pub struct PqIdentity {
    /// An X.509 certificate with the names from [`certificate_names`], and its
    /// ML-DSA-65 key.
    pub certified_key: Arc<CertifiedKey>,
    /// The signature algorithms accepted from a peer: ML-DSA-65.
    pub algorithms: WebPkiSupportedAlgorithms,
}

/// The two names the certificate for `public_key_info` (DER) must carry.
pub fn certificate_names(secret_key: &SecretKey, public_key_info: &[u8]) -> [String; 2] {
    let id = hex(secret_key.public().as_bytes());
    let signature = hex(&secret_key
        .sign(&[CONTEXT, public_key_info].concat())
        .to_bytes());
    [labels(&id, ID_SUFFIX), labels(&signature, BINDING_SUFFIX)]
}

/// The endpoint a certificate belongs to, if its binding signature holds. That
/// the sender has the certificate's own private key is for TLS to check.
pub fn endpoint_of(certificate: &CertificateDer<'_>) -> Option<EndpointId> {
    let parsed = webpki::EndEntityCert::try_from(certificate).ok()?;
    let names: Vec<&str> = parsed.valid_dns_names().collect();
    let value = |suffix: &str| {
        let name = names.iter().find_map(|n| n.strip_suffix(suffix))?;
        unhex(&name.replace('.', ""))
    };
    let id = PublicKey::try_from(value(ID_SUFFIX)?.as_slice()).ok()?;
    let signature = Signature::try_from(value(BINDING_SUFFIX)?.as_slice()).ok()?;
    let message = [CONTEXT, parsed.subject_public_key_info().as_ref()].concat();
    id.verify(&message, &signature).ok()?;
    Some(id)
}

/// DNS labels hold at most 63 characters.
fn labels(text: &str, suffix: &str) -> String {
    let parts: Vec<&str> = (0..text.len())
        .step_by(63)
        .map(|i| &text[i..text.len().min(i + 63)])
        .collect();
    format!("{}{suffix}", parts.join("."))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}
