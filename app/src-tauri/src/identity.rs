//! Post-quantum identity (ML-DSA-65) on top of iroh's Ed25519 `EndpointId`.
//!
//! A computer's **address** carries both: the `EndpointId` to dial and a
//! fingerprint (SHA-256) of its ML-DSA key. After connecting, each side signs
//! keying material exported from that TLS session, so a signature cannot be
//! replayed on another connection. Neither side does anything with the other
//! until that signature has verified, and the viewer checks the host against
//! the fingerprint in the address *before* sending any password.
//!
//! Where the address came from decides how far it can be believed: see
//! [`computer_code`] and `client`.

use std::fmt;
use std::str::FromStr;

use argon2::password_hash::rand_core::{OsRng, RngCore};
use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_65_SIGNING};
use data_encoding::{BASE32_NOPAD, BASE64};
use iroh::endpoint::Connection;
use iroh::EndpointId;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, SigningKey, VerifyingKey};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};

const SIGNING_CONTEXT: &[u8] = b"screenshare/identity/2";

/// The whole SHA-256 of an ML-DSA public key. Not shortened: a quantum
/// computer halves the strength of a search for a second key with the same one.
pub type Fingerprint = [u8; 32];

pub fn fingerprint(public_key: &[u8]) -> Fingerprint {
    Sha256::digest(public_key).into()
}

/// Which side of the connection is signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Viewer,
    Host,
}

/// The bytes a side signs: its role plus a secret only this TLS session has.
pub fn transcript(conn: &Connection, role: Role) -> Result<[u8; 33], String> {
    let mut out = [0u8; 33];
    out[0] = role as u8;
    conn.export_keying_material(&mut out[1..], b"screenshare/identity/2", b"")
        .map_err(|_| "could not bind identity to the connection".to_string())?;
    Ok(out)
}

/// A fresh random value for the check code, and the hash that commits to it.
pub fn nonce() -> (String, String) {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    let nonce = BASE64.encode(&bytes);
    let commitment = commit(&nonce);
    (nonce, commitment)
}

pub fn commit(nonce: &str) -> String {
    BASE64.encode(&Sha256::digest(nonce.as_bytes()))
}

/// The two six-digit codes of one connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Codes {
    /// Shown to the person connecting, typed by the person who accepts.
    pub ask: String,
    /// Shown to the person who accepts, read back and typed by the person
    /// connecting, the first time they connect.
    pub back: String,
}

/// They match only if the two computers share one connection and hold the same
/// two ML-DSA identities, so a person comparing them catches anyone in the
/// middle. The viewer commits to its nonce before seeing the host's, so neither
/// a fake host nor a fake viewer can try values until the codes collide: one
/// guess in a million. Guessing is all there is, with any computer: the other
/// side's nonce is not yet known when one has to be chosen.
pub fn check_codes(
    conn: &Connection,
    viewer_nonce: &str,
    host_nonce: &str,
    viewer: &Address,
    host: &Address,
) -> Result<Codes, String> {
    let mut session = [0u8; 32];
    conn.export_keying_material(&mut session, b"screenshare/check-code/2", b"")
        .map_err(|_| "could not derive the check code".to_string())?;
    let (viewer, host) = (viewer.bytes(), host.bytes());
    let code = |label: &[u8]| {
        code_from(&[
            label,
            &session,
            viewer_nonce.as_bytes(),
            host_nonce.as_bytes(),
            &viewer,
            &host,
        ])
    };
    Ok(Codes {
        ask: code(b"ask"),
        back: code(b"back"),
    })
}

fn code_from(parts: &[&[u8]]) -> String {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update((part.len() as u32).to_be_bytes());
        hash.update(part);
    }
    let digest: [u8; 32] = hash.finalize().into();
    let n = u64::from_be_bytes(digest[..8].try_into().expect("8 bytes")) % 1_000_000;
    format!("{:03} {:03}", n / 1000, n % 1000)
}

/// What a computer is known by for presence (who is online): both of its keys,
/// so that the classical one alone does not pass for it.
pub fn presence_tag(address: &Address) -> String {
    let mut hash = Sha256::new();
    hash.update(b"screenshare/presence-tag/1");
    hash.update(address.bytes());
    data_encoding::HEXLOWER.encode(&hash.finalize())
}

/// Letters in a computer code: 100 bits, about 2^50 steps even for a quantum
/// computer, each of them making an ML-DSA key.
const COMPUTER_CODE_LEN: usize = 20;

/// What a computer's owner reads out, with its number, to someone who has never
/// connected to it: it says which keys the number must lead to, so the server
/// does not have to be believed.
pub fn computer_code(address: &Address) -> String {
    let mut hash = Sha256::new();
    hash.update(b"screenshare/computer-code/1");
    hash.update(address.bytes());
    let text = BASE32_NOPAD.encode(&hash.finalize()).to_ascii_lowercase();
    let groups: Vec<&str> = (0..COMPUTER_CODE_LEN)
        .step_by(4)
        .map(|i| &text[i..i + 4])
        .collect();
    groups.join("-")
}

/// However it is spaced or capitalised.
pub fn is_computer_code(typed: &str, address: &Address) -> bool {
    let plain = |s: &str| {
        s.chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect::<String>()
            .to_ascii_lowercase()
    };
    plain(typed) == plain(&computer_code(address))
}

/// The `EndpointId` in an address as written, also one written by an earlier
/// version with a shorter fingerprint, so that what it blocked stays blocked.
pub fn id_in(address: &str) -> Option<EndpointId> {
    let bytes = BASE32_NOPAD
        .decode(address.to_ascii_uppercase().as_bytes())
        .ok()?;
    EndpointId::from_bytes(bytes.get(..32)?.try_into().ok()?).ok()
}

/// A public key and signature as they travel on the wire (base64).
pub struct Proof {
    pub key: String,
    pub signature: String,
}

pub struct Identity {
    key: SigningKey<MlDsa65>,
    seed: [u8; 32],
}

impl Identity {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            key: SigningKey::<MlDsa65>::from_seed(&seed.into()),
            seed,
        }
    }

    /// The same key, as TLS takes it. TLS signs under an empty ML-DSA context
    /// and everything else here under a named one, so neither can pass for the
    /// other.
    pub(crate) fn tls_key(&self) -> Result<PrivatePkcs8KeyDer<'static>, String> {
        let failed = |_| "could not load the identity key".to_string();
        let pkcs8 = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &self.seed)
            .map_err(|_| "could not load the identity key".to_string())?
            .to_pkcs8v1()
            .map_err(failed)?;
        Ok(PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()))
    }

    pub(crate) fn public_key(&self) -> Vec<u8> {
        self.key.as_ref().encode().to_vec()
    }

    pub fn address(&self, id: EndpointId) -> Address {
        Address {
            id,
            fingerprint: fingerprint(&self.public_key()),
        }
    }

    pub fn prove(&self, transcript: &[u8]) -> Result<Proof, String> {
        Ok(Proof {
            key: BASE64.encode(&self.public_key()),
            signature: BASE64.encode(&self.sign(transcript, SIGNING_CONTEXT)?),
        })
    }

    pub(crate) fn sign(&self, message: &[u8], context: &[u8]) -> Result<Vec<u8>, String> {
        let signature = self
            .key
            .expanded_key()
            .sign_deterministic(message, context)
            .map_err(|_| "signing failed".to_string())?;
        Ok(signature.encode().to_vec())
    }
}

/// Check a peer's proof over `transcript`; returns its key fingerprint.
pub fn verify(proof: &Proof, transcript: &[u8]) -> Option<Fingerprint> {
    let key = BASE64.decode(proof.key.as_bytes()).ok()?;
    let signature = BASE64.decode(proof.signature.as_bytes()).ok()?;
    verify_signature(&key, &signature, transcript, SIGNING_CONTEXT).then(|| fingerprint(&key))
}

/// How an ML-DSA-65 public key starts in a certificate (RFC 9881).
const SPKI: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];

/// An ML-DSA-65 public key as a certificate holds it.
pub(crate) fn public_key_info(key: &[u8]) -> Vec<u8> {
    [&SPKI[..], key].concat()
}

/// The key in it, if it is an ML-DSA-65 one.
pub(crate) fn mldsa_key_in(public_key_info: &[u8]) -> Option<&[u8]> {
    public_key_info
        .strip_prefix(&SPKI[..])
        .filter(|key| key.len() == 1952)
}

/// The fingerprint of the key the peer signed the TLS handshake with.
fn tls_fingerprint(conn: &Connection) -> Option<Fingerprint> {
    let certificates = conn
        .peer_identity()?
        .downcast::<Vec<CertificateDer<'static>>>()
        .ok()?;
    let certificate = webpki::EndEntityCert::try_from(certificates.first()?).ok()?;
    let info = certificate.subject_public_key_info();
    mldsa_key_in(&info).map(fingerprint)
}

/// [`verify`], for a proof sent over `conn`: its key must also be the one the
/// TLS handshake was signed with.
pub fn verify_peer(conn: &Connection, proof: &Proof, transcript: &[u8]) -> Option<Fingerprint> {
    let proven = verify(proof, transcript)?;
    (tls_fingerprint(conn)? == proven).then_some(proven)
}

/// Whether `signature` is this ML-DSA-65 key's over `message`.
pub(crate) fn verify_signature(
    key: &[u8],
    signature: &[u8],
    message: &[u8],
    context: &[u8],
) -> bool {
    let (Ok(key), Ok(signature)) = (
        EncodedVerifyingKey::<MlDsa65>::try_from(key),
        EncodedSignature::<MlDsa65>::try_from(signature),
    ) else {
        return false;
    };
    Signature::<MlDsa65>::decode(&signature).is_some_and(|signature| {
        VerifyingKey::<MlDsa65>::decode(&key).verify_with_context(message, context, &signature)
    })
}

/// What a person copies to let someone reach their computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Address {
    pub id: EndpointId,
    pub fingerprint: Fingerprint,
}

impl Address {
    /// Both identities: the `EndpointId`, then the ML-DSA fingerprint.
    pub fn bytes(&self) -> [u8; 64] {
        let mut bytes = [0u8; 64];
        bytes[..32].copy_from_slice(self.id.as_bytes());
        bytes[32..].copy_from_slice(&self.fingerprint);
        bytes
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&BASE32_NOPAD.encode(&self.bytes()).to_ascii_lowercase())
    }
}

impl FromStr for Address {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        // Tolerate the grouping spaces and line breaks people paste.
        let clean: String = s
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect::<String>()
            .to_ascii_uppercase();
        let bad =
            || "That is not a valid address. Copy the whole address and try again.".to_string();
        let bytes = BASE32_NOPAD.decode(clean.as_bytes()).map_err(|_| bad())?;
        if bytes.len() != 64 {
            return Err(bad());
        }
        let id: [u8; 32] = bytes[..32].try_into().map_err(|_| bad())?;
        Ok(Address {
            id: EndpointId::from_bytes(&id).map_err(|_| bad())?,
            fingerprint: bytes[32..].try_into().map_err(|_| bad())?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_codes_depend_on_every_part() {
        let base = code_from(&[b"ask", b"session", b"v", b"h"]);
        assert_eq!(base, code_from(&[b"ask", b"session", b"v", b"h"]));
        assert_eq!(base.len(), 7);
        for other in [
            [&b"back"[..], b"session", b"v", b"h"],
            [b"ask", b"other", b"v", b"h"],
            [b"ask", b"session", b"w", b"h"],
            [b"ask", b"session", b"v", b"i"],
        ] {
            assert_ne!(base, code_from(&other));
        }
        let (nonce, commitment) = nonce();
        assert_eq!(commit(&nonce), commitment);
    }

    #[test]
    fn a_computer_code_names_both_keys() {
        let (id, other) = (
            iroh::SecretKey::generate().public(),
            iroh::SecretKey::generate().public(),
        );
        let address = Identity::from_seed([1; 32]).address(id);
        let code = computer_code(&address);
        assert_eq!(code.len(), 24, "{code}");
        assert!(is_computer_code(&code, &address));
        assert!(is_computer_code(
            &code.to_ascii_uppercase().replace('-', " "),
            &address
        ));
        for wrong in [
            Identity::from_seed([2; 32]).address(id),
            Identity::from_seed([1; 32]).address(other),
        ] {
            assert!(!is_computer_code(&code, &wrong));
        }
        assert!(!is_computer_code("", &address));
        assert!(!is_computer_code(&code[..code.len() - 1], &address));
        assert_eq!(id_in(&address.to_string()), Some(id));
    }

    /// The TLS key and the signing key are one, though two libraries make it.
    #[test]
    fn the_tls_key_is_the_identity_key() {
        let identity = Identity::from_seed([6; 32]);
        let key = rcgen::KeyPair::try_from(&identity.tls_key().unwrap()).unwrap();
        assert_eq!(
            rcgen::PublicKeyData::subject_public_key_info(&key),
            public_key_info(&identity.public_key())
        );
        assert_eq!(
            mldsa_key_in(&public_key_info(&identity.public_key())),
            Some(&identity.public_key()[..])
        );
    }

    #[test]
    fn address_round_trips_and_tolerates_grouping() {
        let id = iroh::SecretKey::generate().public();
        let address = Identity::from_seed([1; 32]).address(id);
        let text = address.to_string();
        let grouped: String = text
            .chars()
            .enumerate()
            .flat_map(|(i, c)| (i > 0 && i % 4 == 0).then_some(' ').into_iter().chain([c]))
            .collect();
        assert_eq!(grouped.parse::<Address>().unwrap(), address);
        assert!(text[..20].parse::<Address>().is_err());
    }

    #[test]
    fn proof_verifies_only_for_its_own_transcript_and_key() {
        let alice = Identity::from_seed([2; 32]);
        let proof = alice.prove(b"session one").unwrap();
        let id = iroh::SecretKey::generate().public();
        assert_eq!(
            verify(&proof, b"session one"),
            Some(alice.address(id).fingerprint)
        );
        assert_eq!(verify(&proof, b"session two"), None);

        let mallory = Identity::from_seed([3; 32]);
        let swapped = Proof {
            key: mallory.prove(b"session one").unwrap().key,
            signature: proof.signature,
        };
        assert_eq!(verify(&swapped, b"session one"), None);
    }
}
