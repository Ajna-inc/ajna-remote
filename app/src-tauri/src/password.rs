//! Password access without sending the password.
//!
//! The host keeps an argon2 hash. The viewer derives the same bytes from the
//! typed password and the host's salt, and both run SPAKE2 over them: each
//! learns only whether the other had the same value. An impostor in the middle
//! gets one guess per connection and nothing to crack offline. The
//! confirmations are bound to the TLS session and to both computers'
//! identities, so they cannot be relayed.
//!
//! SPAKE2 is not post-quantum, so it is never the thing that says who is at the
//! other end. It runs only inside the hybrid post-quantum session, after both
//! ML-DSA proofs. Usually the viewer already has reason to believe the other
//! computer's identity (see `client`); the exception is a first connection by
//! number and password, where SPAKE2 is also what stands against a server that
//! points the number elsewhere.
//!
//! Otherwise breaking SPAKE2 gains nothing: what it carries cannot be read or
//! changed from outside, and the
//! host sends nothing that tests a guess until the viewer has proved it knows
//! the password. What it does protect is the password from a host that is
//! genuine by identity but does not hold the verifier, and it lets the viewer
//! check that the host does.

use argon2::password_hash::{PasswordHash, PasswordHasher, SaltString};
use argon2::Argon2;
use data_encoding::BASE64;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use spake2::{Ed25519Group, Identity, Password, Spake2};

use crate::identity::Role;

/// The host's side of a stored password.
pub struct Stored {
    pub salt: String,
    pub secret: Vec<u8>,
}

pub fn stored(phc: &str) -> Option<Stored> {
    let hash = PasswordHash::new(phc).ok()?;
    Some(Stored {
        salt: hash.salt?.as_str().to_string(),
        secret: hash.hash?.as_bytes().to_vec(),
    })
}

/// The viewer's side: the same bytes, from the typed password.
pub fn derive(password: &str, salt: &str) -> Result<Vec<u8>, String> {
    let salt = SaltString::from_b64(salt).map_err(|_| "bad password salt".to_string())?;
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|_| "could not process the password".to_string())?;
    Ok(hash
        .hash
        .ok_or("could not process the password")?
        .as_bytes()
        .to_vec())
}

pub struct Exchange(Spake2<Ed25519Group>);

/// Returns the state and the message to send.
///
/// `viewer` and `host` are both identities of each ([`crate::identity::Address::bytes`]);
/// the key differs unless the two sides name the same ones.
pub fn start(secret: &[u8], role: Role, viewer: &[u8], host: &[u8]) -> (Exchange, String) {
    let password = Password::new(secret);
    let viewer = Identity::new(&[b"viewer:", viewer].concat());
    let host = Identity::new(&[b"host:", host].concat());
    let (state, message) = match role {
        Role::Viewer => Spake2::<Ed25519Group>::start_a(&password, &viewer, &host),
        Role::Host => Spake2::<Ed25519Group>::start_b(&password, &viewer, &host),
    };
    (Exchange(state), BASE64.encode(&message))
}

impl Exchange {
    /// The shared key; differs between the sides if the passwords differed.
    pub fn finish(self, message: &str) -> Option<Vec<u8>> {
        self.0.finish(&BASE64.decode(message.as_bytes()).ok()?).ok()
    }
}

fn hmac(key: &[u8], role: Role, binding: &[u8]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("any key length works");
    mac.update(&[role as u8]);
    mac.update(binding);
    mac
}

/// Proof that `role` holds the key, for this session only.
pub fn confirm(key: &[u8], role: Role, binding: &[u8]) -> String {
    BASE64.encode(&hmac(key, role, binding).finalize().into_bytes())
}

pub fn verify(key: &[u8], role: Role, binding: &[u8], proof: &str) -> bool {
    BASE64
        .decode(proof.as_bytes())
        .is_ok_and(|p| hmac(key, role, binding).verify_slice(&p).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::password_hash::rand_core::OsRng;

    fn keys(host_password: &str, typed: &str) -> (Vec<u8>, Vec<u8>) {
        between(host_password, typed, [b"v", b"h"], [b"v", b"h"])
    }

    /// `seen` and `held` are who the viewer and the host think is at each end.
    fn between(
        host_password: &str,
        typed: &str,
        seen: [&[u8]; 2],
        held: [&[u8]; 2],
    ) -> (Vec<u8>, Vec<u8>) {
        let phc = Argon2::default()
            .hash_password(host_password.as_bytes(), &SaltString::generate(&mut OsRng))
            .unwrap()
            .to_string();
        let host = stored(&phc).unwrap();
        let secret = derive(typed, &host.salt).unwrap();
        let (viewer_state, to_host) = start(&secret, Role::Viewer, seen[0], seen[1]);
        let (host_state, to_viewer) = start(&host.secret, Role::Host, held[0], held[1]);
        (
            viewer_state.finish(&to_viewer).unwrap(),
            host_state.finish(&to_host).unwrap(),
        )
    }

    #[test]
    fn same_password_agrees_and_a_different_one_does_not() {
        let (viewer, host) = keys("correct horse", "correct horse");
        assert_eq!(viewer, host);
        let proof = confirm(&viewer, Role::Viewer, b"session");
        assert!(verify(&host, Role::Viewer, b"session", &proof));
        assert!(!verify(&host, Role::Viewer, b"other session", &proof));
        assert!(!verify(&host, Role::Host, b"session", &proof));

        let (viewer, host) = keys("correct horse", "battery staple");
        assert_ne!(viewer, host);

        // The right password, but the two disagree about who is there.
        for held in [[&b"x"[..], b"h"], [b"v", b"x"]] {
            let (viewer, host) = between("correct horse", "correct horse", [b"v", b"h"], held);
            assert_ne!(viewer, host);
        }
    }
}
