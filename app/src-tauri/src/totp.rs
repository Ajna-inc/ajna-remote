//! Time-based one-time codes (RFC 6238), as made by authenticator apps.

use argon2::password_hash::rand_core::{OsRng, RngCore};
use hmac::{Hmac, Mac};
use sha1::Sha1;

const STEP: u64 = 30;
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// A new 160-bit secret, in the base32 form authenticator apps accept.
pub fn new_secret() -> String {
    let mut secret = [0u8; 20];
    OsRng.fill_bytes(&mut secret);
    encode(&secret)
}

fn encode(bytes: &[u8]) -> String {
    let (mut buffer, mut bits, mut out) = (0u32, 0, String::new());
    for &byte in bytes {
        buffer = (buffer << 8 | u32::from(byte)) & 0xfff;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[(buffer >> bits) as usize & 31] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[(buffer << (5 - bits)) as usize & 31] as char);
    }
    out
}

fn decode(text: &str) -> Option<Vec<u8>> {
    let (mut buffer, mut bits, mut out) = (0u32, 0, Vec::new());
    for c in text.bytes() {
        let value = ALPHABET.iter().position(|&a| a == c)?;
        buffer = (buffer << 5 | value as u32) & 0xfff;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    Some(out)
}

fn code(key: &[u8], step: u64) -> String {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("any key length");
    mac.update(&step.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let at = usize::from(hash[19] & 0x0f);
    let number = u32::from_be_bytes(hash[at..at + 4].try_into().expect("4 bytes")) & 0x7fff_ffff;
    format!("{:06}", number % 1_000_000)
}

/// The time step `typed` belongs to, allowing for a clock 30 seconds off and
/// refusing any step already used (`after`), so a code works only once.
pub fn verify(secret: &str, typed: &str, unix_seconds: u64, after: u64) -> Option<u64> {
    let key = decode(secret)?;
    let typed: String = typed.chars().filter(|c| !c.is_whitespace()).collect();
    let now = unix_seconds / STEP;
    (now.saturating_sub(1)..=now + 1).find(|&step| step > after && code(&key, step) == typed)
}

/// The code an authenticator app would show now.
pub fn current(secret: &str, unix_seconds: u64) -> String {
    decode(secret)
        .map(|key| code(&key, unix_seconds / STEP))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_published_examples() {
        let secret = encode(b"12345678901234567890");
        assert_eq!(secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(current(&secret, 59), "287082");
        assert_eq!(current(&secret, 1_111_111_109), "081804");
        assert_eq!(current(&secret, 2_000_000_000), "279037");
    }

    #[test]
    fn a_code_works_once_and_only_near_its_time() {
        let secret = new_secret();
        let now = 1_800_000_000;
        let typed = current(&secret, now);
        let step = verify(&secret, &format!(" {typed} "), now + 30, 0).expect("still good");
        assert_eq!(verify(&secret, &typed, now, step), None, "used");
        assert_eq!(verify(&secret, &typed, now + 90, 0), None, "too old");
    }
}
