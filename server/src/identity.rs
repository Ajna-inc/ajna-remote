//! The server's own keys, Ed25519 and ML-DSA-65. The ML-DSA one is the key of
//! the TLS certificate apps are given, and both sign what the server answers
//! about numbers. Apps pin [`ServerKey::pin`], so neither a connection nor an
//! answer is ever believed for a web certificate.

use std::io::Write;
use std::path::Path;
use std::sync::Arc;

use aws_lc_rs::signature::{ML_DSA_65_SIGNING, PqdsaKeyPair};
use data_encoding::{BASE64, HEXLOWER};
use iroh_base::SecretKey;
use ml_dsa::{MlDsa65, SigningKey};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use sha2::{Digest, Sha256};

use crate::signed::SERVER_CONTEXT;

pub struct ServerKey {
    ed25519: SecretKey,
    mldsa: SigningKey<MlDsa65>,
    mldsa_seed: [u8; 32],
}

impl ServerKey {
    fn from_seeds(ed25519: [u8; 32], mldsa: [u8; 32]) -> Self {
        Self {
            ed25519: SecretKey::from_bytes(&ed25519),
            mldsa: SigningKey::<MlDsa65>::from_seed(&mldsa.into()),
            mldsa_seed: mldsa,
        }
    }

    /// Read the keys from `file`, or make them there if there is no such file.
    /// A file that cannot be read or understood is an error: new keys would be
    /// refused by every app.
    pub fn load_or_create(file: &Path) -> Result<Self, String> {
        let failed = |e: &dyn std::fmt::Display| format!("server key {}: {e}", file.display());
        match std::fs::read_to_string(file) {
            Ok(text) => {
                let seeds: [u8; 64] = HEXLOWER
                    .decode(text.trim().as_bytes())
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| failed(&"not 128 hex digits"))?;
                let (a, b) = seeds.split_at(32);
                Ok(Self::from_seeds(
                    a.try_into().expect("32 bytes"),
                    b.try_into().expect("32 bytes"),
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Each is 32 bytes from the operating system.
                let (ed25519, mldsa) = (
                    SecretKey::generate().to_bytes(),
                    SecretKey::generate().to_bytes(),
                );
                let mut options = std::fs::OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
                let text = HEXLOWER.encode(&[ed25519, mldsa].concat());
                options
                    .open(file)
                    .and_then(|mut f| f.write_all(text.as_bytes()))
                    .map_err(|e| failed(&e))?;
                Ok(Self::from_seeds(ed25519, mldsa))
            }
            Err(e) => Err(failed(&e)),
        }
    }

    fn mldsa_public(&self) -> Vec<u8> {
        self.mldsa.as_ref().encode().to_vec()
    }

    /// A self-signed certificate for the ML-DSA key. Its name carries the
    /// Ed25519 public key, so that an app can work out [`ServerKey::pin`] from
    /// the certificate alone.
    pub fn certificate(&self) -> Result<Arc<CertifiedKey>, String> {
        let failed = |e: &dyn std::fmt::Display| format!("server certificate: {e}");
        let pkcs8 = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &self.mldsa_seed)
            .map_err(|e| failed(&e))?
            .to_pkcs8v1()
            .map_err(|e| failed(&e))?;
        let pkcs8 = PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec());
        let key = rcgen::KeyPair::try_from(&pkcs8).map_err(|e| failed(&e))?;
        let ed25519 = HEXLOWER.encode(self.ed25519.public().as_bytes());
        let (first, second) = ed25519.split_at(32);
        let certificate =
            rcgen::CertificateParams::new(vec![format!("{first}.{second}.ed25519.invalid")])
                .and_then(|params| params.self_signed(&key))
                .map_err(|e| failed(&e))?;
        CertifiedKey::from_der(
            vec![certificate.der().clone()],
            PrivateKeyDer::Pkcs8(pkcs8),
            &rustls::crypto::aws_lc_rs::default_provider(),
        )
        .map(Arc::new)
        .map_err(|e| failed(&e))
    }

    /// What goes after `#` in the server's address in the app.
    pub fn pin(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(b"screenshare/server-key/1");
        hash.update(self.ed25519.public().as_bytes());
        hash.update(self.mldsa_public());
        HEXLOWER.encode(&hash.finalize())
    }

    /// `document` in an envelope signed with both keys.
    pub fn sign(&self, document: String) -> Option<String> {
        let message = [SERVER_CONTEXT, b"\n", document.as_bytes()].concat();
        let mldsa = self
            .mldsa
            .expanded_key()
            .sign_deterministic(document.as_bytes(), SERVER_CONTEXT)
            .ok()?;
        Some(
            serde_json::json!({
                "document": document,
                "id": HEXLOWER.encode(self.ed25519.public().as_bytes()),
                "mldsa_key": BASE64.encode(&self.mldsa_public()),
                "ed25519": HEXLOWER.encode(&self.ed25519.sign(&message).to_bytes()),
                "mldsa": BASE64.encode(&mldsa.encode()),
            })
            .to_string(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_keys_stay_the_same_and_a_damaged_file_is_not_replaced() {
        let file = std::env::temp_dir().join(format!("server-key-{}", std::process::id()));
        let _ = std::fs::remove_file(&file);
        let pin = ServerKey::load_or_create(&file).unwrap().pin();
        assert_eq!(ServerKey::load_or_create(&file).unwrap().pin(), pin);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::write(&file, "torn").unwrap();
        assert!(ServerKey::load_or_create(&file).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "torn");
        std::fs::remove_file(&file).unwrap();
    }
}
