//! Post-quantum TLS, required rather than preferred.
//!
//! - Key exchange: the hybrid X25519MLKEM768 is the **only** group, so a peer or
//!   relay without it fails the handshake instead of getting a classical
//!   session.
//! - Computers: each signs the handshake with its ML-DSA-65 identity key, in a
//!   certificate that also names its `EndpointId` (`patches/README.md`). A peer
//!   without one is refused.
//! - Our server: its certificate must be the ML-DSA-65 one of the pinned key.
//!   Web certificate authorities are not consulted at all.

use std::sync::Arc;

use data_encoding::HEXLOWER_PERMISSIVE;
use iroh::endpoint::{presets, Builder};
use iroh::tls::{CaTlsConfig, PqIdentity};
use iroh::{Endpoint, SecretKey};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{CertificateError, DigitallySignedStruct, SignatureScheme};

use crate::identity::{self, Identity};

pub fn crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(provider)
}

/// ML-DSA-65 and no other signature.
fn mldsa_only() -> WebPkiSupportedAlgorithms {
    let all = aws_lc_rs::default_provider().signature_verification_algorithms;
    let at = all
        .mapping
        .iter()
        .position(|(scheme, _)| *scheme == SignatureScheme::ML_DSA_65)
        .expect("aws-lc-rs has ML-DSA-65");
    WebPkiSupportedAlgorithms {
        all: all.mapping[at].1,
        mapping: &all.mapping[at..=at],
    }
}

/// How this computer proves itself in the TLS handshake with another.
pub fn peer_identity(transport: &SecretKey, identity: &Identity) -> Result<PqIdentity, String> {
    let failed = |e: &dyn std::fmt::Display| format!("could not make the certificate: {e}");
    let pkcs8 = identity.tls_key()?;
    let key = rcgen::KeyPair::try_from(&pkcs8).map_err(|e| failed(&e))?;
    let names = iroh::tls::certificate_names(
        transport,
        &identity::public_key_info(&identity.public_key()),
    );
    let certificate = rcgen::CertificateParams::new(names.to_vec())
        .and_then(|params| params.self_signed(&key))
        .map_err(|e| failed(&e))?;
    let certified_key = CertifiedKey::from_der(
        vec![certificate.der().clone()],
        PrivateKeyDer::Pkcs8(pkcs8),
        &crypto_provider(),
    )
    .map_err(|e| failed(&e))?;
    Ok(PqIdentity {
        certified_key: Arc::new(certified_key),
        algorithms: mldsa_only(),
    })
}

/// Every endpoint that accepts or dials computers starts from here or from
/// `net::bind`.
pub fn builder(transport: &SecretKey, identity: &Identity) -> Result<Builder, String> {
    Ok(Endpoint::builder(presets::N0)
        .crypto_provider(crypto_provider())
        .pq_identity(peer_identity(transport, identity)?))
}

/// Believes a server only for the certificate of its pinned key.
#[derive(Debug)]
struct ServerPin([u8; 32]);

impl ServerPin {
    /// The certificate holds the ML-DSA key, and names the Ed25519 one that
    /// makes up the rest of the pin.
    fn matches(&self, certificate: &CertificateDer<'_>) -> bool {
        let check = || {
            let parsed = webpki::EndEntityCert::try_from(certificate).ok()?;
            let mldsa = identity::mldsa_key_in(&parsed.subject_public_key_info())?.to_vec();
            let name = parsed
                .valid_dns_names()
                .find_map(|n| n.strip_suffix(".ed25519.invalid"))?;
            let ed25519 = HEXLOWER_PERMISSIVE
                .decode(name.replace('.', "").as_bytes())
                .ok()?;
            (ed25519.len() == 32 && crate::directory::server_key(&ed25519, &mldsa) == self.0)
                .then_some(())
        };
        check().is_some()
    }
}

impl ServerCertVerifier for ServerPin {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // The pin says whose key it is, so the name and dates add nothing.
        if self.matches(end_entity) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &mldsa_only())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        mldsa_only().supported_schemes()
    }
}

/// For iroh's own connections to the server: relay and address discovery.
pub fn server_roots(pin: [u8; 32]) -> CaTlsConfig {
    CaTlsConfig::custom_server_cert_verifier(Arc::new(move |_| Ok(Arc::new(ServerPin(pin)))))
}

/// For this app's HTTPS requests to the server.
pub fn server_tls(pin: [u8; 32]) -> Result<rustls::ClientConfig, String> {
    Ok(
        rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ServerPin(pin)))
            .with_no_client_auth(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::RelayMode;
    use std::time::Duration;

    const ALPN: &[u8] = b"test/pq";

    fn keys(seed: u8) -> (SecretKey, Identity) {
        (
            SecretKey::from_bytes(&[seed; 32]),
            Identity::from_seed([seed; 32]),
        )
    }

    /// Endpoint number `seed` as the app makes it.
    fn ours(seed: u8) -> Builder {
        let (transport, identity) = keys(seed);
        builder(&transport, &identity)
            .unwrap()
            .secret_key(transport)
    }

    /// Whether `client` reaches a host and each sees the other's id.
    async fn connects(host: Builder, client: Builder) -> bool {
        let host = host
            .relay_mode(RelayMode::Disabled)
            .alpns(vec![ALPN.to_vec()])
            .bind()
            .await
            .unwrap();
        let viewer = client.relay_mode(RelayMode::Disabled).bind().await.unwrap();
        let (accepting, viewer_id) = (host.clone(), viewer.id());
        let accepted = tokio::spawn(async move {
            let conn = accepting.accept().await?.await.ok()?;
            let seen = conn.remote_id() == viewer_id;
            // Data has to cross: the dialer finishes before the host has
            // checked its certificate.
            let mut send = conn.open_uni().await.ok()?;
            send.write_all(b"hello").await.ok()?;
            send.finish().ok()?;
            conn.closed().await;
            Some(seen)
        });
        let id = host.id();
        let dialed = tokio::time::timeout(Duration::from_secs(10), async {
            let conn = viewer.connect(host.addr(), ALPN).await.ok()?;
            let mut recv = conn.accept_uni().await.ok()?;
            let hello = recv.read_to_end(16).await.ok()?;
            let seen = conn.remote_id() == id && hello == b"hello";
            conn.close(0u32.into(), b"");
            Some(seen)
        })
        .await;
        matches!(dialed, Ok(Some(true)))
            && matches!(
                tokio::time::timeout(Duration::from_secs(5), accepted).await,
                Ok(Ok(Some(true)))
            )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn post_quantum_peers_connect() {
        assert!(connects(ours(1), ours(2)).await);
    }

    /// A peer that only speaks classical X25519 must be refused.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn classical_key_exchange_is_refused() {
        let mut classical = aws_lc_rs::default_provider();
        classical.kx_groups = vec![aws_lc_rs::kx_group::X25519];
        let client = ours(2).crypto_provider(Arc::new(classical));
        assert!(!connects(ours(1), client).await);
    }

    /// One that signs with its Ed25519 key alone, as iroh does by itself, is
    /// refused whichever side it is on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ed25519_only_certificate_is_refused() {
        let plain = |seed: u8| {
            Endpoint::builder(presets::N0)
                .crypto_provider(crypto_provider())
                .secret_key(keys(seed).0)
        };
        assert!(!connects(ours(1), plain(2)).await, "plain viewer");
        assert!(!connects(plain(1), ours(2)).await, "plain host");
    }

    /// An ML-DSA key of one's own does not make one somebody else.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_certificate_naming_another_computer_is_refused() {
        // Endpoint 2's certificate, on an endpoint that says it is 3.
        let (transport, identity) = keys(2);
        let borrowed = peer_identity(&transport, &identity).unwrap();
        let liar = || ours(3).pq_identity(borrowed.clone());
        assert!(!connects(liar(), ours(1)).await, "as host");
        // As viewer the handshake is sound, and the host sees 2, not 3.
        assert!(!connects(ours(1), liar()).await, "as viewer");
    }

    #[test]
    fn the_server_pin_takes_only_its_own_certificate() {
        let (transport, identity) = keys(4);
        let certificate = |transport: &SecretKey, identity: &Identity| {
            let key = rcgen::KeyPair::try_from(&identity.tls_key().unwrap()).unwrap();
            let name = data_encoding::HEXLOWER.encode(transport.public().as_bytes());
            let (a, b) = name.split_at(32);
            rcgen::CertificateParams::new(vec![format!("{a}.{b}.ed25519.invalid")])
                .unwrap()
                .self_signed(&key)
                .unwrap()
                .der()
                .clone()
        };
        let pin = ServerPin(crate::directory::server_key(
            transport.public().as_bytes(),
            &identity.public_key(),
        ));
        assert!(pin.matches(&certificate(&transport, &identity)));
        let (other, other_identity) = keys(5);
        assert!(!pin.matches(&certificate(&other, &identity)));
        assert!(!pin.matches(&certificate(&transport, &other_identity)));
        // A classical certificate with the right name.
        let classical = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        assert!(!pin.matches(classical.cert.der()));
        assert_eq!(pin.supported_verify_schemes(), [SignatureScheme::ML_DSA_65]);
    }
}
