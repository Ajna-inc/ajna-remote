//! The server's certificates: an app that takes ML-DSA-65 only gets the one
//! made from the server's own key, and nothing classical stands in for it.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

use data_encoding::HEXLOWER;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, Stream};
use sha2::{Digest, Sha256};

/// How an ML-DSA-65 public key starts in a certificate (RFC 9881).
const MLDSA65_SPKI: &[u8] = &[
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];

/// The pin as an app works it out from the certificate (see API.md).
fn pin_of(certificate: &[u8]) -> Option<String> {
    let at = certificate
        .windows(MLDSA65_SPKI.len())
        .position(|w| w == MLDSA65_SPKI)?;
    let mldsa = certificate.get(at + MLDSA65_SPKI.len()..)?.get(..1952)?;
    let suffix = b".ed25519.invalid";
    let end = certificate
        .windows(suffix.len())
        .position(|w| w == suffix)?;
    let name = std::str::from_utf8(certificate.get(end.checked_sub(65)?..end)?).ok()?;
    let ed25519 = HEXLOWER.decode(name.replace('.', "").as_bytes()).ok()?;
    let mut hash = Sha256::new();
    hash.update(b"screenshare/server-key/1");
    hash.update(&ed25519);
    hash.update(mldsa);
    Some(HEXLOWER.encode(&hash.finalize()))
}

fn mldsa_only() -> WebPkiSupportedAlgorithms {
    let all = aws_lc_rs::default_provider().signature_verification_algorithms;
    let at = all
        .mapping
        .iter()
        .position(|(scheme, _)| *scheme == SignatureScheme::ML_DSA_65)
        .expect("ML-DSA-65");
    WebPkiSupportedAlgorithms {
        all: all.mapping[at].1,
        mapping: &all.mapping[at..=at],
    }
}

/// Takes any certificate, verifies the handshake signature as ML-DSA-65 and
/// keeps the certificate.
#[derive(Debug, Default)]
struct Keep(Mutex<Vec<u8>>);

impl ServerCertVerifier for Keep {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.0.lock().unwrap() = end_entity.to_vec();
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2".into()))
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

fn provider(
    group: &'static dyn rustls::crypto::SupportedKxGroup,
    mut provider: CryptoProvider,
) -> Arc<CryptoProvider> {
    provider.kx_groups = vec![group];
    Arc::new(provider)
}

fn hybrid() -> Arc<CryptoProvider> {
    provider(
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::default_provider(),
    )
}

fn client(provider: Arc<CryptoProvider>, verifier: Arc<dyn ServerCertVerifier>) -> ClientConfig {
    ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth()
}

/// `GET /healthz`: the status line, or why there was none.
fn healthz(port: u16, config: ClientConfig) -> Result<String, String> {
    let mut tls = ClientConnection::new(Arc::new(config), "localhost".try_into().unwrap())
        .map_err(|e| e.to_string())?;
    let mut tcp = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    let mut stream = Stream::new(&mut tls, &mut tcp);
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")
        .map_err(|e| e.to_string())?;
    let mut line = String::new();
    BufReader::new(stream)
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(line)
}

struct Server {
    child: Child,
    folder: PathBuf,
    port: u16,
    pin: String,
    /// Held so that the server's log has somewhere to go.
    _out: BufReader<std::process::ChildStdout>,
}

impl Server {
    fn start(name: &str, extra: &[&str]) -> Self {
        let folder = std::env::temp_dir().join(format!("tls-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_relay-server"))
            .args(["--https-port", "0", "--http-port", "0", "--quic-port", "0"])
            .args(["--directory", "numbers.txt"])
            .args(extra)
            .current_dir(&folder)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let (mut pin, mut line) = (String::new(), String::new());
        out.read_line(&mut pin).unwrap();
        out.read_line(&mut line).unwrap();
        let port = line
            .split(',')
            .next()
            .and_then(|l| l.rsplit(':').next())
            .and_then(|p| p.parse().ok())
            .unwrap_or_else(|| panic!("no port in {line:?}"));
        Self {
            child,
            folder,
            port,
            pin: pin.trim().rsplit(' ').next().unwrap().to_string(),
            _out: out,
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

/// A browser or health check: any certificate under `root`, no ML-DSA.
#[allow(deprecated)]
fn classical(root: Option<CertificateDer<'static>>) -> ClientConfig {
    let provider = provider(
        aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::ring::default_provider(),
    );
    let mut roots = rustls::RootCertStore::empty();
    // Some root is needed to build a verifier at all.
    let unrelated = rcgen::generate_simple_self_signed(vec!["other".into()]).unwrap();
    roots
        .add(root.unwrap_or_else(|| unrelated.cert.der().clone()))
        .unwrap();
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .unwrap();
    client(provider, verifier)
}

#[test]
fn the_app_gets_the_ml_dsa_certificate_of_the_server_key() {
    let server = Server::start("own", &[]);
    let keep = Arc::new(Keep::default());
    let status = healthz(server.port, client(hybrid(), keep.clone())).unwrap();
    assert!(status.contains("200"), "{status}");
    assert_eq!(pin_of(&keep.0.lock().unwrap()), Some(server.pin.clone()));
}

#[test]
fn without_a_web_certificate_classical_clients_are_refused() {
    let server = Server::start("none", &[]);
    assert!(healthz(server.port, classical(None)).is_err());
}

#[test]
fn classical_key_exchange_is_refused() {
    let server = Server::start("kx", &[]);
    let x25519 = provider(aws_lc_rs::kx_group::X25519, aws_lc_rs::default_provider());
    assert!(healthz(server.port, client(x25519, Arc::new(Keep::default()))).is_err());
}

#[test]
fn a_web_certificate_goes_only_to_clients_without_ml_dsa() {
    let web = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let folder = std::env::temp_dir().join(format!("tls-web-pem-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let (cert, key) = (folder.join("cert.pem"), folder.join("key.pem"));
    std::fs::write(&cert, web.cert.pem()).unwrap();
    std::fs::write(&key, web.signing_key.serialize_pem()).unwrap();
    let server = Server::start(
        "web",
        &[
            "--cert",
            cert.to_str().unwrap(),
            "--key",
            key.to_str().unwrap(),
        ],
    );

    let root = web.cert.der().clone();
    let status = healthz(server.port, classical(Some(root))).unwrap();
    assert!(status.contains("200"), "{status}");

    let keep = Arc::new(Keep::default());
    healthz(server.port, client(hybrid(), keep.clone())).unwrap();
    assert_eq!(pin_of(&keep.0.lock().unwrap()), Some(server.pin.clone()));
    std::fs::remove_dir_all(folder).unwrap();
}
