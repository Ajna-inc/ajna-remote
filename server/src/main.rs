//! Relay used to help two peers punch a direct connection.
//!
//! Built on `iroh-relay`. Adds: post-quantum key exchange only, an ML-DSA-65
//! certificate for the app, a cap on connected
//! clients, a per-client bandwidth limit low enough that video is not viable,
//! and a small key cache.

mod api;
mod directory;
mod identity;
mod limit;
mod presence;
mod records;
mod signed;
mod store;
mod teams;
mod updates;

use std::net::{Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use iroh_relay::server::{
    AcmeConfig, CertConfig, ClientRateLimit, Limits, PreferredCert, QuicConfig, RelayConfig,
    Server, ServerConfig, TlsConfig,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::{CertifiedKey, SingleCertAndKey};

type Error = Box<dyn std::error::Error>;

/// QUIC address discovery port that iroh clients use by default.
const QUIC_PORT: u16 = 7842;

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Plain HTTP on 127.0.0.1, for local testing only.
    #[arg(long)]
    dev: bool,
    /// Public hostname. Also gets a Let's Encrypt certificate (needs port 443),
    /// for browsers and health checks; the app never uses it.
    #[arg(long, env = "RELAY_DOMAIN", conflicts_with_all = ["dev", "cert"])]
    domain: Option<String>,
    /// Contact email for Let's Encrypt.
    #[arg(long, env = "RELAY_EMAIL", requires = "domain")]
    email: Option<String>,
    /// Where Let's Encrypt certificates are cached.
    #[arg(long, default_value = "certs")]
    cert_cache: PathBuf,
    /// PEM certificate chain for browsers and health checks, if you manage it
    /// yourself.
    #[arg(long, requires = "key")]
    cert: Option<PathBuf>,
    /// PEM private key for --cert.
    #[arg(long, requires = "cert")]
    key: Option<PathBuf>,
    #[arg(long, default_value_t = 443)]
    https_port: u16,
    /// UDP port for address discovery.
    #[arg(long, default_value_t = QUIC_PORT)]
    quic_port: u16,
    /// Plain HTTP port. Default 80, or 3340 with --dev (0 picks a free one).
    #[arg(long)]
    http_port: Option<u16>,
    /// Where computers' numbers are kept.
    #[arg(long, env = "RELAY_DIRECTORY", default_value = "numbers.txt")]
    directory: PathBuf,
    /// The server's signing keys, made there if missing. Keep a copy: apps
    /// refuse a server with other keys. Default: the numbers file's name with
    /// `.key` added.
    #[arg(long, env = "RELAY_KEY_FILE")]
    key_file: Option<PathBuf>,
    /// Print the key apps need after `#` in the server's address, and stop.
    #[arg(long)]
    print_key: bool,
    /// Where teams and signed records are kept. Default: the numbers file's
    /// name with `.data` added. Created when first needed.
    #[arg(long, env = "RELAY_DATA")]
    data: Option<PathBuf>,
    /// Folder of signed update files, served under /updates/. Never put a
    /// signing key in it.
    #[arg(long, env = "RELAY_UPDATES")]
    updates: Option<PathBuf>,
    /// Most teams kept; 0 turns teams off.
    #[arg(long, env = "RELAY_MAX_TEAMS", default_value_t = 1000)]
    max_teams: usize,
    /// Most signed number records kept (about 8 KiB of disk each).
    #[arg(long, env = "RELAY_MAX_RECORDS", default_value_t = 20_000)]
    max_records: usize,
    /// Most clients connected at once.
    #[arg(long, env = "RELAY_MAX_CLIENTS", default_value_t = 2000)]
    max_clients: usize,
    /// Bytes per second accepted from one client.
    #[arg(long, env = "RELAY_CLIENT_BYTES_PER_SEC", default_value = "65536")]
    client_bytes_per_sec: NonZeroU32,
}

/// X25519MLKEM768 is the only key exchange offered.
fn crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    Arc::new(provider)
}

fn any_addr(port: u16) -> SocketAddr {
    (Ipv6Addr::UNSPECIFIED, port).into()
}

fn server_key(args: &Args) -> Result<identity::ServerKey, Error> {
    let file = args.key_file.clone().unwrap_or_else(|| {
        let mut name = args.directory.clone().into_os_string();
        name.push(".key");
        name.into()
    });
    Ok(identity::ServerKey::load_or_create(&file)?)
}

fn config(args: &Args, key: identity::ServerKey) -> Result<ServerConfig, Error> {
    let mut client_rx = ClientRateLimit::new(args.client_bytes_per_sec);
    client_rx.max_burst_bytes = NonZeroU32::new(args.client_bytes_per_sec.get().saturating_mul(4));
    let mut limits = Limits::default();
    limits.client_rx = Some(client_rx);

    let http: SocketAddr = if args.dev {
        ([127, 0, 0, 1], args.http_port.unwrap_or(3340)).into()
    } else {
        any_addr(args.http_port.unwrap_or(80))
    };
    let mut relay = RelayConfig::new(http);
    relay.limits = limits;
    relay.key_cache_capacity = Some(args.max_clients.saturating_mul(2));
    relay.access = Arc::new(limit::MaxClients::new(args.max_clients));

    let data = args.data.clone().unwrap_or_else(|| {
        let mut name = args.directory.clone().into_os_string();
        name.push(".data");
        name.into()
    });
    let certificate = if args.dev {
        None
    } else {
        Some(key.certificate()?)
    };
    let api = api::Api::new(api::Config {
        directory: args.directory.clone(),
        data,
        updates: args.updates.clone(),
        max_teams: args.max_teams,
        max_records: args.max_records,
        key,
    });
    relay.app = Some(api.handler());

    let mut server = ServerConfig::default();
    if let Some(certificate) = certificate {
        relay.tls = Some(tls(args, certificate)?);
        server.quic = Some(QuicConfig::new(any_addr(args.quic_port)));
    }
    server.relay = Some(relay);
    Ok(server)
}

/// The app is always given `certificate`, the server's ML-DSA one. A Let's
/// Encrypt or hand-kept certificate, if asked for, goes only to clients that
/// cannot verify ML-DSA.
fn tls(args: &Args, certificate: Arc<CertifiedKey>) -> Result<TlsConfig, Error> {
    let builder = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth();
    let mut preferred = None;
    let cert = match (&args.domain, &args.cert, &args.key) {
        (Some(domain), _, _) => {
            let mut acme = AcmeConfig::letsencrypt(true)
                .domains(vec![domain.clone()])
                .cache_path(args.cert_cache.clone());
            if let Some(email) = &args.email {
                acme = acme.contact(vec![format!("mailto:{email}")]);
            }
            preferred = Some(certificate);
            CertConfig::LetsEncrypt {
                acme_config: acme,
                server_config_builder: builder,
            }
        }
        (None, cert, key) => {
            let others = match (cert, key) {
                (Some(cert), Some(key)) => {
                    let chain =
                        CertificateDer::pem_file_iter(cert)?.collect::<Result<Vec<_>, _>>()?;
                    let key = PrivateKeyDer::from_pem_file(key)?;
                    let other = CertifiedKey::from_der(chain, key, &crypto_provider())?;
                    Some(Arc::new(SingleCertAndKey::from(other)) as _)
                }
                _ => None,
            };
            CertConfig::Manual {
                server_config: builder.with_cert_resolver(Arc::new(PreferredCert {
                    preferred: certificate,
                    others,
                })),
            }
        }
    };
    let mut tls = TlsConfig::new(any_addr(args.https_port), cert);
    tls.preferred = preferred;
    Ok(tls)
}

fn main() -> Result<(), Error> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        // Signature checks and disk writes; few, so their stacks stay small.
        .max_blocking_threads(8)
        .build()?
        .block_on(run())
}

async fn run() -> Result<(), Error> {
    let args = Args::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .init();
    // Both providers are built in; name one for code that does not.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let key = server_key(&args)?;
    if args.print_key {
        println!("{}", key.pin());
        return Ok(());
    }
    println!("server key {}", key.pin());
    let server = Server::spawn(config(&args, key)?).await?;
    match server.https_addr().or(server.http_addr()) {
        Some(addr) => println!(
            "relay listening on {addr}, up to {} clients",
            args.max_clients
        ),
        None => println!("relay started"),
    }
    tokio::signal::ctrl_c().await?;
    server.shutdown().await?;
    Ok(())
}
