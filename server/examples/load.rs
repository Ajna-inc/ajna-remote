//! Load for measuring the server's memory: holds relay clients over TLS while
//! sending large request bodies and leaving downloads unread. For a server on
//! this machine started with `--cert`: that certificate is the only one trusted.
//!
//!     cargo run --release --example load -- PORT CERT.pem CLIENTS SECONDS [update-file]

use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh_base::SecretKey;
use iroh_dns::dns::DnsResolver;
use iroh_relay::client::ClientBuilder;
use iroh_relay::tls::CaTlsConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};

async fn send(
    tls: &TlsConnector,
    port: u16,
    request: &[u8],
) -> Option<tokio_rustls::client::TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.ok()?;
    let name = ServerName::try_from("localhost").ok()?;
    let mut stream = tls.connect(name, tcp).await.ok()?;
    stream.write_all(request).await.ok()?;
    Some(stream)
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let port: u16 = args[1].parse().expect("port");
    let root = CertificateDer::from_pem_file(&args[2]).expect("certificate");
    let clients: usize = args[3].parse().expect("clients");
    let seconds: u64 = args[4].parse().expect("seconds");

    #[allow(deprecated)]
    let provider = {
        let mut p = rustls::crypto::ring::default_provider();
        p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        Arc::new(p)
    };
    let config = CaTlsConfig::custom_roots([root])
        .client_config(provider)
        .expect("tls");
    let url: iroh_base::RelayUrl = format!("https://localhost:{port}").parse().expect("url");
    let dns = DnsResolver::new();

    let mut held = Vec::with_capacity(clients);
    let mut failed = 0;
    for _ in 0..clients {
        let client = ClientBuilder::new(url.clone(), SecretKey::generate(), dns.clone())
            .tls_client_config(config.clone());
        match client.connect().await {
            Ok(c) => held.push(c),
            Err(e) => {
                if failed == 0 {
                    eprintln!("connect: {e:#}");
                }
                failed += 1;
            }
        }
    }
    println!("{} relay clients connected, {failed} failed", held.len());

    let tls = TlsConnector::from(Arc::new(config));
    let end = Instant::now() + Duration::from_secs(seconds);
    let mut tasks = tokio::task::JoinSet::new();
    // Bodies that arrive all but the last byte, so they are held.
    for _ in 0..64 {
        let tls = tls.clone();
        tasks.spawn(async move {
            let (mut sent, mut answers) = (0u32, 0u32);
            while Instant::now() < end {
                let mut request =
                    b"POST /v1/team HTTP/1.1\r\nhost: x\r\ncontent-length: 131072\r\n\r\n".to_vec();
                request.resize(request.len() + 131071, b'x');
                if let Some(mut s) = send(&tls, port, &request).await {
                    sent += 1;
                    let mut out = [0; 256];
                    let read = tokio::time::timeout(Duration::from_secs(12), s.read(&mut out));
                    answers += u32::from(matches!(read.await, Ok(Ok(n)) if n > 0));
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            (sent, answers)
        });
    }
    // Downloads nobody reads.
    let mut unread = Vec::new();
    if let Some(name) = args.get(5) {
        for _ in 0..12 {
            let request = format!("GET /updates/{name} HTTP/1.1\r\nhost: x\r\n\r\n");
            unread.extend(send(&tls, port, request.as_bytes()).await);
        }
    }
    let totals = tasks.join_all().await;
    let sent: u32 = totals.iter().map(|t| t.0).sum();
    let answered: u32 = totals.iter().map(|t| t.1).sum();
    println!(
        "{sent} large bodies sent, {answered} answered, {} downloads held",
        unread.len()
    );
    drop(held);
}
