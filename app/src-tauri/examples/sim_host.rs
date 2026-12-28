//! A computer with a drawn screen and password access, for trying a viewer
//! (such as a phone simulator) against. Needs a running server.
//!
//!   cargo run --example sim_host -- http://127.0.0.1:3340#<server key> <password>
//!
//! Prints its number and computer code, then what happens to it.

use std::sync::Arc;

use ajna_remote_lib::config::Store;
use ajna_remote_lib::desktop::Simulated;
use ajna_remote_lib::host::{Handler, Host, HostEvents, Who};
use ajna_remote_lib::identity::Identity;
use ajna_remote_lib::protocol::{self, Access};
use ajna_remote_lib::{directory, net};
use iroh::protocol::Router;

struct Log;

impl HostEvents for Log {
    fn request(&self, _: u64, _: &Who, code: &str) {
        println!("request with code {code}");
    }
    fn request_closed(&self, _: u64) {}
    fn read_back(&self, code: Option<&str>) {
        if let Some(code) = code {
            println!("read back to them: {code}");
        }
    }
    fn connected(&self, _: &Who, _: Access) {
        println!("connected");
    }
    fn chat(&self, text: &str) {
        println!("chat: {text}");
    }
    fn disconnected(&self) {
        println!("disconnected");
    }
    fn problem(&self, message: &str) {
        println!("problem: {message}");
    }
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let (Some(server), Some(password)) = (args.next(), args.next()) else {
        return Err("usage: sim_host <server> <password>".into());
    };
    let server = net::parse_server(Some(&server))?.ok_or("no server")?;
    let dir = std::env::temp_dir().join("screenshare-sim-host");
    let store = Store::new(&dir);
    let (transport, seed) = store.keys()?;
    store.set_unattended(true, Some(password))?;
    let identity = Arc::new(Identity::from_seed(seed));
    let endpoint = net::bind(transport, &identity, Some(&server)).await?;
    endpoint.online().await;
    let screen = Simulated::new(true, dir.join("shared-files"));
    let host = Host::new(
        Arc::new(screen),
        Arc::new(Log),
        store,
        identity.clone(),
        endpoint.id(),
    );
    host.use_server(server.clone());
    let _router = Router::builder(endpoint.clone())
        .accept(protocol::ALPN, Handler(host))
        .spawn();
    let number =
        directory::register(&server, &iroh::SecretKey::from_bytes(&transport), &identity).await?;
    println!("number {number}");
    let code = ajna_remote_lib::identity::computer_code(&identity.address(endpoint.id()));
    println!("computer code {code}");
    std::future::pending::<()>().await;
    Ok(())
}
