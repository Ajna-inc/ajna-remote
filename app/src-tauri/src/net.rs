//! Endpoint setup. With our own server configured, nothing of n0's is used:
//! peers find each other through that server's relay alone.

use iroh::endpoint::presets;

use crate::identity::Identity;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, RelayUrl, SecretKey};

/// The server this app uses unless told otherwise, and the key its answers
/// must be signed with (see `server/README.md`).
pub const LIVE_SERVER: &str = "https://connect.ajna.work";
pub const LIVE_SERVER_KEY: &str =
    "d94778cf31ee6c43621201227d803ad9514303fd2d938459f3da40ba023544b8";

/// A server: where it is, and which key it has. Its certificate and what it
/// answers are believed for that key alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    pub url: RelayUrl,
    /// SHA-256 over the server's two public keys (see `directory`).
    pub key: [u8; 32],
}

/// `https://name#key`, the key being what the server prints when it starts.
/// The key may be left out only for this app's own server.
pub fn parse_server(server: Option<&str>) -> Result<Option<Server>, String> {
    server
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            let (address, key) = match s.split_once('#') {
                Some((address, key)) => (address, Some(key.trim())),
                None => (s, None),
            };
            let url: RelayUrl = address
                .parse()
                .map_err(|_| format!("\"{address}\" is not a valid server URL"))?;
            if url.scheme() != "https" && !(url.scheme() == "http" && plain_allowed(&url)) {
                return Err(format!(
                    "\"{address}\" is not secure. A server address must start with https://"
                ));
            }
            let key = key
                .map(|k| {
                    server_key(k).ok_or_else(|| {
                        "The server key after # must be 64 letters and digits (0-9, a-f)."
                            .to_string()
                    })
                })
                .transpose()?;
            let built_in = LIVE_SERVER.parse::<RelayUrl>().ok().filter(|live| {
                live.scheme() == url.scheme()
                    && live.port_or_known_default() == url.port_or_known_default()
                    && live.host_str().map(|h| h.trim_end_matches('.'))
                        == url.host_str().map(|h| h.trim_end_matches('.'))
            });
            let key = match (built_in.and_then(|_| server_key(LIVE_SERVER_KEY)), key) {
                // Ours is fixed: a pasted address cannot replace it.
                (Some(ours), Some(given)) if ours != given => {
                    return Err(format!(
                        "That is not the key of {address}. Leave out the # and what follows it."
                    ))
                }
                (Some(ours), _) => ours,
                (None, Some(given)) => given,
                (None, None) => {
                    return Err(format!(
                        "The key of \"{address}\" is missing. Add # and the key the server \
                         prints when it starts, as in {address}#key"
                    ))
                }
            };
            Ok(Server { url, key })
        })
        .transpose()
}

fn server_key(text: &str) -> Option<[u8; 32]> {
    data_encoding::HEXLOWER_PERMISSIVE
        .decode(text.as_bytes())
        .ok()?
        .try_into()
        .ok()
}

/// Plain `http://` never leaves this computer: nothing on the way can read or
/// change what is said to it.
fn plain_allowed(url: &RelayUrl) -> bool {
    let host = url.host_str().unwrap_or_default().trim_end_matches('.');
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
        // The Android emulator's name for the computer running it.
        || (cfg!(debug_assertions) && host == "10.0.2.2")
}

/// Networking that reaches nothing outside: for when the configured server is
/// refused, so that no other service is used in its place and the settings can
/// still be opened and corrected.
pub async fn bind_offline(secret: [u8; 32], identity: &Identity) -> Result<Endpoint, String> {
    let secret = SecretKey::from_bytes(&secret);
    Endpoint::builder(presets::Minimal)
        .crypto_provider(crate::pq::crypto_provider())
        .pq_identity(crate::pq::peer_identity(&secret, identity)?)
        .relay_mode(RelayMode::Disabled)
        .secret_key(secret)
        .bind()
        .await
        .map_err(|e| format!("could not start networking: {e}"))
}

pub async fn bind(
    secret: [u8; 32],
    identity: &Identity,
    server: Option<&Server>,
) -> Result<Endpoint, String> {
    let secret = SecretKey::from_bytes(&secret);
    let builder = match server {
        Some(server) => Endpoint::builder(presets::Minimal)
            .crypto_provider(crate::pq::crypto_provider())
            .pq_identity(crate::pq::peer_identity(&secret, identity)?)
            .ca_tls_config(crate::pq::server_roots(server.key))
            .relay_mode(RelayMode::Custom(server.url.clone().into())),
        // Until a server is configured, fall back to n0's public services.
        None => crate::pq::builder(&secret, identity)?,
    };
    builder
        .secret_key(secret)
        .alpns(vec![crate::protocol::ALPN.to_vec()])
        .bind()
        .await
        .map_err(|e| format!("could not start networking: {e}"))
}

/// How to dial a computer known only by its id.
pub fn dial_address(id: EndpointId, server: Option<&Server>) -> EndpointAddr {
    let addr = EndpointAddr::new(id);
    match server {
        Some(server) => addr.with_relay_url(server.url.clone()),
        None => addr,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn keyed(address: &str) -> Result<Option<Server>, String> {
        parse_server(Some(&format!("{address}#{KEY}")))
    }

    #[test]
    fn a_server_must_be_https_unless_it_is_this_computer() {
        for good in [
            "https://relay.example.com",
            "https://10.0.0.5:3340",
            "http://localhost:3340",
            "http://LocalHost",
            "http://127.0.0.1:3340",
            "http://[::1]:3340",
        ] {
            assert!(keyed(good).is_ok_and(|s| s.is_some()), "{good}");
        }
        for bad in [
            "http://relay.example.com",
            "http://10.0.0.5",
            "http://192.168.1.2:3340",
            "http://localhost.example.com",
            "http://127.0.0.1.example.com",
            "http://localhost@example.com",
            "ws://relay.example.com",
            "ftp://relay.example.com",
        ] {
            assert!(keyed(bad).is_err(), "{bad}");
        }
        // The Android emulator's name for the computer it runs on.
        let emulator = keyed("http://10.0.2.2:3340");
        assert_eq!(emulator.is_ok(), cfg!(debug_assertions));
        assert_eq!(parse_server(Some("  ")), Ok(None));
    }

    #[test]
    fn a_server_is_refused_without_its_key() {
        let address = "https://relay.example.com";
        for bad in [
            address.to_string(),
            format!("{address}#"),
            format!("{address}#abcd"),
            format!("{address}#{}", "g".repeat(64)),
        ] {
            assert!(parse_server(Some(&bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn our_own_server_has_its_key_built_in_and_no_other() {
        let built_in = server_key(LIVE_SERVER_KEY).expect("a key is built in");
        for address in [
            LIVE_SERVER.to_string(),
            format!("{LIVE_SERVER}/#{LIVE_SERVER_KEY}"),
            "https://CONNECT.AJNA.WORK./".to_string(),
        ] {
            let server = parse_server(Some(&address)).unwrap().unwrap();
            assert_eq!(server.key, built_in, "{address}");
        }
        assert!(keyed(LIVE_SERVER).is_err(), "another key for it");
    }
}
