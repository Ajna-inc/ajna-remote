//! Finding computers on the local network. Only computers whose owner switched
//! it on answer, and nothing is sent until somebody asks to look.
//!
//! An answer is a claim anybody on the network can make, so it is never trusted:
//! choosing one only fills in its number (or address), and connecting then goes
//! through the same checks as if it had been typed.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use tokio_util::sync::CancellationToken;

use crate::auth::Rate;
use crate::identity::Address;

pub const PORT: u16 = 47_877;
const GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 77, 77);
const MARK: &str = "ajna-nearby/1";
/// A question is padded to this, and no answer is longer, so that asking with a
/// false return address gets nobody more than was sent.
const SIZE: usize = 512;
const MAX_FOUND: usize = 32;
const MAX_NAME: usize = 40;

/// What one computer says about itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Found {
    pub address: String,
    pub number: Option<String>,
    pub name: String,
}

#[derive(Serialize, Deserialize)]
struct Answer {
    mark: String,
    #[serde(flatten)]
    found: Found,
}

fn question() -> [u8; SIZE] {
    let mut bytes = [0u8; SIZE];
    bytes[..MARK.len()].copy_from_slice(MARK.as_bytes());
    bytes
}

/// Only neighbours are answered.
fn neighbour(from: &SocketAddr) -> bool {
    match from {
        SocketAddr::V4(a) => {
            let ip = a.ip();
            ip.is_private() || ip.is_link_local() || ip.is_loopback()
        }
        SocketAddr::V6(_) => false,
    }
}

/// A name fit to show: no control or direction-changing characters, not long.
fn tidy(name: &str) -> String {
    name.chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(MAX_NAME)
        .collect::<String>()
        .trim()
        .to_string()
}

fn read_answer(bytes: &[u8]) -> Option<Found> {
    let answer: Answer = serde_json::from_slice(bytes).ok()?;
    let mut found = answer.found;
    found.address.parse::<Address>().ok()?;
    let ten = |n: &String| n.len() == 10 && n.bytes().all(|b| b.is_ascii_digit());
    if answer.mark != MARK || !found.number.as_ref().is_none_or(ten) {
        return None;
    }
    found.name = tidy(&found.name);
    Some(found)
}

/// A socket on which questions arrive, on the network reached through `via`
/// (unspecified: the usual one; loopback: this computer only).
pub fn listen(port: u16, via: Ipv4Addr) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    // Several copies on one computer may all be found.
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into())?;
    socket.join_multicast_v4(&GROUP, &via)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// Answer questions until cancelled. `about` says what to answer with, or
/// nothing while this computer should not be found.
pub async fn answer(
    socket: UdpSocket,
    about: impl Fn() -> Option<Found>,
    cancel: CancellationToken,
) {
    let Ok(socket) = tokio::net::UdpSocket::from_std(socket) else {
        return;
    };
    let mut rate = Rate::new(5.0, 20);
    let mut bytes = [0u8; SIZE];
    loop {
        let got = tokio::select! {
            got = socket.recv_from(&mut bytes) => got,
            _ = cancel.cancelled() => return,
        };
        let Ok((length, from)) = got else {
            tokio::time::sleep(Duration::from_millis(200)).await;
            continue;
        };
        if length != SIZE || bytes != question() || !neighbour(&from) || !rate.take(Instant::now())
        {
            continue;
        }
        let Some(mut found) = about() else { continue };
        found.name = tidy(&found.name);
        let answer = Answer {
            mark: MARK.to_string(),
            found,
        };
        if let Ok(reply) = serde_json::to_vec(&answer) {
            if reply.len() <= SIZE {
                let _ = socket.send_to(&reply, from).await;
            }
        }
    }
}

/// Ask who is there and collect answers for `wait`.
pub async fn find(port: u16, via: Ipv4Addr, wait: Duration) -> Result<Vec<Found>, String> {
    let failed = |e: io::Error| format!("Could not look on this network: {e}");
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).map_err(failed)?;
    socket
        .bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into())
        .map_err(failed)?;
    socket.set_multicast_if_v4(&via).map_err(failed)?;
    // Never past the first router.
    socket.set_multicast_ttl_v4(1).map_err(failed)?;
    socket.set_nonblocking(true).map_err(failed)?;
    let socket = tokio::net::UdpSocket::from_std(socket.into()).map_err(failed)?;
    socket
        .send_to(&question(), SocketAddrV4::new(GROUP, port))
        .await
        .map_err(failed)?;
    let mut all: Vec<Found> = Vec::new();
    let mut bytes = [0u8; SIZE];
    let end = tokio::time::Instant::now() + wait;
    while all.len() < MAX_FOUND {
        let Ok(got) = tokio::time::timeout_at(end, socket.recv_from(&mut bytes)).await else {
            break;
        };
        let Ok((length, _)) = got else { continue };
        if let Some(found) = read_answer(&bytes[..length]) {
            if !all.iter().any(|f| f.address == found.address) {
                all.push(found);
            }
        }
    }
    all.sort_by_key(|f| f.name.to_lowercase());
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    fn address(seed: u8) -> String {
        let id = iroh::SecretKey::from_bytes(&[seed; 32]).public();
        Identity::from_seed([seed; 32]).address(id).to_string()
    }

    fn found(seed: u8, name: &str) -> Found {
        Found {
            address: address(seed),
            number: Some("1234567890".into()),
            name: name.into(),
        }
    }

    /// Over this computer's loopback only: nothing leaves it.
    #[tokio::test]
    async fn computers_that_answer_are_found_and_silent_ones_are_not() {
        let port = 40_000 + (std::process::id() % 20_000) as u16;
        let here = Ipv4Addr::LOCALHOST;
        let cancel = CancellationToken::new();
        let long = "a\u{202e}b\n".to_string() + &"c".repeat(200);
        for about in [Some(found(1, &long)), None] {
            let socket = listen(port, here).unwrap();
            tokio::spawn(answer(socket, move || about.clone(), cancel.clone()));
        }
        let all = find(port, here, Duration::from_millis(500)).await.unwrap();
        assert_eq!(all.len(), 1, "{all:?}");
        assert_eq!(all[0].address, address(1));
        assert_eq!(all[0].name, format!("ab{}", "c".repeat(38)));
        cancel.cancel();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let gone = find(port, here, Duration::from_millis(200)).await.unwrap();
        assert!(gone.is_empty(), "switched off");
    }

    #[test]
    fn only_neighbours_and_well_formed_answers_count() {
        let from = |ip: &str| neighbour(&format!("{ip}:5").parse().unwrap());
        assert!(
            from("192.168.1.4") && from("10.1.2.3") && from("169.254.3.3") && from("127.0.0.1")
        );
        assert!(!from("8.8.8.8") && !from("100.64.1.1"));

        let answer = |found: Found, mark: &str| {
            let mark = mark.to_string();
            read_answer(&serde_json::to_vec(&Answer { mark, found }).unwrap())
        };
        assert!(answer(found(2, "Desk"), MARK).is_some());
        assert!(answer(found(2, "Desk"), "other").is_none());
        let mut bad = found(2, "Desk");
        bad.address = "nonsense".into();
        assert!(answer(bad, MARK).is_none());
        let mut bad = found(2, "Desk");
        bad.number = Some("12; rm".into());
        assert!(answer(bad, MARK).is_none());
        assert!(read_answer(b"not json").is_none());
        // The longest a real answer can be still fits.
        let longest = Answer {
            mark: MARK.into(),
            found: found(3, &"\u{1F600}".repeat(MAX_NAME)),
        };
        assert!(serde_json::to_vec(&longest).unwrap().len() <= SIZE);
    }
}
