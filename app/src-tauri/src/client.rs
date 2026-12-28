//! Connecting by what a person typed: a number or a full address. Remembers
//! the computer, pins its keys, and pins its number to them.

use std::future::Future;
use std::time::Duration;

use iroh::Endpoint;

use crate::config::{SavedPeer, Store};
use crate::direct;
use crate::directory;
use crate::identity::{self, Address, Identity};
use crate::net::Server;
use crate::viewer::{self, ReadBack, Session};

pub const MOVED: &str = "Security warning: this number now leads to a computer with different \
    keys than last time, so nothing was sent. The server, or someone on the way, may be \
    pointing you somewhere else. Only if you know why it changed, remove it from Recent \
    and connect again.";
pub const CHANGED: &str = "Security warning: a computer you know now has a different identity \
    key, so nothing was sent. It may be an imitation. Only if you know why it changed, \
    remove it from Recent and connect again.";
pub const WRONG_COMPUTER_CODE: &str = "Security warning: that computer code does not match the \
    computer found, so nothing was sent. Check the number and the code with its owner.";
pub const NEEDS_COMPUTER_CODE: &str = "That computer was only found on the network, so your \
    password was not sent. Connect by its number, or also enter its computer code, shown on \
    its screen under the number.";

/// Ten digits, however they are spaced.
pub fn as_number(target: &str) -> Option<String> {
    let digits: String = target
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    (digits.len() == 10 && digits.bytes().all(|b| b.is_ascii_digit())).then_some(digits)
}

/// What the person asked for.
#[derive(Debug, Clone, Default)]
pub struct Dial {
    /// A number or a full address.
    pub target: String,
    pub password: Option<String>,
    /// Keep the typed password for next time.
    pub remember: bool,
    /// Somebody there accepts, so no password is used, neither typed nor saved.
    pub ask: bool,
    /// The code shown on their computer under its number.
    pub computer_code: Option<String>,
    /// The address was not typed or pasted by the person but told to us by
    /// something that cannot be believed (a computer found on the network).
    pub heard: bool,
}

/// Connect to a computer. The first time, something other than the server should
/// say that it is the right one:
///
/// - the person pasted its full address or invite, or typed its computer code; or
/// - somebody there accepts, and reads back a code which is typed here
///   (`check`), before anything is shown or sent; or
/// - by number with a password, the password itself: the other computer has to
///   prove it holds it before anything else happens. An impostor gets one guess
///   per attempt. The proof (SPAKE2) is not post-quantum, so this case alone
///   trusts the server not to have been taken over by someone with a quantum
///   computer.
///
/// After that the computer's keys are remembered, and a change of them is
/// refused.
#[allow(clippy::too_many_arguments)]
pub async fn connect(
    endpoint: &Endpoint,
    server: Option<&Server>,
    identity: &Identity,
    store: &Store,
    to: &Dial,
    code: Option<String>,
    own_number: Option<String>,
    check: Option<ReadBack>,
    waiting: impl Fn(&str),
) -> Result<Session, String> {
    // Unreadable settings would forget which keys were seen before.
    let saved = store.try_load()?.saved_peers;
    let number = as_number(&to.target);
    let address: Address = match &number {
        Some(number) => {
            let server = server.ok_or("Numbers need a server. Paste the full address instead.")?;
            directory::lookup(server, number).await?
        }
        None => to.target.parse()?,
    };

    let key = address.to_string();
    if number
        .as_ref()
        .is_some_and(|n| saved.iter().any(|p| p.label == *n && p.id != key))
    {
        return Err(MOVED.into());
    }
    let other_keys = |p: &SavedPeer| {
        p.id.parse::<Address>()
            .map_or_else(|_| identity::id_in(&p.id), |a| Some(a.id))
            == Some(address.id)
            && p.id != key
    };
    if saved.iter().any(other_keys) {
        return Err(CHANGED.into());
    }

    let known = saved.iter().find(|p| p.id == key);
    let shown = to.computer_code.as_deref().filter(|c| !c.trim().is_empty());
    if shown.is_some_and(|c| !identity::is_computer_code(c, &address)) {
        return Err(WRONG_COMPUTER_CODE.into());
    }
    let verified = known.is_some() || shown.is_some() || (number.is_none() && !to.heard);

    let typed = to.password.clone().filter(|p| !p.is_empty() && !to.ask);
    let password = typed
        .clone()
        .or_else(|| known.and_then(|p| p.password.clone()))
        .filter(|_| !to.ask);
    let check = match (verified, &password) {
        (true, _) => None,
        (false, Some(_)) if number.is_some() => None,
        (false, Some(_)) => return Err(NEEDS_COMPUTER_CODE.into()),
        (false, None) => Some(check.ok_or(NEEDS_COMPUTER_CODE)?),
    };

    let session = viewer::connect(
        endpoint, server, identity, address, password, code, own_number, check, &waiting,
    )
    .await?;

    store.update(|c| {
        let old = c.saved_peers.iter().find(|p| p.id == key).cloned();
        let label = number
            .clone()
            .or_else(|| old.as_ref().map(|p| p.label.clone()))
            .unwrap_or_default();
        c.saved_peers.retain(|p| p.id != key);
        c.saved_peers.push(SavedPeer {
            name: old.as_ref().map(|p| p.name.clone()).unwrap_or_default(),
            favorite: old.as_ref().is_some_and(|p| p.favorite),
            id: key.clone(),
            label,
            // A password typed with "Remember" off replaces nothing and keeps
            // nothing: the old one must not be used in its place next time.
            // A session that used a typed password has proved it.
            password: match typed {
                Some(typed) => to.remember.then_some(typed),
                // Let in by itself where the password was no longer taken:
                // offering the old one again would only be refused.
                None if to.ask && !session.asked => None,
                None => old.and_then(|p| p.password),
            },
        });
    })?;
    Ok(session)
}

/// Forget the saved password of one computer; the computer stays in the list.
pub fn forget_password(store: &Store, address: &str) -> Result<(), String> {
    store.update(|c| {
        if let Some(peer) = c.saved_peers.iter_mut().find(|p| p.id == address) {
            peer.password = None;
        }
    })
}

/// The waits before each attempt to reconnect. Together they outlast a
/// restarting server, a change of network or a computer asleep for a few
/// minutes; the person can give up sooner.
pub const RETRY_AFTER: [Duration; 14] = {
    let mut waits = [Duration::from_secs(30); 14];
    let first = [1, 2, 4, 8, 15];
    let mut i = 0;
    while i < first.len() {
        waits[i] = Duration::from_secs(first[i]);
        i += 1;
    }
    waits
};

/// Whether a failure may pass by itself. Anything a person or a setting
/// decided (declined, wrong password, a code needed) is final.
pub fn may_pass(reason: &str) -> bool {
    [
        "Could not reach",
        "The connection dropped",
        "The session ended before",
        "already in a session",
        "The server is busy",
        "The server could not look that up",
        direct::NO_DIRECT_PATH,
    ]
    .iter()
    .any(|passing| reason.contains(passing))
}

/// Try again after each of `waits`, telling `before` which attempt is next.
/// Stops at the first success or final refusal.
pub async fn retry<T, F: Future<Output = Result<T, String>>>(
    waits: &[Duration],
    before: impl Fn(usize),
    mut attempt: impl FnMut() -> F,
) -> Result<T, String> {
    let mut last = String::from("The other computer could not be reached.");
    for (index, wait) in waits.iter().enumerate() {
        before(index + 1);
        tokio::time::sleep(*wait).await;
        match attempt().await {
            Ok(done) => return Ok(done),
            Err(reason) if may_pass(&reason) => last = reason,
            Err(reason) => return Err(reason),
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn retries_are_bounded_and_stop_at_a_refusal() {
        let waits = [Duration::ZERO; 3];
        let tried = std::cell::Cell::new(0);
        let fail = |reason: &'static str| {
            tried.set(tried.get() + 1);
            std::future::ready(Err::<(), _>(reason.to_string()))
        };
        let gone = retry(&waits, |_| {}, || fail("Could not reach that computer.")).await;
        assert!(gone.unwrap_err().contains("Could not reach"));
        assert_eq!(tried.replace(0), 3);
        for final_answer in [
            "Wrong password.",
            "The request was not accepted.",
            "That computer also needs the code from its authenticator app.",
            "This computer is not accepting connections.",
        ] {
            let said = retry(&waits, |_| {}, || fail(final_answer)).await;
            assert_eq!(said.unwrap_err(), final_answer);
            assert_eq!(tried.replace(0), 1, "{final_answer}");
        }
    }

    #[test]
    fn recognises_numbers_however_they_are_typed() {
        assert_eq!(as_number("123 456 7890").as_deref(), Some("1234567890"));
        assert_eq!(as_number("123-456-7890").as_deref(), Some("1234567890"));
        assert_eq!(as_number("123456789"), None);
        assert_eq!(as_number("k4qzr7m2pd"), None);
    }
}
