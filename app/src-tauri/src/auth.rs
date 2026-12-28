//! Who is allowed to connect: brute-force throttling and host consent.
//!
//! A computer's address does not change and everyone who has ever connected
//! knows it, so any of them can come back and try passwords. Failures are
//! therefore slowed, locked out and, across many identities, paused.
//!
//! Both types take `now` as a parameter rather than reading the clock, so the
//! policy is tested deterministically instead of with sleeps.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Failures within this window accumulate; a quiet window resets the count.
const WINDOW: Duration = Duration::from_secs(15 * 60);
/// Consecutive failures before a peer is locked out entirely.
const LOCKOUT_THRESHOLD: u32 = 5;
/// How long a locked-out peer stays locked out.
const LOCKOUT: Duration = Duration::from_secs(15 * 60);
/// First failure's delay; doubles per failure up to [`MAX_BACKOFF`].
const BASE_BACKOFF: Duration = Duration::from_millis(250);
const MAX_BACKOFF: Duration = Duration::from_secs(8);
/// Wrong passwords from everyone together, within [`WINDOW`], that pause
/// password sign-in. New identities are free, so per-peer limits are not enough.
pub const GLOBAL_THRESHOLD: usize = 20;

#[derive(Clone, Copy)]
struct Failures {
    count: u32,
    last: Instant,
}

/// Per-peer failed-attempt accounting.
#[derive(Default)]
pub struct AuthGate {
    peers: Mutex<HashMap<String, Failures>>,
    /// When the latest wrong passwords came, from anyone.
    wrong: Mutex<VecDeque<Instant>>,
}

impl AuthGate {
    /// How much longer `peer` is locked out, if it is.
    pub fn locked_for(&self, peer: &str, now: Instant) -> Option<Duration> {
        let peers = self.peers.lock().ok()?;
        let f = peers.get(peer)?;
        if f.count < LOCKOUT_THRESHOLD {
            return None;
        }
        let elapsed = now.saturating_duration_since(f.last);
        LOCKOUT.checked_sub(elapsed).filter(|d| !d.is_zero())
    }

    /// Record a rejected attempt. Returns how long to stall before answering —
    /// the delay is what makes rapid guessing expensive.
    pub fn record_failure(&self, peer: &str, now: Instant) -> Duration {
        let Ok(mut peers) = self.peers.lock() else {
            return MAX_BACKOFF; // poisoned → be maximally conservative
        };
        let entry = peers.entry(peer.to_string()).or_insert(Failures {
            count: 0,
            last: now,
        });
        // A long quiet period forgives earlier failures.
        if now.saturating_duration_since(entry.last) > WINDOW {
            entry.count = 0;
        }
        entry.count = entry.count.saturating_add(1);
        entry.last = now;

        backoff_for(entry.count)
    }

    /// Count a wrong password towards the pause for everyone.
    pub fn record_wrong_password(&self, now: Instant) {
        if let Ok(mut wrong) = self.wrong.lock() {
            wrong.push_back(now);
            while wrong.len() > GLOBAL_THRESHOLD {
                wrong.pop_front();
            }
        }
    }

    /// How much longer password sign-in is paused for everyone, if it is. The
    /// caller still lets known computers and accept-by-click through.
    pub fn password_paused(&self, now: Instant) -> Option<Duration> {
        let Ok(wrong) = self.wrong.lock() else {
            return Some(LOCKOUT);
        };
        let (first, last) = (wrong.front()?, wrong.back()?);
        if wrong.len() < GLOBAL_THRESHOLD || last.duration_since(*first) > WINDOW {
            return None;
        }
        LOCKOUT
            .checked_sub(now.saturating_duration_since(*last))
            .filter(|d| !d.is_zero())
    }

    /// A successful auth clears the peer's history.
    pub fn record_success(&self, peer: &str) {
        if let Ok(mut peers) = self.peers.lock() {
            peers.remove(peer);
        }
    }
}

/// Exponential backoff for the n-th consecutive failure, capped.
fn backoff_for(count: u32) -> Duration {
    let shift = count.saturating_sub(1).min(16);
    BASE_BACKOFF.saturating_mul(1u32 << shift).min(MAX_BACKOFF)
}

/// How many of something may happen: `burst` at once, then `per_second`.
pub struct Rate {
    per_second: f64,
    burst: f64,
    left: f64,
    last: Option<Instant>,
}

impl Rate {
    pub fn new(per_second: f64, burst: u32) -> Self {
        Self {
            per_second,
            burst: burst.into(),
            left: burst.into(),
            last: None,
        }
    }

    /// Whether one more may happen at `now`.
    pub fn take(&mut self, now: Instant) -> bool {
        let quiet = self
            .last
            .map_or(Duration::ZERO, |last| now.saturating_duration_since(last));
        self.last = Some(now);
        self.left = (self.left + quiet.as_secs_f64() * self.per_second).min(self.burst);
        let may = self.left >= 1.0;
        if may {
            self.left -= 1.0;
        }
        may
    }
}

/// Chat messages accepted from the other computer: a burst, then one a second.
pub fn chat_rate() -> Rate {
    Rate::new(1.0, 10)
}

/// Pending "may this peer connect?" prompts awaiting a host decision.
///
/// A computer's address is not a secret (see the module docs), so knowing it is
/// not consent.
#[derive(Default)]
pub struct Approvals<T = bool> {
    next_id: AtomicU64,
    pending: Mutex<HashMap<u64, tokio::sync::oneshot::Sender<T>>>,
}

impl<T> Approvals<T> {
    /// Register a new prompt; the receiver resolves when the host answers.
    pub fn create(&self) -> (u64, tokio::sync::oneshot::Receiver<T>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = tokio::sync::oneshot::channel();
        if let Ok(mut p) = self.pending.lock() {
            p.insert(id, tx);
        }
        (id, rx)
    }

    /// Answer a prompt. Returns false if it was unknown or already answered.
    pub fn resolve(&self, id: u64, answer: T) -> bool {
        let Ok(mut p) = self.pending.lock() else {
            return false;
        };
        match p.remove(&id) {
            Some(tx) => tx.send(answer).is_ok(),
            None => false,
        }
    }

    /// Withdraw every prompt, so that none can be allowed any more.
    pub fn clear(&self) {
        if let Ok(mut p) = self.pending.lock() {
            p.clear();
        }
    }

    /// Drop a prompt that timed out or whose connection went away.
    pub fn cancel(&self, id: u64) {
        if let Ok(mut p) = self.pending.lock() {
            p.remove(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_then_caps() {
        assert_eq!(backoff_for(1), BASE_BACKOFF);
        assert_eq!(backoff_for(2), BASE_BACKOFF * 2);
        assert_eq!(backoff_for(3), BASE_BACKOFF * 4);
        assert_eq!(backoff_for(99), MAX_BACKOFF, "must never grow unbounded");
        assert_eq!(backoff_for(0), BASE_BACKOFF, "no underflow on count 0");
    }

    #[test]
    fn peer_locks_out_after_repeated_failures() {
        let gate = AuthGate::default();
        let t0 = Instant::now();

        assert!(gate.locked_for("peer", t0).is_none(), "starts unlocked");
        for _ in 0..LOCKOUT_THRESHOLD - 1 {
            gate.record_failure("peer", t0);
        }
        assert!(
            gate.locked_for("peer", t0).is_none(),
            "still allowed just below the threshold"
        );

        gate.record_failure("peer", t0);
        let left = gate.locked_for("peer", t0).expect("now locked out");
        assert!(left > Duration::from_secs(14 * 60));
    }

    #[test]
    fn lockout_expires() {
        let gate = AuthGate::default();
        let t0 = Instant::now();
        for _ in 0..LOCKOUT_THRESHOLD {
            gate.record_failure("peer", t0);
        }
        assert!(gate.locked_for("peer", t0).is_some());
        assert!(
            gate.locked_for("peer", t0 + LOCKOUT + Duration::from_secs(1))
                .is_none(),
            "lockout must not be permanent"
        );
    }

    #[test]
    fn lockout_is_per_peer() {
        let gate = AuthGate::default();
        let t0 = Instant::now();
        for _ in 0..LOCKOUT_THRESHOLD {
            gate.record_failure("attacker", t0);
        }
        assert!(gate.locked_for("attacker", t0).is_some());
        assert!(
            gate.locked_for("innocent", t0).is_none(),
            "one bad peer must not lock everyone out"
        );
    }

    #[test]
    fn many_wrong_passwords_from_anyone_pause_password_sign_in() {
        let gate = AuthGate::default();
        let t0 = Instant::now();
        for _ in 0..GLOBAL_THRESHOLD - 1 {
            gate.record_wrong_password(t0);
        }
        assert!(gate.password_paused(t0).is_none());
        gate.record_wrong_password(t0);
        assert!(gate.password_paused(t0).is_some());
        let later = t0 + LOCKOUT + Duration::from_secs(1);
        assert!(gate.password_paused(later).is_none(), "not for good");
        // Spread thinly, they never add up.
        for i in 0..100 {
            let at = later + Duration::from_secs(60 * i);
            gate.record_wrong_password(at);
            assert!(gate.password_paused(at).is_none(), "{i}");
        }
    }

    #[test]
    fn quiet_period_forgives_earlier_failures() {
        let gate = AuthGate::default();
        let t0 = Instant::now();
        for _ in 0..LOCKOUT_THRESHOLD - 1 {
            gate.record_failure("peer", t0);
        }
        // A failure after a long gap starts the count over.
        let later = t0 + WINDOW + Duration::from_secs(1);
        assert_eq!(gate.record_failure("peer", later), BASE_BACKOFF);
        assert!(gate.locked_for("peer", later).is_none());
    }

    #[test]
    fn a_rate_allows_a_burst_then_a_trickle() {
        let mut rate = chat_rate();
        let t0 = Instant::now();
        assert_eq!((0..100).filter(|_| rate.take(t0)).count(), 10);
        let later = t0 + Duration::from_secs(3);
        assert_eq!((0..100).filter(|_| rate.take(later)).count(), 3);
    }

    #[test]
    fn success_clears_history() {
        let gate = AuthGate::default();
        let t0 = Instant::now();
        for _ in 0..LOCKOUT_THRESHOLD {
            gate.record_failure("peer", t0);
        }
        assert!(gate.locked_for("peer", t0).is_some());
        gate.record_success("peer");
        assert!(gate.locked_for("peer", t0).is_none());
        assert_eq!(gate.record_failure("peer", t0), BASE_BACKOFF, "count reset");
    }

    #[tokio::test]
    async fn approval_resolves_with_the_host_decision() {
        let approvals = Approvals::default();
        let (id, rx) = approvals.create();
        assert!(approvals.resolve(id, true));
        assert!(rx.await.unwrap(), "allow must reach the waiting session");

        let (id, rx) = approvals.create();
        assert!(approvals.resolve(id, false));
        assert!(!rx.await.unwrap(), "deny must reach the waiting session");
    }

    #[tokio::test]
    async fn approval_ids_are_distinct_and_single_use() {
        let approvals = Approvals::default();
        let (a, _ra) = approvals.create();
        let (b, _rb) = approvals.create();
        assert_ne!(a, b);

        assert!(approvals.resolve(a, true));
        assert!(!approvals.resolve(a, true), "cannot answer twice");
        assert!(!approvals.resolve(9999, true), "unknown id is rejected");
    }

    /// A prompt that is cancelled (timeout / peer vanished) must deny, not hang.
    #[tokio::test]
    async fn cancelled_approval_denies() {
        let approvals = Approvals::default();
        let (id, rx) = approvals.create();
        approvals.cancel(id);
        assert!(!approvals.resolve(id, true), "cancelled prompt is gone");
        assert!(rx.await.is_err(), "sender dropped → receiver errors → deny");
    }
}
