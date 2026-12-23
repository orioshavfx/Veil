//! Whether the VPN still answers, read from the proxied connections.
//!
//! The engine can run while the server has stopped answering (a changed address, a
//! half-dead QUIC connection). The counters here tell that apart from a quiet tunnel:
//! a tunnel is stalled when its connections keep going unanswered or failing for
//! [`STALL_AFTER`] or more.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// How long a tunnel may go without an answer before it counts as stalled: the QUIC idle
/// timeout (30 s), one handshake (10 s) and a margin, so a server that is only restarting is
/// not flagged.
pub const STALL_AFTER: Duration = Duration::from_secs(45);

/// Attempts without an answer that count as a stall, together with [`STALL_AFTER`].
const STALL_ATTEMPTS: u32 = 3;
/// Failed connection attempts in a row that count as a stall.
const STALL_FAILURES: u32 = 3;

/// Milliseconds since the first call in this process.
fn now_ms() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64
}

/// Stores a time as `ms + 1`, so that 0 means "none".
fn stamp(ms: u64) -> u64 {
    ms.saturating_add(1)
}

fn unstamp(v: u64) -> Option<u64> {
    v.checked_sub(1)
}

/// Counters shared by all proxied connections of one engine.
#[derive(Debug, Default)]
pub struct Liveness {
    /// When the first attempt without an answer started (stamped; 0 = none).
    first_unanswered: AtomicU64,
    /// When a byte last came back from a proxied remote (stamped; 0 = never).
    last_rx: AtomicU64,
    /// Connections opened since the last answer.
    unanswered: AtomicU32,
    /// Failed connection attempts since the last answer.
    failures: AtomicU32,
}

/// The state of the tunnel as seen by [`Liveness::verdict`].
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Health {
    pub stalled: bool,
    /// Time since the last answer; `None` before the first one.
    pub silent_ms: Option<u64>,
    /// Connections opened since the last answer.
    pub unanswered: u32,
    /// Failed connection attempts since the last answer.
    pub failures: u32,
}

impl Liveness {
    /// A proxied connection is being opened.
    pub fn attempt_at(&self, now_ms: u64) {
        if self.unanswered.fetch_add(1, Ordering::Relaxed) == 0 {
            self.first_unanswered.store(stamp(now_ms), Ordering::Relaxed);
        }
    }

    /// A byte came back from a proxied remote: the tunnel answers.
    pub fn rx_at(&self, now_ms: u64) {
        self.last_rx.store(stamp(now_ms), Ordering::Relaxed);
        self.unanswered.store(0, Ordering::Relaxed);
        self.first_unanswered.store(0, Ordering::Relaxed);
        self.failures.store(0, Ordering::Relaxed);
    }

    /// A proxied connection could not be opened.
    pub fn failure_at(&self, _now_ms: u64) {
        self.failures.fetch_add(1, Ordering::Relaxed);
    }

    /// The tunnel state at `now_ms`.
    pub fn verdict_at(&self, now_ms: u64) -> Health {
        let stall_ms = STALL_AFTER.as_millis() as u64;
        let unanswered = self.unanswered.load(Ordering::Relaxed);
        let failures = self.failures.load(Ordering::Relaxed);
        let first = unstamp(self.first_unanswered.load(Ordering::Relaxed));
        let silent_ms = unstamp(self.last_rx.load(Ordering::Relaxed)).map(|t| now_ms.saturating_sub(t));
        let long_silent = silent_ms.is_none_or(|s| s >= stall_ms);
        let unanswered_long = first.is_some_and(|t| now_ms.saturating_sub(t) >= stall_ms);
        let stalled = (unanswered >= STALL_ATTEMPTS && unanswered_long) || (failures >= STALL_FAILURES && long_silent);
        Health { stalled, silent_ms, unanswered, failures }
    }

    /// Forgets everything: a new server starts with a clean slate.
    pub fn reset(&self) {
        self.first_unanswered.store(0, Ordering::Relaxed);
        self.last_rx.store(0, Ordering::Relaxed);
        self.unanswered.store(0, Ordering::Relaxed);
        self.failures.store(0, Ordering::Relaxed);
    }

    /// [`Self::attempt_at`] on the real clock.
    pub fn attempt(&self) {
        self.attempt_at(now_ms());
    }

    /// [`Self::rx_at`] on the real clock.
    pub fn rx(&self) {
        self.rx_at(now_ms());
    }

    /// [`Self::failure_at`] on the real clock.
    pub fn failure(&self) {
        self.failure_at(now_ms());
    }

    /// [`Self::verdict_at`] on the real clock.
    pub fn verdict(&self) -> Health {
        self.verdict_at(now_ms())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(secs: u64) -> u64 {
        secs * 1000
    }

    #[test]
    fn idle_is_not_stalled() {
        let l = Liveness::default();
        assert_eq!(l.verdict_at(s(0)), Health::default());
        assert_eq!(l.verdict_at(s(600)), Health::default());
    }

    #[test]
    fn three_unanswered_attempts_stall_after_45s() {
        let l = Liveness::default();
        for t in 0..3 {
            l.attempt_at(s(t));
        }
        assert!(!l.verdict_at(s(44)).stalled);
        let h = l.verdict_at(s(46));
        assert!(h.stalled);
        assert_eq!((h.unanswered, h.failures, h.silent_ms), (3, 0, None));
    }

    #[test]
    fn rx_at_30s_clears_the_stall() {
        let l = Liveness::default();
        for t in 0..3 {
            l.attempt_at(s(t));
        }
        l.rx_at(s(30));
        let h = l.verdict_at(s(46));
        assert!(!h.stalled);
        assert_eq!((h.unanswered, h.silent_ms), (0, Some(s(16))));
    }

    #[test]
    fn one_attempt_without_rx_is_not_stalled() {
        let l = Liveness::default();
        l.attempt_at(s(0));
        let h = l.verdict_at(s(600));
        assert!(!h.stalled);
        assert_eq!(h.unanswered, 1);
    }

    #[test]
    fn failures_without_rx_stall() {
        // Never answered: three failures are enough.
        let never = Liveness::default();
        for t in 0..3 {
            never.failure_at(s(t));
        }
        assert!(never.verdict_at(s(2)).stalled);

        // Last answer at 10 s: the failures count once it is 45 s old.
        let l = Liveness::default();
        l.rx_at(s(10));
        for t in 11..14 {
            l.failure_at(s(t));
        }
        assert!(!l.verdict_at(s(54)).stalled);
        assert!(l.verdict_at(s(56)).stalled);
    }

    #[test]
    fn reset_clears_everything() {
        let l = Liveness::default();
        l.attempt_at(s(0));
        l.attempt_at(s(1));
        l.attempt_at(s(2));
        l.failure_at(s(2));
        l.rx_at(s(3));
        l.attempt_at(s(4));
        l.failure_at(s(4));
        l.reset();
        assert_eq!(l.verdict_at(s(600)), Health::default());
        assert!(!l.verdict_at(s(0)).stalled);
    }
}
