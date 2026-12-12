//! Rate limits the box can apply without a client IP (the door is untrusted; per-IP limits live on the door).
//! For `POST /v1/registration/challenge`: a global token bucket in front of the challenge
//! store, plus a per-TLS-connection count (connections cannot be resumed, so each costs a full PQ handshake).

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;

/// keys-passkeys keeps at most this many outstanding challenges (oldest evicted beyond it).
pub const CHALLENGE_STORE_CAP: u64 = 10_000;
/// A challenge lives 5 minutes (FORMATS §12).
pub const CHALLENGE_LIFETIME: Duration = Duration::from_secs(300);

/// Global token bucket: `rate` tokens per second, up to `burst`.
#[derive(Debug)]
pub struct TokenBucket {
    rate: f64,
    burst: f64,
    state: Mutex<(f64, Instant)>,
}

impl TokenBucket {
    pub fn new(rate_per_sec: u32, burst: u32) -> Self {
        TokenBucket {
            rate: f64::from(rate_per_sec),
            burst: f64::from(burst),
            state: Mutex::new((f64::from(burst), Instant::now())),
        }
    }

    /// Take one token if available.
    pub fn try_take(&self) -> bool {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let now = Instant::now();
        let refill = now.saturating_duration_since(s.1).as_secs_f64() * self.rate;
        s.0 = (s.0 + refill).min(self.burst);
        s.1 = now;
        if s.0 >= 1.0 {
            s.0 -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Most challenges any setting can issue within one challenge lifetime; must stay below the store's cap so the
/// store never has to evict a live challenge.
pub fn challenges_per_lifetime(rate_per_sec: u32, burst: u32) -> u64 {
    u64::from(rate_per_sec) * CHALLENGE_LIFETIME.as_secs() + u64::from(burst)
}

/// Per-connection counter.
#[derive(Debug, Default)]
pub struct PerConnection(AtomicU32);

impl PerConnection {
    /// Count one more request; `false` once the connection has used `limit`.
    pub fn try_take(&self, limit: u32) -> bool {
        self.0
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < limit).then_some(n + 1)
            })
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn bucket_allows_burst_then_rate() {
        let b = TokenBucket::new(10, 50);
        assert_eq!((0..60).filter(|_| b.try_take()).count(), 50);
        tokio::time::advance(Duration::from_millis(500)).await;
        assert_eq!((0..60).filter(|_| b.try_take()).count(), 5);
        tokio::time::advance(Duration::from_secs(3600)).await;
        assert_eq!(
            (0..60).filter(|_| b.try_take()).count(),
            50,
            "refill is capped at the burst"
        );
    }

    #[test]
    fn per_connection_limit() {
        let c = PerConnection::default();
        assert_eq!((0..10).filter(|_| c.try_take(5)).count(), 5);
        assert!(!c.try_take(5));
    }

    // keys-passkeys agreement: the default (10/s, burst 50) can never fill the 10,000-entry store within 5 minutes.
    #[test]
    fn default_cannot_fill_the_challenge_store() {
        assert_eq!(challenges_per_lifetime(10, 50), 3_050);
        assert!(challenges_per_lifetime(10, 50) < CHALLENGE_STORE_CAP);
        assert!(challenges_per_lifetime(34, 0) >= CHALLENGE_STORE_CAP);
    }
}
