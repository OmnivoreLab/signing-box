//! Request time (FORMATS §47). Exchanges enforce deadlines derived from the time a request carries
//! (Bybit/Binance recv windows, OKX's ±30 s timestamp window, Deribit `valid_until`, Coinbase JWT `exp`).
//! The host controls the enclave clock: a clock set fast would stretch how long an exchange keeps
//! accepting a request past the settle window, so a request held back and released later could place
//! an order the box already recorded as refused. Request time is therefore bounded by the trusted now:
//! `min(enclave clock, trusted now + TRUSTED_SLACK_MS)`. A slow enclave clock only makes requests look
//! old (the exchange refuses them). No trusted time yet → no request (fail closed).

use crate::error::AdapterError;
use std::sync::Arc;

/// Slack over the trusted now: AWS `Date` headers have second precision.
pub const TRUSTED_SLACK_MS: i64 = 2_000;

/// The box's clocks. box-main implements it with its `TrustedClock` (FORMATS §47).
pub trait Clock: Send + Sync {
    /// The trusted now (newest AWS `Date` seen), `None` before the first AWS response.
    fn trusted_now_ms(&self) -> Option<i64>;
    /// The enclave clock (timeouts and logs only on its own).
    fn local_now_ms(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }
}

impl<C: Clock + ?Sized> Clock for Arc<C> {
    fn trusted_now_ms(&self) -> Option<i64> {
        (**self).trusted_now_ms()
    }
    fn local_now_ms(&self) -> i64 {
        (**self).local_now_ms()
    }
}

/// The time to put in a request: `min(enclave clock, trusted now + slack)`.
pub fn request_time_ms(clock: &dyn Clock) -> Result<i64, AdapterError> {
    let trusted = clock.trusted_now_ms().ok_or(AdapterError::NoTrustedTime)?;
    Ok(clock
        .local_now_ms()
        .min(trusted.saturating_add(TRUSTED_SLACK_MS)))
}

/// No trusted time ever: every request is refused. The adapters' default, so a box that forgot to
/// wire its trusted clock sends nothing.
pub struct NoClock;

impl Clock for NoClock {
    fn trusted_now_ms(&self) -> Option<i64> {
        None
    }
}

/// Both clocks read the same function. For tests (a fixed instant). Always compiled: it gives nothing
/// box-main's own `TrustedNowClock::from_fn` does not. Never hand it the system clock in the box: that
/// trusts the enclave clock (FORMATS §47). The mock-exchange tests' host clock
/// is test-only code (`tests/support/mock_http.rs`), outside the library.
pub struct FnClock(pub fn() -> i64);

impl Clock for FnClock {
    fn trusted_now_ms(&self) -> Option<i64> {
        Some((self.0)())
    }
    fn local_now_ms(&self) -> i64 {
        (self.0)()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Split(Option<i64>, i64);
    impl Clock for Split {
        fn trusted_now_ms(&self) -> Option<i64> {
            self.0
        }
        fn local_now_ms(&self) -> i64 {
            self.1
        }
    }

    /// FORMATS §47: a fast enclave clock is capped at trusted now + slack; a slow one is used as is
    /// (requests look old, the exchange refuses them); no trusted time → refused.
    #[test]
    fn request_time_is_bounded_by_trusted_time() {
        let t = 1_765_000_000_000;
        assert_eq!(
            request_time_ms(&Split(Some(t), t + 3_600_000)).unwrap(),
            t + TRUSTED_SLACK_MS
        );
        assert_eq!(request_time_ms(&Split(Some(t), t + 500)).unwrap(), t + 500);
        assert_eq!(
            request_time_ms(&Split(Some(t), t - 60_000)).unwrap(),
            t - 60_000
        );
        assert_eq!(
            request_time_ms(&Split(None, t)),
            Err(AdapterError::NoTrustedTime)
        );
        assert_eq!(request_time_ms(&NoClock), Err(AdapterError::NoTrustedTime));
        assert_eq!(request_time_ms(&Arc::new(Split(Some(7), 7))).unwrap(), 7);
    }

    /// FnClock (always compiled now) reads one function for both clocks.
    #[test]
    fn fn_clock_reads_its_function() {
        let c = FnClock(|| 1_765_000_000_000);
        assert_eq!(c.trusted_now_ms(), Some(1_765_000_000_000));
        assert_eq!(c.local_now_ms(), 1_765_000_000_000);
        assert_eq!(request_time_ms(&c).unwrap(), 1_765_000_000_000);
    }
}
