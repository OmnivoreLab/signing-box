//! Trusted time.

/// Milliseconds since the Unix epoch, read from the box's trusted clock: the running maximum of
/// AWS TLS response `Date` headers received after the request arrived. Never the host
/// clock and never IMDS.
///
/// Every crate that judges time (keys-passkeys, keys-intake, box-records, …) takes a
/// `TrustedNow`, never a plain integer. Only box-main's trusted-clock module may construct one;
/// a CI guard refuses `from_trusted_clock` anywhere else (tests excepted).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrustedNow(u64);

impl TrustedNow {
    /// For box-main's trusted-clock module and tests only.
    #[doc(hidden)]
    pub const fn from_trusted_clock(ms: u64) -> Self {
        Self(ms)
    }

    /// The time in milliseconds since the Unix epoch.
    pub const fn ms(self) -> u64 {
        self.0
    }
}
