//! The box's trusted "now" (FORMATS §47): the running maximum of the `Date` header of every AWS response received over
//! TLS (S3, KMS, STS, Roles Anywhere). Every security time decision uses it: the request_id window (§40.2), statement
//! freshness, the §23.4 outcome deadline, the fast lane. The enclave clock is for timeouts, backoff and logs only.
//!
//! There is no extrapolation between responses: `now()` is the newest AWS time seen. Before the first AWS response
//! there is no trusted time, and callers must refuse (fail closed).

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

const UNKNOWN: i64 = i64::MIN;

/// Running maximum of AWS `Date` headers, Unix milliseconds.
#[derive(Debug)]
pub struct TrustedClock {
    max_ms: AtomicI64,
}

impl Default for TrustedClock {
    fn default() -> Self {
        TrustedClock {
            max_ms: AtomicI64::new(UNKNOWN),
        }
    }
}

impl TrustedClock {
    pub fn new() -> Arc<Self> {
        Arc::new(TrustedClock::default())
    }

    /// Record one AWS response's `Date` header (IMF-fixdate). Unparseable values are ignored (and do not move time).
    pub fn observe_header(&self, date: &str) -> Option<i64> {
        let ms = parse_http_date(date)?;
        self.observe_ms(ms);
        Some(ms)
    }

    pub fn observe_ms(&self, ms: i64) {
        self.max_ms.fetch_max(ms, Ordering::SeqCst);
    }

    /// §47 "fresh after arrival", for one check. `read_date_ms` is the `Date` of the AWS response to a request that
    /// the check itself sent after the request it judges arrived (an order's own listing, a statement's chain-head
    /// read). Records it and returns the trusted now, which is at least that fresh. `None` (that read brought no time)
    /// → no time for this check: refuse before deciding. Neither a lagging running maximum nor a held response to an
    /// earlier, unrelated AWS call can stand in for the check's own read.
    pub fn now_with_read(&self, read_date_ms: Option<i64>) -> Option<i64> {
        self.observe_ms(read_date_ms?);
        self.now_ms()
    }

    /// The trusted now, or `None` before any AWS response.
    pub fn now_ms(&self) -> Option<i64> {
        match self.max_ms.load(Ordering::SeqCst) {
            UNKNOWN => None,
            t => Some(t),
        }
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's days_from_civil).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parse an HTTP IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`, RFC 9110 §5.6.7) to Unix milliseconds. Strict: the
/// obsolete RFC 850 and asctime forms are refused (AWS sends IMF-fixdate).
pub fn parse_http_date(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 29
        || &b[3..5] != b", "
        || &b[25..29] != b" GMT"
        || b[7] != b' '
        || b[11] != b' '
        || b[16] != b' '
    {
        return None;
    }
    const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let wd = DAYS.iter().position(|d| d.as_bytes() == &b[0..3])?;
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let t = s.get(r)?;
        if t.bytes().all(|c| c.is_ascii_digit()) {
            t.parse().ok()
        } else {
            None
        }
    };
    let day = num(5..7)?;
    let month = MONTHS.iter().position(|m| m.as_bytes() == &b[8..11])? as i64 + 1;
    let year = num(12..16)?;
    if b[19] != b':' || b[22] != b':' {
        return None;
    }
    let (h, mi, sec) = (num(17..19)?, num(20..22)?, num(23..25)?);
    let dim = match month {
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=dim).contains(&day) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    // 1970-01-01 was a Thursday (index 3); the weekday must agree with the date.
    if (days + 3).rem_euclid(7) as usize != wd {
        return None;
    }
    Some(((days * 86_400) + h * 3_600 + mi * 60 + sec.min(59)) * 1_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_imf_fixdate() {
        assert_eq!(
            parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777_000)
        );
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            parse_http_date("Mon, 07 Dec 2026 19:19:32 GMT"),
            Some(1_796_671_172_000)
        );
        assert_eq!(
            parse_http_date("Thu, 29 Feb 2024 12:00:00 GMT"),
            Some(1_709_208_000_000)
        );
    }

    #[test]
    fn refuses_other_forms_and_nonsense() {
        for bad in [
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            "Sun, 06 Nov 1994 08:49:37 UTC",
            "Mon, 06 Nov 1994 08:49:37 GMT", // wrong weekday
            "Sun, 31 Nov 1994 08:49:37 GMT",
            "Sat, 29 Feb 2025 00:00:00 GMT",
            "Sun, 06 Nov 1994 24:00:00 GMT",
            "Sun, 06 Xyz 1994 08:49:37 GMT",
            "Sun, +6 Nov 1994 08:49:37 GMT",
            "",
        ] {
            assert_eq!(parse_http_date(bad), None, "{bad}");
        }
    }

    // §47: unknown until the first AWS response; then the running maximum (older responses never move time back).
    #[test]
    fn running_maximum() {
        let c = TrustedClock::new();
        assert_eq!(c.now_ms(), None);
        assert!(c.observe_header("garbage").is_none());
        assert_eq!(c.now_ms(), None);
        c.observe_header("Mon, 07 Dec 2026 19:19:32 GMT").unwrap();
        c.observe_header("Mon, 07 Dec 2026 19:00:00 GMT").unwrap();
        assert_eq!(c.now_ms(), Some(1_796_671_172_000));
        c.observe_header("Mon, 07 Dec 2026 19:20:00 GMT").unwrap();
        assert_eq!(c.now_ms(), Some(1_796_671_200_000));
    }

    // §47 "fresh after arrival": a check needs its own read's Date; the running maximum alone,
    // however recent, is not enough. With the read, the answer is the maximum, which is at least that fresh.
    #[test]
    fn now_with_read_needs_the_checks_own_read() {
        let c = TrustedClock::new();
        assert_eq!(c.now_with_read(None), None, "no time at all");
        c.observe_ms(2_000);
        assert_eq!(
            c.now_with_read(None),
            None,
            "an existing maximum is not enough"
        );
        assert_eq!(c.now_with_read(Some(3_000)), Some(3_000));
        assert_eq!(c.now_ms(), Some(3_000), "the read is recorded");
        assert_eq!(
            c.now_with_read(Some(1_000)),
            Some(3_000),
            "never earlier than the maximum"
        );
    }

    // RFC 9110 allows a leap second; it is clamped to :59 so time never runs past the next minute.
    #[test]
    fn leap_second_is_clamped() {
        assert_eq!(
            parse_http_date("Sat, 31 Dec 2016 23:59:60 GMT"),
            parse_http_date("Sat, 31 Dec 2016 23:59:59 GMT")
        );
        assert!(parse_http_date("Sat, 31 Dec 2016 23:59:61 GMT").is_none());
    }
}

/// box-records' clock: the §47 trusted time, shared with the rest of the box. It
/// exists only once trusted time does: box-records reads the clock when the recorder is built
/// (`booted_at`, the start of the replay window), and a reading of 0 there would be wrong for the whole boot.
#[derive(Clone, Debug)]
pub struct RecorderClock(Arc<TrustedClock>);

impl RecorderClock {
    /// `None` until the first AWS response (the unseal's KMS answers) has set trusted time.
    pub fn new(clock: Arc<TrustedClock>) -> Option<Self> {
        clock.now_ms()?;
        Some(RecorderClock(clock))
    }
}

impl TrustedClock {
    /// Trusted now as the `TrustedNow` every crate takes (§67.15); `None` until the first AWS reply. This is the one
    /// place a `TrustedNow` is made: adapters get it through here (or `BoxDeps::trusted_now`), never by building one.
    // §71.13: box-main's trusted-clock module, listed in scripts/gated-constructors.list (owner: box-transport).
    #[allow(clippy::disallowed_methods)]
    pub fn trusted_now(&self) -> Option<pb_formats::time::TrustedNow> {
        let ms = u64::try_from(self.now_ms()?).ok()?;
        Some(pb_formats::time::TrustedNow::from_trusted_clock(ms))
    }
}

impl box_records::Clock for RecorderClock {
    fn now(&self) -> pb_formats::time::TrustedNow {
        // Set before construction and never unset (a running maximum): the fallback cannot be reached.
        self.0
            .trusted_now()
            .expect("a RecorderClock exists only once trusted time does")
    }
}

#[cfg(test)]
mod recorder_clock_tests {
    use super::*;
    use box_records::Clock;

    // §67.15: TrustedNow comes only from the trusted clock: none before the first AWS reply, then trusted now.
    #[test]
    fn trusted_now_needs_trusted_time() {
        let c = TrustedClock::new();
        assert!(c.trusted_now().is_none());
        c.observe_ms(1_796_671_172_000);
        assert_eq!(c.trusted_now().unwrap().ms(), 1_796_671_172_000);
    }

    // No recorder clock before trusted time; after that it follows the shared clock.
    #[test]
    fn recorder_clock_needs_trusted_time_and_shares_it() {
        let c = TrustedClock::new();
        assert!(RecorderClock::new(c.clone()).is_none());
        c.observe_ms(1_796_671_172_000);
        let rc = RecorderClock::new(c.clone()).expect("trusted time is set");
        assert_eq!(rc.now().ms(), 1_796_671_172_000);
        c.observe_ms(1_796_671_200_000);
        assert_eq!(
            rc.now().ms(),
            1_796_671_200_000,
            "the same clock the order path feeds"
        );
    }
}

/// How far the mutual-TLS clock runs ahead of trusted time. Trusted time is the last AWS `Date`
/// seen, so it lags real time; a certificate issued after that reply (OpenBao backdates `notBefore` by only 30 s) would
/// otherwise look not yet valid. Running ahead only makes expiry stricter (by at most this much, on 1-hour
/// certificates), so it can never revive an expired certificate. The rest of N3 (an AWS read well inside this lead
/// while the box waits on the ledger or serves) is the boot driver's.
pub const MTLS_TIME_LEAD: std::time::Duration = std::time::Duration::from_secs(60);

/// rustls' clock for the box's mutual-TLS links (PB callers, the ledger): trusted time (FORMATS §47, §64.2) plus
/// [`MTLS_TIME_LEAD`], so a host can't wind the clock back to revive an expired certificate. No trusted time yet →
/// every handshake fails.
#[derive(Debug)]
pub struct TrustedTlsTime(pub Arc<TrustedClock>);

impl rustls::time_provider::TimeProvider for TrustedTlsTime {
    fn current_time(&self) -> Option<rustls::pki_types::UnixTime> {
        let ms = u64::try_from(self.0.now_ms()?).ok()?;
        Some(rustls::pki_types::UnixTime::since_unix_epoch(
            std::time::Duration::from_millis(ms) + MTLS_TIME_LEAD,
        ))
    }
}

/// rustls' clock for public endpoints (AWS, exchanges): trusted time, or the enclave clock only before the boot's first
/// AWS response (§64.2: trusted time doesn't exist yet, and forging an AWS endpoint would need an AWS certificate key).
#[derive(Debug)]
pub struct PublicTlsTime(pub Arc<TrustedClock>);

impl rustls::time_provider::TimeProvider for PublicTlsTime {
    fn current_time(&self) -> Option<rustls::pki_types::UnixTime> {
        match self.0.now_ms() {
            Some(ms) => Some(rustls::pki_types::UnixTime::since_unix_epoch(
                std::time::Duration::from_millis(u64::try_from(ms).ok()?),
            )),
            None => Some(rustls::pki_types::UnixTime::now()),
        }
    }
}

#[cfg(test)]
mod tls_time_tests {
    use super::*;
    use rustls::time_provider::TimeProvider;

    // §64.2: the mTLS clock is trusted time or nothing; the public clock falls back to the enclave clock only before
    // any AWS time exists. The mTLS clock runs MTLS_TIME_LEAD ahead of trusted time (never behind
    // it), so a certificate issued after the last AWS reply is valid while expiry only gets stricter.
    #[test]
    fn tls_clocks() {
        let c = TrustedClock::new();
        assert!(TrustedTlsTime(c.clone()).current_time().is_none());
        assert!(PublicTlsTime(c.clone()).current_time().is_some());
        c.observe_ms(1_796_671_172_000);
        assert_eq!(
            TrustedTlsTime(c.clone()).current_time().unwrap().as_secs(),
            1_796_671_172 + MTLS_TIME_LEAD.as_secs()
        );
        assert_eq!(
            PublicTlsTime(c.clone()).current_time().unwrap().as_secs(),
            1_796_671_172
        );
    }
}
