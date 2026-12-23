//! `request_id`: a lowercase canonical UUIDv7 whose timestamp lies between
//! 00:00 UTC yesterday and trusted now + 5 minutes (a trusted now taken after the request
//! arrived). The exchange client order id is its 32 hex digits without dashes.

use crate::exact::malformed;
use pb_formats::order::RefusalReason;
use pb_formats::UnixMillis;

pub const DAY_MS: i64 = 86_400_000;
pub const FUTURE_SLACK_MS: i64 = 5 * 60_000;

/// 00:00 UTC of the day containing `t`.
pub fn day_start(t: UnixMillis) -> UnixMillis {
    t - t.rem_euclid(DAY_MS)
}

/// The UUIDv7 timestamp (ms) of a lowercase canonical UUIDv7, or None if it isn't one.
pub fn uuid_v7_millis(id: &str) -> Option<UnixMillis> {
    let b = id.as_bytes();
    if b.len() != 36 {
        return None;
    }
    for (i, c) in b.iter().enumerate() {
        let dash = matches!(i, 8 | 13 | 18 | 23);
        if dash != (*c == b'-') || (!dash && !matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
    }
    // Version 7, RFC 4122 variant (10xx).
    if b[14] != b'7' || !matches!(b[19], b'8' | b'9' | b'a' | b'b') {
        return None;
    }
    let hex: String = id[0..8].to_string() + &id[9..13];
    i64::from_str_radix(&hex, 16).ok()
}

/// A box client order id (32 hex, or the canonical form some exchanges keep) back to its
/// request_id, if it is a UUIDv7.
pub fn request_id_of_client_order_id(client_order_id: &str) -> Option<String> {
    let lower = client_order_id.to_ascii_lowercase();
    let canonical = if lower.len() == 32 && lower.bytes().all(|c| c.is_ascii_hexdigit()) {
        format!(
            "{}-{}-{}-{}-{}",
            &lower[0..8],
            &lower[8..12],
            &lower[12..16],
            &lower[16..20],
            &lower[20..32]
        )
    } else {
        lower
    };
    uuid_v7_millis(&canonical).map(|_| canonical)
}

/// Checks the format and that the timestamp lies inside the window.
pub fn check(id: &str, now: UnixMillis) -> Result<(), RefusalReason> {
    let t = uuid_v7_millis(id)
        .ok_or_else(|| malformed("request_id must be a lowercase canonical UUIDv7"))?;
    let earliest = day_start(now) - DAY_MS;
    if t < earliest || t > now.saturating_add(FUTURE_SLACK_MS) {
        return Err(malformed(
            "request_id time outside 00:00 UTC yesterday .. now + 5 minutes",
        ));
    }
    Ok(())
}
