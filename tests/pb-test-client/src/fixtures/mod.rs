//! Deterministic test material. Everything is derived from labels, so a failing test reproduces exactly.
//! Stack tests mix a per-run salt into labels (`unique`) so repeated runs against one long-lived box
//! never collide on identities or tenants.

pub mod cbor;
pub mod passkey;
pub mod recovery;
pub mod rulebook;

use pb_formats::{Hash32, UnixMillis};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

pub const MINUTE: i64 = 60_000;
pub const DAY: i64 = 86_400_000;

/// Fixed time used by component-level fixtures (2026-12-07 00:00 UTC).
pub const T0: UnixMillis = 1_796_601_600_000;

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// 32 bytes derived from a label.
pub fn seed32(label: &str) -> [u8; 32] {
    sha256(label.as_bytes())
}

pub fn now_ms() -> UnixMillis {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn run_salt() -> &'static str {
    static SALT: OnceLock<String> = OnceLock::new();
    SALT.get_or_init(|| {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        Hash32::of(format!("{t}-{}", std::process::id()).as_bytes()).0[..12].to_string()
    })
}

/// A label unique to this test run (and to each call), for anything a live box must not have seen.
pub fn unique(label: &str) -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    format!(
        "{label}-{}-{}",
        run_salt(),
        N.fetch_add(1, Ordering::Relaxed)
    )
}

/// A lowercase canonical UUIDv7 for `unix_ms`, random part derived from a label (order
/// `request_id`s are UUIDv7 whose time must lie between 00:00 UTC yesterday and now + 5 min, F§40.2).
pub fn uuid_v7(unix_ms: UnixMillis, label: &str) -> String {
    let mut b: [u8; 16] = seed32(label)[..16].try_into().expect("16 bytes");
    b[..6].copy_from_slice(&(unix_ms as u64).to_be_bytes()[2..]);
    b[6] = (b[6] & 0x0f) | 0x70;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}
