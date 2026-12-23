//! box-limits: every order against the tenant's rule book, and each account's turnover and
//! `request_id` index rebuilt from the box's own verified ledger records.
//! Pure: no I/O, no cryptography, no clock (trusted now
//! is always a parameter). All arithmetic is exact (`rust_decimal`); anything that would
//! round or overflow refuses with `Malformed`.

pub mod check;
pub mod exact;
pub mod index;
pub mod request_id;
pub mod symbol;

pub use check::{
    band, band_bps_for, band_for, check, daily_cap, rules_for, Band, Input, LEVERAGE_NOT_SET,
    NO_BAND_BPS,
};
pub use index::{
    query_since, rebuild, Account, AccountIndex, ExchangeOrder, IndexEntry, Lookup, NoHistory,
    PageVerifier, Switches, VerifiedPage,
};
/// Spec harness only: skip the snapshot (and, for `turnover_today`, page completeness).
#[cfg(any(test, feature = "harness"))]
pub use index::{rebuild_verified, turnover_today};

#[cfg(test)]
mod tests;
