//! Deterministic test material. Everything is derived from labels, so a failing test reproduces exactly.
//! Stack tests mix a per-run salt into labels (`unique`) so repeated runs against one long-lived box
//! never collide on identities or tenants.

pub mod ledger_names;
pub mod mldsa;
pub mod releaselog;

// Shared with tests/e2e through pb-test-client (no box crates); re-exported so paths stay `crate::fixtures::…`.
pub use pb_test_client::fixtures::{
    cbor, now_ms, passkey, recovery, rulebook, seed32, sha256, unique, uuid_v7, DAY, MINUTE, T0,
};

#[cfg(test)]
mod tests {
    #[test]
    fn uuid_is_lowercase_canonical_v7() {
        let u = super::uuid_v7(super::T0, "x");
        assert_eq!(u.len(), 36);
        assert_eq!(u.matches('-').count(), 4);
        assert_eq!(&u[14..15], "7");
        assert_eq!(
            u64::from_str_radix(&u.replace('-', "")[..12], 16).unwrap() as i64,
            super::T0,
            "48-bit Unix ms prefix"
        );
        assert!("89ab".contains(&u[19..20]));
        assert_eq!(u, u.to_lowercase());
        assert_ne!(super::uuid_v7(super::T0, "y"), u);
    }
}
