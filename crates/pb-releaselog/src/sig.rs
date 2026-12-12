//! Signature checks for release-log entries (FORMATS.md §7: ML-DSA-65 = FIPS 204, pure mode,
//! empty context; Ed25519 only for interim classic keys). One crypto library: aws-lc-rs, the same
//! pinned version the box uses.

use aws_lc_rs::signature::{UnparsedPublicKey, ED25519, ML_DSA_65};
use pb_formats::releaselog::SigAlg;

/// True only if `sig` is a valid signature by `public_key` over `msg`. Any decoding failure is false.
pub fn verify(alg: SigAlg, public_key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    match alg {
        SigAlg::MlDsa65 => UnparsedPublicKey::new(&ML_DSA_65, public_key)
            .verify(msg, sig)
            .is_ok(),
        SigAlg::Ed25519 => UnparsedPublicKey::new(&ED25519, public_key)
            .verify(msg, sig)
            .is_ok(),
    }
}
