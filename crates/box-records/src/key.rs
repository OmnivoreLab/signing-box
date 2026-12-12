//! The box's record-signing key: ML-DSA-65 (FIPS 204, pure mode, empty context), new for every box
//! version, sealed by box-attest-seal (SPEC "Its keys": "Record-signing key (ML-DSA-65) … Sealed").
//!
//! Backend: aws-lc-rs (the same crypto library as our TLS). Signing is hedged (randomised), so two
//! signatures over the same bytes differ; both verify.
//!
//! This module never generates, seals or unseals the seed: box-attest-seal owns that (agreed 7 Dec)
//! and hands over the 32-byte seed; the caller keeps and wipes its own `Zeroizing` copy. The key
//! pair is not kept as a seed here, and no API returns secret material.

use aws_lc_rs::signature::{
    KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING,
};
use pb_formats::Hash32;

/// Length of the ML-DSA key-generation seed (ξ) that box-attest-seal seals.
pub const RECORD_KEY_SEED_LEN: usize = 32;
/// Encoded ML-DSA-65 public key length (FIPS 204, table 2).
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
/// Encoded ML-DSA-65 signature length (FIPS 204, table 2).
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;

#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    /// The random source failed (inside the enclave: the NSM-backed RNG).
    Rng,
    /// The seed was refused by the ML-DSA implementation.
    Seed,
    /// Signing failed (never expected).
    Sign,
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyError::Rng => f.write_str("random source unavailable"),
            KeyError::Seed => f.write_str("record key seed rejected"),
            KeyError::Sign => f.write_str("ML-DSA-65 signing failed"),
        }
    }
}
impl std::error::Error for KeyError {}

/// The box's ML-DSA-65 record key. Not `Clone`; `Debug` shows only the key id.
pub struct RecordKey {
    kp: PqdsaKeyPair,
    public_key: Vec<u8>,
    id: Hash32,
}

impl std::fmt::Debug for RecordKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordKey")
            .field("record_key_id", &self.id.0)
            .finish_non_exhaustive()
    }
}

impl RecordKey {
    /// Rebuild the key from the seed box-attest-seal unsealed.
    pub fn from_seed(seed: &[u8; RECORD_KEY_SEED_LEN]) -> Result<Self, KeyError> {
        let kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, seed).map_err(|_| KeyError::Seed)?;
        let public_key = kp.public_key().as_ref().to_vec();
        if public_key.len() != ML_DSA_65_PUBLIC_KEY_LEN {
            return Err(KeyError::Seed);
        }
        let id = Hash32::of(&public_key);
        Ok(RecordKey { kp, public_key, id })
    }

    /// Encoded ML-DSA-65 public key (1952 bytes). Bound into attestation (`record_public_key`,
    /// contracts-v0.1) so the ledger, the watcher and `caphub verify` can pin it.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// `record_key_id` = SHA-256 of the public key bytes (FORMATS.md section 2).
    pub fn record_key_id(&self) -> &Hash32 {
        &self.id
    }

    /// ML-DSA-65, pure mode, empty context (FORMATS.md sections 7 and 8).
    pub(crate) fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, KeyError> {
        let mut sig = vec![0u8; ML_DSA_65_SIGNATURE_LEN];
        let n = self.kp.sign(msg, &mut sig).map_err(|_| KeyError::Sign)?;
        if n != ML_DSA_65_SIGNATURE_LEN {
            return Err(KeyError::Sign);
        }
        Ok(sig)
    }
}

/// Verify an ML-DSA-65 signature (pure mode, empty context). Any malformed input → `false`.
pub fn verify_ml_dsa_65(public_key: &[u8], msg: &[u8], signature: &[u8]) -> bool {
    if public_key.len() != ML_DSA_65_PUBLIC_KEY_LEN || signature.len() != ML_DSA_65_SIGNATURE_LEN {
        return false;
    }
    UnparsedPublicKey::new(&ML_DSA_65, public_key)
        .verify(msg, signature)
        .is_ok()
}
