//! ML-DSA-65 (FIPS 204, pure mode) keys for release-log signers and box-record checks. RustCrypto
//! `ml-dsa` is deliberately a different implementation from the box's, so the suite cross-checks it.

use ml_dsa::signature::{Keypair, Signer, Verifier};
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, SigningKey, VerifyingKey, B32};

pub const PUBLIC_KEY_LEN: usize = 1952;
pub const SIGNATURE_LEN: usize = 3309;

pub struct MlDsaKey {
    sk: SigningKey<MlDsa65>,
}

impl MlDsaKey {
    /// Deterministic key from a label (seed = SHA-256(label)).
    pub fn from_label(label: &str) -> Self {
        let seed = B32::from(super::seed32(&format!("pb-spec ml-dsa-65 {label}")));
        MlDsaKey {
            sk: SigningKey::<MlDsa65>::from_seed(&seed),
        }
    }

    /// Key from a raw 32-byte FIPS 204 seed ξ (the same seed the box's record key is built from).
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        MlDsaKey {
            sk: SigningKey::<MlDsa65>::from_seed(&B32::from(*seed)),
        }
    }

    /// Raw FIPS 204 public key (pkEncode), 1952 bytes.
    pub fn public_key(&self) -> Vec<u8> {
        self.sk.verifying_key().encode().to_vec()
    }

    /// Pure ML-DSA-65 with an empty context (the rule).
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.sk.sign(msg).encode().to_vec()
    }

    /// Pure ML-DSA-65 with a non-empty context: must NOT verify under the rule.
    pub fn sign_with_context(&self, msg: &[u8], ctx: &[u8]) -> Vec<u8> {
        self.sk
            .expanded_key()
            .sign_deterministic(msg, ctx)
            .expect("context ≤ 255 bytes")
            .encode()
            .to_vec()
    }
}

/// Public key for a raw 32-byte FIPS 204 seed ξ (KeyGen_internal), for vectors that publish a test seed.
pub fn public_key_from_seed(seed: &[u8; 32]) -> Vec<u8> {
    SigningKey::<MlDsa65>::from_seed(&B32::from(*seed))
        .verifying_key()
        .encode()
        .to_vec()
}

/// Verifies pure ML-DSA-65 with an empty context. Wrong lengths → false.
pub fn verify(public_key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(enc) = EncodedVerifyingKey::<MlDsa65>::try_from(public_key) else {
        return false;
    };
    let vk = VerifyingKey::<MlDsa65>::decode(&enc);
    let Ok(sig) = Signature::<MlDsa65>::try_from(sig) else {
        return false;
    };
    vk.verify(msg, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_and_round_trip() {
        let k = MlDsaKey::from_label("a");
        let pk = k.public_key();
        assert_eq!(pk.len(), PUBLIC_KEY_LEN);
        let sig = k.sign(b"m");
        assert_eq!(sig.len(), SIGNATURE_LEN);
        assert!(verify(&pk, b"m", &sig));
        assert!(!verify(&pk, b"n", &sig));
        assert!(!verify(&MlDsaKey::from_label("b").public_key(), b"m", &sig));
        assert!(!verify(&pk, b"m", &k.sign_with_context(b"m", b"ctx")));
        assert!(!verify(&pk[1..], b"m", &sig));
        assert_eq!(MlDsaKey::from_label("a").public_key(), pk, "deterministic");
    }
}
