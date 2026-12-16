//! FORMATS 7/8: our ML-DSA-65 (aws-lc-rs) must match FIPS 204 as other implementations read it
//! (pb-ledger uses Go circl; caphub-verify may use another crate). Cross-checked with RustCrypto ml-dsa.
use box_records::RecordKey;
use ml_dsa::signature::{Keypair, Verifier};
use ml_dsa::{EncodedSignature, MlDsa65, Signature, SigningKey, B32};

#[test]
fn formats_8_seed_to_public_key_and_signature_match_independent_implementation() {
    for seed in [[0u8; 32], [7u8; 32], core::array::from_fn(|i| i as u8)] {
        let ours = RecordKey::from_seed(&seed).unwrap();
        let xi: B32 = seed.into();
        let theirs = SigningKey::<MlDsa65>::from_seed(&xi);
        let their_pk = theirs.verifying_key();
        assert_eq!(
            ours.public_key(),
            their_pk.encode().as_slice(),
            "seed → public key"
        );

        let msg = b"box record signing bytes";
        let sig = box_records::testing::sign_raw(&ours, msg).unwrap();
        let enc = EncodedSignature::<MlDsa65>::try_from(sig.as_slice()).unwrap();
        let sig = Signature::<MlDsa65>::decode(&enc).unwrap();
        assert!(
            their_pk.verify(msg, &sig).is_ok(),
            "independent verify, empty context"
        );
        assert!(their_pk.verify(b"other", &sig).is_err());
    }
}

#[test]
fn formats_7_independent_signature_verifies_with_our_verifier() {
    let seed = [3u8; 32];
    let ours = RecordKey::from_seed(&seed).unwrap();
    let xi: B32 = seed.into();
    let theirs = SigningKey::<MlDsa65>::from_seed(&xi);
    let msg = b"record";
    let sig = theirs.signing_key_sign_empty_ctx(msg);
    assert!(box_records::verify_ml_dsa_65(ours.public_key(), msg, &sig));
}

#[test]
fn formats_7_signature_with_a_context_string_is_refused() {
    // Pure mode with an EMPTY context only: a signature made with any other context must fail.
    let seed = [3u8; 32];
    let ours = RecordKey::from_seed(&seed).unwrap();
    let xi: B32 = seed.into();
    let theirs = SigningKey::<MlDsa65>::from_seed(&xi);
    let msg = b"record";
    let sig = theirs
        .expanded_key()
        .sign_deterministic(msg, b"caphub")
        .unwrap()
        .encode()
        .to_vec();
    assert!(!box_records::verify_ml_dsa_65(ours.public_key(), msg, &sig));
}

trait SignEmpty {
    fn signing_key_sign_empty_ctx(&self, msg: &[u8]) -> Vec<u8>;
}
impl SignEmpty for SigningKey<MlDsa65> {
    fn signing_key_sign_empty_ctx(&self, msg: &[u8]) -> Vec<u8> {
        use ml_dsa::signature::Signer;
        let s: Signature<MlDsa65> = self.sign(msg);
        s.encode().to_vec()
    }
}
