//! box-records' [`box_records::PinVerifier`] over box-attest-seal's attestation verifier (FORMATS §10, §19.5, §25):
//! derives the previous boot's record-key pin from its attestation document and a candidate record public key.
//!
//! The obligations are box-records' trait contract, in order; any failure is `None`, never a panic:
//! 1. verify the COSE_Sign1 chain to the trust anchor at the document's own time (old boots' certificates may have
//!    expired; the stand-in root exists only in a `local-standin` build);
//! 2. only then read `user_data`: present and exactly 64 bytes;
//! 3. PCR0, PCR1 and PCR2 from the signed PCR map equal one activation in THIS deployment's release log, none of them
//!    all zeros (§10, §28.3, §64.8);
//! 4. the candidate decodes to exactly 1952 bytes (ML-DSA-65) and SHA-256 of it equals `user_data[32..64]`;
//! 5. the pin: `record_key_id` = `user_data[32..64]` as signed, the document's `pcr0`, the verified candidate, and
//!    `attestation_sha256` = SHA-256 of the document bytes.

use box_attest_seal::verify::{verify_document, CheckTime, TrustAnchor};
use pb_formats::record::PinnedRecordKey;
use pb_formats::{B64u, Hash32};
use sha2::{Digest, Sha256};

/// ML-DSA-65 public key length.
pub const RECORD_PUBLIC_KEY_LEN: usize = 1952;

/// One activated release's measurements: PCR0, PCR1, PCR2 as lowercase hex.
pub type Activation = [String; 3];

pub struct AttestPinVerifier {
    anchor: TrustAnchor,
    /// The releases activated in this deployment's release log.
    activations: Vec<Activation>,
}

impl AttestPinVerifier {
    pub fn new(anchor: TrustAnchor, activations: Vec<Activation>) -> Self {
        AttestPinVerifier {
            anchor,
            activations,
        }
    }
}

/// §10 + §64.8: PCR0–2 equal one activation, and none of them is all zeros (a debug-mode enclave).
fn activated(pcrs: &Activation, activations: &[Activation]) -> bool {
    !pcrs.iter().any(|p| p.bytes().all(|b| b == b'0')) && activations.contains(pcrs)
}

impl box_records::PinVerifier for AttestPinVerifier {
    fn pin_from_attestation(
        &self,
        attestation_document: &B64u,
        record_public_key: &B64u,
    ) -> Option<PinnedRecordKey> {
        let doc = attestation_document.decode().ok()?;
        // 1. Signature and chain first, at the document's own time.
        let verified = verify_document(&doc, &self.anchor, CheckTime::DocumentTimestamp).ok()?;
        // 2. Only then the signed payload.
        let user_data = verified.user_data.as_deref()?;
        if user_data.len() != 64 {
            return None;
        }
        // 3. PCR0–2 from the signed map: one activation of this deployment, none all zeros (§64.8).
        let pcrs: Activation = [
            verified.pcrs.hex(0)?,
            verified.pcrs.hex(1)?,
            verified.pcrs.hex(2)?,
        ];
        if !activated(&pcrs, &self.activations) {
            return None;
        }
        let [pcr0, _, _] = pcrs;
        // 4. The candidate is the attested key.
        let key = record_public_key.decode().ok()?;
        if key.len() != RECORD_PUBLIC_KEY_LEN
            || Sha256::digest(&key).as_slice() != &user_data[32..64]
        {
            return None;
        }
        // 5. The pin, from signed values.
        Some(PinnedRecordKey {
            pcr0,
            record_key_id: Hash32(hex::encode(&user_data[32..64])),
            record_public_key: record_public_key.clone(),
            attestation_sha256: Hash32::of(&doc),
            pinned_at: i64::try_from(verified.timestamp_ms).ok()?,
        })
    }
}

/// Builds the start's [`AttestPinVerifier`] from the release log at the time of use: every activation's PCR0–2 triple
/// (§10, §64.8), under this build's trust anchor.
pub struct AttestPinVerifierSource {
    pub anchor: TrustAnchor,
}

impl AttestPinVerifierSource {
    /// `None` while the release log isn't fresh.
    pub fn verifier(
        &self,
        log: &box_freshness::follower::ReleaseLogFollower,
    ) -> Option<AttestPinVerifier> {
        let activations = log
            .report()?
            .activations
            .into_iter()
            .map(|a| [a.pcrs.pcr0, a.pcrs.pcr1, a.pcrs.pcr2])
            .collect();
        Some(AttestPinVerifier::new(self.anchor.clone(), activations))
    }
}

// §10 + §64.8: an all-zero PCR (a debug-mode enclave) never passes, even if listed as activated; the triple must equal
// one activation (box-attest-seal's stand-in refuses to produce zero PCRs, so this is checked on the rule itself).
#[cfg(test)]
mod rule_tests {
    use super::*;

    #[test]
    fn all_zero_pcrs_are_never_activated() {
        let h = |b: u8| hex::encode([b; 48]);
        let ok: Activation = [h(1), h(2), h(3)];
        assert!(activated(&ok, std::slice::from_ref(&ok)));
        for zero in [[h(0), h(2), h(3)], [h(1), h(0), h(3)], [h(1), h(2), h(0)]] {
            assert!(!activated(&zero, std::slice::from_ref(&zero)), "{zero:?}");
        }
        assert!(!activated(&ok, &[[h(1), h(2), h(4)]]));
    }
}

#[cfg(all(test, feature = "local-standin"))]
mod tests {
    use super::*;
    use box_attest_seal::attest::{attestation_user_data, AttestRequest};
    use box_attest_seal::standin::StandinAttester;
    use box_attest_seal::Attester;
    use box_records::PinVerifier;

    const PCRS: [[u8; 48]; 3] = [[1; 48], [2; 48], [3; 48]];

    struct Root {
        attester: StandinAttester,
        der: Vec<u8>,
    }

    fn root() -> Root {
        root_with(PCRS)
    }

    fn root_with(pcrs: [[u8; 48]; 3]) -> Root {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.distinguished_name
            .push(rcgen::DnType::CommonName, "test stand-in root");
        let cert = p.self_signed(&key).unwrap();
        let attester = StandinAttester::new(&cert.pem(), &key.serialize_pem(), pcrs).unwrap();
        Root {
            attester,
            der: cert.der().to_vec(),
        }
    }

    fn doc(r: &Root, user_data: &[u8]) -> B64u {
        B64u::encode(
            &r.attester
                .attest(&AttestRequest {
                    user_data,
                    nonce: [9; 32],
                    public_key: None,
                })
                .unwrap(),
        )
    }

    fn record_key(seed: u8) -> Vec<u8> {
        (0..RECORD_PUBLIC_KEY_LEN)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    fn verifier(r: &Root, activated: &[[[u8; 48]; 3]]) -> AttestPinVerifier {
        AttestPinVerifier::new(
            TrustAnchor::Standin(r.der.clone()),
            activated
                .iter()
                .map(|a| [hex::encode(a[0]), hex::encode(a[1]), hex::encode(a[2])])
                .collect(),
        )
    }

    // box-records' contract, obligations 1–5: a valid document and the attested key give the pin, with the key id as
    // signed and the document's hash.
    #[test]
    fn valid_document_and_key_give_the_pin() {
        let r = root();
        let key = record_key(1);
        let d = doc(&r, &attestation_user_data(b"tls-spki", &key));
        let pin = verifier(&r, &[PCRS])
            .pin_from_attestation(&d, &B64u::encode(&key))
            .expect("pin");
        assert_eq!(pin.pcr0, hex::encode(PCRS[0]));
        assert_eq!(pin.record_key_id, Hash32::of(&key));
        assert_eq!(pin.record_public_key, B64u::encode(&key));
        assert_eq!(pin.attestation_sha256, Hash32::of(&d.decode().unwrap()));
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        assert!(
            (now_ms - 60_000..=now_ms).contains(&pin.pinned_at),
            "pinned_at is the document's timestamp"
        );
    }

    // Obligation 4: a candidate whose hash IS signed but whose length is not 1952 is refused.
    #[test]
    fn hash_matching_key_of_wrong_length_is_refused() {
        let r = root();
        let short = record_key(1)[..1951].to_vec();
        let d = doc(&r, &attestation_user_data(b"tls-spki", &short));
        assert!(verifier(&r, &[PCRS])
            .pin_from_attestation(&d, &B64u::encode(&short))
            .is_none());
    }

    // Obligation 2: user_data longer than 64 bytes is refused even if bytes 32..64 match.
    #[test]
    fn long_user_data_is_refused() {
        let r = root();
        let key = record_key(1);
        let mut ud = attestation_user_data(b"tls-spki", &key).to_vec();
        ud.push(0);
        let d = doc(&r, &ud);
        assert!(verifier(&r, &[PCRS])
            .pin_from_attestation(&d, &B64u::encode(&key))
            .is_none());
    }

    // Obligation 3: PCR0 must be activated in this deployment.
    #[test]
    fn pcr0_not_activated_is_refused() {
        let r = root();
        let key = record_key(1);
        let d = doc(&r, &attestation_user_data(b"tls-spki", &key));
        assert!(verifier(&r, &[[[7; 48], PCRS[1], PCRS[2]]])
            .pin_from_attestation(&d, &B64u::encode(&key))
            .is_none());
    }

    // §64.8: PCR1 and PCR2 must match the same activation as PCR0.
    #[test]
    fn pcr1_or_pcr2_mismatch_is_refused() {
        let r = root();
        let key = record_key(1);
        let d = doc(&r, &attestation_user_data(b"tls-spki", &key));
        for other in [[PCRS[0], [9; 48], PCRS[2]], [PCRS[0], PCRS[1], [9; 48]]] {
            assert!(verifier(&r, &[other])
                .pin_from_attestation(&d, &B64u::encode(&key))
                .is_none());
        }
    }

    // Obligation 4: only the attested key, exactly 1952 bytes, base64url.
    #[test]
    fn wrong_candidate_key_is_refused() {
        let r = root();
        let key = record_key(1);
        let d = doc(&r, &attestation_user_data(b"tls-spki", &key));
        let v = verifier(&r, &[PCRS]);
        assert!(
            v.pin_from_attestation(&d, &B64u::encode(&record_key(2)))
                .is_none(),
            "another key"
        );
        assert!(
            v.pin_from_attestation(&d, &B64u::encode(&key[..1951]))
                .is_none(),
            "short key"
        );
        assert!(
            v.pin_from_attestation(&d, &B64u("***".into())).is_none(),
            "not base64url"
        );
    }

    // Obligation 2: user_data must be exactly 64 bytes.
    #[test]
    fn short_user_data_is_refused() {
        let r = root();
        let key = record_key(1);
        let d = doc(&r, &Sha256::digest(&key));
        assert!(verifier(&r, &[PCRS])
            .pin_from_attestation(&d, &B64u::encode(&key))
            .is_none());
    }

    // Obligation 1: another root, a tampered document, or garbage is refused before anything is read.
    #[test]
    fn untrusted_or_tampered_document_is_refused() {
        let (r, other) = (root(), root());
        let key = record_key(1);
        let cand = B64u::encode(&key);
        let d = doc(&other, &attestation_user_data(b"tls-spki", &key));
        assert!(
            verifier(&r, &[PCRS])
                .pin_from_attestation(&d, &cand)
                .is_none(),
            "other root"
        );
        let mut bytes = doc(&r, &attestation_user_data(b"tls-spki", &key))
            .decode()
            .unwrap();
        let n = bytes.len();
        bytes[n - 10] ^= 0x01;
        assert!(
            verifier(&r, &[PCRS])
                .pin_from_attestation(&B64u::encode(&bytes), &cand)
                .is_none(),
            "tampered"
        );
        assert!(
            verifier(&r, &[PCRS])
                .pin_from_attestation(&B64u("@@".into()), &cand)
                .is_none(),
            "garbage"
        );
    }
}
