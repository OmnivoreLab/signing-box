//! Tests only (`#[cfg(test)]`): an in-memory signer of Nitro-shaped attestation documents under a fresh root, so the
//! box's verifiers (pins, carry-over) can be tested against a root the test pins. Never in the binary.
//!
//! Format (FORMATS §10, §13.8): untagged COSE_Sign1 `[protected {1: -35}, {}, payload, ES384 r||s]`; payload =
//! `module_id`, `digest`, `timestamp`, `pcrs` (0..2 given, 3..15 zero), `certificate` (leaf), `cabundle` (root),
//! `public_key`, `user_data`, `nonce`.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P384_SHA384_FIXED_SIGNING};
use box_attest_seal::attest::{AttestError, AttestRequest, Attester, PcrSet, PCR_LEN};
use ciborium::value::Value;

pub struct DocSigner {
    leaf_key: EcdsaKeyPair,
    leaf_cert_der: Vec<u8>,
    root_cert_der: Vec<u8>,
    pcrs: PcrSet,
}

fn cbor(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(v, &mut out).expect("cbor");
    out
}

impl DocSigner {
    /// A fresh P-384 root and leaf; documents report `release_pcrs` as PCR0..2.
    pub fn new(release_pcrs: [[u8; PCR_LEN]; 3]) -> Self {
        let root_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut rp = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        rp.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        rp.distinguished_name
            .push(rcgen::DnType::CommonName, "box-main test attestation root");
        let root = rp.self_signed(&root_key).unwrap();
        let leaf_key = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
        let pkcs8 = leaf_key.to_pkcs8v1().unwrap();
        let leaf_rc = rcgen::KeyPair::try_from(pkcs8.as_ref()).unwrap();
        let mut lp = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        lp.is_ca = rcgen::IsCa::ExplicitNoCa;
        lp.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        let leaf = lp
            .signed_by(&leaf_rc, &rcgen::Issuer::from_params(&rp, &root_key))
            .unwrap();
        let pcrs = PcrSet(
            (0..16u16)
                .map(|i| {
                    let v = release_pcrs
                        .get(i as usize)
                        .map(|p| p.to_vec())
                        .unwrap_or_else(|| vec![0; PCR_LEN]);
                    (i, v)
                })
                .collect(),
        );
        DocSigner {
            leaf_key,
            leaf_cert_der: leaf.der().to_vec(),
            root_cert_der: root.der().to_vec(),
            pcrs,
        }
    }

    /// The root the documents chain to, DER (pin it with `TrustAnchor::Pinned`).
    pub fn root_der(&self) -> Vec<u8> {
        self.root_cert_der.clone()
    }

    /// The anchor tests pin.
    pub fn anchor(&self) -> box_attest_seal::verify::TrustAnchor {
        box_attest_seal::verify::TrustAnchor::Pinned {
            root_der: self.root_der(),
        }
    }
}

impl Attester for DocSigner {
    fn attest(&self, req: &AttestRequest<'_>) -> Result<Vec<u8>, AttestError> {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let t = |s: &str| Value::Text(s.into());
        let bytes_or_null =
            |b: Option<&[u8]>| b.map(|b| Value::Bytes(b.to_vec())).unwrap_or(Value::Null);
        let pcrs = self
            .pcrs
            .0
            .iter()
            .map(|(i, v)| (Value::Integer((*i).into()), Value::Bytes(v.clone())))
            .collect();
        let payload = cbor(&Value::Map(vec![
            (t("module_id"), t("box-main-test")),
            (t("digest"), t("SHA384")),
            (t("timestamp"), Value::Integer(now_ms.into())),
            (t("pcrs"), Value::Map(pcrs)),
            (t("certificate"), Value::Bytes(self.leaf_cert_der.clone())),
            (
                t("cabundle"),
                Value::Array(vec![Value::Bytes(self.root_cert_der.clone())]),
            ),
            (t("public_key"), bytes_or_null(req.public_key)),
            (t("user_data"), bytes_or_null(Some(req.user_data))),
            (t("nonce"), Value::Bytes(req.nonce.to_vec())),
        ]));
        let protected = cbor(&Value::Map(vec![(
            Value::Integer(1.into()),
            Value::Integer((-35).into()),
        )]));
        let sig_structure = cbor(&Value::Array(vec![
            t("Signature1"),
            Value::Bytes(protected.clone()),
            Value::Bytes(vec![]),
            Value::Bytes(payload.clone()),
        ]));
        let sig = self
            .leaf_key
            .sign(&SystemRandom::new(), &sig_structure)
            .map_err(|_| AttestError::Module("sign".into()))?;
        Ok(cbor(&Value::Array(vec![
            Value::Bytes(protected),
            Value::Map(vec![]),
            Value::Bytes(payload),
            Value::Bytes(sig.as_ref().to_vec()),
        ])))
    }

    fn pcrs(&self) -> Result<PcrSet, AttestError> {
        Ok(self.pcrs.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The signer's documents pass the box's production verifier under its root, and no other.
    #[test]
    fn documents_verify_under_the_pinned_root_only() {
        use box_attest_seal::verify::{verify_document, CheckTime, TrustAnchor};
        let s = DocSigner::new([[1; 48], [2; 48], [3; 48]]);
        let doc = s
            .attest(&AttestRequest {
                user_data: b"ud",
                nonce: [4; 32],
                public_key: Some(b"pk"),
            })
            .unwrap();
        let v = verify_document(&doc, &s.anchor(), CheckTime::DocumentTimestamp).unwrap();
        assert_eq!(v.pcr0_hex(), hex::encode([1u8; 48]));
        assert_eq!(v.public_key.as_deref(), Some(&b"pk"[..]));
        assert!(verify_document(
            &doc,
            &TrustAnchor::aws_nitro(),
            CheckTime::DocumentTimestamp
        )
        .is_err());
        let other = DocSigner::new([[1; 48], [2; 48], [3; 48]]);
        assert!(verify_document(&doc, &other.anchor(), CheckTime::DocumentTimestamp).is_err());
    }
}
