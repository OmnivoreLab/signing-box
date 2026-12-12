//! Local stand-in for the Nitro Secure Module (`local-standin` feature only).
//!
//! FORMATS §10 + §13.8 (aws-gate verifies it for KMS
//! Recipient calls):
//! - untagged COSE_Sign1 `[protected, {}, payload, signature]`, protected = `{1: -35}` (ES384),
//!   signature = ECDSA P-384 raw `r || s` over `["Signature1", protected, h'', payload]`;
//! - payload = Nitro-shaped CBOR map: `module_id`, `digest`, `timestamp`, `pcrs`, `certificate`,
//!   `cabundle` (root first), `public_key`, `user_data`, `nonce`;
//! - leaf = P-384, made in memory at start, signed by the stand-in root, valid 3 hours;
//! - root = `$PB_STANDIN_ROOT/{root.pem,root.key}`, created by
//!   `make standin-root`. Never committed; never anything resembling the AWS Nitro root.
//! - PCR0..2 from `PB_STANDIN_PCRS` ("hex96,hex96,hex96") or derived from the box executable.

use crate::attest::{AttestError, AttestRequest, Attester, PcrSet, PCR_LEN};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P384_SHA384_FIXED_SIGNING};
use ciborium::value::Value;
use sha2::{Digest, Sha384};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const ENV_ROOT: &str = "PB_STANDIN_ROOT";
pub const ENV_PCRS: &str = "PB_STANDIN_PCRS";
pub const MODULE_ID: &str = "pb-local-standin";
/// Leaf validity.
pub const LEAF_VALIDITY: Duration = Duration::from_secs(3 * 3600);
/// COSE algorithm id for ES384.
const COSE_ES384: i64 = -35;
/// Nitro reports 16 PCRs; unused ones are zeros.
const PCR_COUNT: u16 = 16;

fn err(m: impl Into<String>) -> AttestError {
    AttestError::Module(format!("stand-in: {}", m.into()))
}

/// Software attester with its own root. Every response it backs is `local_standin: true`.
pub struct StandinAttester {
    leaf_key: EcdsaKeyPair,
    leaf_cert_der: Vec<u8>,
    root_cert_der: Vec<u8>,
    pcrs: PcrSet,
    rng: SystemRandom,
    /// Set by [`StandinAttester::new_at`]: the clock every document reports.
    fixed_time_ms: Option<u64>,
}

impl std::fmt::Debug for StandinAttester {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StandinAttester")
            .field("pcrs", &self.pcrs)
            .finish_non_exhaustive()
    }
}

/// Parse `PB_STANDIN_PCRS`: three comma-separated 96-hex SHA-384 values for PCR0, PCR1, PCR2.
/// All-zero values are refused here too (SPEC sealed box check 1).
pub fn parse_pcrs(s: &str) -> Result<[[u8; PCR_LEN]; 3], AttestError> {
    let parts: Vec<&str> = s.split(',').map(str::trim).collect();
    if parts.len() != 3 {
        return Err(err(format!("{ENV_PCRS} must hold exactly 3 values")));
    }
    let mut out = [[0u8; PCR_LEN]; 3];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != PCR_LEN * 2
            || !p
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(AttestError::BadPcrLength(i as u16));
        }
        let v = hex::decode(p).map_err(|_| AttestError::BadPcrLength(i as u16))?;
        if v.iter().all(|b| *b == 0) {
            return Err(AttestError::ZeroPcr(i as u16));
        }
        out[i].copy_from_slice(&v);
    }
    Ok(out)
}

/// Default PCRs when `PB_STANDIN_PCRS` is unset: SHA-384("pb-standin-pcr<i>" || SHA-384(executable)).
pub fn derived_pcrs(executable: &[u8]) -> [[u8; PCR_LEN]; 3] {
    let exe = Sha384::digest(executable);
    let mut out = [[0u8; PCR_LEN]; 3];
    for (i, o) in out.iter_mut().enumerate() {
        let mut h = Sha384::new();
        h.update(format!("pb-standin-pcr{i}").as_bytes());
        h.update(exe);
        o.copy_from_slice(&h.finalize());
    }
    out
}

fn pcr_set(release: [[u8; PCR_LEN]; 3]) -> PcrSet {
    let mut m = BTreeMap::new();
    for i in 0..PCR_COUNT {
        let v = if (i as usize) < 3 {
            release[i as usize].to_vec()
        } else {
            vec![0u8; PCR_LEN]
        };
        m.insert(i, v);
    }
    PcrSet(m)
}

impl StandinAttester {
    /// Load the root from `$PB_STANDIN_ROOT` and PCRs from `$PB_STANDIN_PCRS` (or derive them).
    pub fn from_env() -> Result<Self, AttestError> {
        let dir = std::env::var_os(ENV_ROOT)
            .ok_or_else(|| err(format!("{ENV_ROOT} is not set (run `make standin-root`)")))?;
        let release = match std::env::var(ENV_PCRS) {
            Ok(s) => parse_pcrs(&s)?,
            Err(_) => {
                let exe = std::env::current_exe().map_err(|e| err(format!("current_exe: {e}")))?;
                derived_pcrs(&std::fs::read(exe).map_err(|e| err(format!("read executable: {e}")))?)
            }
        };
        Self::from_root_dir(Path::new(&dir), release)
    }

    /// Load `root.pem` + `root.key` from `dir`.
    pub fn from_root_dir(
        dir: &Path,
        release_pcrs: [[u8; PCR_LEN]; 3],
    ) -> Result<Self, AttestError> {
        let read = |name: &str| {
            std::fs::read_to_string(dir.join(name)).map_err(|e| err(format!("read {name}: {e}")))
        };
        Self::new(&read("root.pem")?, &read("root.key")?, release_pcrs)
    }

    /// Build from PEM strings. Makes a fresh P-384 leaf valid for [`LEAF_VALIDITY`].
    pub fn new(
        root_cert_pem: &str,
        root_key_pem: &str,
        release_pcrs: [[u8; PCR_LEN]; 3],
    ) -> Result<Self, AttestError> {
        Self::build(root_cert_pem, root_key_pem, release_pcrs, None)
    }

    /// Test helper: an attester whose clock is pinned at `at_ms`. Its leaf is valid from one
    /// minute before `at_ms` for [`LEAF_VALIDITY`], and every document carries `timestamp = at_ms`,
    /// so a document from the past verifies at its own timestamp but not now (box-records'
    /// PinVerifier obligation 1: an old boot's document is judged at its own time).
    pub fn new_at(
        root_cert_pem: &str,
        root_key_pem: &str,
        release_pcrs: [[u8; PCR_LEN]; 3],
        at_ms: u64,
    ) -> Result<Self, AttestError> {
        Self::build(root_cert_pem, root_key_pem, release_pcrs, Some(at_ms))
    }

    /// [`Self::new_at`] with the root loaded from `dir` (`root.pem` + `root.key`).
    pub fn from_root_dir_at(
        dir: &Path,
        release_pcrs: [[u8; PCR_LEN]; 3],
        at_ms: u64,
    ) -> Result<Self, AttestError> {
        let read = |name: &str| {
            std::fs::read_to_string(dir.join(name)).map_err(|e| err(format!("read {name}: {e}")))
        };
        Self::new_at(&read("root.pem")?, &read("root.key")?, release_pcrs, at_ms)
    }

    fn build(
        root_cert_pem: &str,
        root_key_pem: &str,
        release_pcrs: [[u8; PCR_LEN]; 3],
        fixed_time_ms: Option<u64>,
    ) -> Result<Self, AttestError> {
        let pcrs = pcr_set(release_pcrs);
        pcrs.check_release_pcrs()?;

        let (_, pem) = x509_parser::pem::parse_x509_pem(root_cert_pem.as_bytes())
            .map_err(|_| err("root.pem is not PEM"))?;
        let root = pem
            .parse_x509()
            .map_err(|_| err("root.pem is not an X.509 certificate"))?;
        if !root.is_ca() {
            return Err(err("root.pem is not a CA certificate"));
        }
        let root_cert_der = pem.contents.clone();

        let root_key = rcgen::KeyPair::from_pem(root_key_pem)
            .map_err(|_| err("root.key is not a PKCS#8 key"))?;
        if root_key.public_key_raw() != root.public_key().subject_public_key.data.as_ref() {
            return Err(err("root.key does not match root.pem"));
        }
        let issuer = rcgen::Issuer::from_ca_cert_pem(root_cert_pem, root_key)
            .map_err(|e| err(format!("issuer: {e}")))?;

        let leaf_key = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING)
            .map_err(|_| err("leaf keygen"))?;
        let leaf_pkcs8 = leaf_key.to_pkcs8v1().map_err(|_| err("leaf pkcs8"))?;
        let leaf_rc = rcgen::KeyPair::try_from(leaf_pkcs8.as_ref())
            .map_err(|e| err(format!("leaf key: {e}")))?;

        let mut params =
            rcgen::CertificateParams::new(Vec::<String>::new()).map_err(|e| err(e.to_string()))?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(
            rcgen::DnType::CommonName,
            "PB local stand-in enclave - NOT AWS",
        );
        let now = match fixed_time_ms {
            None => time::OffsetDateTime::now_utc(),
            Some(ms) => time::OffsetDateTime::from_unix_timestamp((ms / 1000) as i64)
                .map_err(|_| err("fixed time out of range"))?,
        };
        params.not_before = now - time::Duration::minutes(1);
        params.not_after = now + time::Duration::seconds(LEAF_VALIDITY.as_secs() as i64);
        params.is_ca = rcgen::IsCa::ExplicitNoCa;
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        let leaf_cert_der = params
            .signed_by(&leaf_rc, &issuer)
            .map_err(|e| err(format!("sign leaf: {e}")))?
            .der()
            .to_vec();

        Ok(StandinAttester {
            leaf_key,
            leaf_cert_der,
            root_cert_der,
            pcrs,
            rng: SystemRandom::new(),
            fixed_time_ms,
        })
    }

    pub fn root_cert_der(&self) -> &[u8] {
        &self.root_cert_der
    }

    fn payload(&self, req: &AttestRequest<'_>) -> Result<Vec<u8>, AttestError> {
        let ts = match self.fixed_time_ms {
            Some(t) => t,
            None => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| err("clock"))?
                .as_millis() as u64,
        };
        let bytes_or_null =
            |b: Option<&[u8]>| b.map(|b| Value::Bytes(b.to_vec())).unwrap_or(Value::Null);
        let pcrs = self
            .pcrs
            .0
            .iter()
            .map(|(i, v)| (Value::Integer((*i).into()), Value::Bytes(v.clone())))
            .collect();
        let map = Value::Map(vec![
            (
                Value::Text("module_id".into()),
                Value::Text(MODULE_ID.into()),
            ),
            (Value::Text("digest".into()), Value::Text("SHA384".into())),
            (Value::Text("timestamp".into()), Value::Integer(ts.into())),
            (Value::Text("pcrs".into()), Value::Map(pcrs)),
            (
                Value::Text("certificate".into()),
                Value::Bytes(self.leaf_cert_der.clone()),
            ),
            (
                Value::Text("cabundle".into()),
                Value::Array(vec![Value::Bytes(self.root_cert_der.clone())]),
            ),
            (
                Value::Text("public_key".into()),
                bytes_or_null(req.public_key),
            ),
            (
                Value::Text("user_data".into()),
                bytes_or_null(Some(req.user_data)),
            ),
            (
                Value::Text("nonce".into()),
                Value::Bytes(req.nonce.to_vec()),
            ),
        ]);
        cbor(&map)
    }
}

fn cbor(v: &Value) -> Result<Vec<u8>, AttestError> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(v, &mut out).map_err(|e| err(format!("cbor: {e}")))?;
    Ok(out)
}

/// COSE protected header `{1: -35}` and the Sig_structure the signature covers.
pub fn protected_header() -> Vec<u8> {
    cbor(&Value::Map(vec![(
        Value::Integer(1.into()),
        Value::Integer(COSE_ES384.into()),
    )]))
    .expect("static cbor")
}

pub fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    cbor(&Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(protected.to_vec()),
        Value::Bytes(vec![]),
        Value::Bytes(payload.to_vec()),
    ]))
    .expect("static cbor")
}

impl Attester for StandinAttester {
    fn attest(&self, req: &AttestRequest<'_>) -> Result<Vec<u8>, AttestError> {
        if req.user_data.len() > 512 {
            return Err(err("user_data longer than 512 bytes"));
        }
        let payload = self.payload(req)?;
        let protected = protected_header();
        let sig = self
            .leaf_key
            .sign(&self.rng, &sig_structure(&protected, &payload))
            .map_err(|_| err("sign"))?;
        cbor(&Value::Array(vec![
            Value::Bytes(protected),
            Value::Map(vec![]),
            Value::Bytes(payload),
            Value::Bytes(sig.as_ref().to_vec()),
        ]))
    }

    fn pcrs(&self) -> Result<PcrSet, AttestError> {
        Ok(self.pcrs.clone())
    }

    fn is_local_standin(&self) -> bool {
        true
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::attest::{attestation_response, attestation_user_data};
    use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P384_SHA384_FIXED};
    use pb_formats::B64u;

    /// Ephemeral root per test (FORMATS §13.8: unit tests never use a committed root).
    fn make_root() -> (String, String) {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(
            rcgen::DnType::CommonName,
            "PB LOCAL STAND-IN ROOT - NOT AWS (test)",
        );
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        p.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        (p.self_signed(&kp).unwrap().pem(), kp.serialize_pem())
    }

    fn pcrs(b: u8) -> [[u8; PCR_LEN]; 3] {
        [
            [b; PCR_LEN],
            [b.wrapping_add(1); PCR_LEN],
            [b.wrapping_add(2); PCR_LEN],
        ]
    }

    pub(crate) fn get<'a>(m: &'a Value, k: &str) -> &'a Value {
        m.as_map()
            .unwrap()
            .iter()
            .find(|(kk, _)| kk.as_text() == Some(k))
            .map(|(_, v)| v)
            .unwrap()
    }

    /// Minimal verifier mirroring FORMATS §10 for the stand-in: COSE sig by leaf, leaf by root.
    fn verify(doc: &[u8], root_der: &[u8]) -> Result<Value, String> {
        verify_at(doc, root_der, None)
    }

    pub(crate) fn verify_at(
        doc: &[u8],
        root_der: &[u8],
        at_ms: Option<i64>,
    ) -> Result<Value, String> {
        let v: Value = ciborium::de::from_reader(doc).map_err(|e| e.to_string())?;
        let a = v.as_array().ok_or("not array")?;
        if a.len() != 4 {
            return Err("len".into());
        }
        let protected = a[0].as_bytes().ok_or("protected")?;
        if protected != &protected_header() {
            return Err("alg".into());
        }
        let payload_b = a[2].as_bytes().ok_or("payload")?;
        let sig = a[3].as_bytes().ok_or("sig")?;
        let payload: Value =
            ciborium::de::from_reader(payload_b.as_slice()).map_err(|e| e.to_string())?;
        let leaf_der = get(&payload, "certificate").as_bytes().unwrap().clone();
        let bundle = get(&payload, "cabundle").as_array().unwrap();
        if bundle[0].as_bytes().unwrap() != root_der {
            return Err("cabundle root differs".into());
        }
        let (_, leaf) =
            x509_parser::parse_x509_certificate(&leaf_der).map_err(|e| e.to_string())?;
        let (_, root) = x509_parser::parse_x509_certificate(root_der).map_err(|e| e.to_string())?;
        leaf.verify_signature(Some(root.public_key()))
            .map_err(|_| "chain")?;
        let valid = match at_ms {
            None => leaf.validity().is_valid(),
            Some(ms) => leaf
                .validity()
                .is_valid_at(x509_parser::time::ASN1Time::from_timestamp(ms / 1000).unwrap()),
        };
        if !valid {
            return Err("leaf expired".into());
        }
        UnparsedPublicKey::new(
            &ECDSA_P384_SHA384_FIXED,
            leaf.public_key().subject_public_key.data.as_ref(),
        )
        .verify(&sig_structure(protected, payload_b), sig)
        .map_err(|_| "cose signature")?;
        Ok(payload)
    }

    // FORMATS §10/§13.8: stand-in document verifies against its root and carries nonce + user_data.
    #[test]
    fn document_verifies_and_binds_fields() {
        let (cert, key) = make_root();
        let a = StandinAttester::new(&cert, &key, pcrs(5)).unwrap();
        let nonce = [3u8; 32];
        let r = attestation_response(&a, &B64u::encode(&nonce).0, b"spki", b"rk").unwrap();
        assert!(r.local_standin, "stand-in responses must be marked");
        let payload = verify(&r.document.decode().unwrap(), a.root_cert_der()).unwrap();
        assert_eq!(get(&payload, "module_id").as_text(), Some(MODULE_ID));
        assert_eq!(get(&payload, "digest").as_text(), Some("SHA384"));
        assert_eq!(get(&payload, "nonce").as_bytes().unwrap(), &nonce.to_vec());
        assert_eq!(
            get(&payload, "user_data").as_bytes().unwrap(),
            &attestation_user_data(b"spki", b"rk").to_vec()
        );
        assert_eq!(get(&payload, "public_key"), &Value::Null);
        let p = get(&payload, "pcrs").as_map().unwrap();
        assert_eq!(p.len(), 16);
        assert_eq!(p[0].1.as_bytes().unwrap(), &vec![5u8; PCR_LEN]);
        assert_eq!(p[3].1.as_bytes().unwrap(), &vec![0u8; PCR_LEN]);
    }

    // Test helper for box-records' PinVerifier obligation 1: a document from an old boot verifies
    // at its own timestamp and is expired now.
    #[test]
    fn pinned_clock_document_valid_only_at_its_time() {
        let (cert, key) = make_root();
        let two_days_ago = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            - 2 * 24 * 3600 * 1000;
        let a = StandinAttester::new_at(&cert, &key, pcrs(5), two_days_ago).unwrap();
        let r = attestation_response(&a, &B64u::encode(&[3u8; 32]).0, b"spki", b"rk").unwrap();
        let doc = r.document.decode().unwrap();
        let payload = verify_at(&doc, a.root_cert_der(), Some(two_days_ago as i64)).unwrap();
        assert_eq!(
            get(&payload, "timestamp"),
            &Value::Integer(two_days_ago.into())
        );
        assert_eq!(
            verify(&doc, a.root_cert_der()),
            Err("leaf expired".to_string())
        );
    }

    // KMS Recipient path: public_key is bound into the document.
    #[test]
    fn public_key_bound_when_given() {
        let (cert, key) = make_root();
        let a = StandinAttester::new(&cert, &key, pcrs(5)).unwrap();
        let doc = a
            .attest(&AttestRequest {
                user_data: b"",
                nonce: [1; 32],
                public_key: Some(b"rsa-spki"),
            })
            .unwrap();
        let payload = verify(&doc, a.root_cert_der()).unwrap();
        assert_eq!(
            get(&payload, "public_key").as_bytes().unwrap(),
            &b"rsa-spki".to_vec()
        );
    }

    // Negative: a tampered payload fails the COSE signature.
    #[test]
    fn tampered_payload_refused() {
        let (cert, key) = make_root();
        let a = StandinAttester::new(&cert, &key, pcrs(5)).unwrap();
        let doc = a
            .attest(&AttestRequest {
                user_data: b"x",
                nonce: [1; 32],
                public_key: None,
            })
            .unwrap();
        let mut v: Value = ciborium::de::from_reader(doc.as_slice()).unwrap();
        let arr = v.as_array_mut().unwrap();
        let mut payload = arr[2].as_bytes().unwrap().clone();
        let last = payload.len() - 1;
        payload[last] ^= 1;
        arr[2] = Value::Bytes(payload);
        assert!(verify(&cbor(&v).unwrap(), a.root_cert_der()).is_err());
    }

    // Negative: a document from a different root does not chain (the stand-in root is per machine).
    #[test]
    fn other_root_refused() {
        let (c1, k1) = make_root();
        let (c2, k2) = make_root();
        let a1 = StandinAttester::new(&c1, &k1, pcrs(5)).unwrap();
        let a2 = StandinAttester::new(&c2, &k2, pcrs(5)).unwrap();
        let doc = a1
            .attest(&AttestRequest {
                user_data: b"",
                nonce: [1; 32],
                public_key: None,
            })
            .unwrap();
        assert!(verify(&doc, a2.root_cert_der()).is_err());
    }

    // SPEC sealed box check 1: the stand-in refuses all-zero release PCRs too.
    #[test]
    fn zero_pcrs_refused() {
        let (cert, key) = make_root();
        let mut p = pcrs(5);
        p[1] = [0; PCR_LEN];
        assert_eq!(
            StandinAttester::new(&cert, &key, p).unwrap_err(),
            AttestError::ZeroPcr(1)
        );
        let z = "0".repeat(96);
        let ok = "ab".repeat(48);
        assert_eq!(
            parse_pcrs(&format!("{ok},{ok},{z}")),
            Err(AttestError::ZeroPcr(2))
        );
    }

    #[test]
    fn pcr_env_parsing() {
        let a = "ab".repeat(48);
        assert_eq!(
            parse_pcrs(&format!("{a},{a},{a}")).unwrap()[0],
            [0xab; PCR_LEN]
        );
        assert!(parse_pcrs(&format!("{a},{a}")).is_err());
        assert!(parse_pcrs(&format!("{a},{a},{a},{a}")).is_err());
        assert!(
            parse_pcrs(&format!("{a},{a},{}", "AB".repeat(48))).is_err(),
            "uppercase refused"
        );
        assert!(
            parse_pcrs(&format!("{a},{a},{}", "ab".repeat(47))).is_err(),
            "short refused"
        );
    }

    #[test]
    fn derived_pcrs_differ_by_index_and_executable() {
        let a = derived_pcrs(b"exe1");
        assert_ne!(a[0], a[1]);
        assert_ne!(a[1], a[2]);
        assert_ne!(a, derived_pcrs(b"exe2"));
        assert!(a.iter().all(|p| p.iter().any(|b| *b != 0)));
    }

    // Negative: root key that does not match the root certificate is refused.
    #[test]
    fn mismatched_root_key_refused() {
        let (c1, _) = make_root();
        let (_, k2) = make_root();
        assert!(StandinAttester::new(&c1, &k2, pcrs(5)).is_err());
    }

    // Negative: a non-CA certificate is refused as root.
    #[test]
    fn non_ca_root_refused() {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let p = rcgen::CertificateParams::new(vec!["leaf".to_string()]).unwrap();
        let cert = p.self_signed(&kp).unwrap().pem();
        assert!(StandinAttester::new(&cert, &kp.serialize_pem(), pcrs(5)).is_err());
    }

    // Negative: missing root directory gives a clear error, never a fallback root.
    #[test]
    fn missing_root_dir_refused() {
        let e = StandinAttester::from_root_dir(Path::new("/nonexistent/pb-standin"), pcrs(5))
            .unwrap_err();
        assert!(matches!(e, AttestError::Module(m) if m.contains("root.pem")));
    }

    #[test]
    fn root_dir_loading() {
        let (cert, key) = make_root();
        let dir = std::env::temp_dir().join(format!("pb-standin-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("root.pem"), &cert).unwrap();
        std::fs::write(dir.join("root.key"), &key).unwrap();
        let a = StandinAttester::from_root_dir(&dir, pcrs(7)).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let doc = a
            .attest(&AttestRequest {
                user_data: b"",
                nonce: [1; 32],
                public_key: None,
            })
            .unwrap();
        verify(&doc, a.root_cert_der()).unwrap();
    }

    #[test]
    fn oversized_user_data_refused() {
        let (cert, key) = make_root();
        let a = StandinAttester::new(&cert, &key, pcrs(5)).unwrap();
        let big = vec![0u8; 513];
        assert!(a
            .attest(&AttestRequest {
                user_data: &big,
                nonce: [1; 32],
                public_key: None
            })
            .is_err());
    }
}

/// The committed fixtures in `vectors/standin/` (generated by `examples/standin_vectors.rs`)
/// must keep matching the manifest: valid accepted, every negative refused for its stated reason.
#[cfg(test)]
mod fixture_tests {
    use super::tests::{get as field, verify_at as verify_doc_at};
    use pb_formats::attestation::AttestationResponse;
    use pb_formats::Hash32;
    use sha2::{Digest, Sha256};

    const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/standin/");

    fn load(name: &str) -> AttestationResponse {
        serde_json::from_slice(&std::fs::read(format!("{DIR}{name}")).unwrap()).unwrap()
    }

    fn root_der() -> Vec<u8> {
        let pem = std::fs::read(format!("{DIR}root.pem")).unwrap();
        x509_parser::pem::parse_x509_pem(&pem).unwrap().1.contents
    }

    fn at() -> i64 {
        let m: serde_json::Value =
            serde_json::from_slice(&std::fs::read(format!("{DIR}manifest.json")).unwrap()).unwrap();
        m["verify_at_ms"].as_i64().unwrap()
    }

    /// FORMATS §10 checks a local verifier makes, minus PCR-vs-release (fixtures pin PCRs in the manifest).
    fn check(r: &AttestationResponse, expect_nonce: &[u8]) -> Result<(), String> {
        let payload = verify_doc_at(&r.document.decode().unwrap(), &root_der(), Some(at()))?;
        let ud = field(&payload, "user_data")
            .as_bytes()
            .ok_or("user_data")?
            .clone();
        let nonce = field(&payload, "nonce").as_bytes().ok_or("nonce")?.clone();
        if nonce != expect_nonce || r.nonce.decode().unwrap() != expect_nonce {
            return Err("nonce".into());
        }
        if ud.len() != 64 || hex::encode(&ud[..32]) != r.tls_spki_sha256.0 {
            return Err("tls".into());
        }
        let rk = Sha256::digest(r.record_public_key.decode().unwrap());
        if ud[32..] != rk[..] || Hash32(hex::encode(rk)) != r.record_key_id {
            return Err("record key".into());
        }
        let tls = std::fs::read(format!("{DIR}tls_spki.der")).unwrap();
        if Hash32::of(&tls) != r.tls_spki_sha256 {
            return Err("tls spki file".into());
        }
        if !r.local_standin {
            return Err("standin flag".into());
        }
        Ok(())
    }

    #[test]
    fn valid_fixture_accepted() {
        check(&load("response.valid.json"), &[0x42; 32]).unwrap();
    }

    #[test]
    fn negative_fixtures_refused_for_their_reason() {
        let n = [0x42u8; 32];
        let cases = [
            ("response.tampered_payload.json", "cose signature"),
            ("response.wrong_record_key.json", "record key"),
            ("response.nonce_mismatch.json", "nonce"),
            ("response.standin_flag_false.json", "standin flag"),
            ("response.other_root.json", "cabundle root differs"),
        ];
        for (f, why) in cases {
            assert_eq!(check(&load(f), &n), Err(why.to_string()), "{f}");
        }
    }

    #[test]
    fn valid_fixture_expired_at_wall_clock_later() {
        // Leaf validity is 3 h: 4 h after issue the same document is refused.
        let r = load("response.valid.json");
        assert!(verify_doc_at(
            &r.document.decode().unwrap(),
            &root_der(),
            Some(at() + 4 * 3600 * 1000)
        )
        .is_err());
    }
}
