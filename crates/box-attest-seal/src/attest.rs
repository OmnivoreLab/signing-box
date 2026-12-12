//! Attestation (FORMATS §10, SPEC "The sealed box" check 1).
//!
//! `GET https://<keys_host>/.well-known/attestation?nonce=<base64url 32 bytes>` returns an
//! [`AttestationResponse`] whose `document` is the COSE_Sign1 from the Nitro Secure Module (or the
//! local stand-in) with `user_data = SHA-256(TLS SPKI) || SHA-256(record_public_key)` (64 bytes,
//! contracts-v0.1) and `nonce` = the caller's nonce.

use pb_formats::attestation::{AttestationResponse, LoginAuthorityAttestation};
use pb_formats::{B64u, Hash32, FORMAT_VERSION};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;

/// Caller nonces are exactly 32 random bytes.
pub const NONCE_LEN: usize = 32;
/// Nitro PCRs are SHA-384.
pub const PCR_LEN: usize = 48;
/// PCR0 (enclave image), PCR1 (kernel + bootstrap), PCR2 (application) identify the release.
pub const RELEASE_PCRS: [u16; 3] = [0, 1, 2];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttestError {
    /// Nonce is not base64url (no padding) of exactly 32 bytes.
    BadNonce,
    /// A release PCR (0, 1 or 2) is missing from the module's report.
    MissingPcr(u16),
    /// A PCR is not 48 bytes.
    BadPcrLength(u16),
    /// A release PCR is all zeros: debug-mode enclave. The box refuses to run or attest.
    ZeroPcr(u16),
    /// A stand-in attester was used in a build without the `local-standin` feature.
    StandinInReleaseBuild,
    /// The attestation module itself failed.
    Module(String),
}

impl fmt::Display for AttestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AttestError::BadNonce => write!(
                f,
                "nonce must be base64url (no padding) of exactly {NONCE_LEN} bytes"
            ),
            AttestError::MissingPcr(i) => {
                write!(f, "PCR{i} missing from attestation module report")
            }
            AttestError::BadPcrLength(i) => write!(f, "PCR{i} is not {PCR_LEN} bytes"),
            AttestError::ZeroPcr(i) => {
                write!(f, "PCR{i} is all zeros (debug-mode enclave); refusing")
            }
            AttestError::StandinInReleaseBuild => write!(
                f,
                "local stand-in attester used in a build without `local-standin`"
            ),
            AttestError::Module(m) => write!(f, "attestation module error: {m}"),
        }
    }
}

impl std::error::Error for AttestError {}

/// Parse the caller's nonce: base64url without padding, exactly 32 bytes. Anything else is refused.
pub fn parse_nonce(s: &str) -> Result<[u8; NONCE_LEN], AttestError> {
    // 32 bytes -> 43 chars unpadded. Reject padding and the standard alphabet explicitly
    // (the decoder already does, this keeps the rule visible).
    if s.len() != 43 || s.contains('=') || s.contains('+') || s.contains('/') {
        return Err(AttestError::BadNonce);
    }
    let bytes = B64u(s.to_owned())
        .decode()
        .map_err(|_| AttestError::BadNonce)?;
    // Canonical encoding only: re-encoding must give the same string (no stray trailing bits).
    if B64u::encode(&bytes).0 != s {
        return Err(AttestError::BadNonce);
    }
    bytes.try_into().map_err(|_| AttestError::BadNonce)
}

/// PCR values as reported by the attestation module (index -> SHA-384 bytes).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PcrSet(pub BTreeMap<u16, Vec<u8>>);

impl PcrSet {
    /// Refuse a debug-mode or malformed report: PCR0-2 must exist, be 48 bytes and not all zeros.
    pub fn check_release_pcrs(&self) -> Result<(), AttestError> {
        for i in RELEASE_PCRS {
            let v = self.0.get(&i).ok_or(AttestError::MissingPcr(i))?;
            if v.len() != PCR_LEN {
                return Err(AttestError::BadPcrLength(i));
            }
            if v.iter().all(|b| *b == 0) {
                return Err(AttestError::ZeroPcr(i));
            }
        }
        Ok(())
    }

    /// PCR as 96 lowercase hex (FORMATS §1).
    pub fn hex(&self, i: u16) -> Option<String> {
        self.0.get(&i).map(hex::encode)
    }
}

/// What the box asks the module to sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestRequest<'a> {
    /// Bound into the document's `user_data`. The Nitro Secure Module accepts up to 512 bytes.
    pub user_data: &'a [u8],
    /// The caller's nonce (or a box-chosen one for KMS requests).
    pub nonce: [u8; NONCE_LEN],
    /// Bound into the document's `public_key` (e.g. the RSA-2048 Recipient key for KMS).
    pub public_key: Option<&'a [u8]>,
}

/// Source of signed attestation documents: the Nitro Secure Module or the local stand-in.
pub trait Attester {
    /// Signed COSE_Sign1 attestation document for this request.
    fn attest(&self, req: &AttestRequest<'_>) -> Result<Vec<u8>, AttestError>;
    /// The PCRs this module currently reports.
    fn pcrs(&self) -> Result<PcrSet, AttestError>;
    /// True only for the local stand-in.
    fn is_local_standin(&self) -> bool;
}

/// Refuse at start if the module reports a debug-mode or malformed enclave, or if a stand-in
/// shows up in a build that should not have one.
pub fn startup_check(attester: &dyn Attester) -> Result<PcrSet, AttestError> {
    if attester.is_local_standin() && !crate::LOCAL_STANDIN_BUILD {
        return Err(AttestError::StandinInReleaseBuild);
    }
    let pcrs = attester.pcrs()?;
    pcrs.check_release_pcrs()?;
    Ok(pcrs)
}

/// `user_data` for the well-known attestation (FORMATS §10, contracts-v0.1):
/// `SHA-256(TLS SPKI DER) || SHA-256(record_public_key)`, exactly 64 bytes.
pub fn attestation_user_data(tls_spki_der: &[u8], record_public_key: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&Sha256::digest(tls_spki_der));
    out[32..].copy_from_slice(&Sha256::digest(record_public_key));
    out
}

/// Build the `/.well-known/attestation` response.
///
/// * `nonce_param` — the raw `nonce` query value from the caller.
/// * `tls_spki_der` — SubjectPublicKeyInfo of the certificate served on this connection.
/// * `record_public_key` — the box's ML-DSA-65 record public key bytes.
pub fn attestation_response(
    attester: &dyn Attester,
    nonce_param: &str,
    tls_spki_der: &[u8],
    record_public_key: &[u8],
) -> Result<AttestationResponse, AttestError> {
    let nonce = parse_nonce(nonce_param)?;
    startup_check(attester)?;
    let user_data = attestation_user_data(tls_spki_der, record_public_key);
    let document = attester.attest(&AttestRequest {
        user_data: &user_data,
        nonce,
        public_key: None,
    })?;
    Ok(AttestationResponse {
        v: FORMAT_VERSION,
        nonce: B64u::encode(&nonce),
        document: B64u::encode(&document),
        tls_spki_sha256: Hash32(hex::encode(&user_data[..32])),
        record_key_id: Hash32(hex::encode(&user_data[32..])),
        record_public_key: B64u::encode(record_public_key),
        local_standin: attester.is_local_standin(),
    })
}

/// `user_data` for the login-authority attestation (FORMATS §37.3):
/// SHA-256(`LOGIN_AUTHORITY_PREFIX` || ca_cert_der), 32 bytes.
pub fn login_authority_user_data(ca_cert_der: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(pb_formats::attestation::LOGIN_AUTHORITY_PREFIX);
    h.update(ca_cert_der);
    h.finalize().into()
}

/// Build the `/.well-known/attestation/login-authority` response (FORMATS §37.3).
/// `ca_cert_der` is the sealed CA certificate, exactly as registered as the trust anchor.
pub fn login_authority_attestation(
    attester: &dyn Attester,
    nonce_param: &str,
    ca_cert_der: &[u8],
) -> Result<LoginAuthorityAttestation, AttestError> {
    let nonce = parse_nonce(nonce_param)?;
    startup_check(attester)?;
    let user_data = login_authority_user_data(ca_cert_der);
    let document = attester.attest(&AttestRequest {
        user_data: &user_data,
        nonce,
        public_key: None,
    })?;
    Ok(LoginAuthorityAttestation {
        v: FORMAT_VERSION,
        nonce: B64u::encode(&nonce),
        document: B64u::encode(&document),
        ca_cert_der: B64u::encode(ca_cert_der),
        local_standin: attester.is_local_standin(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    // FORMATS §37.3: domain-separated 32-byte user_data, never confusable with §10's 64 bytes.
    #[test]
    fn login_authority_response() {
        let f = Fake::new(9, cfg!(feature = "local-standin"));
        let r = login_authority_attestation(&f, &nonce_str(), b"ca-der").unwrap();
        assert_eq!(r.ca_cert_der.decode().unwrap(), b"ca-der");
        assert_eq!(
            r.local_standin,
            f.is_local_standin(),
            "local_standin mirrors the attester"
        );
        assert_eq!(r.nonce.0, nonce_str());
        let seen = f.seen.borrow();
        assert_eq!(seen[0].0, login_authority_user_data(b"ca-der").to_vec());
        assert_eq!(seen[0].0.len(), 32);
        let mut plain = Sha256::new();
        plain.update(b"ca-der");
        assert_ne!(
            seen[0].0,
            plain.finalize().to_vec(),
            "prefix must be applied"
        );
        drop(seen);
        assert_eq!(
            login_authority_attestation(&f, "bad", b"x"),
            Err(AttestError::BadNonce)
        );
        let z = Fake::new(0, cfg!(feature = "local-standin"));
        assert_eq!(
            login_authority_attestation(&z, &nonce_str(), b"x"),
            Err(AttestError::ZeroPcr(0))
        );
    }

    /// (user_data, nonce, public_key) for each attest call.
    type Seen = RefCell<Vec<(Vec<u8>, [u8; 32], Option<Vec<u8>>)>>;

    struct Fake {
        pcrs: PcrSet,
        standin: bool,
        seen: Seen,
    }

    impl Fake {
        fn new(pcr_byte: u8, standin: bool) -> Self {
            let mut m = BTreeMap::new();
            for i in 0..3u16 {
                m.insert(i, vec![pcr_byte; PCR_LEN]);
            }
            Fake {
                pcrs: PcrSet(m),
                standin,
                seen: RefCell::new(vec![]),
            }
        }
    }

    impl Attester for Fake {
        fn attest(&self, r: &AttestRequest<'_>) -> Result<Vec<u8>, AttestError> {
            self.seen.borrow_mut().push((
                r.user_data.to_vec(),
                r.nonce,
                r.public_key.map(|k| k.to_vec()),
            ));
            Ok(b"cose-doc".to_vec())
        }
        fn pcrs(&self) -> Result<PcrSet, AttestError> {
            Ok(self.pcrs.clone())
        }
        fn is_local_standin(&self) -> bool {
            self.standin
        }
    }

    fn nonce_str() -> String {
        B64u::encode(&[7u8; 32]).0
    }

    // FORMATS §10: nonce is base64url of 32 bytes.
    #[test]
    fn nonce_accepts_32_bytes_base64url() {
        assert_eq!(parse_nonce(&nonce_str()).unwrap(), [7u8; 32]);
    }

    // FORMATS §10 negative: wrong length, padding, std alphabet, junk, non-canonical trailing bits.
    #[test]
    fn nonce_refuses_malformed() {
        let cases = [
            B64u::encode(&[1u8; 31]).0,
            B64u::encode(&[1u8; 33]).0,
            format!("{}=", nonce_str()),
            String::new(),
            "+".repeat(43),
            "/".repeat(43),
            "!".repeat(43),
        ];
        for c in cases {
            assert_eq!(
                parse_nonce(&c),
                Err(AttestError::BadNonce),
                "accepted {c:?}"
            );
        }
        // Non-canonical: last char carries non-zero unused bits ('A' -> 'B' at the end).
        let mut s = B64u::encode(&[0u8; 32]).0;
        s.pop();
        s.push('B');
        assert_eq!(parse_nonce(&s), Err(AttestError::BadNonce));
    }

    // SPEC sealed box check 1: debug-mode (all-zero PCR) box gets nothing.
    #[test]
    fn zero_pcrs_refused() {
        let f = Fake::new(0, cfg!(feature = "local-standin"));
        assert_eq!(startup_check(&f), Err(AttestError::ZeroPcr(0)));
        assert_eq!(
            attestation_response(&f, &nonce_str(), b"spki", b"rk"),
            Err(AttestError::ZeroPcr(0))
        );
        assert!(
            f.seen.borrow().is_empty(),
            "must not attest a debug-mode box"
        );
    }

    // SPEC sealed box check 1: any single zero release PCR is refused, not just PCR0.
    #[test]
    fn single_zero_pcr_refused() {
        for i in RELEASE_PCRS {
            let mut f = Fake::new(9, cfg!(feature = "local-standin"));
            f.pcrs.0.insert(i, vec![0; PCR_LEN]);
            assert_eq!(startup_check(&f), Err(AttestError::ZeroPcr(i)));
        }
    }

    #[test]
    fn missing_or_short_pcr_refused() {
        let mut f = Fake::new(9, cfg!(feature = "local-standin"));
        f.pcrs.0.remove(&2);
        assert_eq!(startup_check(&f), Err(AttestError::MissingPcr(2)));
        f.pcrs.0.insert(2, vec![9; 32]);
        assert_eq!(startup_check(&f), Err(AttestError::BadPcrLength(2)));
    }

    // FORMATS §10 (v0.1): user_data = SHA-256(TLS SPKI) || SHA-256(record pk), 64 bytes; nonce echoed.
    #[test]
    fn response_binds_nonce_and_tls_key() {
        let f = Fake::new(9, cfg!(feature = "local-standin"));
        let r = attestation_response(&f, &nonce_str(), b"spki-der", b"record-pk").unwrap();
        let spki: [u8; 32] = Sha256::digest(b"spki-der").into();
        let rk: [u8; 32] = Sha256::digest(b"record-pk").into();
        assert_eq!(r.v, FORMAT_VERSION);
        assert_eq!(r.nonce.0, nonce_str());
        assert_eq!(r.tls_spki_sha256, Hash32(hex::encode(spki)));
        assert_eq!(r.record_key_id, Hash32::of(b"record-pk"));
        assert_eq!(r.record_public_key.decode().unwrap(), b"record-pk");
        assert_eq!(r.document.decode().unwrap(), b"cose-doc");
        assert_eq!(r.local_standin, f.is_local_standin());
        let seen = f.seen.borrow();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0.len(), 64);
        assert_eq!(seen[0].0[..32], spki);
        assert_eq!(seen[0].0[32..], rk);
        assert_eq!(seen[0].1, [7u8; 32]);
        assert_eq!(seen[0].2, None);
    }

    // FORMATS §10 (v0.1) negative: a different TLS key or record key changes user_data.
    #[test]
    fn user_data_depends_on_both_keys() {
        let base = attestation_user_data(b"spki", b"rk");
        assert_ne!(base, attestation_user_data(b"spki2", b"rk"));
        assert_ne!(base, attestation_user_data(b"spki", b"rk2"));
        assert_ne!(
            attestation_user_data(b"ab", b"c"),
            attestation_user_data(b"a", b"bc")
        );
    }

    // FORMATS §17.4: shared SPKI vector (pb-formats/vectors, from box-transport).
    #[test]
    fn shared_spki_vector() {
        let v: serde_json::Value = serde_json::from_slice(
            &std::fs::read(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../pb-formats/vectors/attestation.tls_spki_sha256.json"
            ))
            .unwrap(),
        )
        .unwrap();
        let spki = B64u(v["spki_der_b64u"].as_str().unwrap().into())
            .decode()
            .unwrap();
        let cert = B64u(v["cert_der_b64u"].as_str().unwrap().into())
            .decode()
            .unwrap();
        let want = v["spki_sha256"].as_str().unwrap();
        assert_eq!(
            hex::encode(&attestation_user_data(&spki, b"rk")[..32]),
            want
        );
        let f = Fake::new(9, cfg!(feature = "local-standin"));
        assert_eq!(
            attestation_response(&f, &nonce_str(), &spki, b"rk")
                .unwrap()
                .tls_spki_sha256
                .0,
            want
        );
        // Negatives from the vector: whole cert and bare EC point must not match.
        assert_ne!(hex::encode(Sha256::digest(&cert)), want);
        assert_ne!(hex::encode(Sha256::digest(&spki[spki.len() - 65..])), want);
        #[cfg(feature = "local-standin")]
        {
            let (_, c) = x509_parser::parse_x509_certificate(&cert).unwrap();
            assert_eq!(c.tbs_certificate.subject_pki.raw, &spki[..]);
        }
    }

    // FORMATS §10 negative: bad nonce refused before the module is asked.
    #[test]
    fn bad_nonce_never_reaches_module() {
        let f = Fake::new(9, cfg!(feature = "local-standin"));
        assert_eq!(
            attestation_response(&f, "short", b"s", b"r"),
            Err(AttestError::BadNonce)
        );
        assert!(f.seen.borrow().is_empty());
    }

    // SPEC Testing: a stand-in must never be accepted in a build without `local-standin`.
    #[cfg(not(feature = "local-standin"))]
    #[test]
    fn standin_refused_without_feature() {
        let f = Fake::new(9, true);
        assert_eq!(startup_check(&f), Err(AttestError::StandinInReleaseBuild));
        assert_eq!(
            attestation_response(&f, &nonce_str(), b"s", b"r"),
            Err(AttestError::StandinInReleaseBuild)
        );
    }

    // FORMATS §10: local_standin is true for every stand-in response.
    #[cfg(feature = "local-standin")]
    #[test]
    fn standin_response_marked() {
        let f = Fake::new(9, true);
        assert!(
            attestation_response(&f, &nonce_str(), b"s", b"r")
                .unwrap()
                .local_standin
        );
    }
}
