//! The box's own attestation verifier (FORMATS §10, §19.5, §25).
//!
//! Used for every attestation document the box did not just get from its own NSM: documents the
//! ledger returns with pinned record keys (§19.5). The root is pinned by configuration ([`TrustAnchor::from_pem`]).
//! Rules: ciborium only, an explicit COSE_Sign1 ES384 check, a
//! byte-equal pinned root and an X.509 chain; unknown or duplicate keys are refused. Never
//! serde_cbor or nsm-api types on this path.
//!
//! Callers still compare `nonce`, `user_data` and PCR0 with what they expect (the activated
//! release, their own nonce, the TLS key) — this function proves only who signed what.

use crate::attest::{AttestError, PcrSet, PCR_LEN};
use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P384_SHA384_FIXED};
use ciborium::value::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use x509_parser::certificate::X509Certificate;
use x509_parser::time::ASN1Time;

/// AWS Nitro Enclaves root G1, DER, downloaded from AWS's official URL (FORMATS §25.3).
pub const AWS_NITRO_ROOT_G1_DER: &[u8] = include_bytes!("../roots/aws-nitro-enclaves-root-g1.der");
/// SHA-256 of [`AWS_NITRO_ROOT_G1_DER`]: the fingerprint in AWS's Nitro Enclaves documentation,
/// byte-equal with caphub-cli-verify's independent pin.
pub const AWS_NITRO_ROOT_G1_SHA256: &str =
    "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b";
/// [`AWS_NITRO_ROOT_G1_DER`] as PEM, compiled in (FORMATS §71.197). box-main pins it for every log except `dev`
/// (their `attestation.root_pem` is absent or this root).
pub const AWS_NITRO_ROOT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIICETCCAZagAwIBAgIRAPkxdWgbkK/hHUbMtOTn+FYwCgYIKoZIzj0EAwMwSTEL
MAkGA1UEBhMCVVMxDzANBgNVBAoMBkFtYXpvbjEMMAoGA1UECwwDQVdTMRswGQYD
VQQDDBJhd3Mubml0cm8tZW5jbGF2ZXMwHhcNMTkxMDI4MTMyODA1WhcNNDkxMDI4
MTQyODA1WjBJMQswCQYDVQQGEwJVUzEPMA0GA1UECgwGQW1hem9uMQwwCgYDVQQL
DANBV1MxGzAZBgNVBAMMEmF3cy5uaXRyby1lbmNsYXZlczB2MBAGByqGSM49AgEG
BSuBBAAiA2IABPwCVOumCMHzaHDimtqQvkY4MpJzbolL//Zy2YlES1BR5TSksfbb
48C8WBoyt7F2Bw7eEtaaP+ohG2bnUs990d0JX28TcPQXCEPZ3BABIeTPYwEoCWZE
h8l5YoQwTcU/9KNCMEAwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQUkCW1DdkF
R+eWw5b6cp3PmanfS5YwDgYDVR0PAQH/BAQDAgGGMAoGCCqGSM49BAMDA2kAMGYC
MQCjfy+Rocm9Xue4YnwWmNJVA44fA0P5W2OpYow9OYCVRaEevL8uO1XYru5xtMPW
rfMCMQCi85sWBbJwKKXdS6BptQFuZbT73o/gBh1qUxl/nNr12UO8Yfwr6wPLb+6N
IwLz3/Y=
-----END CERTIFICATE-----
";

/// Upper bounds. Real NSM documents are about 4-5 KiB.
pub const MAX_DOCUMENT_LEN: usize = 16 * 1024;
pub const MAX_CABUNDLE: usize = 8;
pub const MAX_FIELD_LEN: usize = 1024;
/// Exactly `{1: -35}` (alg ES384), as the NSM encodes it.
pub const PROTECTED_ES384: [u8; 4] = [0xa1, 0x01, 0x38, 0x22];
const COSE_SIGN1_TAG: u64 = 18;
const KNOWN_KEYS: [&str; 9] = [
    "module_id",
    "digest",
    "timestamp",
    "pcrs",
    "certificate",
    "cabundle",
    "public_key",
    "user_data",
    "nonce",
];

/// Which root a document must chain to: one pinned root. box-main pins the compiled [`AWS_NITRO_ROOT_PEM`]
/// ([`TrustAnchor::aws_nitro`]); only the `capdev` log (`dev-log` builds) pins a root from its config (FORMATS §71.197).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustAnchor {
    /// The pinned root certificate, DER.
    Pinned { root_der: Vec<u8> },
    /// Ephemeral roots in unit tests only; absent from every non-test build.
    #[cfg(test)]
    Test(Vec<u8>),
}

impl TrustAnchor {
    /// The anchor for exactly one PEM certificate (`attestation.root_pem`). Anything else (no certificate, two, junk
    /// around it, a body that is not one X.509 certificate) is refused.
    pub fn from_pem(pem: &str) -> Result<Self, String> {
        const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
        const END: &str = "-----END CERTIFICATE-----";
        let t = pem.trim();
        if t.matches("-----BEGIN").count() != 1 || t.matches("-----END").count() != 1 {
            return Err("root_pem must hold exactly one PEM certificate".into());
        }
        let body = t
            .strip_prefix(BEGIN)
            .and_then(|r| r.strip_suffix(END))
            .ok_or("root_pem must be one CERTIFICATE block and nothing else")?;
        let b64: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        use base64::Engine;
        let der = base64::engine::general_purpose::STANDARD
            .decode(b64.as_bytes())
            .map_err(|_| "root_pem: the certificate is not base64".to_string())?;
        match x509_parser::parse_x509_certificate(&der) {
            Ok(([], _)) => Ok(TrustAnchor::Pinned { root_der: der }),
            _ => Err("root_pem: not one X.509 certificate".into()),
        }
    }

    /// The AWS Nitro Enclaves root G1 (what [`AWS_NITRO_ROOT_PEM`] decodes to).
    pub fn aws_nitro() -> Self {
        TrustAnchor::Pinned {
            root_der: AWS_NITRO_ROOT_G1_DER.to_vec(),
        }
    }

    pub fn root_der(&self) -> &[u8] {
        match self {
            TrustAnchor::Pinned { root_der } => root_der,
            #[cfg(test)]
            TrustAnchor::Test(d) => d,
        }
    }

    /// SHA-256 of the root's DER, lowercase hex: the attestation response's `attestation_root_sha256`.
    pub fn root_sha256(&self) -> pb_formats::Hash32 {
        use sha2::{Digest, Sha256};
        pb_formats::Hash32(hex::encode(Sha256::digest(self.root_der())))
    }
}

/// When the certificates must be valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckTime {
    /// A live document: now, in Unix milliseconds.
    At(i64),
    /// A stored document: its own signed `timestamp` (FORMATS §25.2).
    DocumentTimestamp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAttestation {
    pub module_id: String,
    pub timestamp_ms: u64,
    /// Every PCR the document carries.
    pub pcrs: PcrSet,
    pub user_data: Option<Vec<u8>>,
    pub nonce: Option<Vec<u8>>,
    pub public_key: Option<Vec<u8>>,
}

impl VerifiedAttestation {
    pub fn pcr0_hex(&self) -> String {
        self.pcrs.hex(0).unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    TooLarge,
    /// Not well-formed CBOR, or trailing bytes.
    Cbor(&'static str),
    /// COSE_Sign1 structure or header wrong.
    Cose(&'static str),
    DuplicateKey(String),
    UnknownKey(String),
    /// A field is missing, of the wrong type or out of range.
    Field(&'static str),
    Pcr(AttestError),
    /// `cabundle[0]` is not byte-equal to the pinned root.
    RootMismatch,
    /// A certificate does not parse, is not a CA where one is needed, or a signature in the chain fails.
    Chain(&'static str),
    /// A certificate is outside its validity at the check time.
    NotValidAt,
    /// The COSE signature does not verify under the leaf key.
    Signature,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "attestation refused: {self:?}")
    }
}

impl std::error::Error for VerifyError {}

/// Decode exactly one CBOR item; trailing bytes are refused.
fn cbor_one(bytes: &[u8]) -> Result<Value, VerifyError> {
    let mut rest = bytes;
    let v: Value =
        ciborium::de::from_reader(&mut rest).map_err(|_| VerifyError::Cbor("malformed"))?;
    if !rest.is_empty() {
        return Err(VerifyError::Cbor("trailing bytes"));
    }
    Ok(v)
}

fn bytes_field(v: &Value, what: &'static str) -> Result<Vec<u8>, VerifyError> {
    v.as_bytes().cloned().ok_or(VerifyError::Field(what))
}

fn optional_bytes(v: Option<&Value>, what: &'static str) -> Result<Option<Vec<u8>>, VerifyError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bytes(b)) if b.len() <= MAX_FIELD_LEN => Ok(Some(b.clone())),
        Some(_) => Err(VerifyError::Field(what)),
    }
}

fn parse_cert(der: &[u8]) -> Result<X509Certificate<'_>, VerifyError> {
    let (rest, c) = x509_parser::parse_x509_certificate(der)
        .map_err(|_| VerifyError::Chain("certificate does not parse"))?;
    if !rest.is_empty() {
        return Err(VerifyError::Chain("trailing bytes after certificate"));
    }
    // The Nitro chain is ECDSA P-384 / SHA-384 throughout; nothing weaker is accepted.
    if c.signature_algorithm.algorithm != x509_parser::oid_registry::OID_SIG_ECDSA_WITH_SHA384 {
        return Err(VerifyError::Chain(
            "certificate not signed with ecdsa-with-SHA384",
        ));
    }
    Ok(c)
}

fn valid_at(c: &X509Certificate<'_>, at: ASN1Time) -> Result<(), VerifyError> {
    if c.validity().is_valid_at(at) {
        Ok(())
    } else {
        Err(VerifyError::NotValidAt)
    }
}

/// Verify a COSE_Sign1 attestation document. See the module docs for what callers still check.
pub fn verify_document(
    doc: &[u8],
    anchor: &TrustAnchor,
    at: CheckTime,
) -> Result<VerifiedAttestation, VerifyError> {
    if doc.len() > MAX_DOCUMENT_LEN {
        return Err(VerifyError::TooLarge);
    }
    let outer = match cbor_one(doc)? {
        Value::Tag(COSE_SIGN1_TAG, inner) => *inner,
        Value::Tag(..) => return Err(VerifyError::Cose("unexpected CBOR tag")),
        v => v,
    };
    let arr = outer.as_array().ok_or(VerifyError::Cose("not an array"))?;
    let [protected, unprotected, payload, signature] = arr.as_slice() else {
        return Err(VerifyError::Cose("COSE_Sign1 must have 4 elements"));
    };
    let protected = protected
        .as_bytes()
        .ok_or(VerifyError::Cose("protected header not bytes"))?;
    if protected.as_slice() != PROTECTED_ES384 {
        return Err(VerifyError::Cose(
            "protected header must be exactly {1: -35} (ES384)",
        ));
    }
    match unprotected.as_map() {
        Some(m) if m.is_empty() => {}
        _ => return Err(VerifyError::Cose("unprotected header must be an empty map")),
    }
    let payload_bytes = payload
        .as_bytes()
        .ok_or(VerifyError::Cose("payload not bytes"))?;
    let signature = signature
        .as_bytes()
        .ok_or(VerifyError::Cose("signature not bytes"))?;
    if signature.len() != 96 {
        return Err(VerifyError::Cose(
            "ES384 signature must be 96 bytes (r || s)",
        ));
    }

    // Payload: a map with text keys, each known and present once.
    let payload = cbor_one(payload_bytes)?;
    let entries = payload
        .as_map()
        .ok_or(VerifyError::Field("payload not a map"))?;
    let mut fields: BTreeMap<&str, &Value> = BTreeMap::new();
    for (k, v) in entries {
        let k = k
            .as_text()
            .ok_or(VerifyError::Field("payload key not text"))?;
        if !KNOWN_KEYS.contains(&k) {
            return Err(VerifyError::UnknownKey(k.to_owned()));
        }
        if fields.insert(k, v).is_some() {
            return Err(VerifyError::DuplicateKey(k.to_owned()));
        }
    }
    let req = |k: &'static str| fields.get(k).copied().ok_or(VerifyError::Field(k));

    let module_id = req("module_id")?
        .as_text()
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .ok_or(VerifyError::Field("module_id"))?;
    if req("digest")?.as_text() != Some("SHA384") {
        return Err(VerifyError::Field("digest must be SHA384"));
    }
    let timestamp_ms = req("timestamp")?
        .as_integer()
        .and_then(|i| u64::try_from(i).ok())
        .filter(|t| *t > 0 && *t <= i64::MAX as u64)
        .ok_or(VerifyError::Field("timestamp"))?;

    let mut pcrs = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for (k, v) in req("pcrs")?
        .as_map()
        .ok_or(VerifyError::Field("pcrs not a map"))?
    {
        let i = k
            .as_integer()
            .and_then(|i| u16::try_from(i).ok())
            .filter(|i| *i < 32)
            .ok_or(VerifyError::Field("pcr index"))?;
        if !seen.insert(i) {
            return Err(VerifyError::DuplicateKey(format!("pcrs[{i}]")));
        }
        let b = v
            .as_bytes()
            .filter(|b| b.len() == PCR_LEN)
            .ok_or(VerifyError::Field("pcr value must be 48 bytes"))?;
        pcrs.insert(i, b.clone());
    }
    let pcrs = PcrSet(pcrs);
    pcrs.check_release_pcrs().map_err(VerifyError::Pcr)?;

    let leaf_der = bytes_field(req("certificate")?, "certificate")?;
    let bundle = req("cabundle")?
        .as_array()
        .ok_or(VerifyError::Field("cabundle not an array"))?;
    if bundle.is_empty() || bundle.len() > MAX_CABUNDLE {
        return Err(VerifyError::Field("cabundle length"));
    }
    let bundle: Vec<Vec<u8>> = bundle
        .iter()
        .map(|b| bytes_field(b, "cabundle entry"))
        .collect::<Result<_, _>>()?;
    let public_key = optional_bytes(fields.get("public_key").copied(), "public_key")?;
    let user_data = optional_bytes(fields.get("user_data").copied(), "user_data")?;
    let nonce = optional_bytes(fields.get("nonce").copied(), "nonce")?;

    // Chain: pinned root (byte-equal) -> intermediates -> leaf, every certificate valid at the check time.
    if bundle[0].as_slice() != anchor.root_der() {
        return Err(VerifyError::RootMismatch);
    }
    let at_ms = match at {
        CheckTime::At(ms) => ms,
        CheckTime::DocumentTimestamp => timestamp_ms as i64,
    };
    let at = ASN1Time::from_timestamp(at_ms.div_euclid(1000))
        .map_err(|_| VerifyError::Field("check time"))?;
    let cas: Vec<X509Certificate<'_>> = bundle
        .iter()
        .map(|d| parse_cert(d))
        .collect::<Result<_, _>>()?;
    for (i, c) in cas.iter().enumerate() {
        if !c.is_ca() {
            return Err(VerifyError::Chain("cabundle entry is not a CA"));
        }
        valid_at(c, at)?;
        let issuer = if i == 0 { c } else { &cas[i - 1] };
        c.verify_signature(Some(issuer.public_key()))
            .map_err(|_| VerifyError::Chain("chain signature"))?;
    }
    let leaf = parse_cert(&leaf_der)?;
    valid_at(&leaf, at)?;
    let last = cas.last().ok_or(VerifyError::Chain("empty chain"))?;
    leaf.verify_signature(Some(last.public_key()))
        .map_err(|_| VerifyError::Chain("leaf signature"))?;

    // COSE signature over Sig_structure = ["Signature1", protected, h'', payload].
    let sig_structure = {
        let v = Value::Array(vec![
            Value::Text("Signature1".into()),
            Value::Bytes(protected.clone()),
            Value::Bytes(vec![]),
            Value::Bytes(payload_bytes.clone()),
        ]);
        let mut out = Vec::new();
        ciborium::ser::into_writer(&v, &mut out).map_err(|_| VerifyError::Cbor("sig structure"))?;
        out
    };
    UnparsedPublicKey::new(
        &ECDSA_P384_SHA384_FIXED,
        leaf.public_key().subject_public_key.data.as_ref(),
    )
    .verify(&sig_structure, signature)
    .map_err(|_| VerifyError::Signature)?;

    Ok(VerifiedAttestation {
        module_id: module_id.to_owned(),
        timestamp_ms,
        pcrs,
        user_data,
        nonce,
        public_key,
    })
}

/// Why a pinned record key was refused (FORMATS §16, §19.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinError {
    Document(VerifyError),
    /// Not base64url, or a field of the pin is malformed.
    Malformed(&'static str),
    /// SHA-256 of the document differs from `attestation_sha256`.
    DocumentHash,
    /// Document PCR0 differs from the pin's `pcr0`.
    Pcr0Mismatch,
    /// PCR0 is not one the release log activated.
    Pcr0NotActivated,
    /// `user_data[32..64]`, `record_key_id` and SHA-256(`record_public_key`) disagree.
    RecordKey,
}

/// Re-verify a `PinnedRecordKey` the ledger returned, from the attestation document it names.
/// The document is checked at its own signed timestamp; `activated_pcr0s` are the PCR0 values
/// (96 lowercase hex) activated in the release log, supplied by the caller.
pub fn verify_pin(
    pin: &pb_formats::record::PinnedRecordKey,
    document_b64u: &pb_formats::B64u,
    anchor: &TrustAnchor,
    activated_pcr0s: &[&str],
) -> Result<VerifiedAttestation, PinError> {
    use sha2::{Digest, Sha256};
    let doc = document_b64u
        .decode()
        .map_err(|_| PinError::Malformed("document not base64url"))?;
    if hex::encode(Sha256::digest(&doc)) != pin.attestation_sha256.0 {
        return Err(PinError::DocumentHash);
    }
    let v =
        verify_document(&doc, anchor, CheckTime::DocumentTimestamp).map_err(PinError::Document)?;
    let pcr0 = v.pcr0_hex();
    if pcr0 != pin.pcr0 {
        return Err(PinError::Pcr0Mismatch);
    }
    if !activated_pcr0s.contains(&pcr0.as_str()) {
        return Err(PinError::Pcr0NotActivated);
    }
    let pk = pin
        .record_public_key
        .decode()
        .map_err(|_| PinError::Malformed("record_public_key not base64url"))?;
    let pk_hash = Sha256::digest(&pk);
    let ud = v.user_data.as_deref().ok_or(PinError::RecordKey)?;
    if ud.len() != 64 || ud[32..] != pk_hash[..] || hex::encode(pk_hash) != pin.record_key_id.0 {
        return Err(PinError::RecordKey);
    }
    Ok(v)
}

/// Why a login-authority attestation was refused (FORMATS §37.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginAuthorityError {
    Document(VerifyError),
    Malformed(&'static str),
    /// The response nonce or the signed nonce differs from the caller's.
    Nonce,
    /// `user_data` != SHA-256(LOGIN_AUTHORITY_PREFIX || ca_cert_der).
    UserData,
    Pcr0NotActivated,
    /// The registered Roles Anywhere trust-anchor bundle is not `ca_cert_der` byte for byte.
    TrustAnchorMismatch,
}

/// Verify a live `LoginAuthorityAttestation` for activation tooling, watchers and box-awsrules.
/// `registered_bundle_der`, when given, is the trust anchor AWS has registered (as DER).
pub fn verify_login_authority(
    att: &pb_formats::attestation::LoginAuthorityAttestation,
    anchor: &TrustAnchor,
    expected_nonce: &[u8; 32],
    activated_pcr0s: &[&str],
    // `None` only before the managers have registered the anchor (activation tooling preparing
    // the registration). Watchers and box-awsrules MUST pass the registered bundle (§37.3).
    registered_bundle_der: Option<&[u8]>,
    now_ms: i64,
) -> Result<VerifiedAttestation, LoginAuthorityError> {
    let doc = att
        .document
        .decode()
        .map_err(|_| LoginAuthorityError::Malformed("document"))?;
    let ca = att
        .ca_cert_der
        .decode()
        .map_err(|_| LoginAuthorityError::Malformed("ca_cert_der"))?;
    let v = verify_document(&doc, anchor, CheckTime::At(now_ms))
        .map_err(LoginAuthorityError::Document)?;
    let outer = att
        .nonce
        .decode()
        .map_err(|_| LoginAuthorityError::Malformed("nonce"))?;
    if outer != expected_nonce || v.nonce.as_deref() != Some(&expected_nonce[..]) {
        return Err(LoginAuthorityError::Nonce);
    }
    if v.user_data.as_deref() != Some(&crate::attest::login_authority_user_data(&ca)[..]) {
        return Err(LoginAuthorityError::UserData);
    }
    if !activated_pcr0s.contains(&v.pcr0_hex().as_str()) {
        return Err(LoginAuthorityError::Pcr0NotActivated);
    }
    if let Some(reg) = registered_bundle_der {
        if reg != ca.as_slice() {
            return Err(LoginAuthorityError::TrustAnchorMismatch);
        }
    }
    Ok(v)
}

#[cfg(test)]
mod login_authority_tests {
    use super::forge::*;
    use super::*;
    use pb_formats::attestation::LoginAuthorityAttestation;
    use pb_formats::B64u;

    fn setup(ca: &[u8]) -> (Forge, LoginAuthorityAttestation) {
        let f = Forge::new(false, 3600);
        let mut p = f.payload(5, now_ms());
        p[7].1 = Value::Bytes(crate::attest::login_authority_user_data(ca).to_vec());
        let att = LoginAuthorityAttestation {
            v: 1,
            nonce: B64u::encode(&[0x42; 32]),
            document: B64u::encode(&f.doc(p, false)),
            ca_cert_der: B64u::encode(ca),
        };
        (f, att)
    }

    fn run(
        f: &Forge,
        a: &LoginAuthorityAttestation,
        reg: Option<&[u8]>,
        act: &[&str],
    ) -> Result<VerifiedAttestation, LoginAuthorityError> {
        verify_login_authority(
            a,
            &TrustAnchor::Test(f.root_der.clone()),
            &[0x42; 32],
            act,
            reg,
            now_ms() as i64,
        )
    }

    // FORMATS §37.3: attested CA == registered trust anchor, PCR0 activated, nonce fresh.
    #[test]
    fn accepts_matching_authority() {
        let (f, a) = setup(b"ca-der");
        let pcr0 = hex::encode([5u8; 48]);
        run(&f, &a, Some(b"ca-der"), &[&pcr0]).unwrap();
        run(&f, &a, None, &[&pcr0]).unwrap();
    }

    #[test]
    fn refusals() {
        let pcr0 = hex::encode([5u8; 48]);
        let act = [pcr0.as_str()];
        let (f, a) = setup(b"ca-der");
        assert_eq!(
            run(&f, &a, Some(b"other-ca"), &act),
            Err(LoginAuthorityError::TrustAnchorMismatch)
        );
        assert_eq!(
            run(&f, &a, None, &[]),
            Err(LoginAuthorityError::Pcr0NotActivated)
        );
        let mut b = a.clone();
        b.ca_cert_der = B64u::encode(b"swapped-ca");
        assert_eq!(
            run(&f, &b, Some(b"swapped-ca"), &act),
            Err(LoginAuthorityError::UserData)
        );
        let mut b = a.clone();
        b.nonce = B64u::encode(&[0x43; 32]);
        assert_eq!(run(&f, &b, None, &act), Err(LoginAuthorityError::Nonce));
        // A §10-style document (64-byte user_data) is never accepted as a login-authority proof.
        let mut p = f.payload(5, now_ms());
        p[7].1 = Value::Bytes(vec![0xaa; 64]);
        let mut b = a.clone();
        b.document = B64u::encode(&f.doc(p, false));
        assert_eq!(run(&f, &b, None, &act), Err(LoginAuthorityError::UserData));
        let g = Forge::new(false, 3600);
        assert!(matches!(
            verify_login_authority(
                &a,
                &TrustAnchor::Test(g.root_der.clone()),
                &[0x42; 32],
                &act,
                None,
                now_ms() as i64
            ),
            Err(LoginAuthorityError::Document(VerifyError::RootMismatch))
        ));
    }
}

#[cfg(test)]
mod pin_tests {
    use super::forge::*;
    use super::*;
    use pb_formats::record::PinnedRecordKey;
    use pb_formats::{B64u, Hash32};
    use sha2::{Digest, Sha256};

    fn setup(record_pk: &[u8]) -> (Forge, Vec<u8>, PinnedRecordKey) {
        let f = Forge::new(false, 3600);
        let mut p = f.payload(5, now_ms());
        let ud = crate::attest::attestation_user_data(b"spki", record_pk);
        p[7].1 = Value::Bytes(ud.to_vec());
        let doc = f.doc(p, false);
        let pin = PinnedRecordKey {
            pcr0: hex::encode([5u8; 48]),
            record_key_id: Hash32::of(record_pk),
            record_public_key: B64u::encode(record_pk),
            attestation_sha256: Hash32(hex::encode(Sha256::digest(&doc))),
            pinned_at: 1,
        };
        (f, doc, pin)
    }

    fn run(
        f: &Forge,
        doc: &[u8],
        pin: &PinnedRecordKey,
        act: &[&str],
    ) -> Result<VerifiedAttestation, PinError> {
        verify_pin(
            pin,
            &B64u::encode(doc),
            &TrustAnchor::Test(f.root_der.clone()),
            act,
        )
    }

    // FORMATS §16/§19.5: a pin is trusted only through a verified attestation naming its key.
    #[test]
    fn valid_pin_accepted() {
        let (f, doc, pin) = setup(b"record-pk");
        let pcr0 = hex::encode([5u8; 48]);
        run(&f, &doc, &pin, &[&pcr0]).unwrap();
    }

    // FORMATS §25.2: a pin is judged at its document's own signed time, so
    // it still verifies a day after the AWS leaf (valid for hours) has expired.
    #[test]
    fn old_pin_verifies_after_leaf_expiry() {
        let t = time::OffsetDateTime::now_utc() - time::Duration::days(1);
        let f = Forge::with_leaf_validity(false, t - time::Duration::hours(1), t);
        let ts = (t - time::Duration::minutes(30)).unix_timestamp() as u64 * 1000;
        let mut p = f.payload(5, ts);
        let pk = b"record-pk";
        p[7].1 = Value::Bytes(crate::attest::attestation_user_data(b"spki", pk).to_vec());
        let doc = f.doc(p, false);
        let pin = PinnedRecordKey {
            pcr0: hex::encode([5u8; 48]),
            record_key_id: Hash32::of(pk),
            record_public_key: B64u::encode(pk),
            attestation_sha256: Hash32(hex::encode(Sha256::digest(&doc))),
            pinned_at: 1,
        };
        let pcr0 = hex::encode([5u8; 48]);
        let v = run(&f, &doc, &pin, &[&pcr0]).unwrap();
        assert_eq!(v.timestamp_ms, ts);
        // The same document judged now (a live check) is refused: the leaf has expired.
        assert_eq!(
            verify_document(
                &doc,
                &TrustAnchor::Test(f.root_der.clone()),
                CheckTime::At(now_ms() as i64)
            ),
            Err(VerifyError::NotValidAt)
        );
    }

    #[test]
    fn pin_negatives() {
        let (f, doc, pin) = setup(b"record-pk");
        let pcr0 = hex::encode([5u8; 48]);
        let act = [pcr0.as_str()];
        assert_eq!(run(&f, &doc, &pin, &[]), Err(PinError::Pcr0NotActivated));
        let mut p = pin.clone();
        p.attestation_sha256 = Hash32::of(b"other");
        assert_eq!(run(&f, &doc, &p, &act), Err(PinError::DocumentHash));
        let mut p = pin.clone();
        p.pcr0 = hex::encode([6u8; 48]);
        assert_eq!(run(&f, &doc, &p, &act), Err(PinError::Pcr0Mismatch));
        // A different key claimed by the ledger: user_data binds the real one.
        let mut p = pin.clone();
        p.record_public_key = B64u::encode(b"attacker-pk");
        p.record_key_id = Hash32::of(b"attacker-pk");
        assert_eq!(run(&f, &doc, &p, &act), Err(PinError::RecordKey));
        let mut p = pin.clone();
        p.record_key_id = Hash32::of(b"x");
        assert_eq!(run(&f, &doc, &p, &act), Err(PinError::RecordKey));
        // Document under a foreign root, with a pin recomputed to match it.
        let g = Forge::new(false, 3600);
        assert!(matches!(
            verify_pin(
                &pin,
                &B64u::encode(&doc),
                &TrustAnchor::Test(g.root_der.clone()),
                &act
            ),
            Err(PinError::Document(VerifyError::RootMismatch))
        ));
        assert_eq!(
            verify_pin(
                &pin,
                &B64u("!!".into()),
                &TrustAnchor::Test(f.root_der.clone()),
                &act
            ),
            Err(PinError::Malformed("document not base64url"))
        );
    }
}

#[cfg(test)]
pub(crate) mod forge {
    //! Builds arbitrary (including malicious) documents under an ephemeral root, for tests and
    //! vectors. Test-only: the release build cannot forge anything.
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P384_SHA384_FIXED_SIGNING};

    pub struct Forge {
        pub root_der: Vec<u8>,
        pub inter_der: Option<Vec<u8>>,
        pub leaf_der: Vec<u8>,
        leaf: EcdsaKeyPair,
    }

    fn ca(cn: &str) -> (rcgen::CertificateParams, rcgen::KeyPair) {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(rcgen::DnType::CommonName, cn);
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        (p, kp)
    }

    impl Forge {
        /// Root -> (optional intermediate) -> leaf; leaf valid `[now - 1 min, now + leaf_secs]`.
        pub fn new(with_intermediate: bool, leaf_secs: i64) -> Self {
            let now = time::OffsetDateTime::now_utc();
            Self::with_leaf_validity(
                with_intermediate,
                now - time::Duration::minutes(1),
                now + time::Duration::seconds(leaf_secs),
            )
        }

        /// As [`Forge::new`] with the leaf valid exactly `[not_before, not_after]`.
        pub fn with_leaf_validity(
            with_intermediate: bool,
            not_before: time::OffsetDateTime,
            not_after: time::OffsetDateTime,
        ) -> Self {
            let (rp, rk) = ca("test root");
            let root = rp.self_signed(&rk).unwrap();
            let root_issuer = rcgen::Issuer::new(rp, rk);
            let (inter_der, inter_issuer) = if with_intermediate {
                let (ip, ik) = ca("test intermediate");
                let c = ip.signed_by(&ik, &root_issuer).unwrap();
                (Some(c.der().to_vec()), Some(rcgen::Issuer::new(ip, ik)))
            } else {
                (None, None)
            };
            let leaf = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
            let leaf_rc = rcgen::KeyPair::try_from(leaf.to_pkcs8v1().unwrap().as_ref()).unwrap();
            let mut lp = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            lp.not_before = not_before;
            lp.not_after = not_after;
            let leaf_der = match &inter_issuer {
                Some(i) => lp.signed_by(&leaf_rc, i).unwrap(),
                None => lp.signed_by(&leaf_rc, &root_issuer).unwrap(),
            }
            .der()
            .to_vec();
            Forge {
                root_der: root.der().to_vec(),
                inter_der,
                leaf_der,
                leaf,
            }
        }

        pub fn cabundle(&self) -> Value {
            let mut v = vec![Value::Bytes(self.root_der.clone())];
            if let Some(i) = &self.inter_der {
                v.push(Value::Bytes(i.clone()));
            }
            Value::Array(v)
        }

        /// A well-formed payload as a list of (key, value) pairs, so tests can add duplicates.
        pub fn payload(&self, pcr_byte: u8, ts_ms: u64) -> Vec<(Value, Value)> {
            let pcrs = (0..16u16)
                .map(|i| {
                    (
                        Value::Integer(i.into()),
                        Value::Bytes(vec![if i < 3 { pcr_byte + i as u8 } else { 0 }; 48]),
                    )
                })
                .collect();
            vec![
                (
                    Value::Text("module_id".into()),
                    Value::Text("i-test-enc0".into()),
                ),
                (Value::Text("digest".into()), Value::Text("SHA384".into())),
                (
                    Value::Text("timestamp".into()),
                    Value::Integer(ts_ms.into()),
                ),
                (Value::Text("pcrs".into()), Value::Map(pcrs)),
                (
                    Value::Text("certificate".into()),
                    Value::Bytes(self.leaf_der.clone()),
                ),
                (Value::Text("cabundle".into()), self.cabundle()),
                (Value::Text("public_key".into()), Value::Null),
                (
                    Value::Text("user_data".into()),
                    Value::Bytes(vec![0xaa; 64]),
                ),
                (Value::Text("nonce".into()), Value::Bytes(vec![0x42; 32])),
            ]
        }

        pub fn sign(&self, protected: &[u8], payload: &[u8]) -> Vec<u8> {
            let ss = Value::Array(vec![
                Value::Text("Signature1".into()),
                Value::Bytes(protected.to_vec()),
                Value::Bytes(vec![]),
                Value::Bytes(payload.to_vec()),
            ]);
            let mut b = Vec::new();
            ciborium::ser::into_writer(&ss, &mut b).unwrap();
            self.leaf
                .sign(&SystemRandom::new(), &b)
                .unwrap()
                .as_ref()
                .to_vec()
        }

        pub fn doc(&self, payload: Vec<(Value, Value)>, tag18: bool) -> Vec<u8> {
            let mut p = Vec::new();
            ciborium::ser::into_writer(&Value::Map(payload), &mut p).unwrap();
            let sig = self.sign(&PROTECTED_ES384, &p);
            let arr = Value::Array(vec![
                Value::Bytes(PROTECTED_ES384.to_vec()),
                Value::Map(vec![]),
                Value::Bytes(p),
                Value::Bytes(sig),
            ]);
            let v = if tag18 {
                Value::Tag(18, Box::new(arr))
            } else {
                arr
            };
            let mut out = Vec::new();
            ciborium::ser::into_writer(&v, &mut out).unwrap();
            out
        }
    }

    pub fn now_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }
}

#[cfg(test)]
mod tests {
    use super::forge::*;
    use super::*;
    use sha2::{Digest, Sha256};

    fn anchor(f: &Forge) -> TrustAnchor {
        TrustAnchor::Test(f.root_der.clone())
    }

    fn check(f: &Forge, doc: &[u8], at: CheckTime) -> Result<VerifiedAttestation, VerifyError> {
        verify_document(doc, &anchor(f), at)
    }

    // FORMATS §25.3: the pinned AWS root is exactly AWS's documented fingerprint.
    #[test]
    fn aws_root_pin_matches_documented_fingerprint() {
        assert_eq!(
            hex::encode(Sha256::digest(AWS_NITRO_ROOT_G1_DER)),
            AWS_NITRO_ROOT_G1_SHA256
        );
        let (_, c) = x509_parser::parse_x509_certificate(AWS_NITRO_ROOT_G1_DER).unwrap();
        assert!(c.is_ca());
        assert!(c.subject().to_string().contains("aws.nitro-enclaves"));
    }

    // Generic pinning: the anchor comes from one PEM certificate; the AWS PEM is the committed DER.
    #[test]
    fn anchor_from_pem() {
        let a = TrustAnchor::from_pem(AWS_NITRO_ROOT_PEM).unwrap();
        assert_eq!(a, TrustAnchor::aws_nitro());
        assert_eq!(a.root_sha256().0, AWS_NITRO_ROOT_G1_SHA256);
        assert!(TrustAnchor::from_pem("").is_err());
        assert!(
            TrustAnchor::from_pem(&format!("{AWS_NITRO_ROOT_PEM}{AWS_NITRO_ROOT_PEM}")).is_err()
        );
        assert!(TrustAnchor::from_pem(
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
        )
        .is_err());
        assert!(TrustAnchor::from_pem(&format!("junk{AWS_NITRO_ROOT_PEM}")).is_err());
    }

    // FORMATS §10/§25: a document chained to any other root is refused under the AWS anchor.
    #[test]
    fn aws_anchor_refuses_foreign_root() {
        let f = Forge::new(true, 3600);
        let doc = f.doc(f.payload(5, now_ms()), false);
        assert_eq!(
            verify_document(
                &doc,
                &TrustAnchor::aws_nitro(),
                CheckTime::DocumentTimestamp
            ),
            Err(VerifyError::RootMismatch)
        );
    }

    #[test]
    fn garbage_refused() {
        for d in [&b""[..], b"\xff", b"\x80", &[0u8; 20000][..]] {
            assert!(verify_document(d, &TrustAnchor::aws_nitro(), CheckTime::At(0)).is_err());
        }
    }

    mod with_test_anchor {
        use super::*;

        fn ok(f: &Forge) -> Vec<u8> {
            f.doc(f.payload(5, now_ms()), false)
        }

        #[test]
        fn positive_untagged_and_tag18_with_and_without_intermediate() {
            for inter in [false, true] {
                let f = Forge::new(inter, 3600);
                for tag in [false, true] {
                    let v = check(
                        &f,
                        &f.doc(f.payload(5, now_ms()), tag),
                        CheckTime::DocumentTimestamp,
                    )
                    .unwrap();
                    assert_eq!(v.pcrs.0[&0], vec![5; 48]);
                    assert_eq!(v.nonce.as_deref(), Some(&[0x42u8; 32][..]));
                    assert_eq!(v.user_data.as_deref(), Some(&[0xaau8; 64][..]));
                    assert_eq!(v.public_key, None);
                }
            }
        }

        #[test]
        fn other_tag_refused() {
            let f = Forge::new(false, 3600);
            let doc = ok(&f);
            let v: Value = ciborium::de::from_reader(doc.as_slice()).unwrap();
            let mut out = Vec::new();
            ciborium::ser::into_writer(&Value::Tag(17, Box::new(v)), &mut out).unwrap();
            assert_eq!(
                check(&f, &out, CheckTime::DocumentTimestamp),
                Err(VerifyError::Cose("unexpected CBOR tag"))
            );
        }

        #[test]
        fn trailing_bytes_refused() {
            let f = Forge::new(false, 3600);
            let mut doc = ok(&f);
            doc.push(0);
            assert_eq!(
                check(&f, &doc, CheckTime::DocumentTimestamp),
                Err(VerifyError::Cbor("trailing bytes"))
            );
        }

        #[test]
        fn bad_signature_refused() {
            let f = Forge::new(false, 3600);
            let mut v: Value = ciborium::de::from_reader(ok(&f).as_slice()).unwrap();
            let a = v.as_array_mut().unwrap();
            let mut s = a[3].as_bytes().unwrap().clone();
            s[5] ^= 1;
            a[3] = Value::Bytes(s);
            let mut doc = Vec::new();
            ciborium::ser::into_writer(&v, &mut doc).unwrap();
            assert_eq!(
                check(&f, &doc, CheckTime::DocumentTimestamp),
                Err(VerifyError::Signature)
            );
        }

        #[test]
        fn signature_by_other_leaf_refused() {
            let f = Forge::new(false, 3600);
            let g = Forge::new(false, 3600);
            // f's payload (f's certificate) signed with g's leaf key.
            let mut p = Vec::new();
            ciborium::ser::into_writer(&Value::Map(f.payload(5, now_ms())), &mut p).unwrap();
            let sig = g.sign(&PROTECTED_ES384, &p);
            let arr = Value::Array(vec![
                Value::Bytes(PROTECTED_ES384.to_vec()),
                Value::Map(vec![]),
                Value::Bytes(p),
                Value::Bytes(sig),
            ]);
            let mut doc = Vec::new();
            ciborium::ser::into_writer(&arr, &mut doc).unwrap();
            assert_eq!(
                check(&f, &doc, CheckTime::DocumentTimestamp),
                Err(VerifyError::Signature)
            );
        }

        #[test]
        fn wrong_root_refused() {
            let f = Forge::new(false, 3600);
            let g = Forge::new(false, 3600);
            assert_eq!(
                verify_document(
                    &ok(&f),
                    &TrustAnchor::Test(g.root_der.clone()),
                    CheckTime::DocumentTimestamp
                ),
                Err(VerifyError::RootMismatch)
            );
        }

        // Broken chain: leaf from another root, with this root in cabundle.
        #[test]
        fn broken_chain_refused() {
            let f = Forge::new(false, 3600);
            let g = Forge::new(false, 3600);
            let mut p = g.payload(5, now_ms());
            p[5].1 = f.cabundle();
            assert_eq!(
                check(&f, &g.doc(p, false), CheckTime::DocumentTimestamp),
                Err(VerifyError::Chain("leaf signature"))
            );
            // Intermediate removed from a chain that needs it.
            let h = Forge::new(true, 3600);
            let mut p = h.payload(5, now_ms());
            p[5].1 = Value::Array(vec![Value::Bytes(h.root_der.clone())]);
            assert_eq!(
                check(&h, &h.doc(p, false), CheckTime::DocumentTimestamp),
                Err(VerifyError::Chain("leaf signature"))
            );
        }

        #[test]
        fn non_ca_in_bundle_refused() {
            let f = Forge::new(false, 3600);
            let mut p = f.payload(5, now_ms());
            p[5].1 = Value::Array(vec![
                Value::Bytes(f.root_der.clone()),
                Value::Bytes(f.leaf_der.clone()),
            ]);
            assert_eq!(
                check(&f, &f.doc(p, false), CheckTime::DocumentTimestamp),
                Err(VerifyError::Chain("cabundle entry is not a CA"))
            );
        }

        // FORMATS §25.2: stored documents at their own timestamp; leaf expired at that time is refused.
        #[test]
        fn expiry_is_judged_at_the_check_time() {
            let f = Forge::new(false, 3600);
            let now = now_ms();
            let doc = f.doc(f.payload(5, now), false);
            assert!(check(&f, &doc, CheckTime::DocumentTimestamp).is_ok());
            assert_eq!(
                check(&f, &doc, CheckTime::At(now as i64 + 2 * 3600 * 1000)),
                Err(VerifyError::NotValidAt)
            );
            // Signed timestamp outside the leaf's validity.
            let late = f.doc(f.payload(5, now + 2 * 3600 * 1000), false);
            assert_eq!(
                check(&f, &late, CheckTime::DocumentTimestamp),
                Err(VerifyError::NotValidAt)
            );
            let early = f.doc(f.payload(5, now - 3600 * 1000), false);
            assert_eq!(
                check(&f, &early, CheckTime::DocumentTimestamp),
                Err(VerifyError::NotValidAt)
            );
        }

        // SPEC sealed box check 1: zero release PCRs refused even when correctly signed.
        #[test]
        fn zero_pcr_refused() {
            let f = Forge::new(false, 3600);
            let mut p = f.payload(5, now_ms());
            if let Value::Map(m) = &mut p[3].1 {
                m[1].1 = Value::Bytes(vec![0; 48]);
            }
            assert_eq!(
                check(&f, &f.doc(p, false), CheckTime::DocumentTimestamp),
                Err(VerifyError::Pcr(AttestError::ZeroPcr(1)))
            );
        }

        #[test]
        fn duplicate_keys_refused() {
            let f = Forge::new(false, 3600);
            let mut p = f.payload(5, now_ms());
            p.push((Value::Text("nonce".into()), Value::Bytes(vec![1; 32])));
            assert_eq!(
                check(&f, &f.doc(p, false), CheckTime::DocumentTimestamp),
                Err(VerifyError::DuplicateKey("nonce".into()))
            );
            let mut p = f.payload(5, now_ms());
            if let Value::Map(m) = &mut p[3].1 {
                m.push((Value::Integer(0.into()), Value::Bytes(vec![9; 48])));
            }
            assert_eq!(
                check(&f, &f.doc(p, false), CheckTime::DocumentTimestamp),
                Err(VerifyError::DuplicateKey("pcrs[0]".into()))
            );
        }

        #[test]
        fn unknown_key_refused() {
            let f = Forge::new(false, 3600);
            let mut p = f.payload(5, now_ms());
            p.push((Value::Text("extra".into()), Value::Null));
            assert_eq!(
                check(&f, &f.doc(p, false), CheckTime::DocumentTimestamp),
                Err(VerifyError::UnknownKey("extra".into()))
            );
        }

        #[test]
        fn field_rules() {
            let f = Forge::new(false, 3600);
            let cases: Vec<(usize, Value, VerifyError)> = vec![
                (
                    1,
                    Value::Text("SHA256".into()),
                    VerifyError::Field("digest must be SHA384"),
                ),
                (
                    0,
                    Value::Text(String::new()),
                    VerifyError::Field("module_id"),
                ),
                (2, Value::Integer(0.into()), VerifyError::Field("timestamp")),
                (7, Value::Text("x".into()), VerifyError::Field("user_data")),
                (8, Value::Bytes(vec![0; 1025]), VerifyError::Field("nonce")),
                (
                    5,
                    Value::Array(vec![]),
                    VerifyError::Field("cabundle length"),
                ),
            ];
            for (i, v, e) in cases {
                let mut p = f.payload(5, now_ms());
                p[i].1 = v;
                assert_eq!(
                    check(&f, &f.doc(p, false), CheckTime::DocumentTimestamp),
                    Err(e)
                );
            }
            // Missing required field.
            let mut p = f.payload(5, now_ms());
            p.remove(4);
            assert_eq!(
                check(&f, &f.doc(p, false), CheckTime::DocumentTimestamp),
                Err(VerifyError::Field("certificate"))
            );
            // Optional fields may be absent.
            let mut p = f.payload(5, now_ms());
            p.truncate(6);
            assert!(check(&f, &f.doc(p, false), CheckTime::DocumentTimestamp).is_ok());
        }

        #[test]
        fn protected_header_must_be_es384() {
            let f = Forge::new(false, 3600);
            let mut p = Vec::new();
            ciborium::ser::into_writer(&Value::Map(f.payload(5, now_ms())), &mut p).unwrap();
            let es256 = [0xa1, 0x01, 0x26];
            let sig = f.sign(&es256, &p);
            let arr = Value::Array(vec![
                Value::Bytes(es256.to_vec()),
                Value::Map(vec![]),
                Value::Bytes(p),
                Value::Bytes(sig),
            ]);
            let mut doc = Vec::new();
            ciborium::ser::into_writer(&arr, &mut doc).unwrap();
            assert!(matches!(
                check(&f, &doc, CheckTime::DocumentTimestamp),
                Err(VerifyError::Cose(_))
            ));
        }
    }
}

/// Shared vectors for pb-formats/vectors/attestation.* (FORMATS §25.1). Each case carries its own
/// ephemeral root (public only) and is judged at the document's own timestamp, so the file stays
/// valid forever. Regenerate with:
/// `scripts/cargo.sh test -p box-attest-seal -- --ignored write_attestation_vectors` (writes vectors/attestation/)
#[cfg(test)]
mod shared_vectors {
    use super::*;
    use pb_formats::B64u;

    /// The shared copy in pb-formats (FORMATS §28.4) is what implementations are judged against.
    const FILE: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../pb-formats/vectors/attestation.vectors.json"
    );
    /// This crate's generator output; must stay byte-identical to the shared copy.
    const GENERATED: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/vectors/attestation/attestation.vectors.json"
    );

    #[test]
    fn generated_copy_matches_shared_copy() {
        assert_eq!(
            std::fs::read(GENERATED).unwrap(),
            std::fs::read(FILE).unwrap(),
            "regenerated vectors must be reviewed before they are committed"
        );
    }

    #[test]
    fn committed_vectors_hold() {
        let j: serde_json::Value = serde_json::from_slice(&std::fs::read(FILE).unwrap()).unwrap();
        let cases = j["cases"].as_array().unwrap();
        assert!(cases.len() >= 18);
        for c in cases {
            let name = c["name"].as_str().unwrap();
            let root = B64u(c["root_der_b64u"].as_str().unwrap().into())
                .decode()
                .unwrap();
            let doc = B64u(c["document_b64u"].as_str().unwrap().into())
                .decode()
                .unwrap();
            let r = verify_document(&doc, &TrustAnchor::Test(root), CheckTime::DocumentTimestamp);
            match c["expect"].as_str().unwrap() {
                "accept" => {
                    let v = r.unwrap_or_else(|e| panic!("{name}: {e:?}"));
                    assert_eq!(v.pcrs.0[&0], vec![5; 48], "{name}");
                    assert_eq!(v.nonce.as_deref(), Some(&[0x42u8; 32][..]), "{name}");
                }
                _ => assert_eq!(
                    r.unwrap_err(),
                    expected_refusal(name),
                    "{name} refused for the wrong reason"
                ),
            }
        }
    }

    /// The exact reason this implementation must refuse each shared negative vector.
    fn expected_refusal(name: &str) -> VerifyError {
        match name {
            "wrong_root" => VerifyError::RootMismatch,
            "broken_chain" | "missing_intermediate" => VerifyError::Chain("leaf signature"),
            "bad_signature" => VerifyError::Signature,
            "trailing_bytes" => VerifyError::Cbor("trailing bytes"),
            "wrong_tag" => VerifyError::Cose("unexpected CBOR tag"),
            "protected_not_es384" => {
                VerifyError::Cose("protected header must be exactly {1: -35} (ES384)")
            }
            "zero_pcr0" => VerifyError::Pcr(crate::attest::AttestError::ZeroPcr(0)),
            "duplicate_key" => VerifyError::DuplicateKey("nonce".into()),
            "duplicate_pcr_index" => VerifyError::DuplicateKey("pcrs[0]".into()),
            "unknown_key" => VerifyError::UnknownKey("extra".into()),
            "expired_at_timestamp" | "before_leaf_validity" => VerifyError::NotValidAt,
            "wrong_digest" => VerifyError::Field("digest must be SHA384"),
            "short_pcr" => VerifyError::Field("pcr value must be 48 bytes"),
            other => panic!("no expected reason for vector {other}; add one"),
        }
    }
}

/// Exact reasons for structural refusals, expiry at the check time for pins and
/// login-authority proofs, and replayed signed nonces.
#[cfg(test)]
mod strictness_tests {
    use super::forge::*;
    use super::*;
    use pb_formats::attestation::LoginAuthorityAttestation;
    use pb_formats::record::PinnedRecordKey;
    use pb_formats::{B64u, Hash32};
    use sha2::{Digest, Sha256};

    fn run(f: &Forge, doc: &[u8]) -> Result<VerifiedAttestation, VerifyError> {
        verify_document(
            doc,
            &TrustAnchor::Test(f.root_der.clone()),
            CheckTime::DocumentTimestamp,
        )
    }

    fn cose(
        f: &Forge,
        payload: &[u8],
        unprotected: Value,
        sig: Vec<u8>,
        extra: Option<Value>,
    ) -> Vec<u8> {
        let _ = f;
        let mut a = vec![
            Value::Bytes(PROTECTED_ES384.to_vec()),
            unprotected,
            Value::Bytes(payload.to_vec()),
            Value::Bytes(sig),
        ];
        if let Some(x) = extra {
            a.push(x);
        }
        let mut out = Vec::new();
        ciborium::ser::into_writer(&Value::Array(a), &mut out).unwrap();
        out
    }

    fn payload_bytes(p: Vec<(Value, Value)>) -> Vec<u8> {
        let mut out = Vec::new();
        ciborium::ser::into_writer(&Value::Map(p), &mut out).unwrap();
        out
    }

    // FORMATS §25.3: the pinned AWS root itself passes the ecdsa-with-SHA384 rule.
    #[test]
    fn aws_root_is_ecdsa_sha384() {
        parse_cert(AWS_NITRO_ROOT_G1_DER).unwrap();
    }

    // Anything but ecdsa-with-SHA384 in the chain is refused.
    #[test]
    fn non_sha384_certificate_refused() {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let der = p.self_signed(&kp).unwrap().der().to_vec();
        assert_eq!(
            parse_cert(&der).unwrap_err(),
            VerifyError::Chain("certificate not signed with ecdsa-with-SHA384")
        );
    }

    #[test]
    fn structural_refusals_have_exact_reasons() {
        let f = Forge::new(false, 3600);
        let p = payload_bytes(f.payload(5, now_ms()));
        let sig = f.sign(&PROTECTED_ES384, &p);
        assert_eq!(
            run(
                &f,
                &cose(&f, &p, Value::Map(vec![]), sig[..95].to_vec(), None)
            ),
            Err(VerifyError::Cose(
                "ES384 signature must be 96 bytes (r || s)"
            ))
        );
        let unprot = Value::Map(vec![(Value::Integer(4.into()), Value::Bytes(vec![1]))]);
        assert_eq!(
            run(&f, &cose(&f, &p, unprot, sig.clone(), None)),
            Err(VerifyError::Cose("unprotected header must be an empty map"))
        );
        assert_eq!(
            run(
                &f,
                &cose(&f, &p, Value::Map(vec![]), sig.clone(), Some(Value::Null))
            ),
            Err(VerifyError::Cose("COSE_Sign1 must have 4 elements"))
        );
        let mut three = Vec::new();
        ciborium::ser::into_writer(
            &Value::Array(vec![
                Value::Bytes(PROTECTED_ES384.to_vec()),
                Value::Map(vec![]),
                Value::Bytes(p.clone()),
            ]),
            &mut three,
        )
        .unwrap();
        assert_eq!(
            run(&f, &three),
            Err(VerifyError::Cose("COSE_Sign1 must have 4 elements"))
        );
        assert_eq!(
            run(&f, &vec![0u8; MAX_DOCUMENT_LEN + 1]),
            Err(VerifyError::TooLarge)
        );

        let mut pl = f.payload(5, now_ms());
        if let Value::Map(m) = &mut pl[3].1 {
            m.push((Value::Integer(32.into()), Value::Bytes(vec![1; 48])));
        }
        assert_eq!(
            run(&f, &f.doc(pl, false)),
            Err(VerifyError::Field("pcr index"))
        );
        let mut pl = f.payload(5, now_ms());
        pl[5].1 = Value::Array(vec![Value::Bytes(f.root_der.clone()); MAX_CABUNDLE + 1]);
        assert_eq!(
            run(&f, &f.doc(pl, false)),
            Err(VerifyError::Field("cabundle length"))
        );
    }

    fn pin_setup(user_data: Vec<u8>, ts: u64) -> (Forge, Vec<u8>, PinnedRecordKey) {
        let f = Forge::new(false, 3600);
        let mut p = f.payload(5, ts);
        p[7].1 = Value::Bytes(user_data);
        let doc = f.doc(p, false);
        let pin = PinnedRecordKey {
            pcr0: hex::encode([5u8; 48]),
            record_key_id: Hash32::of(b"record-pk"),
            record_public_key: B64u::encode(b"record-pk"),
            attestation_sha256: Hash32(hex::encode(Sha256::digest(&doc))),
            pinned_at: 1,
        };
        (f, doc, pin)
    }

    // FORMATS §25.2 / §19.5: a pin whose document's leaf was not valid at its signed timestamp is refused,
    // and so is a document whose user_data is not the 64-byte §10 layout.
    #[test]
    fn pin_expired_or_wrong_user_data_refused() {
        let pcr0 = hex::encode([5u8; 48]);
        let ud = crate::attest::attestation_user_data(b"spki", b"record-pk").to_vec();
        let (f, doc, pin) = pin_setup(ud.clone(), now_ms() + 2 * 3600 * 1000);
        assert_eq!(
            verify_pin(
                &pin,
                &B64u::encode(&doc),
                &TrustAnchor::Test(f.root_der.clone()),
                &[&pcr0]
            ),
            Err(PinError::Document(VerifyError::NotValidAt))
        );
        let (f, doc, pin) = pin_setup(ud[32..].to_vec(), now_ms());
        assert_eq!(
            verify_pin(
                &pin,
                &B64u::encode(&doc),
                &TrustAnchor::Test(f.root_der.clone()),
                &[&pcr0]
            ),
            Err(PinError::RecordKey)
        );
    }

    fn la_setup(signed_nonce: [u8; 32]) -> (Forge, LoginAuthorityAttestation) {
        let f = Forge::new(false, 3600);
        let mut p = f.payload(5, now_ms());
        p[7].1 = Value::Bytes(crate::attest::login_authority_user_data(b"ca-der").to_vec());
        p[8].1 = Value::Bytes(signed_nonce.to_vec());
        let att = LoginAuthorityAttestation {
            v: 1,
            nonce: B64u::encode(&[0x42; 32]),
            document: B64u::encode(&f.doc(p, false)),
            ca_cert_der: B64u::encode(b"ca-der"),
        };
        (f, att)
    }

    // §10 / §37.3: an old document replayed under a fresh outer nonce is refused by the signed nonce.
    #[test]
    fn replayed_signed_nonce_refused() {
        let pcr0 = hex::encode([5u8; 48]);
        let (f, att) = la_setup([0x43; 32]);
        assert_eq!(
            verify_login_authority(
                &att,
                &TrustAnchor::Test(f.root_der.clone()),
                &[0x42; 32],
                &[&pcr0],
                None,
                now_ms() as i64
            ),
            Err(LoginAuthorityError::Nonce)
        );
    }

    // A live login-authority proof is judged at the caller's time: an expired leaf is refused.
    #[test]
    fn login_authority_expired_refused() {
        let pcr0 = hex::encode([5u8; 48]);
        let (f, att) = la_setup([0x42; 32]);
        assert_eq!(
            verify_login_authority(
                &att,
                &TrustAnchor::Test(f.root_der.clone()),
                &[0x42; 32],
                &[&pcr0],
                None,
                now_ms() as i64 + 2 * 3600 * 1000
            ),
            Err(LoginAuthorityError::Document(VerifyError::NotValidAt))
        );
    }
}
