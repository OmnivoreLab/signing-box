//! Sealing the box's keys with KMS `Recipient` (SPEC "The sealed box": keys open only for the
//! activated fingerprint).
//!
//! Flow: a one-time RSA-2048 [`RecipientKey`] is made per KMS call; its SPKI goes into a fresh
//! attestation document's `public_key`; KMS (`GenerateDataKey` / `Decrypt` with `Recipient`)
//! returns the data key only as `CiphertextForRecipient`, encrypted to that one-time key. The data
//! key then opens the sealed blob with AES-256-GCM. Every KMS call's AWS request id is returned to
//! the caller so box-main can write `KmsCall` records once the record key is up (FORMATS §8).

use crate::attest::{AttestError, AttestRequest, Attester, NONCE_LEN};
use aws_lc_rs::aead::{Aad, Nonce, RandomizedNonceKey, AES_256_GCM, NONCE_LEN as GCM_NONCE_LEN};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::{
    KeySize, OaepPrivateDecryptingKey, PrivateDecryptingKey, OAEP_SHA256_MGF1SHA256,
};
use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use zeroize::{Zeroize, Zeroizing};

/// `Recipient.KeyEncryptionAlgorithm` sent to KMS.
pub const RECIPIENT_KEY_ENCRYPTION_ALGORITHM: &str = "RSAES_OAEP_SHA_256";
/// AES-256 data keys only.
pub const DATA_KEY_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealError {
    Attest(AttestError),
    /// KMS refused or failed. `request_id` is AWS's id when the call reached KMS.
    Kms {
        op: KmsOp,
        request_id: Option<String>,
        /// AWS's error code (e.g. `InvalidCiphertextException`, `ThrottlingException`), when AWS gave one.
        code: Option<String>,
        message: String,
    },
    /// KMS answered for a different key than the one asked for.
    KeyIdMismatch {
        op: KmsOp,
        request_id: String,
    },
    /// Local cryptographic failure (bad tag, wrong length, wrong key).
    Crypto(&'static str),
    /// A sealed file could not be fetched (transient) (FORMATS §67.7):
    /// the step stops and is retried later; it never seals anew.
    Fetch(String),
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SealError::Attest(e) => write!(f, "attestation: {e}"),
            SealError::Kms {
                op,
                request_id,
                code,
                message,
            } => {
                write!(
                    f,
                    "KMS {op:?} failed ({}, request id {}): {message}",
                    code.as_deref().unwrap_or("no code"),
                    request_id.as_deref().unwrap_or("none")
                )
            }
            SealError::KeyIdMismatch { op, request_id } => {
                write!(
                    f,
                    "KMS {op:?} answered for a different key (request id {request_id})"
                )
            }
            SealError::Crypto(m) => write!(f, "seal crypto: {m}"),
            SealError::Fetch(m) => write!(f, "sealed file not fetched: {m}"),
        }
    }
}

impl std::error::Error for SealError {}

impl From<AttestError> for SealError {
    fn from(e: AttestError) -> Self {
        SealError::Attest(e)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KmsOp {
    GenerateDataKey,
    Decrypt,
}

/// One KMS call the box made, for box-records' `KmsCall` (FORMATS §8: every KMS call is recorded).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KmsCallMade {
    pub op: KmsOp,
    pub key_id: String,
    /// AWS's request id; `None` when no answer came back.
    pub request_id: Option<String>,
    pub ok: bool,
    /// The call's fresh 128-bit nonce (32 lowercase hex), sent in its User-Agent so the watcher
    /// can match the CloudTrail event when there is no request id (FORMATS §61.1).
    pub client_nonce: String,
    pub reach: KmsReach,
}

/// Whether a KMS call reached AWS (FORMATS §61.1). Record `Answered` and `MaybeReached` calls;
/// a `NotReached` call never left the box.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KmsReach {
    /// AWS answered (success or error) with a request id.
    Answered,
    /// Writing the request began, then the answer was lost (timeout, reset, unreadable or
    /// missing request id).
    MaybeReached,
    /// Nothing was written to the connection.
    NotReached,
}

/// A fresh 128-bit client nonce as 32 lowercase hex digits (FORMATS §61.1).
pub fn new_client_nonce() -> Result<String, SealError> {
    let mut n = [0u8; 16];
    aws_lc_rs::rand::fill(&mut n).map_err(|_| SealError::Crypto("rng"))?;
    Ok(hex::encode(n))
}

/// What the box sends as `Recipient`.
#[derive(Debug, Clone, Copy)]
pub struct Recipient<'a> {
    /// COSE_Sign1 attestation document whose `public_key` is the one-time RSA key's SPKI.
    pub attestation_document: &'a [u8],
}

#[derive(Debug, Clone)]
pub struct DataKeyReply {
    pub key_id: String,
    pub ciphertext_blob: Vec<u8>,
    /// CMS EnvelopedData encrypted to the one-time RSA key.
    pub ciphertext_for_recipient: Vec<u8>,
    pub request_id: String,
    /// The reply's raw HTTP `Date` (Unix ms) from KMS over TLS, received after the sealed-keys step
    /// began; dates the login-authority CA (FORMATS §64.5). It is not filtered through the §47 clock's
    /// checks. `None` if the reply had no usable `Date` (then no keys are made).
    pub server_time_ms: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct DecryptReply {
    pub key_id: String,
    pub ciphertext_for_recipient: Vec<u8>,
    pub request_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KmsFailure {
    pub request_id: Option<String>,
    /// AWS's error code (`__type` without its namespace), when AWS answered. The port must fill
    /// it: [`crate::boxkeys::unseal_first`] decides skip vs stop on it (FORMATS §53.8).
    pub code: Option<String>,
    pub message: String,
    /// Whether AWS was reached; `Answered` requires `request_id`.
    pub reach: KmsReach,
}

/// KMS as the box sees it. Implemented in box-main over box-transport (private endpoint, 1-hour
/// login). There is deliberately no way to receive a plaintext data key: with `Recipient`, KMS
/// returns only `CiphertextForRecipient`. Each call carries the box's fresh `client_nonce`, which the
/// implementation must send in the request's User-Agent (FORMATS §61.1) and never reuse.
pub trait KmsRecipientPort: Send + Sync {
    fn generate_data_key(
        &self,
        key_id: &str,
        encryption_context: &BTreeMap<String, String>,
        recipient: Recipient<'_>,
        client_nonce: &str,
    ) -> impl Future<Output = Result<DataKeyReply, KmsFailure>> + Send;

    fn decrypt(
        &self,
        key_id: &str,
        ciphertext_blob: &[u8],
        encryption_context: &BTreeMap<String, String>,
        recipient: Recipient<'_>,
        client_nonce: &str,
    ) -> impl Future<Output = Result<DecryptReply, KmsFailure>> + Send;
}

/// One-time RSA-2048 key for one KMS `Recipient` call. Dropped (and its memory freed by aws-lc)
/// after the call.
pub struct RecipientKey {
    key: OaepPrivateDecryptingKey,
    spki: Vec<u8>,
}

impl fmt::Debug for RecipientKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecipientKey")
            .field("spki_len", &self.spki.len())
            .finish_non_exhaustive()
    }
}

impl RecipientKey {
    pub fn generate() -> Result<Self, SealError> {
        let key = PrivateDecryptingKey::generate(KeySize::Rsa2048)
            .map_err(|_| SealError::Crypto("RSA keygen"))?;
        let spki = key
            .public_key()
            .as_der()
            .map_err(|_| SealError::Crypto("RSA SPKI"))?
            .as_ref()
            .to_vec();
        let key =
            OaepPrivateDecryptingKey::new(key).map_err(|_| SealError::Crypto("RSA OAEP key"))?;
        Ok(RecipientKey { key, spki })
    }

    //
    //
    //
    //
    //
    //
    //
    //
    //

    /// DER SubjectPublicKeyInfo, placed in the attestation document's `public_key`.
    pub fn spki_der(&self) -> &[u8] {
        &self.spki
    }

    /// RSAES-OAEP-SHA-256 (MGF1-SHA-256, no label) key transport, as used inside KMS's CMS reply.
    pub fn decrypt_key_transport(
        &self,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, SealError> {
        let mut buf = Zeroizing::new(vec![0u8; self.key.min_output_size()]);
        let n = self
            .key
            .decrypt(&OAEP_SHA256_MGF1SHA256, ciphertext, &mut buf, None)
            .map_err(|_| SealError::Crypto("RSA-OAEP decrypt"))?
            .len();
        Ok(Zeroizing::new(buf[..n].to_vec()))
    }

    /// A fresh attestation document binding this key (random nonce, empty user_data).
    pub fn attestation_document(&self, attester: &dyn Attester) -> Result<Vec<u8>, SealError> {
        crate::attest::startup_check(attester)?;
        let mut nonce = [0u8; NONCE_LEN];
        aws_lc_rs::rand::fill(&mut nonce).map_err(|_| SealError::Crypto("rng"))?;
        Ok(attester.attest(&AttestRequest {
            user_data: b"",
            nonce,
            public_key: Some(&self.spki),
        })?)
    }
}

/// AES-256-GCM with a random 12-byte nonce. Returns (nonce, ciphertext || tag).
pub fn aead_seal(
    key: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; GCM_NONCE_LEN], Vec<u8>), SealError> {
    if key.len() != DATA_KEY_LEN {
        return Err(SealError::Crypto("data key must be 32 bytes"));
    }
    let k = RandomizedNonceKey::new(&AES_256_GCM, key).map_err(|_| SealError::Crypto("AES key"))?;
    let mut buf = plaintext.to_vec();
    let nonce = k
        .seal_in_place_append_tag(Aad::from(aad), &mut buf)
        .map_err(|_| SealError::Crypto("AES-GCM seal"))?;
    let mut n = [0u8; GCM_NONCE_LEN];
    n.copy_from_slice(nonce.as_ref());
    Ok((n, buf))
}

/// Open AES-256-GCM. Any tag, AAD, nonce or key mismatch is refused.
pub fn aead_open(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    if key.len() != DATA_KEY_LEN {
        return Err(SealError::Crypto("data key must be 32 bytes"));
    }
    let nonce = Nonce::try_assume_unique_for_key(nonce)
        .map_err(|_| SealError::Crypto("nonce must be 12 bytes"))?;
    let k = RandomizedNonceKey::new(&AES_256_GCM, key).map_err(|_| SealError::Crypto("AES key"))?;
    let mut buf = ciphertext.to_vec();
    let res = k
        .open_in_place(nonce, Aad::from(aad), &mut buf)
        .map(|p| p.len());
    match res {
        Ok(n) => {
            let out = Zeroizing::new(buf[..n].to_vec());
            buf.zeroize();
            Ok(out)
        }
        Err(_) => {
            buf.zeroize();
            Err(SealError::Crypto(
                "AES-GCM open (wrong key, AAD or tampered data)",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::rsa::{OaepPublicEncryptingKey, PublicEncryptingKey};

    fn encrypt_to(spki: &[u8], pt: &[u8]) -> Vec<u8> {
        let pk =
            OaepPublicEncryptingKey::new(PublicEncryptingKey::from_der(spki).unwrap()).unwrap();
        let mut out = vec![0u8; pk.ciphertext_size()];
        pk.encrypt(&OAEP_SHA256_MGF1SHA256, pt, &mut out, None)
            .unwrap()
            .to_vec()
    }

    // SPEC sealed box: Recipient key is RSA-2048, OAEP-SHA-256 key transport.
    #[test]
    fn recipient_key_is_rsa2048_and_round_trips() {
        let rk = RecipientKey::generate().unwrap();
        assert_eq!(
            PublicEncryptingKey::from_der(rk.spki_der())
                .unwrap()
                .key_size_bits(),
            2048
        );
        let ct = encrypt_to(rk.spki_der(), &[7u8; 32]);
        assert_eq!(&*rk.decrypt_key_transport(&ct).unwrap(), &[7u8; 32]);
    }

    // Negative: ciphertext for another one-time key, or tampered, is refused.
    #[test]
    fn recipient_key_refuses_foreign_or_tampered() {
        let a = RecipientKey::generate().unwrap();
        let b = RecipientKey::generate().unwrap();
        assert_ne!(a.spki_der(), b.spki_der(), "one-time keys must differ");
        let mut ct = encrypt_to(a.spki_der(), &[1u8; 32]);
        assert!(b.decrypt_key_transport(&ct).is_err());
        ct[10] ^= 1;
        assert!(a.decrypt_key_transport(&ct).is_err());
        assert!(a.decrypt_key_transport(&ct[..100]).is_err());
    }

    #[test]
    fn aead_round_trip_and_fresh_nonces() {
        let key = [9u8; 32];
        let (n1, c1) = aead_seal(&key, b"aad", b"secret").unwrap();
        let (n2, _) = aead_seal(&key, b"aad", b"secret").unwrap();
        assert_ne!(n1, n2);
        assert_eq!(&*aead_open(&key, &n1, b"aad", &c1).unwrap(), b"secret");
    }

    // Negatives: wrong AAD (context), wrong key, tampered ciphertext, bad lengths.
    #[test]
    fn aead_refuses_mismatch() {
        let key = [9u8; 32];
        let (n, mut c) = aead_seal(&key, b"aad", b"secret").unwrap();
        assert!(aead_open(&key, &n, b"other", &c).is_err());
        assert!(aead_open(&[8u8; 32], &n, b"aad", &c).is_err());
        assert!(aead_open(&key, &n[..11], b"aad", &c).is_err());
        assert!(aead_seal(&[1u8; 16], b"", b"x").is_err());
        assert!(aead_open(&[1u8; 16], &n, b"aad", &c).is_err());
        c[0] ^= 1;
        assert!(aead_open(&key, &n, b"aad", &c).is_err());
    }

    // A debug-mode (zero PCR) box gets no Recipient document, so KMS is never asked.
    #[test]
    fn no_recipient_document_for_zero_pcrs() {
        struct Zero;
        impl Attester for Zero {
            fn attest(&self, _: &AttestRequest<'_>) -> Result<Vec<u8>, AttestError> {
                panic!("must not attest");
            }
            fn pcrs(&self) -> Result<crate::attest::PcrSet, AttestError> {
                Ok(crate::attest::PcrSet(
                    (0..3).map(|i| (i, vec![0; 48])).collect(),
                ))
            }
            fn is_local_standin(&self) -> bool {
                cfg!(feature = "local-standin")
            }
        }
        let rk = RecipientKey::generate().unwrap();
        assert_eq!(
            rk.attestation_document(&Zero),
            Err(SealError::Attest(AttestError::ZeroPcr(0)))
        );
    }

    #[cfg(feature = "local-standin")]
    #[test]
    fn recipient_document_binds_one_time_key() {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
        let cert = p.self_signed(&kp).unwrap().pem();
        let a = crate::standin::StandinAttester::new(
            &cert,
            &kp.serialize_pem(),
            [[5; 48], [6; 48], [7; 48]],
        )
        .unwrap();
        let rk = RecipientKey::generate().unwrap();
        let doc = rk.attestation_document(&a).unwrap();
        let payload = crate::standin::tests::verify_at(&doc, a.root_cert_der(), None).unwrap();
        let pk = crate::standin::tests::get(&payload, "public_key")
            .as_bytes()
            .unwrap()
            .clone();
        assert_eq!(pk, rk.spki_der());
    }
}

#[cfg(test)]
mod recipient_document_tests {
    use super::*;
    use crate::attest::{AttestError, PcrSet};
    use std::cell::RefCell;

    /// (user_data, nonce, public_key) per attest call.
    type Seen = RefCell<Vec<(Vec<u8>, [u8; 32], Option<Vec<u8>>)>>;

    struct Rec(Seen);
    impl Attester for Rec {
        fn attest(&self, r: &AttestRequest<'_>) -> Result<Vec<u8>, AttestError> {
            self.0.borrow_mut().push((
                r.user_data.to_vec(),
                r.nonce,
                r.public_key.map(<[u8]>::to_vec),
            ));
            Ok(vec![1])
        }
        fn pcrs(&self) -> Result<PcrSet, AttestError> {
            Ok(PcrSet((0..3).map(|i| (i, vec![7; 48])).collect()))
        }
        fn is_local_standin(&self) -> bool {
            cfg!(feature = "local-standin")
        }
    }

    // FORMATS §26.5: KMS documents carry the one-time key, empty user_data and a fresh nonce.
    #[test]
    fn recipient_document_shape() {
        let a = Rec(RefCell::new(vec![]));
        let rk = RecipientKey::generate().unwrap();
        rk.attestation_document(&a).unwrap();
        rk.attestation_document(&a).unwrap();
        let seen = a.0.borrow();
        assert_eq!(seen.len(), 2);
        for (ud, _, pk) in seen.iter() {
            assert!(ud.is_empty(), "user_data must stay empty for KMS calls");
            assert_eq!(pk.as_deref(), Some(rk.spki_der()));
        }
        assert_ne!(seen[0].1, seen[1].1, "fresh nonce per document");
        assert_ne!(seen[0].1, [0u8; 32]);
    }
}
