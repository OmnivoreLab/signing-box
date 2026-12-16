//! The ports an adapter uses (FORMATS §57): KMS signing, plaintext signing for the pasted-secret check,
//! and one HTTPS request. Implementations live elsewhere: box-attest-seal's AWS client (KMS), box-main
//! over box-transport (HTTP). Test-only plain HTTP and host clock live in `tests/support/mock_http.rs`,
//! outside the library.

use aws_lc_rs::{hmac, rand::SystemRandom, signature};
use pb_formats::record::KmsOp;
use std::future::Future;
use zeroize::Zeroizing;

/// One KMS call that reached (or may have reached) AWS: the caller writes the `KmsCall` record
/// (FORMATS §57.1). Every call carries a fresh 128-bit client nonce in its User-Agent, which CloudTrail
/// logs; the watcher matches by request id, else by nonce (FORMATS §61, contracts-v0.27).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KmsReceipt {
    pub op: KmsOp,
    /// AWS's request id; empty when the answer was lost ([`KmsError::MaybeReached`]).
    pub aws_request_id: String,
    /// 32 lowercase hex digits ([`new_client_nonce`]), sent in the call's User-Agent.
    pub client_nonce: String,
}

/// A fresh random 128-bit client nonce for one KMS call, as 32 lowercase hex digits.
pub fn new_client_nonce() -> String {
    let mut n = [0u8; 16];
    aws_lc_rs::rand::fill(&mut n).expect("system randomness");
    hex::encode(n)
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KmsError {
    /// The call certainly never reached AWS (nothing was written to the connection): no record.
    #[error("KMS not reached: {0}")]
    NotReached(String),
    /// The request may have reached AWS but no answer came back (timeout or reset after writing
    /// began). Recorded with an empty request id and the call's nonce (FORMATS §61).
    #[error("KMS answer lost (nonce {}): {reason}", receipt.client_nonce)]
    MaybeReached { receipt: KmsReceipt, reason: String },
    /// AWS answered with an error; the receipt still gets a `KmsCall` record.
    #[error("KMS refused ({code}), request {}", receipt.aws_request_id)]
    Failed { receipt: KmsReceipt, code: String },
    /// Signing with a plaintext key in enclave memory failed (bad key material, wrong key kind).
    #[error("local signing failed: {0}")]
    Local(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacAlg {
    HmacSha256,
}

impl MacAlg {
    pub fn kms_name(self) -> &'static str {
        match self {
            MacAlg::HmacSha256 => "HMAC_SHA_256",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignAlg {
    /// ECDSA P-256 with SHA-256, DER-encoded signature (KMS `ECDSA_SHA_256`).
    EcdsaSha256,
    /// Pure Ed25519 (KMS `ED25519_SHA_512`, message type RAW).
    Ed25519,
    /// RSASSA-PKCS1-v1_5 with SHA-256 (KMS `RSASSA_PKCS1_V1_5_SHA_256`).
    RsaPkcs1Sha256,
}

impl SignAlg {
    pub fn kms_name(self) -> &'static str {
        match self {
            SignAlg::EcdsaSha256 => "ECDSA_SHA_256",
            SignAlg::Ed25519 => "ED25519_SHA_512",
            SignAlg::RsaPkcs1Sha256 => "RSASSA_PKCS1_V1_5_SHA_256",
        }
    }
}

/// KMS `GenerateMac` / `Sign` with a key the box may use. Implemented by box-attest-seal's AWS client.
pub trait KmsSigner: Send + Sync {
    fn generate_mac(
        &self,
        key_arn: &str,
        alg: MacAlg,
        message: &[u8],
    ) -> impl Future<Output = Result<(Vec<u8>, KmsReceipt), KmsError>> + Send;

    fn sign(
        &self,
        key_arn: &str,
        alg: SignAlg,
        message: &[u8],
    ) -> impl Future<Output = Result<(Vec<u8>, KmsReceipt), KmsError>> + Send;
}

/// What kind of key an exchange account uses (it decides the exchange's auth scheme).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    Hmac,
    Rsa,
    Ed25519,
    EcdsaP256,
}

impl KeyKind {
    pub fn sign_alg(self) -> Option<SignAlg> {
        match self {
            KeyKind::Hmac => None,
            KeyKind::Rsa => Some(SignAlg::RsaPkcs1Sha256),
            KeyKind::Ed25519 => Some(SignAlg::Ed25519),
            KeyKind::EcdsaP256 => Some(SignAlg::EcdsaSha256),
        }
    }
}

/// A key held in enclave memory only while a pasted secret is verified, before any KMS key exists
/// (FORMATS §52.2). Zeroized on drop.
pub enum PlainKey {
    Hmac(Zeroizing<Vec<u8>>),
    /// A PKCS#8 DER private key (pasted exchange-made RSA / Ed25519 / ECDSA P-256 key).
    Private {
        kind: KeyKind,
        pkcs8: Zeroizing<Vec<u8>>,
    },
}

/// How requests for an account are signed.
pub enum SigningKey {
    /// The account's KMS key (the normal case).
    Kms { key_arn: String, kind: KeyKind },
    /// The pasted secret being verified (FORMATS §52.2).
    Plaintext(PlainKey),
}

impl SigningKey {
    pub fn kind(&self) -> KeyKind {
        match self {
            SigningKey::Kms { kind, .. } => *kind,
            SigningKey::Plaintext(PlainKey::Hmac(_)) => KeyKind::Hmac,
            SigningKey::Plaintext(PlainKey::Private { kind, .. }) => *kind,
        }
    }
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SigningKey::Kms { key_arn, kind } => write!(f, "Kms({kind:?}, {key_arn})"),
            SigningKey::Plaintext(_) => write!(f, "Plaintext({:?}, <redacted>)", self.kind()),
        }
    }
}

/// One exchange account as the adapter sees it.
pub struct Account {
    /// The exchange's API key id (Coinbase: the key name). Not secret.
    pub api_key: String,
    pub key: SigningKey,
    /// OKX-style passphrase, decrypted in enclave memory for the request only.
    pub passphrase: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let pp = if self.passphrase.is_some() {
            "<redacted>"
        } else {
            "none"
        };
        write!(
            f,
            "Account({}, {:?}, passphrase {pp})",
            self.api_key, self.key
        )
    }
}

/// KMS takes at most 4096 bytes with MessageType RAW; exchange signing payloads are far smaller, so a
/// longer one is refused rather than sent as a digest.
pub const MAX_KMS_MESSAGE: usize = 4096;

fn check_len(message: &[u8]) -> Result<(), KmsError> {
    if message.len() > MAX_KMS_MESSAGE {
        return Err(KmsError::Local(format!(
            "signing payload of {} bytes is over the KMS limit of {MAX_KMS_MESSAGE}",
            message.len()
        )));
    }
    Ok(())
}

fn record(receipts: &mut Vec<KmsReceipt>, r: &Result<(Vec<u8>, KmsReceipt), KmsError>) {
    match r {
        Ok((_, receipt))
        | Err(KmsError::Failed { receipt, .. })
        | Err(KmsError::MaybeReached { receipt, .. }) => receipts.push(receipt.clone()),
        _ => {}
    }
}

/// HMAC-SHA256 over `message` with the account's key; KMS receipts go to `receipts`.
pub async fn mac_sha256<K: KmsSigner + ?Sized>(
    kms: &K,
    key: &SigningKey,
    message: &[u8],
    receipts: &mut Vec<KmsReceipt>,
) -> Result<Vec<u8>, KmsError> {
    check_len(message)?;
    match key {
        SigningKey::Kms {
            key_arn,
            kind: KeyKind::Hmac,
        } => {
            let r = kms.generate_mac(key_arn, MacAlg::HmacSha256, message).await;
            record(receipts, &r);
            r.map(|(m, _)| m)
        }
        SigningKey::Plaintext(PlainKey::Hmac(secret)) => {
            let k = hmac::Key::new(hmac::HMAC_SHA256, secret);
            Ok(hmac::sign(&k, message).as_ref().to_vec())
        }
        other => Err(KmsError::Local(format!("{other:?} is not an HMAC key"))),
    }
}

/// An asymmetric signature over `message` with the account's key (algorithm by key kind).
pub async fn sign<K: KmsSigner + ?Sized>(
    kms: &K,
    key: &SigningKey,
    message: &[u8],
    receipts: &mut Vec<KmsReceipt>,
) -> Result<Vec<u8>, KmsError> {
    check_len(message)?;
    let alg = key
        .kind()
        .sign_alg()
        .ok_or_else(|| KmsError::Local("HMAC key used for a signature".into()))?;
    match key {
        SigningKey::Kms { key_arn, .. } => {
            let r = kms.sign(key_arn, alg, message).await;
            record(receipts, &r);
            r.map(|(s, _)| s)
        }
        SigningKey::Plaintext(PlainKey::Private { pkcs8, .. }) => sign_plain(alg, pkcs8, message),
        SigningKey::Plaintext(PlainKey::Hmac(_)) => {
            Err(KmsError::Local("HMAC key used for a signature".into()))
        }
    }
}

fn sign_plain(alg: SignAlg, pkcs8: &[u8], message: &[u8]) -> Result<Vec<u8>, KmsError> {
    let rng = SystemRandom::new();
    let bad = |e: &str| KmsError::Local(format!("pasted key: {e}"));
    match alg {
        SignAlg::RsaPkcs1Sha256 => {
            let kp = signature::RsaKeyPair::from_pkcs8(pkcs8)
                .map_err(|_| bad("not an RSA PKCS#8 key"))?;
            let mut sig = vec![0u8; kp.public_modulus_len()];
            kp.sign(&signature::RSA_PKCS1_SHA256, &rng, message, &mut sig)
                .map_err(|_| bad("RSA signing failed"))?;
            Ok(sig)
        }
        SignAlg::EcdsaSha256 => {
            let kp = signature::EcdsaKeyPair::from_pkcs8(
                &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                pkcs8,
            )
            .map_err(|_| bad("not an ECDSA P-256 PKCS#8 key"))?;
            Ok(kp
                .sign(&rng, message)
                .map_err(|_| bad("ECDSA signing failed"))?
                .as_ref()
                .to_vec())
        }
        SignAlg::Ed25519 => {
            let kp = signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8)
                .map_err(|_| bad("not an Ed25519 PKCS#8 key"))?;
            Ok(kp.sign(message).as_ref().to_vec())
        }
    }
}

/// One HTTPS request to an exchange. `url` is absolute (the transport checks it against the door's
/// allow-list). Header values, the query string and the body can carry credentials (signatures, an OKX
/// passphrase, a Coinbase JWT): `Debug` shows only the method, the URL path, header names and lengths,
/// and all of them are zeroized on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl std::fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(k, _)| k.as_str()).collect();
        // The query string can carry a signature (Binance SIGNED endpoints): only its length is shown.
        let (path, query) = self.url.split_once('?').unwrap_or((&self.url, ""));
        write!(
            f,
            "HttpRequest({} {path}, query {} bytes, headers {names:?}, body {} bytes)",
            self.method,
            query.len(),
            self.body.len()
        )
    }
}

impl Drop for HttpRequest {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for (_, v) in self.headers.iter_mut() {
            v.zeroize();
        }
        self.body.zeroize();
        self.url.zeroize();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Why a request failed. The reason text never contains the URL, the query string or header values (a
/// Binance request carries its signature in the query), since callers log and record it.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HttpError {
    /// The request certainly did not leave (connect/TLS failure before any byte was written).
    #[error("not sent: {0}")]
    NotSent(String),
    /// The request may have reached the exchange (failure after writing began, timeout, reset).
    #[error("maybe sent: {0}")]
    MaybeSent(String),
}

/// Implemented by box-main over box-transport's public PQ streams (FORMATS §57.3). One call sends the
/// request once: no redirects are followed (a signed request must not go to another host) and nothing
/// is retried at any layer (a resent order is a second order). Error reasons follow [`HttpError`].
pub trait ExchangeHttp: Send + Sync {
    fn send(
        &self,
        req: &HttpRequest,
    ) -> impl Future<Output = Result<HttpResponse, HttpError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{KeyPair, UnparsedPublicKey};

    struct NoKms;
    impl KmsSigner for NoKms {
        async fn generate_mac(
            &self,
            _: &str,
            _: MacAlg,
            _: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            Err(KmsError::NotReached("no KMS in this test".into()))
        }
        async fn sign(
            &self,
            _: &str,
            _: SignAlg,
            _: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            Err(KmsError::NotReached("no KMS in this test".into()))
        }
    }

    struct FailingKms;
    impl KmsSigner for FailingKms {
        async fn generate_mac(
            &self,
            _: &str,
            _: MacAlg,
            _: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            Err(KmsError::Failed {
                receipt: KmsReceipt {
                    op: KmsOp::GenerateMac,
                    aws_request_id: "rid-1".into(),
                    client_nonce: new_client_nonce(),
                },
                code: "AccessDeniedException".into(),
            })
        }
        async fn sign(
            &self,
            _: &str,
            _: SignAlg,
            _: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            Ok((
                vec![1],
                KmsReceipt {
                    op: KmsOp::Sign,
                    aws_request_id: "rid-2".into(),
                    client_nonce: new_client_nonce(),
                },
            ))
        }
    }

    /// FORMATS §52.2: a pasted HMAC secret signs in enclave memory, with no KMS call and no receipt.
    #[tokio::test]
    async fn plaintext_hmac_needs_no_kms() {
        let key = SigningKey::Plaintext(PlainKey::Hmac(Zeroizing::new(b"secret".to_vec())));
        let mut receipts = vec![];
        let m = mac_sha256(&NoKms, &key, b"msg", &mut receipts)
            .await
            .unwrap();
        let expect = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, b"secret"), b"msg");
        assert_eq!(m, expect.as_ref());
        assert!(receipts.is_empty());
    }

    /// FORMATS §57.1: every KMS call that reached AWS leaves a receipt, failed ones included.
    #[tokio::test]
    async fn kms_receipts_are_collected_for_success_and_failure() {
        let mut receipts = vec![];
        let hmac_key = SigningKey::Kms {
            key_arn: "arn:k".into(),
            kind: KeyKind::Hmac,
        };
        assert!(mac_sha256(&FailingKms, &hmac_key, b"m", &mut receipts)
            .await
            .is_err());
        let rsa_key = SigningKey::Kms {
            key_arn: "arn:r".into(),
            kind: KeyKind::Rsa,
        };
        assert_eq!(
            sign(&FailingKms, &rsa_key, b"m", &mut receipts)
                .await
                .unwrap(),
            vec![1]
        );
        let ids: Vec<_> = receipts.iter().map(|r| r.aws_request_id.as_str()).collect();
        assert_eq!(ids, ["rid-1", "rid-2"]);
        assert!(mac_sha256(&NoKms, &hmac_key, b"m", &mut receipts)
            .await
            .is_err());
        assert_eq!(
            receipts.len(),
            2,
            "a call that never reached AWS has no receipt"
        );
    }

    /// A pasted Ed25519 key signs locally; the wrong key kind for the operation is refused.
    #[tokio::test]
    async fn plaintext_private_keys_sign_locally() {
        let rng = SystemRandom::new();
        let pkcs8 = signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let key = SigningKey::Plaintext(PlainKey::Private {
            kind: KeyKind::Ed25519,
            pkcs8: Zeroizing::new(pkcs8.as_ref().to_vec()),
        });
        let mut receipts = vec![];
        let sig = sign(&NoKms, &key, b"order", &mut receipts).await.unwrap();
        UnparsedPublicKey::new(&signature::ED25519, kp.public_key().as_ref())
            .verify(b"order", &sig)
            .unwrap();
        assert!(mac_sha256(&NoKms, &key, b"x", &mut receipts).await.is_err());
        assert!(format!("{key:?}").contains("<redacted>"));
    }

    #[derive(Clone, Debug, PartialEq)]
    enum Call {
        Mac(String, MacAlg, usize),
        Sign(String, SignAlg, usize),
    }

    /// Answers every call and remembers what reached it.
    #[derive(Default)]
    struct RecordingKms(std::sync::Mutex<Vec<Call>>);

    impl RecordingKms {
        fn calls(&self) -> Vec<Call> {
            self.0.lock().unwrap().clone()
        }
    }

    impl KmsSigner for RecordingKms {
        async fn generate_mac(
            &self,
            key_arn: &str,
            alg: MacAlg,
            message: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            let mut calls = self.0.lock().unwrap();
            calls.push(Call::Mac(key_arn.into(), alg, message.len()));
            let aws_request_id = format!("rid-{}", calls.len());
            Ok((
                vec![0xaa],
                KmsReceipt {
                    op: KmsOp::GenerateMac,
                    aws_request_id,
                    client_nonce: new_client_nonce(),
                },
            ))
        }
        async fn sign(
            &self,
            key_arn: &str,
            alg: SignAlg,
            message: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            let mut calls = self.0.lock().unwrap();
            calls.push(Call::Sign(key_arn.into(), alg, message.len()));
            let aws_request_id = format!("rid-{}", calls.len());
            Ok((
                vec![0xbb],
                KmsReceipt {
                    op: KmsOp::Sign,
                    aws_request_id,
                    client_nonce: new_client_nonce(),
                },
            ))
        }
    }

    /// Fails every call with the given error.
    struct ScriptedKms(KmsError);

    impl KmsSigner for ScriptedKms {
        async fn generate_mac(
            &self,
            _: &str,
            _: MacAlg,
            _: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            Err(self.0.clone())
        }
        async fn sign(
            &self,
            _: &str,
            _: SignAlg,
            _: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            Err(self.0.clone())
        }
    }

    fn kms_key(kind: KeyKind) -> SigningKey {
        SigningKey::Kms {
            key_arn: format!("arn:{kind:?}"),
            kind,
        }
    }

    fn pasted(kind: KeyKind, pkcs8: &[u8]) -> SigningKey {
        SigningKey::Plaintext(PlainKey::Private {
            kind,
            pkcs8: Zeroizing::new(pkcs8.to_vec()),
        })
    }

    fn rsa_2048() -> (signature::RsaKeyPair, Vec<u8>) {
        use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
        let kp = signature::RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let der: Pkcs8V1Der = kp.as_der().unwrap();
        let pkcs8 = der.as_ref().to_vec();
        (kp, pkcs8)
    }

    /// KMS takes at most 4096 bytes with MessageType RAW: 4096 goes through, 4097 is refused locally
    /// before any KMS call (so no receipt), for MACs and signatures; the pasted-secret path applies the
    /// same limit.
    #[tokio::test]
    async fn the_kms_payload_limit_is_4096_bytes_and_checked_before_kms() {
        let kms = RecordingKms::default();
        let mut receipts = vec![];
        let at = vec![b'x'; 4096];
        let over = vec![b'x'; 4097];
        assert_eq!(MAX_KMS_MESSAGE, 4096);
        mac_sha256(&kms, &kms_key(KeyKind::Hmac), &at, &mut receipts)
            .await
            .unwrap();
        sign(&kms, &kms_key(KeyKind::Rsa), &at, &mut receipts)
            .await
            .unwrap();
        assert!(matches!(
            mac_sha256(&kms, &kms_key(KeyKind::Hmac), &over, &mut receipts).await,
            Err(KmsError::Local(_))
        ));
        for kind in [KeyKind::Rsa, KeyKind::Ed25519, KeyKind::EcdsaP256] {
            assert!(matches!(
                sign(&kms, &kms_key(kind), &over, &mut receipts).await,
                Err(KmsError::Local(_))
            ));
        }
        assert_eq!(
            kms.calls(),
            [
                Call::Mac("arn:Hmac".into(), MacAlg::HmacSha256, 4096),
                Call::Sign("arn:Rsa".into(), SignAlg::RsaPkcs1Sha256, 4096),
            ],
            "an oversize payload never reaches KMS"
        );
        assert_eq!(receipts.len(), 2);
        let secret = SigningKey::Plaintext(PlainKey::Hmac(Zeroizing::new(b"k".to_vec())));
        assert!(mac_sha256(&kms, &secret, &at, &mut receipts).await.is_ok());
        assert!(matches!(
            mac_sha256(&kms, &secret, &over, &mut receipts).await,
            Err(KmsError::Local(_))
        ));
    }

    /// The KMS signing algorithm follows the key kind (it must match the KMS key spec), the key ARN and
    /// the exact message go to KMS, and receipts come back in call order with their operation.
    #[tokio::test]
    async fn kms_calls_use_the_key_kinds_algorithm() {
        let kms = RecordingKms::default();
        let mut receipts = vec![];
        for kind in [KeyKind::Rsa, KeyKind::Ed25519, KeyKind::EcdsaP256] {
            let s = sign(&kms, &kms_key(kind), b"payload", &mut receipts)
                .await
                .unwrap();
            assert_eq!(s, [0xbb]);
        }
        let m = mac_sha256(&kms, &kms_key(KeyKind::Hmac), b"payload", &mut receipts)
            .await
            .unwrap();
        assert_eq!(m, [0xaa]);
        assert_eq!(
            kms.calls(),
            [
                Call::Sign("arn:Rsa".into(), SignAlg::RsaPkcs1Sha256, 7),
                Call::Sign("arn:Ed25519".into(), SignAlg::Ed25519, 7),
                Call::Sign("arn:EcdsaP256".into(), SignAlg::EcdsaSha256, 7),
                Call::Mac("arn:Hmac".into(), MacAlg::HmacSha256, 7),
            ]
        );
        let got: Vec<_> = receipts
            .iter()
            .map(|r| (r.op, r.aws_request_id.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                (KmsOp::Sign, "rid-1"),
                (KmsOp::Sign, "rid-2"),
                (KmsOp::Sign, "rid-3"),
                (KmsOp::GenerateMac, "rid-4"),
            ]
        );
    }

    /// A key of the wrong kind for the operation is refused locally: KMS is never called and no receipt
    /// is written.
    #[tokio::test]
    async fn the_wrong_key_kind_never_reaches_kms() {
        let kms = RecordingKms::default();
        let mut receipts = vec![];
        assert!(matches!(
            sign(&kms, &kms_key(KeyKind::Hmac), b"m", &mut receipts).await,
            Err(KmsError::Local(_))
        ));
        for kind in [KeyKind::Rsa, KeyKind::Ed25519, KeyKind::EcdsaP256] {
            assert!(matches!(
                mac_sha256(&kms, &kms_key(kind), b"m", &mut receipts).await,
                Err(KmsError::Local(_))
            ));
        }
        let secret = SigningKey::Plaintext(PlainKey::Hmac(Zeroizing::new(b"k".to_vec())));
        assert!(matches!(
            sign(&kms, &secret, b"m", &mut receipts).await,
            Err(KmsError::Local(_))
        ));
        assert!(kms.calls().is_empty() && receipts.is_empty());
    }

    /// FORMATS §57.1 for `Sign`: a failed call that reached AWS keeps its receipt and its error code;
    /// one that never reached AWS, or a local failure, leaves none.
    #[tokio::test]
    async fn failed_sign_calls_keep_their_receipt() {
        let mut receipts = vec![KmsReceipt {
            op: KmsOp::GenerateMac,
            aws_request_id: "earlier".into(),
            client_nonce: new_client_nonce(),
        }];
        let failed = KmsError::Failed {
            receipt: KmsReceipt {
                op: KmsOp::Sign,
                aws_request_id: "rid-9".into(),
                client_nonce: new_client_nonce(),
            },
            code: "KMSInvalidStateException".into(),
        };
        let r = sign(
            &ScriptedKms(failed.clone()),
            &kms_key(KeyKind::EcdsaP256),
            b"m",
            &mut receipts,
        )
        .await;
        assert_eq!(r, Err(failed));
        for e in [
            KmsError::NotReached("dns".into()),
            KmsError::Local("odd".into()),
        ] {
            let r = sign(
                &ScriptedKms(e.clone()),
                &kms_key(KeyKind::Rsa),
                b"m",
                &mut receipts,
            )
            .await;
            assert_eq!(r, Err(e.clone()));
            let r = mac_sha256(
                &ScriptedKms(e.clone()),
                &kms_key(KeyKind::Hmac),
                b"m",
                &mut receipts,
            )
            .await;
            assert_eq!(r, Err(e));
        }
        let ids: Vec<_> = receipts.iter().map(|r| r.aws_request_id.as_str()).collect();
        assert_eq!(ids, ["earlier", "rid-9"], "appended, never replaced");
    }

    /// FORMATS §52.2: a pasted RSA key signs RSASSA-PKCS1-v1_5 SHA-256 locally (the same scheme as KMS
    /// `RSASSA_PKCS1_V1_5_SHA_256`): verifiable with the public key, modulus-length, deterministic.
    #[tokio::test]
    async fn pasted_rsa_keys_sign_pkcs1_v1_5_sha256() {
        let (kp, pkcs8) = rsa_2048();
        let key = pasted(KeyKind::Rsa, &pkcs8);
        let mut receipts = vec![];
        let msg = b"1700000000000GET/api/v3/order?symbol=BTCUSDT";
        let sig = sign(&NoKms, &key, msg, &mut receipts).await.unwrap();
        assert_eq!(sig.len(), 256);
        UnparsedPublicKey::new(
            &signature::RSA_PKCS1_2048_8192_SHA256,
            kp.public_key().as_ref(),
        )
        .verify(msg, &sig)
        .unwrap();
        assert!(
            UnparsedPublicKey::new(
                &signature::RSA_PSS_2048_8192_SHA256,
                kp.public_key().as_ref()
            )
            .verify(msg, &sig)
            .is_err(),
            "PKCS#1 v1.5, not PSS"
        );
        assert_eq!(sign(&NoKms, &key, msg, &mut receipts).await.unwrap(), sig);
        assert!(receipts.is_empty());
    }

    /// FORMATS §52.2: a pasted ECDSA P-256 key signs SHA-256 locally with a DER signature, the same
    /// encoding KMS `ECDSA_SHA_256` returns (not fixed-width r‖s).
    #[tokio::test]
    async fn pasted_ecdsa_p256_keys_sign_der_sha256() {
        let rng = SystemRandom::new();
        let alg = &signature::ECDSA_P256_SHA256_ASN1_SIGNING;
        let pkcs8 = signature::EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let kp = signature::EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref()).unwrap();
        let key = pasted(KeyKind::EcdsaP256, pkcs8.as_ref());
        let mut receipts = vec![];
        let sig = sign(&NoKms, &key, b"order", &mut receipts).await.unwrap();
        assert_eq!(sig[0], 0x30, "DER SEQUENCE");
        let public = kp.public_key().as_ref();
        UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, public)
            .verify(b"order", &sig)
            .unwrap();
        assert!(
            UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, public)
                .verify(b"order", &sig)
                .is_err()
        );
        assert!(receipts.is_empty());
    }

    /// A pasted Ed25519 key in PKCS#8 v1 (no public key, as `openssl genpkey` writes it) signs too.
    #[tokio::test]
    async fn pasted_ed25519_pkcs8_v1_keys_sign() {
        let kp = signature::Ed25519KeyPair::generate().unwrap();
        let v1 = kp.to_pkcs8v1().unwrap();
        let sig = sign(
            &NoKms,
            &pasted(KeyKind::Ed25519, v1.as_ref()),
            b"m",
            &mut vec![],
        )
        .await
        .unwrap();
        UnparsedPublicKey::new(&signature::ED25519, kp.public_key().as_ref())
            .verify(b"m", &sig)
            .unwrap();
    }

    /// Pasted key material that does not match its declared kind (another algorithm, another curve,
    /// junk, empty) is refused as a local error, with no receipt.
    #[tokio::test]
    async fn pasted_key_material_must_match_its_kind() {
        let rng = SystemRandom::new();
        let ed = signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let p256 = signature::EcdsaKeyPair::generate_pkcs8(
            &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &rng,
        )
        .unwrap();
        let p384 = signature::EcdsaKeyPair::generate_pkcs8(
            &signature::ECDSA_P384_SHA384_ASN1_SIGNING,
            &rng,
        )
        .unwrap();
        let (_, rsa) = rsa_2048();
        let junk = b"-----BEGIN PRIVATE KEY-----".to_vec();
        let cases: [(KeyKind, &[u8]); 10] = [
            (KeyKind::Rsa, ed.as_ref()),
            (KeyKind::Rsa, p256.as_ref()),
            (KeyKind::Rsa, &junk),
            (KeyKind::EcdsaP256, p384.as_ref()),
            (KeyKind::EcdsaP256, &rsa),
            (KeyKind::EcdsaP256, ed.as_ref()),
            (KeyKind::Ed25519, p256.as_ref()),
            (KeyKind::Ed25519, &rsa),
            (KeyKind::Ed25519, &junk),
            (KeyKind::Ed25519, &[]),
        ];
        let mut receipts = vec![];
        for (kind, material) in cases {
            assert!(
                matches!(
                    sign(&NoKms, &pasted(kind, material), b"m", &mut receipts).await,
                    Err(KmsError::Local(_))
                ),
                "{kind:?} with {} bytes",
                material.len()
            );
        }
        assert!(receipts.is_empty());
    }

    /// Debug output of an account never contains the pasted secret, private key bytes or passphrase.
    #[test]
    fn debug_never_prints_secrets() {
        let account = Account {
            api_key: "AK-public-id".into(),
            key: SigningKey::Plaintext(PlainKey::Hmac(Zeroizing::new(b"s3cr3t-hmac".to_vec()))),
            passphrase: Some(Zeroizing::new("hunter2-pass".into())),
        };
        for s in [format!("{account:?}"), format!("{account:#?}")] {
            assert!(s.contains("AK-public-id"), "{s}");
            assert!(!s.contains("s3cr3t") && !s.contains("hunter2"), "{s}");
        }
        let private = pasted(KeyKind::Ed25519, &[0xde, 0xad, 0xbe, 0xef]);
        let s = format!("{private:?}");
        assert!(
            !s.contains("222") && !s.to_lowercase().contains("dead"),
            "{s}"
        );
        let none = Account {
            api_key: "k".into(),
            key: kms_key(KeyKind::Hmac),
            passphrase: None,
        };
        assert!(
            format!("{none:?}").contains("arn:Hmac"),
            "the ARN is not secret"
        );
    }

    struct LostKms;
    impl KmsSigner for LostKms {
        async fn generate_mac(
            &self,
            _: &str,
            _: MacAlg,
            _: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            Err(KmsError::MaybeReached {
                receipt: KmsReceipt {
                    op: KmsOp::GenerateMac,
                    aws_request_id: String::new(),
                    client_nonce: "00112233445566778899aabbccddeeff".into(),
                },
                reason: "timeout after write".into(),
            })
        }
        async fn sign(
            &self,
            _: &str,
            _: SignAlg,
            _: &[u8],
        ) -> Result<(Vec<u8>, KmsReceipt), KmsError> {
            Err(KmsError::NotReached("connect refused".into()))
        }
    }

    /// FORMATS §61: a call whose answer was lost is still recorded, by nonce with an empty request id;
    /// a call that never left records nothing.
    #[tokio::test]
    async fn lost_answers_are_recorded_by_nonce() {
        let mut receipts = vec![];
        let k = SigningKey::Kms {
            key_arn: "arn:k".into(),
            kind: KeyKind::Hmac,
        };
        assert!(matches!(
            mac_sha256(&LostKms, &k, b"m", &mut receipts).await,
            Err(KmsError::MaybeReached { .. })
        ));
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].aws_request_id, "");
        assert_eq!(receipts[0].client_nonce, "00112233445566778899aabbccddeeff");
        let r = SigningKey::Kms {
            key_arn: "arn:r".into(),
            kind: KeyKind::Rsa,
        };
        assert!(sign(&LostKms, &r, b"m", &mut receipts).await.is_err());
        assert_eq!(receipts.len(), 1);
    }

    /// FORMATS §61 for `Sign`: a lost answer is recorded by nonce with an empty request id for every
    /// asymmetric key kind, appended after earlier receipts, and the error is passed through unchanged.
    #[tokio::test]
    async fn lost_sign_answers_are_recorded_by_nonce() {
        let lost = KmsError::MaybeReached {
            receipt: KmsReceipt {
                op: KmsOp::Sign,
                aws_request_id: String::new(),
                client_nonce: "ffeeddccbbaa99887766554433221100".into(),
            },
            reason: "reset after write".into(),
        };
        let mut receipts = vec![KmsReceipt {
            op: KmsOp::GenerateMac,
            aws_request_id: "earlier".into(),
            client_nonce: new_client_nonce(),
        }];
        for kind in [KeyKind::Rsa, KeyKind::Ed25519, KeyKind::EcdsaP256] {
            assert_eq!(
                sign(
                    &ScriptedKms(lost.clone()),
                    &kms_key(kind),
                    b"m",
                    &mut receipts
                )
                .await,
                Err(lost.clone()),
                "{kind:?}"
            );
        }
        assert_eq!(receipts.len(), 4);
        assert_eq!(receipts[0].aws_request_id, "earlier");
        for r in &receipts[1..] {
            assert_eq!(
                (r.op, r.aws_request_id.as_str(), r.client_nonce.as_str()),
                (KmsOp::Sign, "", "ffeeddccbbaa99887766554433221100")
            );
        }
        assert!(lost
            .to_string()
            .contains("ffeeddccbbaa99887766554433221100"));
    }

    /// FORMATS §61: nonces are fresh 128-bit values in lowercase hex.
    #[test]
    fn client_nonces_are_fresh_hex() {
        let (a, b) = (new_client_nonce(), new_client_nonce());
        assert_eq!(a.len(), 32);
        assert!(a
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
        assert_ne!(a, b);
    }

    /// Signed requests never print their header values or body (signatures, passphrases, JWTs).
    #[test]
    fn requests_debug_without_credentials() {
        let r = HttpRequest {
            method: "POST".into(),
            url: "https://api.example/v5/order/create?qty=1&signature=cafebabequery".into(),
            headers: vec![
                ("X-BAPI-SIGN".into(), "deadbeefsignature".into()),
                ("OK-ACCESS-PASSPHRASE".into(), "hunter2".into()),
            ],
            body: b"{\"secret\":1}".to_vec(),
        };
        let s = format!("{r:?}");
        assert!(
            s.contains("X-BAPI-SIGN") && s.contains("12 bytes") && s.contains("/v5/order/create")
        );
        for leak in ["deadbeef", "hunter2", "secret", "cafebabe", "qty=1"] {
            assert!(!s.contains(leak), "{leak} in {s}");
        }
    }
}
