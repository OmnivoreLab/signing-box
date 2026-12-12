//! KMS over JSON 1.1 (`POST /`, `X-Amz-Target: TrentService.<Op>`): Sign, GenerateMac, Decrypt
//! and GenerateDataKey with `Recipient`. Replies are parsed strictly: duplicate fields are refused
//! (serde derive), the key and algorithm KMS reports must be the ones asked for, and a
//! `Recipient` reply must carry `CiphertextForRecipient` and no `Plaintext`.

use crate::client::{call, Endpoint, ErrorFormat, ReplyMeta, Session};
use crate::http::{AwsHttp, CallError};
use crate::sigv4::Request;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// KMS replies are small; CiphertextForRecipient (CMS, RSA-2048) is ~1.5 KB.
pub const MAX_KMS_RESPONSE: usize = 16 * 1024;
/// KMS's own limit for `MessageType: RAW`.
pub const MAX_RAW_MESSAGE: usize = 4096;
/// User-Agent prefix; every KMS call appends ` nonce/<client nonce>` (FORMATS §61: the watcher
/// matches a CloudTrail event without a request id by this nonce).
pub const USER_AGENT: &str = "caphub-box-aws/0.1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningAlgorithm {
    RsassaPkcs1V15Sha256,
    EcdsaSha256,
    /// Pure Ed25519 (KMS `ED25519_SHA_512` with `MessageType: RAW`).
    Ed25519,
}

impl SigningAlgorithm {
    pub fn kms_name(self) -> &'static str {
        match self {
            Self::RsassaPkcs1V15Sha256 => "RSASSA_PKCS1_V1_5_SHA_256",
            Self::EcdsaSha256 => "ECDSA_SHA_256",
            Self::Ed25519 => "ED25519_SHA_512",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacAlgorithm {
    HmacSha256,
    /// Pasted HMAC_512 keys (keys-intake).
    HmacSha512,
}

impl MacAlgorithm {
    pub fn kms_name(self) -> &'static str {
        match self {
            Self::HmacSha256 => "HMAC_SHA_256",
            Self::HmacSha512 => "HMAC_SHA_512",
        }
    }

    /// The MAC length KMS returns for this algorithm.
    pub fn mac_len(self) -> usize {
        match self {
            Self::HmacSha256 => 32,
            Self::HmacSha512 => 64,
        }
    }
}

/// A `Recipient` for Decrypt/GenerateDataKey: the Nitro attestation document carrying the
/// one-time RSA-2048 public key (box-attest-seal builds it).
#[derive(Debug, Clone, Copy)]
pub struct Recipient<'a> {
    pub attestation_document: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    /// DER for ECDSA, raw for RSA and Ed25519, as KMS returns it.
    pub signature: Vec<u8>,
    pub meta: ReplyMeta,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mac {
    pub mac: Vec<u8>,
    pub meta: ReplyMeta,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientDecrypt {
    /// CMS EnvelopedData for the recipient key (box-attest-seal's strict parser opens it).
    pub ciphertext_for_recipient: Vec<u8>,
    pub key_id: String,
    pub meta: ReplyMeta,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientDataKey {
    pub ciphertext_blob: Vec<u8>,
    pub ciphertext_for_recipient: Vec<u8>,
    pub key_id: String,
    pub meta: ReplyMeta,
}

/// The KMS client for one endpoint (the private KMS interface endpoint; box-main binds the PQ TLS
/// profile to its host).
pub struct Kms<'a, H, S> {
    pub http: &'a H,
    pub session: &'a S,
    pub endpoint: &'a Endpoint,
}

fn b64(bytes: &[u8]) -> Value {
    Value::String(B64.encode(bytes))
}

fn unb64(meta: &ReplyMeta, field: &str, v: &str) -> Result<Vec<u8>, CallError> {
    B64.decode(v)
        .map_err(|_| malformed(meta, &format!("{field} is not base64")))
}

fn malformed(meta: &ReplyMeta, what: &str) -> CallError {
    CallError::Malformed {
        request_id: Some(meta.request_id.clone()),
        what: what.to_string(),
    }
}

fn context_json(ctx: &BTreeMap<String, String>) -> Value {
    Value::Object(
        ctx.iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect::<Map<_, _>>(),
    )
}

/// `arn:<partition>:kms:<region>:<12 digits>:key/<id>`: a full KMS key ARN (never an alias).
fn is_key_arn(a: &str) -> bool {
    let p: Vec<&str> = a.splitn(6, ':').collect();
    p.len() == 6
        && p[0] == "arn"
        && matches!(p[1], "aws" | "aws-cn" | "aws-us-gov")
        && p[2] == "kms"
        && !p[3].is_empty()
        && p[3]
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && p[4].len() == 12
        && p[4].bytes().all(|b| b.is_ascii_digit())
        && p[5].strip_prefix("key/").is_some_and(|id| {
            !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// For replies that only acknowledge a key the caller named by ARN (ScheduleKeyDeletion,
/// ImportKeyMaterial): AWS documents `KeyId` as the key ARN, but a bare key id naming the same
/// key is accepted too (aws-gate/LocalStack answers that way). Anything else is Malformed.
fn check_ack_key(meta: &ReplyMeta, asked_arn: &str, got: &str) -> Result<(), CallError> {
    let same_id = asked_arn
        .rsplit_once(":key/")
        .is_some_and(|(_, id)| !id.is_empty() && id == got);
    if got == asked_arn || same_id {
        Ok(())
    } else {
        Err(malformed(meta, "reply names a different key"))
    }
}

fn require_key_arn(a: &str) -> Result<(), CallError> {
    if is_key_arn(a) {
        Ok(())
    } else {
        Err(CallError::Transport(crate::http::TransportError::NotSent(
            "a full KMS key ARN is required".into(),
        )))
    }
}
/// KMS reports the key as its ARN. When the caller named an ARN, the reply must name the same.
fn check_key(meta: &ReplyMeta, asked: &str, got: &str) -> Result<(), CallError> {
    if asked.starts_with("arn:") && asked != got {
        return Err(malformed(meta, "reply names a different key"));
    }
    if got.is_empty() {
        return Err(malformed(meta, "reply names no key"));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct SignReply {
    key_id: String,
    signature: String,
    signing_algorithm: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct MacReply {
    key_id: String,
    mac: String,
    mac_algorithm: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DecryptReply {
    key_id: String,
    #[serde(default)]
    plaintext: Option<Value>,
    #[serde(default)]
    ciphertext_for_recipient: Option<String>,
    #[serde(default)]
    encryption_algorithm: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DataKeyReply {
    key_id: String,
    ciphertext_blob: String,
    #[serde(default)]
    plaintext: Option<Value>,
    #[serde(default)]
    ciphertext_for_recipient: Option<String>,
}

fn parse<T: for<'de> Deserialize<'de>>(meta: &ReplyMeta, body: &[u8]) -> Result<T, CallError> {
    serde_json::from_slice(body)
        .map_err(|e| malformed(meta, &format!("reply JSON: {:?}", e.classify())))
}

fn recipient_json(r: Recipient<'_>) -> Value {
    json!({"KeyEncryptionAlgorithm": "RSAES_OAEP_SHA_256", "AttestationDocument": b64(r.attestation_document)})
}

impl<H: AwsHttp, S: Session> Kms<'_, H, S> {
    async fn op(
        &self,
        op: &str,
        client_nonce: &str,
        body: Value,
    ) -> Result<(Vec<u8>, ReplyMeta), CallError> {
        if client_nonce.len() != 32
            || !client_nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(CallError::Transport(crate::http::TransportError::NotSent(
                "client nonce must be 32 lowercase hex".into(),
            )));
        }
        let req = Request {
            method: "POST",
            host: String::new(),
            path: "/".into(),
            query: vec![],
            headers: vec![
                ("content-type".into(), "application/x-amz-json-1.1".into()),
                ("x-amz-target".into(), format!("TrentService.{op}")),
            ],
            body: serde_json::to_vec(&body).expect("serializable"),
            max_response_bytes: MAX_KMS_RESPONSE,
            user_agent: Some(format!("{USER_AGENT} nonce/{client_nonce}")),
        };
        let (resp, meta) = call(
            self.http,
            self.session,
            self.endpoint,
            ErrorFormat::Json,
            req,
        )
        .await?;
        Ok((resp.body, meta))
    }

    /// KMS `Sign` (`MessageType: RAW`). `client_nonce` must be fresh for every ATTEMPT (FORMATS
    /// §61.1/§61.10): a retry or clock-skew re-sign draws a new one, or the watcher halts on the
    /// duplicate.
    pub async fn sign(
        &self,
        key_arn: &str,
        alg: SigningAlgorithm,
        message: &[u8],
        client_nonce: &str,
    ) -> Result<Signed, CallError> {
        if message.len() > MAX_RAW_MESSAGE || message.is_empty() {
            return Err(CallError::Transport(crate::http::TransportError::NotSent(
                "message size outside 1..=4096".into(),
            )));
        }
        let (body, meta) = self
            .op(
                "Sign",
                client_nonce,
                json!({"KeyId": key_arn, "Message": b64(message), "MessageType": "RAW", "SigningAlgorithm": alg.kms_name()}),
            )
            .await?;
        let r: SignReply = parse(&meta, &body)?;
        check_key(&meta, key_arn, &r.key_id)?;
        if r.signing_algorithm != alg.kms_name() {
            return Err(malformed(
                &meta,
                "reply names a different signing algorithm",
            ));
        }
        let signature = unb64(&meta, "Signature", &r.signature)?;
        if signature.is_empty() {
            return Err(malformed(&meta, "empty signature"));
        }
        Ok(Signed { signature, meta })
    }

    /// KMS `GenerateMac`. `client_nonce` must be fresh for every ATTEMPT (FORMATS §61.1/§61.10):
    /// a retry or clock-skew re-sign draws a new one, or the watcher halts on the duplicate.
    pub async fn generate_mac(
        &self,
        key_arn: &str,
        alg: MacAlgorithm,
        message: &[u8],
        client_nonce: &str,
    ) -> Result<Mac, CallError> {
        if message.len() > MAX_RAW_MESSAGE || message.is_empty() {
            return Err(CallError::Transport(crate::http::TransportError::NotSent(
                "message size outside 1..=4096".into(),
            )));
        }
        let (body, meta) = self
            .op(
                "GenerateMac",
                client_nonce,
                json!({"KeyId": key_arn, "Message": b64(message), "MacAlgorithm": alg.kms_name()}),
            )
            .await?;
        let r: MacReply = parse(&meta, &body)?;
        check_key(&meta, key_arn, &r.key_id)?;
        if r.mac_algorithm != alg.kms_name() {
            return Err(malformed(&meta, "reply names a different MAC algorithm"));
        }
        let mac = unb64(&meta, "Mac", &r.mac)?;
        if mac.len() != alg.mac_len() {
            return Err(malformed(
                &meta,
                "MAC has the wrong length for its algorithm",
            ));
        }
        Ok(Mac { mac, meta })
    }

    /// Decrypt for a recipient: KMS returns the plaintext only inside CiphertextForRecipient.
    pub async fn decrypt_for_recipient(
        &self,
        key_arn: &str,
        ciphertext_blob: &[u8],
        encryption_context: &BTreeMap<String, String>,
        recipient: Recipient<'_>,
        client_nonce: &str,
    ) -> Result<RecipientDecrypt, CallError> {
        let (body, meta) = self
            .op(
                "Decrypt",
                client_nonce,
                json!({
                    "KeyId": key_arn,
                    "CiphertextBlob": b64(ciphertext_blob),
                    "EncryptionContext": context_json(encryption_context),
                    "EncryptionAlgorithm": "SYMMETRIC_DEFAULT",
                    "Recipient": recipient_json(recipient),
                }),
            )
            .await?;
        let r: DecryptReply = parse(&meta, &body)?;
        check_key(&meta, key_arn, &r.key_id)?;
        if matches!(r.plaintext, Some(ref v) if !v.is_null()) {
            return Err(malformed(&meta, "Plaintext present in a Recipient reply"));
        }
        if r.encryption_algorithm
            .as_deref()
            .is_some_and(|a| a != "SYMMETRIC_DEFAULT")
        {
            return Err(malformed(
                &meta,
                "reply names a different encryption algorithm",
            ));
        }
        let cfr = r
            .ciphertext_for_recipient
            .ok_or_else(|| malformed(&meta, "CiphertextForRecipient missing"))?;
        let ciphertext_for_recipient = unb64(&meta, "CiphertextForRecipient", &cfr)?;
        if ciphertext_for_recipient.is_empty() {
            return Err(malformed(&meta, "empty CiphertextForRecipient"));
        }
        Ok(RecipientDecrypt {
            ciphertext_for_recipient,
            key_id: r.key_id,
            meta,
        })
    }

    /// GenerateDataKey (AES_256) for a recipient: the plaintext key comes only inside
    /// CiphertextForRecipient.
    pub async fn generate_data_key_for_recipient(
        &self,
        key_arn: &str,
        encryption_context: &BTreeMap<String, String>,
        recipient: Recipient<'_>,
        client_nonce: &str,
    ) -> Result<RecipientDataKey, CallError> {
        let (body, meta) = self
            .op(
                "GenerateDataKey",
                client_nonce,
                json!({
                    "KeyId": key_arn,
                    "KeySpec": "AES_256",
                    "EncryptionContext": context_json(encryption_context),
                    "Recipient": recipient_json(recipient),
                }),
            )
            .await?;
        let r: DataKeyReply = parse(&meta, &body)?;
        check_key(&meta, key_arn, &r.key_id)?;
        if matches!(r.plaintext, Some(ref v) if !v.is_null()) {
            return Err(malformed(&meta, "Plaintext present in a Recipient reply"));
        }
        let ciphertext_blob = unb64(&meta, "CiphertextBlob", &r.ciphertext_blob)?;
        let cfr = r
            .ciphertext_for_recipient
            .ok_or_else(|| malformed(&meta, "CiphertextForRecipient missing"))?;
        let ciphertext_for_recipient = unb64(&meta, "CiphertextForRecipient", &cfr)?;
        if ciphertext_blob.is_empty() || ciphertext_for_recipient.is_empty() {
            return Err(malformed(&meta, "empty ciphertext"));
        }
        Ok(RecipientDataKey {
            ciphertext_blob,
            ciphertext_for_recipient,
            key_id: r.key_id,
            meta,
        })
    }

    // ---- Key management for keys-intake (FORMATS §52, §55, §61.12, §70.10) ----
    // Same rules as the calls above: a fresh client nonce per ATTEMPT, sent at most once, never
    // retried; keys named only by full key ARN (refused unsent otherwise). An AWS error keeps its
    // bare code (e.g. KMSInvalidStateException, NotFoundException) and request id.

    /// KMS `CreateKey` with `BypassPolicyLockoutSafetyCheck` (§50.9). `origin_external`: an
    /// `EXTERNAL` key awaiting imported material. Returns the new key's ARN exactly as KMS reports
    /// it; a reply without one is Malformed with its request id kept (the key may exist: §61.12).
    pub async fn create_key(
        &self,
        key_spec: &str,
        key_usage: &str,
        origin_external: bool,
        policy: &str,
        tags: &[(String, String)],
        client_nonce: &str,
    ) -> Result<(String, ReplyMeta), CallError> {
        let plain = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        };
        if !plain(key_spec) || !plain(key_usage) || policy.is_empty() || tags.len() > 50 {
            return Err(CallError::Transport(crate::http::TransportError::NotSent(
                "bad CreateKey arguments".into(),
            )));
        }
        let tags: Vec<Value> = tags
            .iter()
            .map(|(k, v)| json!({"TagKey": k, "TagValue": v}))
            .collect();
        let (body, meta) = self
            .op(
                "CreateKey",
                client_nonce,
                json!({
                    "KeySpec": key_spec,
                    "KeyUsage": key_usage,
                    "Origin": if origin_external { "EXTERNAL" } else { "AWS_KMS" },
                    "Policy": policy,
                    "BypassPolicyLockoutSafetyCheck": true,
                    "Tags": tags,
                }),
            )
            .await?;
        let v: Value = parse(&meta, &body)?;
        let arn = v["KeyMetadata"]["Arn"]
            .as_str()
            .filter(|a| is_key_arn(a))
            .ok_or_else(|| malformed(&meta, "CreateKey reply has no key ARN"))?
            .to_string();
        Ok((arn, meta))
    }

    /// KMS `GetPublicKey`: the key's DER SubjectPublicKeyInfo.
    pub async fn get_public_key(
        &self,
        key_arn: &str,
        client_nonce: &str,
    ) -> Result<(Vec<u8>, ReplyMeta), CallError> {
        require_key_arn(key_arn)?;
        let (body, meta) = self
            .op("GetPublicKey", client_nonce, json!({"KeyId": key_arn}))
            .await?;
        let v: Value = parse(&meta, &body)?;
        check_key(&meta, key_arn, v["KeyId"].as_str().unwrap_or(""))?;
        let pk = unb64(&meta, "PublicKey", v["PublicKey"].as_str().unwrap_or(""))?;
        if pk.is_empty() {
            return Err(malformed(&meta, "empty public key"));
        }
        Ok((pk, meta))
    }

    /// KMS `GetParametersForImport` with an RSA_4096 wrapping key. `wrapping_alg` is
    /// `RSAES_OAEP_SHA_256` or `RSA_AES_KEY_WRAP_SHA_256`. Returns (wrapping public key DER,
    /// import token).
    pub async fn get_parameters_for_import(
        &self,
        key_arn: &str,
        wrapping_alg: &str,
        client_nonce: &str,
    ) -> Result<(Vec<u8>, Vec<u8>, ReplyMeta), CallError> {
        require_key_arn(key_arn)?;
        if !["RSAES_OAEP_SHA_256", "RSA_AES_KEY_WRAP_SHA_256"].contains(&wrapping_alg) {
            return Err(CallError::Transport(crate::http::TransportError::NotSent(
                "unsupported wrapping algorithm".into(),
            )));
        }
        let (body, meta) = self
            .op(
                "GetParametersForImport",
                client_nonce,
                json!({"KeyId": key_arn, "WrappingAlgorithm": wrapping_alg, "WrappingKeySpec": "RSA_4096"}),
            )
            .await?;
        let v: Value = parse(&meta, &body)?;
        check_key(&meta, key_arn, v["KeyId"].as_str().unwrap_or(""))?;
        let pk = unb64(&meta, "PublicKey", v["PublicKey"].as_str().unwrap_or(""))?;
        let token = unb64(
            &meta,
            "ImportToken",
            v["ImportToken"].as_str().unwrap_or(""),
        )?;
        if pk.is_empty() || token.is_empty() {
            return Err(malformed(&meta, "empty wrapping key or import token"));
        }
        Ok((pk, token, meta))
    }

    /// KMS `ImportKeyMaterial`, never expiring (`KEY_MATERIAL_DOES_NOT_EXPIRE`).
    pub async fn import_key_material(
        &self,
        key_arn: &str,
        import_token: &[u8],
        encrypted_material: &[u8],
        client_nonce: &str,
    ) -> Result<ReplyMeta, CallError> {
        require_key_arn(key_arn)?;
        if import_token.is_empty() || encrypted_material.is_empty() {
            return Err(CallError::Transport(crate::http::TransportError::NotSent(
                "empty import token or material".into(),
            )));
        }
        let (body, meta) = self
            .op(
                "ImportKeyMaterial",
                client_nonce,
                json!({"KeyId": key_arn, "ImportToken": b64(import_token), "EncryptedKeyMaterial": b64(encrypted_material), "ExpirationModel": "KEY_MATERIAL_DOES_NOT_EXPIRE"}),
            )
            .await?;
        let v: Value = parse(&meta, &body)?;
        if let Some(k) = v["KeyId"].as_str() {
            check_ack_key(&meta, key_arn, k)?;
        }
        Ok(meta)
    }

    /// KMS `ScheduleKeyDeletion` with the 30-day window (§61.12, §67.8). A key already pending
    /// deletion answers `KMSInvalidStateException`, kept as `CallError::Aws` for the caller.
    pub async fn schedule_key_deletion(
        &self,
        key_arn: &str,
        client_nonce: &str,
    ) -> Result<ReplyMeta, CallError> {
        require_key_arn(key_arn)?;
        let (body, meta) = self
            .op(
                "ScheduleKeyDeletion",
                client_nonce,
                json!({"KeyId": key_arn, "PendingWindowInDays": 30}),
            )
            .await?;
        let v: Value = parse(&meta, &body)?;
        if let Some(k) = v["KeyId"].as_str() {
            check_ack_key(&meta, key_arn, k)?;
        }
        Ok(meta)
    }

    /// Read-only `DescribeKey` for the key's `KeyState` (§70.10 re-drive). `NotFoundException`
    /// stays `CallError::Aws`.
    pub async fn describe_key_state(
        &self,
        key_arn: &str,
        client_nonce: &str,
    ) -> Result<(String, ReplyMeta), CallError> {
        require_key_arn(key_arn)?;
        let (body, meta) = self
            .op("DescribeKey", client_nonce, json!({"KeyId": key_arn}))
            .await?;
        let v: Value = parse(&meta, &body)?;
        check_key(
            &meta,
            key_arn,
            v["KeyMetadata"]["Arn"].as_str().unwrap_or(""),
        )?;
        let state = v["KeyMetadata"]["KeyState"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| malformed(&meta, "DescribeKey reply has no KeyState"))?;
        Ok((state.to_string(), meta))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{AwsResponse, TransportError};
    use crate::sigv4::{Credentials, Scope, SignedRequest};
    use std::sync::Mutex;
    use zeroize::Zeroizing;

    struct Fake {
        reply: Mutex<Option<Result<AwsResponse, TransportError>>>,
        seen: Mutex<Vec<SignedRequest>>,
    }

    impl AwsHttp for Fake {
        async fn send(&self, req: SignedRequest) -> Result<AwsResponse, TransportError> {
            self.seen.lock().unwrap().push(req);
            self.reply.lock().unwrap().take().expect("one call")
        }
    }

    struct Sess;
    impl Session for Sess {
        fn credentials(&self) -> Option<Credentials> {
            Some(Credentials {
                access_key_id: "ASIATEST".into(),
                secret_access_key: Zeroizing::new("secret".into()),
                session_token: Some(Zeroizing::new("tok".into())),
            })
        }
        fn signing_time_ms(&self) -> i64 {
            1_440_938_160_000
        }
    }

    const N: &str = "0123456789abcdef0123456789abcdef";
    const ARN: &str =
        "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";

    fn ok(body: Value) -> Result<AwsResponse, TransportError> {
        Ok(AwsResponse {
            status: 200,
            headers: vec![
                ("x-amzn-requestid".into(), "rid-ok".into()),
                ("date".into(), "Sun, 30 Aug 2015 12:36:00 GMT".into()),
            ],
            body: serde_json::to_vec(&body).unwrap(),
        })
    }

    fn fake(r: Result<AwsResponse, TransportError>) -> Fake {
        Fake {
            reply: Mutex::new(Some(r)),
            seen: Mutex::new(vec![]),
        }
    }

    fn ep() -> Endpoint {
        Endpoint {
            host: "kms.eu-central-1.amazonaws.com".into(),
            scope: Scope {
                region: "eu-central-1".into(),
                service: "kms".into(),
            },
        }
    }

    fn run<F: std::future::Future>(f: F) -> F::Output {
        // The futures here never pend (the fake answers at once), so one poll finishes them.
        let mut f = std::pin::pin!(f);
        let waker = std::task::Waker::noop();
        match f.as_mut().poll(&mut std::task::Context::from_waker(waker)) {
            std::task::Poll::Ready(v) => v,
            std::task::Poll::Pending => panic!("fake future pended"),
        }
    }

    #[test]
    fn sign_request_and_reply() {
        let h = fake(ok(
            json!({"KeyId": ARN, "Signature": B64.encode([1, 2, 3]), "SigningAlgorithm": "ED25519_SHA_512"}),
        ));
        let e = ep();
        let kms = Kms {
            http: &h,
            session: &Sess,
            endpoint: &e,
        };
        let s = run(kms.sign(ARN, SigningAlgorithm::Ed25519, b"msg", N)).unwrap();
        assert_eq!(s.signature, [1, 2, 3]);
        assert_eq!(
            s.meta,
            ReplyMeta {
                request_id: "rid-ok".into(),
                server_time_ms: Some(1_440_938_160_000)
            }
        );
        let req = &h.seen.lock().unwrap()[0];
        let hd = |k: &str| {
            req.headers
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(hd("x-amz-target"), Some("TrentService.Sign"));
        assert_eq!(hd("host"), Some("kms.eu-central-1.amazonaws.com"));
        assert_eq!(hd("x-amz-security-token"), Some("tok"));
        assert_eq!(
            hd("user-agent"),
            Some("caphub-box-aws/0.1 nonce/0123456789abcdef0123456789abcdef")
        );
        assert!(
            !hd("authorization").unwrap().contains("user-agent"),
            "user-agent is not signed"
        );
        assert!(hd("authorization")
            .unwrap()
            .contains("/eu-central-1/kms/aws4_request"));
        let sent: Value = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(
            sent,
            json!({"KeyId": ARN, "Message": B64.encode(b"msg"), "MessageType": "RAW", "SigningAlgorithm": "ED25519_SHA_512"})
        );
        assert_eq!(req.max_response_bytes, MAX_KMS_RESPONSE);
    }

    #[test]
    fn sign_reply_refusals() {
        let e = ep();
        for (body, why) in [
            (
                json!({"KeyId": "arn:aws:kms:eu-central-1:111122223333:key/other", "Signature": "AQ==", "SigningAlgorithm": "ED25519_SHA_512"}),
                "key",
            ),
            (
                json!({"KeyId": ARN, "Signature": "AQ==", "SigningAlgorithm": "ECDSA_SHA_256"}),
                "algorithm",
            ),
            (
                json!({"KeyId": ARN, "Signature": "!!", "SigningAlgorithm": "ED25519_SHA_512"}),
                "base64",
            ),
            (
                json!({"KeyId": ARN, "Signature": "", "SigningAlgorithm": "ED25519_SHA_512"}),
                "empty",
            ),
            (
                json!({"KeyId": ARN, "SigningAlgorithm": "ED25519_SHA_512"}),
                "missing",
            ),
        ] {
            let h = fake(ok(body));
            let r = run(Kms {
                http: &h,
                session: &Sess,
                endpoint: &e,
            }
            .sign(ARN, SigningAlgorithm::Ed25519, b"m", N));
            assert!(
                matches!(
                    r,
                    Err(CallError::Malformed {
                        request_id: Some(_),
                        ..
                    })
                ),
                "{why}: {r:?}"
            );
        }
        // Duplicate field: serde derive refuses it.
        let h = fake(Ok(AwsResponse {
            status: 200,
            headers: vec![("x-amzn-requestid".into(), "r".into())],
            body: format!(r#"{{"KeyId":"{ARN}","Signature":"AQ==","Signature":"Ag==","SigningAlgorithm":"ED25519_SHA_512"}}"#).into_bytes(),
        }));
        assert!(matches!(
            run(Kms {
                http: &h,
                session: &Sess,
                endpoint: &e
            }
            .sign(ARN, SigningAlgorithm::Ed25519, b"m", N)),
            Err(CallError::Malformed { .. })
        ));
        // Oversized message: refused before anything is sent.
        let h = fake(ok(json!({})));
        let big = vec![0u8; MAX_RAW_MESSAGE + 1];
        assert!(matches!(
            run(Kms {
                http: &h,
                session: &Sess,
                endpoint: &e
            }
            .sign(ARN, SigningAlgorithm::Ed25519, &big, N)),
            Err(CallError::Transport(TransportError::NotSent(_)))
        ));
        assert!(h.seen.lock().unwrap().is_empty());
    }

    #[test]
    fn errors_and_request_ids() {
        let e = ep();
        let h = fake(Ok(AwsResponse {
            status: 400,
            headers: vec![("x-amzn-requestid".into(), "rid-err".into())],
            body: br#"{"__type":"com.amazonaws.kms#IncorrectKeyException","message":"no"}"#
                .to_vec(),
        }));
        let r = run(Kms {
            http: &h,
            session: &Sess,
            endpoint: &e,
        }
        .generate_mac(ARN, MacAlgorithm::HmacSha256, b"m", N));
        match r {
            Err(CallError::Aws(a)) => assert_eq!(
                (a.code.as_str(), a.request_id.as_deref()),
                ("IncorrectKeyException", Some("rid-err"))
            ),
            other => panic!("{other:?}"),
        }
        let h = fake(Err(TransportError::MaybeSent("reset".into())));
        let r = run(Kms {
            http: &h,
            session: &Sess,
            endpoint: &e,
        }
        .generate_mac(ARN, MacAlgorithm::HmacSha256, b"m", N));
        assert_eq!(
            r,
            Err(CallError::Transport(TransportError::MaybeSent(
                "reset".into()
            )))
        );
        // 200 without a request id is not a usable reply (nothing to record).
        let h = fake(Ok(AwsResponse {
            status: 200,
            headers: vec![],
            body: b"{}".to_vec(),
        }));
        let r = run(Kms {
            http: &h,
            session: &Sess,
            endpoint: &e,
        }
        .generate_mac(ARN, MacAlgorithm::HmacSha256, b"m", N));
        assert!(matches!(
            r,
            Err(CallError::Malformed {
                request_id: None,
                ..
            })
        ));
    }

    #[test]
    fn client_nonce_format_enforced() {
        let e = ep();
        for bad in [
            "",
            "0123456789ABCDEF0123456789abcdef",
            "0123456789abcdef",
            "0123456789abcdef0123456789abcdeg",
            "0123456789abcdef0123456789abcdef0",
        ] {
            let h = fake(ok(json!({})));
            let r = run(Kms {
                http: &h,
                session: &Sess,
                endpoint: &e,
            }
            .generate_mac(ARN, MacAlgorithm::HmacSha256, b"m", bad));
            assert!(
                matches!(r, Err(CallError::Transport(TransportError::NotSent(_)))),
                "{bad:?}"
            );
            assert!(
                h.seen.lock().unwrap().is_empty(),
                "nothing sent for {bad:?}"
            );
        }
    }

    // keys-intake key management: request shape, reply parsing, full ARNs only (unsent
    // otherwise), AWS errors kept with their code and request id.
    #[test]
    fn key_management_ops() {
        let e = ep();
        let target_body = |h: &Fake| {
            let req = &h.seen.lock().unwrap()[0];
            let t = req
                .headers
                .iter()
                .find(|(n, _)| n == "x-amz-target")
                .map(|(_, v)| v.clone())
                .unwrap();
            (t, serde_json::from_slice::<Value>(&req.body).unwrap())
        };
        let kms = |h| Kms {
            http: h,
            session: &Sess,
            endpoint: &e,
        };

        // CreateKey: bypass lockout, origin, tags; the ARN as KMS gave it.
        let h = fake(ok(json!({"KeyMetadata": {"Arn": ARN, "KeyId": "x"}})));
        let tags = [("pb:key_ref".to_string(), "ab".to_string())];
        let (arn, meta) =
            run(kms(&h).create_key("ECC_NIST_P256", "SIGN_VERIFY", true, "{}", &tags, N)).unwrap();
        assert_eq!((arn.as_str(), meta.request_id.as_str()), (ARN, "rid-ok"));
        let (t, b) = target_body(&h);
        assert_eq!(t, "TrentService.CreateKey");
        assert_eq!(b["BypassPolicyLockoutSafetyCheck"], true);
        assert_eq!(b["Origin"], "EXTERNAL");
        assert_eq!(
            b["Tags"],
            json!([{"TagKey": "pb:key_ref", "TagValue": "ab"}])
        );
        // No ARN in the reply: Malformed, request id kept (the key may exist, §61.12).
        let h = fake(ok(json!({"KeyMetadata": {"KeyId": "x"}})));
        match run(kms(&h).create_key("HMAC_512", "GENERATE_VERIFY_MAC", false, "{}", &[], N)) {
            Err(CallError::Malformed { request_id, .. }) => {
                assert_eq!(request_id.as_deref(), Some("rid-ok"))
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(target_body(&h).1["Origin"], "AWS_KMS");

        // GetPublicKey.
        let h = fake(ok(
            json!({"KeyId": ARN, "PublicKey": B64.encode([1, 2, 3])}),
        ));
        assert_eq!(run(kms(&h).get_public_key(ARN, N)).unwrap().0, [1, 2, 3]);
        // GetParametersForImport: RSA_4096 wrapping key, allowed algorithms only.
        let h = fake(ok(
            json!({"KeyId": ARN, "PublicKey": B64.encode([4]), "ImportToken": B64.encode([5])}),
        ));
        let (pk, tok, _) =
            run(kms(&h).get_parameters_for_import(ARN, "RSA_AES_KEY_WRAP_SHA_256", N)).unwrap();
        assert_eq!((pk, tok), (vec![4], vec![5]));
        assert_eq!(target_body(&h).1["WrappingKeySpec"], "RSA_4096");
        // ImportKeyMaterial: never expires.
        let h = fake(ok(json!({"KeyId": ARN})));
        run(kms(&h).import_key_material(ARN, b"t", b"m", N)).unwrap();
        assert_eq!(
            target_body(&h).1["ExpirationModel"],
            "KEY_MATERIAL_DOES_NOT_EXPIRE"
        );
        // ScheduleKeyDeletion: 30 days; KMSInvalidStateException stays an AWS error.
        let h = fake(ok(json!({"KeyId": ARN, "PendingWindowInDays": 30})));
        run(kms(&h).schedule_key_deletion(ARN, N)).unwrap();
        assert_eq!(target_body(&h).1["PendingWindowInDays"], 30);
        let h = fake(Ok(AwsResponse {
            status: 400,
            headers: vec![("x-amzn-requestid".into(), "rid-st".into())],
            body: br#"{"__type":"com.amazonaws.kms#KMSInvalidStateException","message":"pending"}"#
                .to_vec(),
        }));
        match run(kms(&h).schedule_key_deletion(ARN, N)) {
            Err(CallError::Aws(a)) => assert_eq!(
                (a.code.as_str(), a.request_id.as_deref()),
                ("KMSInvalidStateException", Some("rid-st"))
            ),
            other => panic!("{other:?}"),
        }
        // An acknowledgement may name the key by its bare id (aws-gate), but only the same key.
        let id = ARN.rsplit_once(":key/").unwrap().1;
        let h = fake(ok(json!({"KeyId": id})));
        run(Kms {
            http: &h,
            session: &Sess,
            endpoint: &e,
        }
        .schedule_key_deletion(ARN, N))
        .unwrap();
        let h = fake(ok(json!({"KeyId": "another-id"})));
        assert!(matches!(
            run(Kms {
                http: &h,
                session: &Sess,
                endpoint: &e
            }
            .schedule_key_deletion(ARN, N)),
            Err(CallError::Malformed { .. })
        ));
        // DescribeKey state.
        let h = fake(ok(
            json!({"KeyMetadata": {"Arn": ARN, "KeyState": "PendingImport"}}),
        ));
        assert_eq!(
            run(kms(&h).describe_key_state(ARN, N)).unwrap().0,
            "PendingImport"
        );
        let h = fake(ok(json!({"KeyMetadata": {"Arn": ARN}})));
        assert!(matches!(
            run(kms(&h).describe_key_state(ARN, N)),
            Err(CallError::Malformed { .. })
        ));
        // A reply naming another key is Malformed.
        let h = fake(ok(
            json!({"KeyId": "arn:aws:kms:eu-central-1:111122223333:key/other", "PublicKey": B64.encode([1])}),
        ));
        assert!(matches!(
            run(kms(&h).get_public_key(ARN, N)),
            Err(CallError::Malformed { .. })
        ));

        // Full key ARNs only, refused unsent; bad wrapping algorithm or CreateKey args unsent.
        for bad in [
            "alias/x",
            "k",
            "arn:aws:kms:eu-central-1:111122223333:alias/x",
            "arn:aws:kms:eu-central-1:1111:key/k",
        ] {
            let h = fake(ok(json!({})));
            assert!(run(Kms {
                http: &h,
                session: &Sess,
                endpoint: &e
            }
            .get_public_key(bad, N))
            .is_err());
            assert!(run(Kms {
                http: &h,
                session: &Sess,
                endpoint: &e
            }
            .schedule_key_deletion(bad, N))
            .is_err());
            assert!(run(Kms {
                http: &h,
                session: &Sess,
                endpoint: &e
            }
            .describe_key_state(bad, N))
            .is_err());
            assert!(h.seen.lock().unwrap().is_empty(), "{bad}: unsent");
        }
        let h = fake(ok(json!({})));
        assert!(run(kms(&h).get_parameters_for_import(ARN, "RSAES_PKCS1_V1_5", N)).is_err());
        assert!(run(kms(&h).create_key("ecc", "SIGN_VERIFY", false, "{}", &[], N)).is_err());
        assert!(run(kms(&h).import_key_material(ARN, b"", b"m", N)).is_err());
        // qa advisory: >50 tags, an empty policy, a bad ARN on import, odd partitions/regions.
        let many: Vec<(String, String)> = (0..51).map(|i| (format!("k{i}"), "v".into())).collect();
        assert!(
            run(kms(&h).create_key("HMAC_256", "GENERATE_VERIFY_MAC", false, "{}", &many, N))
                .is_err()
        );
        assert!(
            run(kms(&h).create_key("HMAC_256", "GENERATE_VERIFY_MAC", false, "", &[], N)).is_err()
        );
        assert!(run(kms(&h).import_key_material("alias/x", b"t", b"m", N)).is_err());
        for bad in [
            "arn:awsx:kms:eu-central-1:111122223333:key/k",
            "arn:aws:kms:EU-central-1:111122223333:key/k",
            "arn:aws:kms:eu central-1:111122223333:key/k",
        ] {
            assert!(run(kms(&h).get_public_key(bad, N)).is_err(), "{bad}");
        }
        assert!(is_key_arn(
            "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/k"
        ));
        assert!(h.seen.lock().unwrap().is_empty());
    }

    // HMAC-SHA-512 (pasted HMAC_512 keys): 64-byte MAC; a 32-byte one is Malformed.
    #[test]
    fn hmac_sha512() {
        let e = ep();
        for (len, good) in [(64, true), (32, false)] {
            let h = fake(ok(
                json!({"KeyId": ARN, "Mac": B64.encode(vec![7u8; len]), "MacAlgorithm": "HMAC_SHA_512"}),
            ));
            let r = run(Kms {
                http: &h,
                session: &Sess,
                endpoint: &e,
            }
            .generate_mac(ARN, MacAlgorithm::HmacSha512, b"m", N));
            assert_eq!(r.is_ok(), good, "{len}");
        }
    }

    #[test]
    fn mac_length_checked() {
        let e = ep();
        let h = fake(ok(
            json!({"KeyId": ARN, "Mac": B64.encode([7u8; 32]), "MacAlgorithm": "HMAC_SHA_256"}),
        ));
        assert_eq!(
            run(Kms {
                http: &h,
                session: &Sess,
                endpoint: &e
            }
            .generate_mac(ARN, MacAlgorithm::HmacSha256, b"m", N))
            .unwrap()
            .mac,
            [7u8; 32]
        );
        let h = fake(ok(
            json!({"KeyId": ARN, "Mac": B64.encode([7u8; 31]), "MacAlgorithm": "HMAC_SHA_256"}),
        ));
        assert!(run(Kms {
            http: &h,
            session: &Sess,
            endpoint: &e
        }
        .generate_mac(ARN, MacAlgorithm::HmacSha256, b"m", N))
        .is_err());
    }

    #[test]
    fn recipient_calls() {
        let e = ep();
        let ctx = BTreeMap::from([("purpose".to_string(), "box-keys".to_string())]);
        let doc = [9u8; 8];
        let h = fake(ok(
            json!({"KeyId": ARN, "CiphertextBlob": B64.encode([1u8; 4]), "CiphertextForRecipient": B64.encode([2u8; 4]), "KeySpec": "AES_256"}),
        ));
        let r = run(Kms {
            http: &h,
            session: &Sess,
            endpoint: &e,
        }
        .generate_data_key_for_recipient(
            ARN,
            &ctx,
            Recipient {
                attestation_document: &doc,
            },
            N,
        ))
        .unwrap();
        assert_eq!(
            (r.ciphertext_blob, r.ciphertext_for_recipient),
            (vec![1u8; 4], vec![2u8; 4])
        );
        let sent: Value = serde_json::from_slice(&h.seen.lock().unwrap()[0].body).unwrap();
        assert_eq!(
            sent["Recipient"],
            json!({"KeyEncryptionAlgorithm": "RSAES_OAEP_SHA_256", "AttestationDocument": B64.encode(doc)})
        );
        assert_eq!(sent["EncryptionContext"], json!({"purpose": "box-keys"}));
        assert_eq!(sent["KeySpec"], "AES_256");

        // A Recipient reply with Plaintext is refused (it must only come wrapped for the enclave).
        let h = fake(ok(
            json!({"KeyId": ARN, "Plaintext": "AQ==", "CiphertextForRecipient": "Ag=="}),
        ));
        let r = run(Kms {
            http: &h,
            session: &Sess,
            endpoint: &e,
        }
        .decrypt_for_recipient(
            ARN,
            b"ct",
            &ctx,
            Recipient {
                attestation_document: &doc,
            },
            N,
        ));
        assert!(matches!(r, Err(CallError::Malformed { .. })));
        let h = fake(ok(
            json!({"KeyId": ARN, "Plaintext": null, "CiphertextForRecipient": "Ag==", "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"}),
        ));
        let r = run(Kms {
            http: &h,
            session: &Sess,
            endpoint: &e,
        }
        .decrypt_for_recipient(
            ARN,
            b"ct",
            &ctx,
            Recipient {
                attestation_document: &doc,
            },
            N,
        ))
        .unwrap();
        assert_eq!(r.ciphertext_for_recipient, [2]);
        let h = fake(ok(json!({"KeyId": ARN})));
        assert!(run(Kms {
            http: &h,
            session: &Sess,
            endpoint: &e
        }
        .decrypt_for_recipient(
            ARN,
            b"ct",
            &ctx,
            Recipient {
                attestation_document: &doc
            },
            N
        ))
        .is_err());
    }
}

#[cfg(test)]
mod audit {
    use super::*;
    use crate::audit_fake::*;
    use crate::http::TransportError;

    const N: &str = "0123456789abcdef0123456789abcdef";
    const ARN: &str = "arn:aws:kms:eu-central-1:111122223333:key/k";
    fn ok(v: Value) -> Q {
        Q::new(vec![Ok(resp(
            200,
            &[("x-amzn-requestid", "rid")],
            &v.to_string(),
        ))])
    }
    fn rec<'a>() -> Recipient<'a> {
        Recipient {
            attestation_document: b"doc",
        }
    }
    fn ctx() -> BTreeMap<String, String> {
        BTreeMap::new()
    }
    fn malformed(r: &Result<impl std::fmt::Debug, CallError>) -> bool {
        matches!(
            r,
            Err(CallError::Malformed {
                request_id: Some(_),
                ..
            })
        )
    }

    #[test]
    fn gap_gdk_refusals() {
        let e = ep("kms");
        let good =
            json!({"KeyId": ARN, "CiphertextBlob": "AQ==", "CiphertextForRecipient": "Ag=="});
        let cases = [
            ("plaintext", {
                let mut v = good.clone();
                v["Plaintext"] = json!("AQ==");
                v
            }),
            ("empty plaintext", {
                let mut v = good.clone();
                v["Plaintext"] = json!("");
                v
            }),
            ("plaintext object", {
                let mut v = good.clone();
                v["Plaintext"] = json!({});
                v
            }),
            ("other key", {
                let mut v = good.clone();
                v["KeyId"] = json!("arn:aws:kms:eu-central-1:111122223333:key/x");
                v
            }),
            ("no cfr", {
                let mut v = good.clone();
                v.as_object_mut().unwrap().remove("CiphertextForRecipient");
                v
            }),
            ("empty blob", {
                let mut v = good.clone();
                v["CiphertextBlob"] = json!("");
                v
            }),
            ("empty cfr", {
                let mut v = good.clone();
                v["CiphertextForRecipient"] = json!("");
                v
            }),
            ("bad b64", {
                let mut v = good.clone();
                v["CiphertextBlob"] = json!("!!");
                v
            }),
            ("cfr null", {
                let mut v = good.clone();
                v["CiphertextForRecipient"] = Value::Null;
                v
            }),
        ];
        for (why, body) in cases {
            let q = ok(body);
            let r = run(Kms {
                http: &q,
                session: &Sess(true),
                endpoint: &e,
            }
            .generate_data_key_for_recipient(ARN, &ctx(), rec(), N));
            assert!(malformed(&r), "{why}: {r:?}");
        }
        let q = ok(good);
        assert!(run(Kms {
            http: &q,
            session: &Sess(true),
            endpoint: &e
        }
        .generate_data_key_for_recipient(ARN, &ctx(), rec(), N))
        .is_ok());
    }

    #[test]
    fn gap_decrypt_refusals() {
        let e = ep("kms");
        let good = json!({"KeyId": ARN, "CiphertextForRecipient": "Ag==", "EncryptionAlgorithm": "SYMMETRIC_DEFAULT"});
        let cases = [
            ("other key", {
                let mut v = good.clone();
                v["KeyId"] = json!("arn:other");
                v
            }),
            ("empty key", {
                let mut v = good.clone();
                v["KeyId"] = json!("");
                v
            }),
            ("other alg", {
                let mut v = good.clone();
                v["EncryptionAlgorithm"] = json!("RSAES_OAEP_SHA_256");
                v
            }),
            ("plaintext", {
                let mut v = good.clone();
                v["Plaintext"] = json!("AQ==");
                v
            }),
            ("dup cfr", json!(null)),
        ];
        for (why, body) in cases {
            let q = if why == "dup cfr" {
                Q::new(vec![Ok(resp(
                    200,
                    &[("x-amzn-requestid", "rid")],
                    &format!(
                        r#"{{"KeyId":"{ARN}","CiphertextForRecipient":"Ag==","CiphertextForRecipient":"Aw=="}}"#
                    ),
                ))])
            } else {
                ok(body)
            };
            let r = run(Kms {
                http: &q,
                session: &Sess(true),
                endpoint: &e,
            }
            .decrypt_for_recipient(ARN, b"ct", &ctx(), rec(), N));
            assert!(malformed(&r), "{why}: {r:?}");
        }
    }

    // PROBE: Decrypt accepts an empty CiphertextForRecipient (GenerateDataKey refuses it).
    #[test]
    fn want_decrypt_empty_cfr_refused() {
        let e = ep("kms");
        let q = ok(json!({"KeyId": ARN, "CiphertextForRecipient": ""}));
        let r = run(Kms {
            http: &q,
            session: &Sess(true),
            endpoint: &e,
        }
        .decrypt_for_recipient(ARN, b"ct", &ctx(), rec(), N));
        assert!(malformed(&r), "{r:?}");
    }

    #[test]
    fn gap_mac_echo_and_bounds() {
        let e = ep("kms");
        for body in [
            json!({"KeyId": "arn:other", "Mac": B64.encode([0u8; 32]), "MacAlgorithm": "HMAC_SHA_256"}),
            json!({"KeyId": ARN, "Mac": B64.encode([0u8; 32]), "MacAlgorithm": "HMAC_SHA_512"}),
            json!({"KeyId": ARN, "Mac": B64.encode([0u8; 33]), "MacAlgorithm": "HMAC_SHA_256"}),
        ] {
            let q = ok(body.clone());
            let r = run(Kms {
                http: &q,
                session: &Sess(true),
                endpoint: &e,
            }
            .generate_mac(ARN, MacAlgorithm::HmacSha256, b"m", N));
            assert!(malformed(&r), "{body}");
        }
        for m in [&b""[..], &[0u8; MAX_RAW_MESSAGE + 1][..]] {
            let q = ok(json!({}));
            let r = run(Kms {
                http: &q,
                session: &Sess(true),
                endpoint: &e,
            }
            .generate_mac(ARN, MacAlgorithm::HmacSha256, m, N));
            assert!(matches!(
                r,
                Err(CallError::Transport(TransportError::NotSent(_)))
            ));
            assert!(q.seen().is_empty());
        }
        let q = ok(json!({}));
        let r = run(Kms {
            http: &q,
            session: &Sess(true),
            endpoint: &e,
        }
        .sign(ARN, SigningAlgorithm::Ed25519, b"", N));
        assert!(matches!(
            r,
            Err(CallError::Transport(TransportError::NotSent(_)))
        ));
        assert!(q.seen().is_empty());
        // Exactly MAX_RAW_MESSAGE is allowed.
        let q =
            ok(json!({"KeyId": ARN, "Signature": "AQ==", "SigningAlgorithm": "ED25519_SHA_512"}));
        assert!(run(Kms {
            http: &q,
            session: &Sess(true),
            endpoint: &e
        }
        .sign(ARN, SigningAlgorithm::Ed25519, &[0u8; MAX_RAW_MESSAGE], N))
        .is_ok());
    }

    #[test]
    fn gap_nonce_checked_on_every_op() {
        let e = ep("kms");
        fn k<'a>(q: &'a Q, e: &'a Endpoint) -> Kms<'a, Q, Sess> {
            Kms {
                http: q,
                session: &Sess(true),
                endpoint: e,
            }
        }
        let bad = "0123456789ABCDEF0123456789ABCDEF";
        let q = ok(json!({}));
        assert!(run(k(&q, &e).sign(ARN, SigningAlgorithm::Ed25519, b"m", bad)).is_err());
        assert!(run(k(&q, &e).decrypt_for_recipient(ARN, b"c", &ctx(), rec(), bad)).is_err());
        assert!(run(k(&q, &e).generate_data_key_for_recipient(ARN, &ctx(), rec(), bad)).is_err());
        assert!(q.seen().is_empty());
    }

    // Documents current behaviour: when the caller names a key by alias/id (not an ARN), any
    // non-empty KeyId in the reply is accepted.
    #[test]
    fn probe_alias_keyid_accepts_any_reply_key() {
        let e = ep("kms");
        let q = ok(
            json!({"KeyId": "arn:aws:kms:x:1:key/anything", "Mac": B64.encode([0u8; 32]), "MacAlgorithm": "HMAC_SHA_256"}),
        );
        let r = run(Kms {
            http: &q,
            session: &Sess(true),
            endpoint: &e,
        }
        .generate_mac("alias/mine", MacAlgorithm::HmacSha256, b"m", N));
        assert!(r.is_ok());
    }
}
