//! The box version's own keys, sealed with KMS Recipient (FORMATS §26).
//!
//! First boot of a box version: [`create_and_seal`] makes the login authority (P-256), the
//! keys-page / box TLS key (P-256) and the record-key seed (ML-DSA-65 ξ), and seals them as
//! `envelope::SealedBoxKeys` for `sealed/<pcr0>/box-keys-<n:04>.json` (numbered, §53.8). Later boots:
//! [`unseal_first`] over the numbered files.
//!
//! §26.3: KMS is always called with the sealing-key ARN the caller passes from the box image
//! (configuration covered by PCR0), never with `kms_key_arn` from the stored file.
//! §26.2: the file's `context.pcr0` must equal this box's own measured PCR0, and that context is
//! both the KMS EncryptionContext and the AES-GCM AAD.
//!
//! Every KMS call is returned (on success and on failure) so box-main can write `KmsCall`
//! records once the record key is up (FORMATS §8).

use crate::attest::{startup_check, Attester};
use crate::cms::open_ciphertext_for_recipient;
use crate::login::{create_ca_cert, LoginAuthority};
use crate::seal::{
    aead_open, aead_seal, new_client_nonce, KmsCallMade, KmsFailure, KmsOp, KmsReach,
    KmsRecipientPort, Recipient, RecipientKey, SealError,
};
use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use pb_formats::canonical::canonical_bytes;
use pb_formats::envelope::{SealContext, SealedBoxKeys};
use pb_formats::{B64u, FORMAT_VERSION};
use std::collections::BTreeMap;
use std::fmt;
use zeroize::Zeroizing;

pub const SEAL_KIND: &str = "box-seal";
pub const SEAL_ALG: &str = "AES-256-GCM";
/// Private plaintext layout (FORMATS §26.1: private to this crate).
const PLAINTEXT_MAGIC: &[u8] = b"caphub-box-keys-v1\n";

/// The unsealed keys. Never logged (Debug is redacted), never leave the box.
pub struct BoxKeys {
    /// ECDSA P-256 PKCS#8 v1: the login authority (IAM Roles Anywhere trust anchor key).
    pub login_authority_pkcs8: Zeroizing<Vec<u8>>,
    /// ECDSA P-256 PKCS#8 v1: the attested TLS key (keys page and mutual TLS).
    pub tls_key_pkcs8: Zeroizing<Vec<u8>>,
    /// ML-DSA-65 seed ξ for box-records' `RecordKey::from_seed`.
    pub record_seed: Zeroizing<[u8; 32]>,
    /// The login authority's CA certificate (FORMATS §37.2), made once and kept as exact bytes:
    /// what the managers register as the Roles Anywhere trust anchor. Public.
    pub login_ca_cert_der: Vec<u8>,
}

impl fmt::Debug for BoxKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BoxKeys { <redacted> }")
    }
}

/// A failed seal/unseal still reports the KMS calls it made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealFailure {
    pub error: SealError,
    pub kms_calls: Vec<KmsCallMade>,
}

impl fmt::Display for SealFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({} KMS call(s))", self.error, self.kms_calls.len())
    }
}

impl std::error::Error for SealFailure {}

fn fail(error: SealError, kms_calls: Vec<KmsCallMade>) -> SealFailure {
    SealFailure { error, kms_calls }
}

fn new_p256_pkcs8() -> Result<Zeroizing<Vec<u8>>, SealError> {
    let k = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING)
        .map_err(|_| SealError::Crypto("P-256 keygen"))?;
    Ok(Zeroizing::new(
        k.to_pkcs8v1()
            .map_err(|_| SealError::Crypto("P-256 pkcs8"))?
            .as_ref()
            .to_vec(),
    ))
}

impl BoxKeys {
    /// New keys for a box version with this PCR0, including the login authority's CA certificate.
    pub fn generate(pcr0_hex: &str, now_ms: i64) -> Result<Self, SealError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        aws_lc_rs::rand::fill(&mut seed[..]).map_err(|_| SealError::Crypto("rng"))?;
        let login = new_p256_pkcs8()?;
        let ca = create_ca_cert(&login, pcr0_hex, now_ms)
            .map_err(|_| SealError::Crypto("login authority CA certificate"))?;
        Ok(BoxKeys {
            login_authority_pkcs8: login,
            tls_key_pkcs8: new_p256_pkcs8()?,
            record_seed: seed,
            login_ca_cert_der: ca,
        })
    }

    /// The login authority, ready to issue hourly session certificates.
    pub fn login_authority(&self) -> Result<LoginAuthority, SealError> {
        LoginAuthority::new(&self.login_authority_pkcs8, &self.login_ca_cert_der)
            .map_err(|_| SealError::Crypto("login authority CA does not match its key"))
    }

    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let parts = [
            &self.login_authority_pkcs8[..],
            &self.tls_key_pkcs8[..],
            &self.record_seed[..],
            &self.login_ca_cert_der[..],
        ];
        // Sized up front: a growing Vec would free unwiped copies of the key bytes.
        let total = PLAINTEXT_MAGIC.len() + parts.iter().map(|p| 2 + p.len()).sum::<usize>();
        let mut out = Zeroizing::new(Vec::with_capacity(total));
        out.extend_from_slice(PLAINTEXT_MAGIC);
        for part in parts {
            out.extend_from_slice(&(part.len() as u16).to_be_bytes());
            out.extend_from_slice(part);
        }
        debug_assert_eq!(out.capacity(), total);
        out
    }

    fn decode(b: &[u8]) -> Result<Self, SealError> {
        let bad = || SealError::Crypto("sealed plaintext malformed");
        let mut rest = b.strip_prefix(PLAINTEXT_MAGIC).ok_or_else(bad)?;
        let mut take = || -> Result<Zeroizing<Vec<u8>>, SealError> {
            if rest.len() < 2 {
                return Err(bad());
            }
            let n = u16::from_be_bytes([rest[0], rest[1]]) as usize;
            if rest.len() < 2 + n {
                return Err(bad());
            }
            let v = Zeroizing::new(rest[2..2 + n].to_vec());
            rest = &rest[2 + n..];
            Ok(v)
        };
        let login = take()?;
        let tls = take()?;
        let seed = take()?;
        let ca = take()?;
        if !rest.is_empty() || seed.len() != 32 {
            return Err(bad());
        }
        for k in [&login, &tls] {
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, k)
                .map_err(|_| SealError::Crypto("sealed key is not P-256"))?;
        }
        let mut s = Zeroizing::new([0u8; 32]);
        s.copy_from_slice(&seed);
        let keys = BoxKeys {
            login_authority_pkcs8: login,
            tls_key_pkcs8: tls,
            record_seed: s,
            login_ca_cert_der: ca.to_vec(),
        };
        keys.login_authority()?;
        Ok(keys)
    }
}

fn own_context(attester: &dyn Attester) -> Result<SealContext, SealError> {
    let pcrs = startup_check(attester)?;
    Ok(SealContext {
        kind: SEAL_KIND.into(),
        pcr0: pcrs.hex(0).ok_or(SealError::Crypto("no PCR0"))?,
    })
}

fn kms_context(c: &SealContext) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("pb:kind".to_string(), c.kind.clone()),
        ("pb:pcr0".to_string(), c.pcr0.clone()),
    ])
}

fn aad(c: &SealContext) -> Result<Vec<u8>, SealError> {
    canonical_bytes(c).map_err(|_| SealError::Crypto("canonical SealContext"))
}

fn kms_failed(
    op: KmsOp,
    key_id: &str,
    client_nonce: &str,
    e: KmsFailure,
    calls: &mut Vec<KmsCallMade>,
) -> SealError {
    // `Answered` needs a request id; a port that claims it without one is treated as MaybeReached.
    let reach = match (e.reach, &e.request_id) {
        (_, Some(_)) => KmsReach::Answered,
        (KmsReach::Answered, None) => KmsReach::MaybeReached,
        (r, None) => r,
    };
    calls.push(KmsCallMade {
        op,
        key_id: key_id.into(),
        request_id: e.request_id.clone(),
        ok: false,
        client_nonce: client_nonce.into(),
        reach,
    });
    SealError::Kms {
        op,
        request_id: e.request_id,
        code: e.code,
        message: e.message,
    }
}

fn kms_ok(
    op: KmsOp,
    key_id: &str,
    client_nonce: &str,
    request_id: &str,
    calls: &mut Vec<KmsCallMade>,
) {
    calls.push(KmsCallMade {
        op,
        key_id: key_id.into(),
        request_id: Some(request_id.into()),
        ok: true,
        client_nonce: client_nonce.into(),
        reach: KmsReach::Answered,
    });
}

/// KMS `Decrypt` + Recipient for `blob` with the image's ARN (§26.3), a fresh one-time key and a
/// fresh attestation document; returns the 32-byte data key. Every call is appended to `calls`.
async fn kms_decrypt_data_key(
    port: &impl KmsRecipientPort,
    attester: &(dyn Attester + Sync),
    sealing_key_arn: &str,
    blob: &[u8],
    ctx: &SealContext,
    calls: &mut Vec<KmsCallMade>,
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let rk = RecipientKey::generate()?;
    let doc = rk.attestation_document(attester)?;
    let cn = new_client_nonce()?;
    let reply = port
        .decrypt(
            sealing_key_arn,
            blob,
            &kms_context(ctx),
            Recipient {
                attestation_document: &doc,
            },
            &cn,
        )
        .await
        .map_err(|e| kms_failed(KmsOp::Decrypt, sealing_key_arn, &cn, e, calls))?;
    kms_ok(
        KmsOp::Decrypt,
        sealing_key_arn,
        &cn,
        &reply.request_id,
        calls,
    );
    if reply.key_id != sealing_key_arn {
        return Err(SealError::KeyIdMismatch {
            op: KmsOp::Decrypt,
            request_id: reply.request_id,
        });
    }
    open_ciphertext_for_recipient(&rk, &reply.ciphertext_for_recipient)
}

/// First boot of a box version: make the keys and seal them. The caller writes the returned
/// object to [`sealed_object_key`] with [`next_sealed_number`] and `If-None-Match: *` (§53.8).
///
/// Before sealing, the data key from `GenerateDataKey` is confirmed by a KMS `Decrypt` of its
/// `CiphertextBlob`: CMS replies are not authenticated, so this proves the key really belongs to
/// the sealing key (one extra, recorded KMS call per box version).
///
/// **Not cancel-safe:** the `KmsCallMade` records come back only with the result. Dropping this
/// future mid-call (e.g. on a timeout) loses the records of calls that may have reached KMS
/// (FORMATS §61.1); box-main must drive it to completion.
pub async fn create_and_seal(
    port: &impl KmsRecipientPort,
    attester: &(dyn Attester + Sync),
    sealing_key_arn: &str,
) -> Result<(SealedBoxKeys, BoxKeys, Vec<KmsCallMade>), SealFailure> {
    let mut calls = vec![];
    let ctx = own_context(attester).map_err(|e| fail(e, vec![]))?;
    let rk = RecipientKey::generate().map_err(|e| fail(e, vec![]))?;
    let doc = rk
        .attestation_document(attester)
        .map_err(|e| fail(e, vec![]))?;
    let result: Result<(SealedBoxKeys, BoxKeys), SealError> = async {
        let cn = new_client_nonce()?;
        let reply = port
            .generate_data_key(
                sealing_key_arn,
                &kms_context(&ctx),
                Recipient {
                    attestation_document: &doc,
                },
                &cn,
            )
            .await
            .map_err(|e| kms_failed(KmsOp::GenerateDataKey, sealing_key_arn, &cn, e, &mut calls))?;
        kms_ok(
            KmsOp::GenerateDataKey,
            sealing_key_arn,
            &cn,
            &reply.request_id,
            &mut calls,
        );
        if reply.key_id != sealing_key_arn {
            return Err(SealError::KeyIdMismatch {
                op: KmsOp::GenerateDataKey,
                request_id: reply.request_id,
            });
        }
        // FORMATS §64.5: the login-authority CA is dated from trusted now, from an AWS response
        // received in this step (this reply's Date), never from the host clock.
        let now_ms = reply.server_time_ms.ok_or(SealError::Crypto(
            "GenerateDataKey reply has no Date to date the login CA (FORMATS §64.5)",
        ))?;
        let keys = BoxKeys::generate(&ctx.pcr0, now_ms)?;
        let dk = open_ciphertext_for_recipient(&rk, &reply.ciphertext_for_recipient)?;
        let check = kms_decrypt_data_key(
            port,
            attester,
            sealing_key_arn,
            &reply.ciphertext_blob,
            &ctx,
            &mut calls,
        )
        .await?;
        if aws_lc_rs::constant_time::verify_slices_are_equal(&dk, &check).is_err() {
            return Err(SealError::Crypto(
                "data key does not round-trip through KMS",
            ));
        }
        let (nonce, ct) = aead_seal(&dk, &aad(&ctx)?, &keys.encode())?;
        let sealed = SealedBoxKeys {
            v: FORMAT_VERSION,
            alg: SEAL_ALG.into(),
            kms_key_arn: sealing_key_arn.into(),
            encrypted_data_key: B64u::encode(&reply.ciphertext_blob),
            nonce: B64u::encode(&nonce),
            context: ctx.clone(),
            ciphertext: B64u::encode(&ct),
        };
        Ok((sealed, keys))
    }
    .await;
    match result {
        Ok((sealed, keys)) => Ok((sealed, keys, calls)),
        Err(e) => Err(fail(e, calls)),
    }
}

/// Upper bounds for a stored sealed file, checked before KMS is asked (§53.8). A KMS
/// CiphertextBlob for a 256-bit data key is a few hundred bytes; the sealed plaintext is a few KiB.
pub const MAX_SEALED_BLOB_LEN: usize = 6144;
pub const MAX_SEALED_CIPHERTEXT_LEN: usize = 8192;

/// A sealed file that passed the local checks: (own context, KMS blob, AES-GCM nonce, ciphertext).
type Checked = (SealContext, Vec<u8>, Vec<u8>, Vec<u8>);

/// Where a pre-check failed: the box itself (stop) or the file (skip).
enum Precheck {
    Box(SealError),
    File(SealError),
}

/// Local checks on one stored file, before any KMS call.
fn precheck(attester: &dyn Attester, file: &SealedBoxKeys) -> Result<Checked, Precheck> {
    let ctx = own_context(attester).map_err(Precheck::Box)?;
    let bad = |m: &'static str| Precheck::File(SealError::Crypto(m));
    if file.v != FORMAT_VERSION || file.alg != SEAL_ALG {
        return Err(bad("sealed file: unknown version or algorithm"));
    }
    // §26.2: the file must be for this box version.
    if file.context != ctx {
        return Err(bad("sealed file context is not this box's PCR0"));
    }
    let blob = file
        .encrypted_data_key
        .decode()
        .map_err(|_| bad("sealed file: encrypted_data_key"))?;
    let nonce = file.nonce.decode().map_err(|_| bad("sealed file: nonce"))?;
    let ct = file
        .ciphertext
        .decode()
        .map_err(|_| bad("sealed file: ciphertext"))?;
    if blob.is_empty() || blob.len() > MAX_SEALED_BLOB_LEN {
        return Err(bad("sealed file: encrypted_data_key size"));
    }
    if nonce.len() != 12 {
        return Err(bad("sealed file: nonce must be 12 bytes"));
    }
    if ct.len() < 16 || ct.len() > MAX_SEALED_CIPHERTEXT_LEN {
        return Err(bad("sealed file: ciphertext size"));
    }
    Ok((ctx, blob, nonce, ct))
}

/// Open the AES-GCM layer and the plaintext with a data key KMS returned.
fn open_with_key(
    dk: &[u8],
    ctx: &SealContext,
    nonce: &[u8],
    ct: &[u8],
) -> Result<BoxKeys, SealError> {
    let pt = aead_open(dk, nonce, &aad(ctx)?, ct)?;
    BoxKeys::decode(&pt)
}

/// Open one sealed file (see [`unseal_first`] for the numbered set). `sealing_key_arn` comes from
/// the box image.
///
/// **Not cancel-safe:** the `KmsCallMade` records come back only with the result. Dropping this
/// future mid-call (e.g. on a timeout) loses the records of calls that may have reached KMS
/// (FORMATS §61.1); box-main must drive it to completion.
pub async fn unseal(
    port: &impl KmsRecipientPort,
    attester: &(dyn Attester + Sync),
    sealing_key_arn: &str,
    file: &SealedBoxKeys,
) -> Result<(BoxKeys, Vec<KmsCallMade>), SealFailure> {
    let (ctx, blob, nonce, ct) = precheck(attester, file).map_err(|p| match p {
        Precheck::Box(e) | Precheck::File(e) => fail(e, vec![]),
    })?;
    let mut calls = vec![];
    // §26.3: KeyId from the image, never `file.kms_key_arn`.
    let result: Result<BoxKeys, SealError> = async {
        let dk =
            kms_decrypt_data_key(port, attester, sealing_key_arn, &blob, &ctx, &mut calls).await?;
        open_with_key(&dk, &ctx, &nonce, &ct)
    }
    .await;
    match result {
        Ok(k) => Ok((k, calls)),
        Err(e) => Err(fail(e, calls)),
    }
}

// ---- Numbered sealed files (FORMATS §53.8, amends §26.1) ----

/// Sealed-file numbers. 32 bits, so the space cannot be exhausted by planting a few files.
pub type SealedNumber = u32;

/// S3 key of sealed file number `n` (n ≥ 1) for a box version: `sealed/<pcr0>/box-keys-<n:04>.json`.
pub fn sealed_object_key(pcr0_hex: &str, n: SealedNumber) -> String {
    format!("sealed/{pcr0_hex}/box-keys-{n:04}.json")
}

/// Strict inverse of [`sealed_object_key`]: the number only if the key is exactly the canonical
/// form (≥ 1, at least four digits, no extra leading zeros). Anything else is not a sealed file
/// of this version and must be alarmed, not tried.
pub fn parse_sealed_object_key(pcr0_hex: &str, key: &str) -> Option<SealedNumber> {
    let prefix = format!("sealed/{pcr0_hex}/box-keys-");
    let digits = key.strip_prefix(&prefix)?.strip_suffix(".json")?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: SealedNumber = digits.parse().ok()?;
    (n >= 1 && format!("{n:04}") == digits).then_some(n)
}

/// The number for a new sealed file: one past the highest existing; if that overflows, the lowest
/// unused number. Never reuses a number, and one planted file can't exhaust the space.
pub fn next_sealed_number(existing: &[SealedNumber]) -> Option<SealedNumber> {
    let Some(max) = existing.iter().copied().max() else {
        return Some(1);
    };
    if let Some(n) = max.checked_add(1) {
        return Some(n);
    }
    let used: std::collections::BTreeSet<SealedNumber> = existing.iter().copied().collect();
    (1..=SealedNumber::MAX).find(|n| !used.contains(n))
}

/// What fetching one stored sealed file gave (FORMATS §67.7, amends §64.1). The caller classifies the
/// download; [`unseal_first`] skips only faults of the object itself and **stops** on anything
/// transient, because skipping a genuine file could lead to a second sealing.
#[derive(Debug, Clone)]
pub enum CandidateFile {
    /// Fetched and parsed.
    Parsed(SealedBoxKeys),
    /// A fault of the object that a genuine box-written file can't cause: S3 answered 400 (e.g.
    /// foreign or SSE-C encryption) or 404 (vanished while deletes are denied), its declared size is
    /// over the cap, or it doesn't parse. Skipped, with an alarm.
    ObjectFault(String),
    /// Anything else: a 403, another 4xx, a 5xx, throttling, a timeout, a possibly-sent request.
    /// Stops the step, which is retried later; never a reason to seal anew.
    Transient(String),
    // No variant for several versions: per FORMATS §64.1 (final) the caller fetches the key's
    // OLDEST version (first written wins; writes are create-only) and raises an alarm. Stopping
    // would give anyone able to add a version a permanent kill switch.
}

/// One stored sealed file: its number (from [`parse_sealed_object_key`]) and what fetching it gave.
#[derive(Debug, Clone)]
pub struct SealedCandidate {
    pub n: SealedNumber,
    pub file: CandidateFile,
}

/// A sealed file that was skipped because it does not unseal for this box (alarm, §53.8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub n: SealedNumber,
    /// Bounded and free of control characters (safe to log).
    pub reason: String,
}

/// The result of [`unseal_first`].
#[derive(Debug)]
pub struct Unsealed {
    pub n: SealedNumber,
    pub keys: BoxKeys,
    /// Every KMS call made, across all candidates tried (for KmsCall records).
    pub kms_calls: Vec<KmsCallMade>,
    /// Files tried before the one that unsealed; each must be alarmed.
    pub skipped: Vec<Skipped>,
}

/// Why [`unseal_first`] found no usable file.
#[derive(Debug)]
pub enum UnsealFirstError {
    /// No candidate could be this version's genuine file (none exist, or each was refused for a
    /// reason that only a non-genuine file can cause). The caller seals [`next_sealed_number`].
    NoUsableFile {
        kms_calls: Vec<KmsCallMade>,
        skipped: Vec<Skipped>,
    },
    /// Stop: the box, KMS or the transport failed, or a genuine data key was decrypted but no
    /// file opened, or too many candidates reached KMS. Never seal anew after this; retry later
    /// and alarm.
    Stopped {
        failure: Box<SealFailure>,
        kms_calls: Vec<KmsCallMade>,
        skipped: Vec<Skipped>,
    },
}

/// KMS errors that only a file which isn't ours can cause: its blob belongs to another key or
/// isn't a ciphertext. Everything else (throttling, internal errors, AccessDenied, a disabled
/// key, no answer) says nothing about the file and must stop, never skip.
pub const FILE_REFUSAL_CODES: [&str; 2] = ["InvalidCiphertextException", "IncorrectKeyException"];

fn safe_reason(s: &str) -> String {
    s.chars()
        .take(200)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Try the candidates in **number order** and use the first that unseals under the image's
/// sealing key with this box's own PCR0 context (§53.8).
///
/// Skipped (alarm): unparseable, another version's context, a bad field or size, KMS refusing the
/// blob as not belonging to the key ([`FILE_REFUSAL_CODES`]), or a file whose AES-GCM layer or
/// plaintext fails after KMS accepted its blob. Stopped: anything about the box, KMS or the
/// transport; a genuine data key decrypted but no file opened. There is deliberately no cap on
/// how many candidates reach KMS (FORMATS §53.8): a flood of planted files only slows a boot (each
/// is alarmed), and a cap would turn that into a way to stop the box.
///
/// Caller duties: list `sealed/<pcr0>/` and parse names with [`parse_sealed_object_key`] (alarm on
/// anything else); refuse a key with more than one S3 version (§13.1); write a new file only after
/// [`UnsealFirstError::NoUsableFile`], with `If-None-Match: *`; on a 412, list again and call this
/// again — never move on to another number.
///
/// **Not cancel-safe:** the `KmsCallMade` records come back only with the result. Dropping this
/// future mid-call (e.g. on a timeout) loses the records of calls that may have reached KMS
/// (FORMATS §61.1); box-main must drive it to completion.
pub async fn unseal_first(
    port: &impl KmsRecipientPort,
    attester: &(dyn Attester + Sync),
    sealing_key_arn: &str,
    candidates: &[SealedCandidate],
) -> Result<Unsealed, UnsealFirstError> {
    let mut order: Vec<&SealedCandidate> = candidates.iter().collect();
    order.sort_by_key(|c| c.n);
    let mut kms_calls = vec![];
    let mut skipped = vec![];
    let mut genuine_key_seen = false;
    let stop = |error: SealError, kms_calls: Vec<KmsCallMade>, skipped: Vec<Skipped>| {
        let failure = Box::new(fail(error, kms_calls.clone()));
        UnsealFirstError::Stopped {
            failure,
            kms_calls,
            skipped,
        }
    };
    for c in order {
        let file = match &c.file {
            CandidateFile::Parsed(f) => f,
            CandidateFile::ObjectFault(e) => {
                skipped.push(Skipped {
                    n: c.n,
                    reason: safe_reason(&format!("object fault: {e}")),
                });
                continue;
            }
            // §67.7: a transient download failure stops the step (retried later); it is never
            // skipped, or a genuine file could be resealed.
            CandidateFile::Transient(e) => {
                return Err(stop(
                    SealError::Fetch(safe_reason(&format!("file {} transient: {e}", c.n))),
                    kms_calls,
                    skipped,
                ))
            }
        };
        let (ctx, blob, nonce, ct) = match precheck(attester, file) {
            Ok(x) => x,
            Err(Precheck::Box(e)) => return Err(stop(e, kms_calls, skipped)),
            Err(Precheck::File(e)) => {
                skipped.push(Skipped {
                    n: c.n,
                    reason: safe_reason(&e.to_string()),
                });
                continue;
            }
        };
        // §26.3: KeyId from the image, never `file.kms_key_arn`.
        let dk = match kms_decrypt_data_key(
            port,
            attester,
            sealing_key_arn,
            &blob,
            &ctx,
            &mut kms_calls,
        )
        .await
        {
            Ok(dk) => dk,
            Err(e) => {
                let file_refusal = matches!(&e, SealError::Kms { request_id: Some(_), code: Some(code), .. }
                    if FILE_REFUSAL_CODES.contains(&code.as_str()));
                if !file_refusal {
                    return Err(stop(e, kms_calls, skipped));
                }
                skipped.push(Skipped {
                    n: c.n,
                    reason: safe_reason(&e.to_string()),
                });
                continue;
            }
        };
        // KMS accepted the blob under the image key with our own context: the data key is genuine.
        genuine_key_seen = true;
        match open_with_key(&dk, &ctx, &nonce, &ct) {
            Ok(keys) => {
                return Ok(Unsealed {
                    n: c.n,
                    keys,
                    kms_calls,
                    skipped,
                })
            }
            Err(e) => skipped.push(Skipped {
                n: c.n,
                reason: safe_reason(&format!("decrypted but did not open: {e}")),
            }),
        }
    }
    if genuine_key_seen {
        // A genuine data key exists, so this version was sealed: never seal again.
        return Err(stop(
            SealError::Crypto("a genuine data key decrypted but no sealed file opened"),
            kms_calls,
            skipped,
        ));
    }
    Err(UnsealFirstError::NoUsableFile { kms_calls, skipped })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attest::{AttestError, AttestRequest, PcrSet};
    use crate::cms::build::Spec;
    use crate::seal::{DataKeyReply, DecryptReply};
    use std::sync::{Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};

    /// RefCell-shaped wrapper that is Sync (the port's futures must be Send).
    #[derive(Default)]
    struct RefCell<T>(RwLock<T>);
    impl<T> RefCell<T> {
        fn borrow(&self) -> RwLockReadGuard<'_, T> {
            self.0.read().unwrap()
        }
        fn borrow_mut(&self) -> RwLockWriteGuard<'_, T> {
            self.0.write().unwrap()
        }
    }

    /// Cell-shaped wrapper that is Sync.
    #[derive(Default)]
    struct Cell<T>(Mutex<T>);
    impl<T: Copy> Cell<T> {
        fn get(&self) -> T {
            *self.0.lock().unwrap()
        }
        fn set(&self, v: T) {
            *self.0.lock().unwrap() = v;
        }
    }

    /// Drive a seal/unseal call: the fake KMS never pends.
    fn block<F: std::future::Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        match f
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
        {
            std::task::Poll::Ready(v) => v,
            std::task::Poll::Pending => panic!("fake KMS pended"),
        }
    }

    const ARN: &str = "arn:aws:kms:eu-central-1:111111111111:key/sealing";
    const NOW: i64 = 1_796_600_000_000;

    /// Attester that hands out documents whose `public_key` the fake KMS can read back.
    struct A(u8);
    impl Attester for A {
        fn attest(&self, r: &AttestRequest<'_>) -> Result<Vec<u8>, AttestError> {
            Ok(r.public_key.unwrap().to_vec())
        }
        fn pcrs(&self) -> Result<PcrSet, AttestError> {
            Ok(PcrSet(
                (0..3).map(|i| (i, vec![self.0 + i as u8; 48])).collect(),
            ))
        }
        fn is_local_standin(&self) -> bool {
            cfg!(feature = "local-standin")
        }
    }

    /// (key ARN, EncryptionContext, data key) per issued blob.
    type Blob = (String, BTreeMap<String, String>, [u8; 32]);

    /// Fake KMS: one key per ARN, enforces the EncryptionContext and the key the blob belongs to,
    /// and answers only via CiphertextForRecipient encrypted to the document's public key.
    #[derive(Default)]
    struct Kms {
        keys: RefCell<BTreeMap<String, [u8; 32]>>,
        blobs: RefCell<Vec<Blob>>,
        fail_next: RefCell<Option<KmsFailure>>,
        answer_as: RefCell<Option<String>>,
        decrypt_answer_as: RefCell<Option<String>>,
        decrypt_key_override: Cell<Option<[u8; 32]>>,
        decrypt_garbage: Cell<bool>,
        ignore_context: Cell<bool>,
        /// GenerateDataKey reply Date: `None` = NOW; `gdk_no_date` = no Date at all.
        gdk_time: Cell<Option<i64>>,
        gdk_no_date: Cell<bool>,
        seen_decrypt_keys: RefCell<Vec<String>>,
        seen_contexts: RefCell<Vec<(KmsOp, BTreeMap<String, String>)>>,
        /// Fail the Nth Decrypt (1-based) with this failure.
        decrypt_fail_on: RefCell<Option<(usize, KmsFailure)>>,
        decrypt_calls: Cell<usize>,
    }

    impl KmsRecipientPort for Kms {
        async fn generate_data_key(
            &self,
            key_id: &str,
            ctx: &BTreeMap<String, String>,
            r: Recipient<'_>,
            client_nonce: &str,
        ) -> Result<DataKeyReply, KmsFailure> {
            assert!(is_nonce(client_nonce), "fresh 32-hex nonce per call");
            self.seen_contexts
                .borrow_mut()
                .push((KmsOp::GenerateDataKey, ctx.clone()));
            if let Some(f) = self.fail_next.borrow_mut().take() {
                return Err(f);
            }
            let dk = *self
                .keys
                .borrow_mut()
                .entry(key_id.into())
                .or_insert([0x77; 32]);
            let n = self.blobs.borrow().len();
            self.blobs
                .borrow_mut()
                .push((key_id.into(), ctx.clone(), dk));
            Ok(DataKeyReply {
                key_id: self
                    .answer_as
                    .borrow()
                    .clone()
                    .unwrap_or_else(|| key_id.into()),
                ciphertext_blob: vec![n as u8],
                ciphertext_for_recipient: Spec::good(&dk).build(r.attestation_document),
                request_id: format!("req-gdk-{n}"),
                server_time_ms: (!self.gdk_no_date.get())
                    .then(|| self.gdk_time.get().unwrap_or(NOW)),
            })
        }

        async fn decrypt(
            &self,
            key_id: &str,
            blob: &[u8],
            ctx: &BTreeMap<String, String>,
            r: Recipient<'_>,
            client_nonce: &str,
        ) -> Result<DecryptReply, KmsFailure> {
            assert!(is_nonce(client_nonce), "fresh 32-hex nonce per call");
            self.seen_decrypt_keys.borrow_mut().push(key_id.into());
            self.decrypt_calls.set(self.decrypt_calls.get() + 1);
            if let Some((n, f)) = self.decrypt_fail_on.borrow().clone() {
                if n == self.decrypt_calls.get() {
                    return Err(f);
                }
            }
            self.seen_contexts
                .borrow_mut()
                .push((KmsOp::Decrypt, ctx.clone()));
            if let Some(f) = self.fail_next.borrow_mut().take() {
                return Err(f);
            }
            let blobs = self.blobs.borrow();
            let (k, c, dk) =
                blobs
                    .get(*blob.first().unwrap_or(&255) as usize)
                    .ok_or(KmsFailure {
                        request_id: Some("req-x".into()),
                        code: Some("InvalidCiphertextException".into()),
                        message: "InvalidCiphertext".into(),
                        reach: KmsReach::Answered,
                    })?;
            if k != key_id || (c != ctx && !self.ignore_context.get()) {
                return Err(KmsFailure {
                    request_id: Some("req-denied".into()),
                    code: Some("InvalidCiphertextException".into()),
                    message: "InvalidCiphertextException".into(),
                    reach: KmsReach::Answered,
                });
            }
            let dk = self.decrypt_key_override.get().unwrap_or(*dk);
            Ok(DecryptReply {
                key_id: self
                    .decrypt_answer_as
                    .borrow()
                    .clone()
                    .unwrap_or_else(|| key_id.into()),
                ciphertext_for_recipient: if self.decrypt_garbage.get() {
                    vec![0x30, 0x00]
                } else {
                    Spec::good(&dk).build(r.attestation_document)
                },
                request_id: "req-dec".into(),
            })
        }
    }

    fn is_nonce(n: &str) -> bool {
        n.len() == 32
            && n.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    /// Recorded calls with their nonces checked (fresh, well-formed, all different) and blanked.
    fn norm(calls: &[KmsCallMade]) -> Vec<KmsCallMade> {
        let nonces: std::collections::BTreeSet<_> =
            calls.iter().map(|c| c.client_nonce.clone()).collect();
        assert_eq!(nonces.len(), calls.len(), "a nonce was reused");
        calls
            .iter()
            .map(|c| {
                assert!(is_nonce(&c.client_nonce), "{c:?}");
                KmsCallMade {
                    client_nonce: String::new(),
                    ..c.clone()
                }
            })
            .collect()
    }

    fn call(op: KmsOp, rid: &str) -> KmsCallMade {
        KmsCallMade {
            op,
            key_id: ARN.into(),
            request_id: Some(rid.into()),
            ok: true,
            client_nonce: String::new(),
            reach: KmsReach::Answered,
        }
    }

    fn expected_context(pcr_byte: u8) -> BTreeMap<String, String> {
        BTreeMap::from([
            ("pb:kind".to_string(), "box-seal".to_string()),
            ("pb:pcr0".to_string(), hex::encode([pcr_byte; 48])),
        ])
    }

    // FORMATS §26.1: seal on first boot (data key confirmed by a KMS Decrypt), unseal on the next.
    #[test]
    fn seal_then_unseal_round_trip() {
        let kms = Kms::default();
        let a = A(5);
        let (file, keys, calls) = block(create_and_seal(&kms, &a, ARN)).unwrap();
        assert_eq!(
            norm(&calls),
            vec![
                call(KmsOp::GenerateDataKey, "req-gdk-0"),
                call(KmsOp::Decrypt, "req-dec")
            ]
        );
        assert_eq!(file.context.pcr0, hex::encode([5u8; 48]));
        assert_eq!(file.kms_key_arn, ARN);
        let (back, calls) = block(unseal(&kms, &a, ARN, &file)).unwrap();
        assert_eq!(norm(&calls), vec![call(KmsOp::Decrypt, "req-dec")]);
        assert_eq!(*back.login_authority_pkcs8, *keys.login_authority_pkcs8);
        assert_eq!(*back.tls_key_pkcs8, *keys.tls_key_pkcs8);
        assert_eq!(*back.record_seed, *keys.record_seed);
        // FORMATS §37.2: the CA certificate survives byte for byte (it is the registered trust anchor).
        assert_eq!(back.login_ca_cert_der, keys.login_ca_cert_der);
        let (_, ca) = x509_parser::parse_x509_certificate(&back.login_ca_cert_der).unwrap();
        assert!(ca
            .subject()
            .to_string()
            .contains(&hex::encode([5u8; 48])[..16]));
        back.login_authority().unwrap();
        assert_ne!(*keys.login_authority_pkcs8, *keys.tls_key_pkcs8);
        assert_eq!(format!("{back:?}"), "BoxKeys { <redacted> }");
    }

    // §26.2: the exact KMS EncryptionContext on every call.
    #[test]
    fn kms_context_is_exact() {
        let kms = Kms::default();
        let (file, _, _) = block(create_and_seal(&kms, &A(5), ARN)).unwrap();
        block(unseal(&kms, &A(5), ARN, &file)).unwrap();
        let seen = kms.seen_contexts.borrow();
        assert_eq!(seen.len(), 3);
        assert_eq!(
            seen.iter().map(|(op, _)| *op).collect::<Vec<_>>(),
            [KmsOp::GenerateDataKey, KmsOp::Decrypt, KmsOp::Decrypt]
        );
        for (_, c) in seen.iter() {
            assert_eq!(c, &expected_context(5));
        }
    }

    // §26.3: a planted file naming the attacker's key is decrypted only with the image's ARN.
    #[test]
    fn decrypt_uses_image_arn_never_file_arn() {
        let kms = Kms::default();
        let a = A(5);
        let evil = "arn:aws:kms:eu-central-1:666666666666:key/attacker";
        let (mut file, _, _) = block(create_and_seal(&kms, &a, evil)).unwrap();
        file.kms_key_arn = evil.into();
        kms.seen_decrypt_keys.borrow_mut().clear();
        let f = block(unseal(&kms, &a, ARN, &file)).unwrap_err();
        assert_eq!(kms.seen_decrypt_keys.borrow().as_slice(), [ARN.to_string()]);
        assert_eq!(
            f.error,
            SealError::Kms {
                op: KmsOp::Decrypt,
                request_id: Some("req-denied".into()),
                code: Some("InvalidCiphertextException".into()),
                message: "InvalidCiphertextException".into()
            }
        );
        assert_eq!(
            norm(&f.kms_calls),
            vec![KmsCallMade {
                op: KmsOp::Decrypt,
                key_id: ARN.into(),
                request_id: Some("req-denied".into()),
                ok: false,
                client_nonce: String::new(),
                reach: KmsReach::Answered
            }]
        );
    }

    // §26.2: a file for another box version (PCR0) is refused before KMS is asked.
    #[test]
    fn other_version_file_refused_without_kms() {
        let kms = Kms::default();
        let (file, _, _) = block(create_and_seal(&kms, &A(5), ARN)).unwrap();
        kms.seen_decrypt_keys.borrow_mut().clear();
        let f = block(unseal(&kms, &A(9), ARN, &file)).unwrap_err();
        assert_eq!(
            f.error,
            SealError::Crypto("sealed file context is not this box's PCR0")
        );
        assert!(f.kms_calls.is_empty());
        assert!(kms.seen_decrypt_keys.borrow().is_empty());
        // A context edited to claim our PCR0 passes the local check; KMS (bound context) refuses.
        let (mut file2, _, _) = block(create_and_seal(&kms, &A(5), ARN)).unwrap();
        file2.context.pcr0 = hex::encode([9u8; 48]);
        let f = block(unseal(&kms, &A(9), ARN, &file2)).unwrap_err();
        assert!(matches!(
            f.error,
            SealError::Kms {
                op: KmsOp::Decrypt,
                ..
            }
        ));
    }

    // §26.2: the context is also the AES-GCM AAD; it holds even if KMS ignored the context.
    #[test]
    fn aad_binds_context_on_its_own() {
        let kms = Kms::default();
        let (mut file, _, _) = block(create_and_seal(&kms, &A(5), ARN)).unwrap();
        kms.ignore_context.set(true);
        file.context.pcr0 = hex::encode([9u8; 48]);
        let f = block(unseal(&kms, &A(9), ARN, &file)).unwrap_err();
        assert_eq!(
            f.error,
            SealError::Crypto("AES-GCM open (wrong key, AAD or tampered data)")
        );
        assert_eq!(norm(&f.kms_calls), vec![call(KmsOp::Decrypt, "req-dec")]);
    }

    #[test]
    fn tampered_file_refused() {
        let kms = Kms::default();
        let a = A(5);
        let (file, _, _) = block(create_and_seal(&kms, &a, ARN)).unwrap();
        let mut f = file.clone();
        let mut ct = f.ciphertext.decode().unwrap();
        ct[3] ^= 1;
        f.ciphertext = B64u::encode(&ct);
        assert_eq!(
            block(unseal(&kms, &a, ARN, &f)).unwrap_err().error,
            SealError::Crypto("AES-GCM open (wrong key, AAD or tampered data)")
        );
        let local = |f: SealedBoxKeys, want: &'static str| {
            let e = block(unseal(&kms, &a, ARN, &f)).unwrap_err();
            assert_eq!(e.error, SealError::Crypto(want));
            assert!(e.kms_calls.is_empty(), "refused before KMS");
        };
        local(
            SealedBoxKeys {
                alg: "AES-128-GCM".into(),
                ..file.clone()
            },
            "sealed file: unknown version or algorithm",
        );
        local(
            SealedBoxKeys {
                v: 2,
                ..file.clone()
            },
            "sealed file: unknown version or algorithm",
        );
        let mut k = file.clone();
        k.context.kind = "rulebook".into();
        local(k, "sealed file context is not this box's PCR0");
        local(
            SealedBoxKeys {
                nonce: B64u("!!".into()),
                ..file.clone()
            },
            "sealed file: nonce",
        );
    }

    // KMS answering for a different key is refused, and the call is still reported.
    #[test]
    fn key_id_mismatch_refused() {
        let kms = Kms::default();
        *kms.answer_as.borrow_mut() = Some("arn:other".into());
        let f = block(create_and_seal(&kms, &A(5), ARN)).unwrap_err();
        assert_eq!(
            f.error,
            SealError::KeyIdMismatch {
                op: KmsOp::GenerateDataKey,
                request_id: "req-gdk-0".into()
            }
        );
        assert_eq!(
            norm(&f.kms_calls),
            vec![call(KmsOp::GenerateDataKey, "req-gdk-0")]
        );

        let kms = Kms::default();
        let (file, _, _) = block(create_and_seal(&kms, &A(5), ARN)).unwrap();
        *kms.decrypt_answer_as.borrow_mut() = Some("arn:other".into());
        let f = block(unseal(&kms, &A(5), ARN, &file)).unwrap_err();
        assert_eq!(
            f.error,
            SealError::KeyIdMismatch {
                op: KmsOp::Decrypt,
                request_id: "req-dec".into()
            }
        );
        assert_eq!(norm(&f.kms_calls), vec![call(KmsOp::Decrypt, "req-dec")]);
    }

    // A malformed CiphertextForRecipient after a successful call: refused, the call still reported.
    #[test]
    fn garbage_recipient_reply_refused_and_reported() {
        let kms = Kms::default();
        let (file, _, _) = block(create_and_seal(&kms, &A(5), ARN)).unwrap();
        kms.decrypt_garbage.set(true);
        let f = block(unseal(&kms, &A(5), ARN, &file)).unwrap_err();
        assert!(
            matches!(f.error, SealError::Crypto(m) if m.starts_with("CMS:")),
            "{:?}",
            f.error
        );
        assert_eq!(norm(&f.kms_calls), vec![call(KmsOp::Decrypt, "req-dec")]);
    }

    // A data key that KMS does not confirm on Decrypt is never used to seal (unauthenticated CMS).
    #[test]
    fn unconfirmed_data_key_refused() {
        let kms = Kms::default();
        kms.decrypt_key_override.set(Some([0x99; 32]));
        let f = block(create_and_seal(&kms, &A(5), ARN)).unwrap_err();
        assert_eq!(
            f.error,
            SealError::Crypto("data key does not round-trip through KMS")
        );
        assert_eq!(
            norm(&f.kms_calls),
            vec![
                call(KmsOp::GenerateDataKey, "req-gdk-0"),
                call(KmsOp::Decrypt, "req-dec")
            ]
        );
    }

    // KMS unreachable or refusing: error carries the request id when AWS gave one.
    #[test]
    fn kms_failure_reported() {
        let kms = Kms::default();
        *kms.fail_next.borrow_mut() = Some(KmsFailure {
            request_id: None,
            code: None,
            message: "connect timeout".into(),
            reach: KmsReach::NotReached,
        });
        let f = block(create_and_seal(&kms, &A(5), ARN)).unwrap_err();
        assert_eq!(
            norm(&f.kms_calls),
            vec![KmsCallMade {
                op: KmsOp::GenerateDataKey,
                key_id: ARN.into(),
                request_id: None,
                ok: false,
                client_nonce: String::new(),
                reach: KmsReach::NotReached
            }]
        );
    }

    // SPEC sealed box check 1: a debug-mode box never asks KMS.
    #[test]
    fn zero_pcr_box_never_calls_kms() {
        let kms = Kms::default();
        let f = block(create_and_seal(&kms, &A(0), ARN)).unwrap_err();
        assert!(matches!(
            f.error,
            SealError::Attest(AttestError::ZeroPcr(0))
        ));
        assert!(kms.blobs.borrow().is_empty());
        assert!(kms.seen_contexts.borrow().is_empty());
    }

    #[test]
    fn plaintext_layout_strict() {
        let k = BoxKeys::generate(&hex::encode([5u8; 48]), NOW).unwrap();
        let enc = k.encode();
        assert_eq!(
            enc.capacity(),
            enc.len(),
            "sized up front, never reallocated"
        );
        assert!(BoxKeys::decode(&enc).is_ok());
        let malformed = SealError::Crypto("sealed plaintext malformed");
        let mut extra = enc.to_vec();
        extra.push(0);
        assert_eq!(BoxKeys::decode(&extra).unwrap_err(), malformed);
        assert_eq!(
            BoxKeys::decode(&enc[..enc.len() - 1]).unwrap_err(),
            malformed
        );
        assert_eq!(BoxKeys::decode(&enc[1..]).unwrap_err(), malformed);
        let mut not_p256 = BoxKeys::generate(&hex::encode([5u8; 48]), NOW).unwrap();
        not_p256.tls_key_pkcs8 = Zeroizing::new(vec![1, 2, 3]);
        assert_eq!(
            BoxKeys::decode(&not_p256.encode()).unwrap_err(),
            SealError::Crypto("sealed key is not P-256")
        );
        // A sealed CA certificate that is not for the sealed login key is refused.
        let mut swapped = BoxKeys::generate(&hex::encode([5u8; 48]), NOW).unwrap();
        swapped.login_ca_cert_der = BoxKeys::generate(&hex::encode([5u8; 48]), NOW)
            .unwrap()
            .login_ca_cert_der;
        assert_eq!(
            BoxKeys::decode(&swapped.encode()).unwrap_err(),
            SealError::Crypto("login authority CA does not match its key")
        );
    }

    // ---- FORMATS §53.8: numbered sealed files ----

    fn cand(n: SealedNumber, f: SealedBoxKeys) -> SealedCandidate {
        SealedCandidate {
            n,
            file: CandidateFile::Parsed(f),
        }
    }

    const EVIL: &str = "arn:aws:kms:eu-central-1:666666666666:key/attacker";

    fn kms_fail(code: Option<&str>, request_id: Option<&str>) -> KmsFailure {
        KmsFailure {
            request_id: request_id.map(Into::into),
            code: code.map(Into::into),
            message: "m".into(),
            reach: if request_id.is_some() {
                KmsReach::Answered
            } else {
                KmsReach::NotReached
            },
        }
    }

    fn stopped(
        r: Result<Unsealed, UnsealFirstError>,
    ) -> (SealError, Vec<KmsCallMade>, Vec<Skipped>) {
        match r {
            Err(UnsealFirstError::Stopped {
                failure,
                kms_calls,
                skipped,
            }) => (failure.error, kms_calls, skipped),
            other => panic!("expected Stopped, got {other:?}"),
        }
    }

    #[test]
    fn sealed_keys_parse_strictly() {
        let p = "ab".repeat(48);
        assert_eq!(
            sealed_object_key(&p, 7),
            format!("sealed/{p}/box-keys-0007.json")
        );
        assert_eq!(
            sealed_object_key(&p, 12345),
            format!("sealed/{p}/box-keys-12345.json")
        );
        for n in [1, 7, 9999, 10000, 123456, SealedNumber::MAX] {
            assert_eq!(
                parse_sealed_object_key(&p, &sealed_object_key(&p, n)),
                Some(n),
                "{n}"
            );
        }
        for bad in [
            "box-keys-0000.json",
            "box-keys-00007.json",
            "box-keys-7.json",
            "box-keys-007.json",
            "box-keys-0007.JSON",
            "box-keys-+007.json",
            "box-keys-0x07.json",
            "box-keys.json",
            "box-keys-99999999999.json",
        ] {
            assert_eq!(
                parse_sealed_object_key(&p, &format!("sealed/{p}/{bad}")),
                None,
                "{bad}"
            );
        }
        assert_eq!(
            parse_sealed_object_key(
                &p,
                &format!("sealed/{}/box-keys-0001.json", "cd".repeat(48))
            ),
            None,
            "other version"
        );
    }

    // One planted file at a huge number can't exhaust the space.
    #[test]
    fn next_number_never_exhausted_by_one_file() {
        assert_eq!(next_sealed_number(&[]), Some(1));
        assert_eq!(
            next_sealed_number(&[1, 4, 2]),
            Some(5),
            "never reuses a number"
        );
        assert_eq!(next_sealed_number(&[u16::MAX as SealedNumber]), Some(65536));
        assert_eq!(
            next_sealed_number(&[SealedNumber::MAX]),
            Some(1),
            "overflow falls back to the lowest unused"
        );
        assert_eq!(next_sealed_number(&[SealedNumber::MAX, 1, 2]), Some(3));
    }

    // A planted file (sealed under an attacker's key) at a lower number is skipped; the genuine
    // file is used; every KMS call is reported.
    #[test]
    fn planted_file_costs_one_number() {
        let kms = Kms::default();
        let a = A(5);
        let (planted, _, _) = block(create_and_seal(&kms, &a, EVIL)).unwrap();
        let (genuine, keys, _) = block(create_and_seal(&kms, &a, ARN)).unwrap();
        let u = block(unseal_first(
            &kms,
            &a,
            ARN,
            &[cand(1, planted), cand(2, genuine)],
        ))
        .unwrap();
        assert_eq!(u.n, 2);
        assert_eq!(*u.keys.record_seed, *keys.record_seed);
        assert_eq!(u.skipped.len(), 1);
        assert_eq!(u.skipped[0].n, 1);
        assert!(
            u.skipped[0].reason.contains("InvalidCiphertextException")
                && u.skipped[0].reason.contains("req-denied"),
            "{}",
            u.skipped[0].reason
        );
        assert_eq!(u.kms_calls.len(), 2);
        assert!(!u.kms_calls[0].ok && u.kms_calls[1].ok);
    }

    // FORMATS §64.5: the login CA's validity comes from the GenerateDataKey reply's Date (trusted
    // now from an AWS response in this step), never a host clock; no Date means no keys.
    #[test]
    fn login_ca_dated_from_kms_reply() {
        let kms = Kms::default();
        let t = NOW + 3 * 86_400_000;
        kms.gdk_time.set(Some(t));
        let (_, keys, _) = block(create_and_seal(&kms, &A(5), ARN)).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(&keys.login_ca_cert_der).unwrap();
        let nb_ms = cert.validity().not_before.timestamp() * 1000;
        assert_eq!(nb_ms, t / 1000 * 1000 - crate::login::BACKDATE_SECS * 1000);
        kms.gdk_no_date.set(true);
        let e = block(create_and_seal(&kms, &A(5), ARN)).unwrap_err();
        assert!(e.to_string().contains("no Date"), "{e}");
    }

    // FORMATS §67.7: a transient download failure STOPS the
    // step (retried later) and is never skipped, so a genuine file can't be passed over and resealed.
    // A fault of the object itself is skipped. Files are tried in number order.
    #[test]
    fn transient_fetch_stops_never_skips() {
        let kms = Kms::default();
        let (genuine, _, _) = block(create_and_seal(&kms, &A(5), ARN)).unwrap();
        kms.seen_decrypt_keys.borrow_mut().clear();
        {
            let (file, why) = (CandidateFile::Transient("503 SlowDown".into()), "transient");
            let cands = [SealedCandidate { n: 1, file }, cand(2, genuine.clone())];
            match block(unseal_first(&kms, &A(5), ARN, &cands)) {
                Err(UnsealFirstError::Stopped {
                    failure, kms_calls, ..
                }) => {
                    assert!(
                        matches!(failure.error, SealError::Fetch(_)),
                        "{why}: {:?}",
                        failure.error
                    );
                    assert!(kms_calls.is_empty(), "{why}: stopped before any KMS call");
                }
                other => panic!("{why}: must stop, never NoUsableFile (a reseal): {other:?}"),
            }
        }
        assert!(kms.seen_decrypt_keys.borrow().is_empty());
        // An object fault before the genuine file is skipped; a transient one after it is never reached.
        let cands = [
            SealedCandidate {
                n: 1,
                file: CandidateFile::ObjectFault("404 NoSuchKey".into()),
            },
            cand(2, genuine.clone()),
            SealedCandidate {
                n: 3,
                file: CandidateFile::Transient("timeout".into()),
            },
        ];
        let u = block(unseal_first(&kms, &A(5), ARN, &cands)).unwrap();
        assert_eq!(
            (u.n, u.skipped.iter().map(|s| s.n).collect::<Vec<_>>()),
            (2, vec![1])
        );
    }

    // Local skips (another version, unparseable, bad fields, sizes) never reach KMS; number order.
    #[test]
    fn local_skips_never_reach_kms() {
        let kms = Kms::default();
        let (other_version, _, _) = block(create_and_seal(&kms, &A(9), ARN)).unwrap();
        let (genuine, _, _) = block(create_and_seal(&kms, &A(5), ARN)).unwrap();
        kms.seen_decrypt_keys.borrow_mut().clear();
        let bad = |f: &dyn Fn(&mut SealedBoxKeys)| {
            let mut g = genuine.clone();
            f(&mut g);
            g
        };
        let cands = [
            cand(9, genuine.clone()),
            SealedCandidate {
                n: 2,
                file: CandidateFile::ObjectFault("not canonical\nJSON".into()),
            },
            cand(1, other_version),
            cand(3, bad(&|g| g.v = 2)),
            cand(4, bad(&|g| g.alg = "AES-128-GCM".into())),
            cand(5, bad(&|g| g.nonce = B64u("!!".into()))),
            cand(6, bad(&|g| g.nonce = B64u::encode(&[0u8; 16]))),
            cand(
                7,
                bad(&|g| g.encrypted_data_key = B64u::encode(&vec![1u8; MAX_SEALED_BLOB_LEN + 1])),
            ),
            cand(
                8,
                bad(&|g| g.ciphertext = B64u::encode(&vec![1u8; MAX_SEALED_CIPHERTEXT_LEN + 1])),
            ),
        ];
        let u = block(unseal_first(&kms, &A(5), ARN, &cands)).unwrap();
        assert_eq!(u.n, 9);
        assert_eq!(
            u.skipped.iter().map(|s| s.n).collect::<Vec<_>>(),
            [1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert!(u.skipped[0].reason.contains("not this box's PCR0"));
        assert_eq!(
            u.skipped[1].reason, "object fault: not canonical?JSON",
            "control characters removed"
        );
        assert!(u.skipped[2].reason.contains("unknown version or algorithm"));
        assert!(u.skipped[5].reason.contains("nonce must be 12 bytes"));
        assert!(u.skipped[6].reason.contains("encrypted_data_key size"));
        assert!(u.skipped[7].reason.contains("ciphertext size"));
        assert_eq!(
            kms.seen_decrypt_keys.borrow().len(),
            1,
            "only the genuine file reached KMS"
        );
    }

    // A copied genuine blob with junk ciphertext is skipped; the genuine file later still wins.
    #[test]
    fn copied_blob_with_junk_ciphertext_skipped() {
        let kms = Kms::default();
        let (genuine, keys, _) = block(create_and_seal(&kms, &A(5), ARN)).unwrap();
        let mut copy = genuine.clone();
        let mut ct = copy.ciphertext.decode().unwrap();
        ct[0] ^= 1;
        copy.ciphertext = B64u::encode(&ct);
        let u = block(unseal_first(
            &kms,
            &A(5),
            ARN,
            &[cand(1, copy), cand(2, genuine)],
        ))
        .unwrap();
        assert_eq!(u.n, 2);
        assert_eq!(*u.keys.record_seed, *keys.record_seed);
        assert!(u.skipped[0]
            .reason
            .starts_with("decrypted but did not open"));
    }

    // A genuine data key decrypted but nothing opened → stop, never seal anew.
    #[test]
    fn genuine_key_without_opening_file_stops() {
        let kms = Kms::default();
        let (genuine, _, _) = block(create_and_seal(&kms, &A(5), ARN)).unwrap();
        let mut copy = genuine.clone();
        let mut ct = copy.ciphertext.decode().unwrap();
        ct[0] ^= 1;
        copy.ciphertext = B64u::encode(&ct);
        let (e, calls, skipped) = stopped(block(unseal_first(&kms, &A(5), ARN, &[cand(1, copy)])));
        assert_eq!(
            e,
            SealError::Crypto("a genuine data key decrypted but no sealed file opened")
        );
        assert_eq!(calls.len(), 1);
        assert_eq!(skipped.len(), 1);
        // A wrong data key from KMS (AES-GCM tag fails) is the same case.
        kms.decrypt_key_override.set(Some([0x99; 32]));
        let (e, _, _) = stopped(block(unseal_first(&kms, &A(5), ARN, &[cand(1, genuine)])));
        assert_eq!(
            e,
            SealError::Crypto("a genuine data key decrypted but no sealed file opened")
        );
    }

    // Nothing unseals and no genuine key seen: first boot or all planted → seal the next number.
    #[test]
    fn no_usable_file() {
        let kms = Kms::default();
        let (planted, _, _) = block(create_and_seal(&kms, &A(5), EVIL)).unwrap();
        match block(unseal_first(&kms, &A(5), ARN, &[cand(1, planted)])) {
            Err(UnsealFirstError::NoUsableFile { skipped, kms_calls }) => {
                assert_eq!(skipped.iter().map(|s| s.n).collect::<Vec<_>>(), [1]);
                assert_eq!(kms_calls.len(), 1);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            block(unseal_first(&kms, &A(5), ARN, &[])),
            Err(UnsealFirstError::NoUsableFile { .. })
        ));
    }

    // Only "not this key's ciphertext" skips; throttling, internal errors, AccessDenied
    // (all with request ids) and no answer at all stop.
    #[test]
    fn only_file_refusals_skip() {
        for (code, rid) in [
            (Some("ThrottlingException"), Some("r1")),
            (Some("KMSInternalException"), Some("r2")),
            (Some("AccessDeniedException"), Some("r3")),
            (Some("KMSInvalidStateException"), Some("r4")),
            (None, Some("r5")),
            (None, None),
            (Some("InvalidCiphertextException"), None),
        ] {
            let kms = Kms::default();
            let (g1, _, _) = block(create_and_seal(&kms, &A(5), ARN)).unwrap();
            let (g2, _, _) = block(create_and_seal(&kms, &A(5), ARN)).unwrap();
            kms.decrypt_calls.set(0);
            *kms.decrypt_fail_on.borrow_mut() = Some((1, kms_fail(code, rid)));
            let (e, calls, skipped) = stopped(block(unseal_first(
                &kms,
                &A(5),
                ARN,
                &[cand(1, g1), cand(2, g2)],
            )));
            assert!(matches!(e, SealError::Kms { .. }), "{code:?}");
            assert!(skipped.is_empty(), "{code:?} must not skip");
            assert_eq!(calls.len(), 1, "{code:?}: later files are not tried");
        }
        for code in FILE_REFUSAL_CODES {
            let kms = Kms::default();
            let (g, _, _) = block(create_and_seal(&kms, &A(5), ARN)).unwrap();
            kms.decrypt_calls.set(0);
            *kms.decrypt_fail_on.borrow_mut() = Some((1, kms_fail(Some(code), Some("r"))));
            let u = block(unseal_first(
                &kms,
                &A(5),
                ARN,
                &[cand(1, g.clone()), cand(2, g)],
            ))
            .unwrap();
            assert_eq!((u.n, u.skipped.len()), (2, 1), "{code} skips");
        }
    }

    // A stop after earlier skips still reports them (for alarms) and every KMS call.
    #[test]
    fn stop_after_skip_reports_skipped() {
        let kms = Kms::default();
        let (planted, _, _) = block(create_and_seal(&kms, &A(5), EVIL)).unwrap();
        let (genuine, _, _) = block(create_and_seal(&kms, &A(5), ARN)).unwrap();
        kms.decrypt_calls.set(0);
        *kms.decrypt_fail_on.borrow_mut() = Some((2, kms_fail(None, None)));
        let (_, calls, skipped) = stopped(block(unseal_first(
            &kms,
            &A(5),
            ARN,
            &[cand(1, planted), cand(2, genuine)],
        )));
        assert_eq!(skipped.iter().map(|s| s.n).collect::<Vec<_>>(), [1]);
        assert_eq!(calls.len(), 2);
    }

    // KMS answering for another key, or a garbled Recipient reply, is about KMS: stop.
    #[test]
    fn kms_reply_problems_stop() {
        let kms = Kms::default();
        let (g, _, _) = block(create_and_seal(&kms, &A(5), ARN)).unwrap();
        *kms.decrypt_answer_as.borrow_mut() = Some("arn:other".into());
        let (e, _, skipped) = stopped(block(unseal_first(
            &kms,
            &A(5),
            ARN,
            &[cand(1, g.clone()), cand(2, g.clone())],
        )));
        assert!(matches!(e, SealError::KeyIdMismatch { .. }));
        assert!(skipped.is_empty());
        *kms.decrypt_answer_as.borrow_mut() = None;
        kms.decrypt_garbage.set(true);
        let (e, _, skipped) = stopped(block(unseal_first(
            &kms,
            &A(5),
            ARN,
            &[cand(1, g.clone()), cand(2, g)],
        )));
        assert!(matches!(e, SealError::Crypto(m) if m.starts_with("CMS:")));
        assert!(skipped.is_empty());
    }

    // §53.8: no cap. Many planted files before the genuine one only cost KMS calls and alarms.
    #[test]
    fn many_planted_files_only_slow_the_boot() {
        let kms = Kms::default();
        let mut cands: Vec<SealedCandidate> = (1..=20)
            .map(|n| cand(n, block(create_and_seal(&kms, &A(5), EVIL)).unwrap().0))
            .collect();
        let (genuine, keys, _) = block(create_and_seal(&kms, &A(5), ARN)).unwrap();
        cands.push(cand(21, genuine));
        let u = block(unseal_first(&kms, &A(5), ARN, &cands)).unwrap();
        assert_eq!(u.n, 21);
        assert_eq!(*u.keys.record_seed, *keys.record_seed);
        assert_eq!((u.skipped.len(), u.kms_calls.len()), (20, 21));
    }

    // A debug-mode box stops (the problem is the box, not the file), before any KMS call.
    #[test]
    fn zero_pcr_box_stops() {
        let kms = Kms::default();
        let (g, _, _) = block(create_and_seal(&kms, &A(5), ARN)).unwrap();
        let (e, calls, _) = stopped(block(unseal_first(&kms, &A(0), ARN, &[cand(1, g)])));
        assert!(matches!(e, SealError::Attest(_)));
        assert!(calls.is_empty());
    }

    // kms_failed's reach normalisation (§61.1) for every (reach, request_id) pair, and the
    // nonce recorded is the one handed to the port.
    struct NoncePort {
        seen: Mutex<Vec<String>>,
        fail: KmsFailure,
    }
    impl KmsRecipientPort for NoncePort {
        async fn generate_data_key(
            &self,
            _: &str,
            _: &BTreeMap<String, String>,
            _: Recipient<'_>,
            cn: &str,
        ) -> Result<DataKeyReply, KmsFailure> {
            self.seen.lock().unwrap().push(cn.into());
            Err(self.fail.clone())
        }
        async fn decrypt(
            &self,
            _: &str,
            _: &[u8],
            _: &BTreeMap<String, String>,
            _: Recipient<'_>,
            cn: &str,
        ) -> Result<DecryptReply, KmsFailure> {
            self.seen.lock().unwrap().push(cn.into());
            Err(self.fail.clone())
        }
    }

    #[test]
    fn audit_reach_normalised_and_nonce_recorded() {
        for (claimed, rid, want) in [
            (KmsReach::Answered, None, KmsReach::MaybeReached),
            (KmsReach::Answered, Some("r"), KmsReach::Answered),
            (KmsReach::MaybeReached, None, KmsReach::MaybeReached),
            (KmsReach::MaybeReached, Some("r"), KmsReach::Answered),
            (KmsReach::NotReached, None, KmsReach::NotReached),
            (KmsReach::NotReached, Some("r"), KmsReach::Answered),
        ] {
            let p = NoncePort {
                seen: Mutex::new(vec![]),
                fail: KmsFailure {
                    request_id: rid.map(Into::into),
                    code: None,
                    message: "m".into(),
                    reach: claimed,
                },
            };
            let f = block(create_and_seal(&p, &A(5), ARN)).unwrap_err();
            assert_eq!(f.kms_calls.len(), 1);
            assert_eq!(f.kms_calls[0].reach, want, "{claimed:?}/{rid:?}");
            assert_eq!(
                f.kms_calls[0].client_nonce,
                p.seen.lock().unwrap()[0],
                "recorded nonce = sent nonce"
            );
            assert!(is_nonce(&f.kms_calls[0].client_nonce));
        }
    }

    #[test]
    fn audit_futures_are_send() {
        fn is_send<T: Send>(_: &T) {}
        let kms = Kms::default();
        let a = A(5);
        let f1 = create_and_seal(&kms, &a, ARN);
        is_send(&f1);
        let (file, _, _) = block(f1).unwrap();
        let f2 = unseal(&kms, &a, ARN, &file);
        is_send(&f2);
        let f3 = unseal_first(&kms, &a, ARN, &[]);
        is_send(&f3);
    }
}
