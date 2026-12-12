//! What keys-intake asks of the rest of the box. box-main implements each port:
//! [`KmsPort`] over the KMS private endpoint (1-hour login), [`KmsCallLog`] over box-records'
//! `Recorder` (`intake_started`, `intake_create_key`, `intake_kms_call`, `kms_call`),
//! [`StatementPreflight`] over keys-passkeys and [`ExchangePort`] over the box-ex-* adapters.

use pb_formats::keys::KeyVerification;
use pb_formats::record::KmsOp;
use pb_formats::statement::SignedStatement;
use pb_formats::time::TrustedNow;
use pb_formats::{Exchange, Hash32, IdentityId, KeyRef, KeySpec, UnixMillis};
use std::future::Future;
use zeroize::Zeroizing;

/// The client nonce of one KMS call (FORMATS 61.1): 128 fresh random bits as 32 lowercase hex.
/// keys-intake draws one for every call it makes. The KMS adapter sends it in that call's
/// User-Agent (`caphub-box-aws/0.1 nonce/<hex>`, nothing ahead of it: 61.14) and makes exactly one
/// attempt with it: an adapter never retries internally, because a retry needs its own nonce and
/// its own record (61.10). The record of the call consumes it. Only keys-intake can make one, and it
/// can't be cloned, so no nonce is ever used twice.
#[derive(Debug, PartialEq, Eq)]
pub struct ClientNonce(String);

impl ClientNonce {
    /// A fresh nonce. `None` only if the system's random source failed.
    pub(crate) fn fresh() -> Option<Self> {
        let mut b = [0u8; 16];
        aws_lc_rs::rand::fill(&mut b).ok()?;
        Some(ClientNonce(hex::encode(b)))
    }
    /// The 32 lowercase hex characters.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A KMS answer, with AWS's request id (`x-amzn-RequestId`) for the `KmsCall` record (FORMATS 8,
/// 14.2). Every answer that arrived carries one (63.9). An id that is not in AWS's form (a lowercase
/// UUID, as box-records accepts it) makes the call count as lost: recorded with `""` (61.13), and a
/// `CreateKey` answer without one is never used. A 2xx answer whose body can't be read is not a
/// reply at all: it is `Err` with [`KmsReach::MaybeReached`].
#[derive(Clone, Debug, PartialEq)]
pub struct KmsReply<T> {
    pub value: T,
    pub aws_request_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KmsErrorKind {
    /// KMS could not be reached, timed out, throttled, failed internally, or an import token
    /// expired: anything that may succeed on retry.
    Unavailable,
    /// KMS refused the request for good (an answer that won't change on retry). `detail` is AWS's
    /// error code only (its message text can name roles and ARNs). FORMATS 71.1: keys-intake reports
    /// every refusal as `Internal` (the box's fault, an alarm) and deletes a key the attempt just
    /// created, except `ImportKeyMaterial`'s `IncorrectKeyMaterialException`, the user's input,
    /// which alone reaches the client (`KeyCheckFailed`).
    Refused,
}

/// Whether a failed KMS call reached AWS (FORMATS 61.1), which decides its record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KmsReach {
    /// AWS answered with an error whose body was read, and this request id. Recorded with it (an id
    /// not in AWS's form is recorded as `""`).
    Answered(String),
    /// Writing the request began, then no usable answer came back: a timeout, a reset after the
    /// write, an unreadable answer, or an error answer without a request id (62.7). The call may
    /// have reached AWS, so it is recorded with an empty request id plus its nonce, which the
    /// watcher matches in CloudTrail (61.13).
    MaybeReached,
    /// Nothing was written to the connection: the call certainly never reached AWS. No record.
    NotReached,
}

/// A failed KMS call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KmsError {
    pub kind: KmsErrorKind,
    pub detail: String,
    pub reach: KmsReach,
}

impl KmsError {
    /// Retryable, and `MaybeReached` until the adapter says otherwise (recording a call that never
    /// left costs nothing; leaving one out halts the box).
    pub fn unavailable(detail: impl Into<String>) -> Self {
        KmsError {
            kind: KmsErrorKind::Unavailable,
            detail: detail.into(),
            reach: KmsReach::MaybeReached,
        }
    }
    /// For good; `MaybeReached` until given its request id.
    pub fn refused(detail: impl Into<String>) -> Self {
        KmsError {
            kind: KmsErrorKind::Refused,
            detail: detail.into(),
            reach: KmsReach::MaybeReached,
        }
    }
    /// AWS answered, with this request id.
    pub fn with_request_id(mut self, id: impl Into<String>) -> Self {
        self.reach = KmsReach::Answered(id.into());
        self
    }
    /// The request was never written: it can't have reached AWS.
    pub fn not_reached(mut self) -> Self {
        self.reach = KmsReach::NotReached;
        self
    }
}

/// KMS key specs used for exchange keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KmsKeySpec {
    EccNistEdwards25519,
    EccNistP256,
    Rsa2048,
    Rsa4096,
    Hmac256,
    Hmac512,
}

impl KmsKeySpec {
    /// The KMS key spec for an exchange key spec.
    pub fn for_key_spec(spec: KeySpec) -> Self {
        match spec {
            KeySpec::Ed25519 => KmsKeySpec::EccNistEdwards25519,
            KeySpec::EcdsaP256 => KmsKeySpec::EccNistP256,
            KeySpec::Rsa2048 => KmsKeySpec::Rsa2048,
            KeySpec::Rsa4096 => KmsKeySpec::Rsa4096,
            KeySpec::HmacSha256 => KmsKeySpec::Hmac256,
            KeySpec::HmacSha512 => KmsKeySpec::Hmac512,
        }
    }
    /// AWS's name for the spec (`CreateKey` `KeySpec`).
    pub fn aws_name(self) -> &'static str {
        match self {
            KmsKeySpec::EccNistEdwards25519 => "ECC_NIST_EDWARDS25519",
            KmsKeySpec::EccNistP256 => "ECC_NIST_P256",
            KmsKeySpec::Rsa2048 => "RSA_2048",
            KmsKeySpec::Rsa4096 => "RSA_4096",
            KmsKeySpec::Hmac256 => "HMAC_256",
            KmsKeySpec::Hmac512 => "HMAC_512",
        }
    }
    /// AWS's key usage for the spec (`CreateKey` `KeyUsage`).
    pub fn aws_usage(self) -> &'static str {
        if self.is_hmac() {
            "GENERATE_VERIFY_MAC"
        } else {
            "SIGN_VERIFY"
        }
    }
    pub fn is_hmac(self) -> bool {
        matches!(self, KmsKeySpec::Hmac256 | KmsKeySpec::Hmac512)
    }
    /// AWS's MAC algorithm for an HMAC spec (`GenerateMac` `MacAlgorithm`), else `None`.
    pub fn mac_algorithm(self) -> Option<&'static str> {
        match self {
            KmsKeySpec::Hmac256 => Some("HMAC_SHA_256"),
            KmsKeySpec::Hmac512 => Some("HMAC_SHA_512"),
            _ => None,
        }
    }
}

/// A `CreateKey` request. The key policy is the template baked into the box image (FORMATS 15.4)
/// and is the adapter's business.
#[derive(Clone, Debug, PartialEq)]
pub struct CreateKey {
    pub spec: KmsKeySpec,
    /// `true` = origin EXTERNAL (key material is imported next); `false` = KMS makes the key.
    pub external: bool,
    /// Tags: only `pb:purpose = exchange-key`, which the box role's IAM `CreateKey`/`TagResource`
    /// statement requires. The adapter passes the exchange-key template policy; since that policy
    /// grants `PutKeyPolicy` to no one (FORMATS 50.8), the adapter must send
    /// `BypassPolicyLockoutSafetyCheck = true` (FORMATS 50.9; the role's IAM statement requires it).
    pub tags: Vec<(String, String)>,
}

/// Wrapping algorithm for `GetParametersForImport` (FORMATS 42.2; wrapping key spec is always `RSA_4096`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WrappingAlgorithm {
    /// HMAC key material.
    RsaesOaepSha256,
    /// Asymmetric private keys (PKCS#8 DER).
    RsaAesKeyWrapSha256,
}

impl WrappingAlgorithm {
    pub fn aws_name(self) -> &'static str {
        match self {
            WrappingAlgorithm::RsaesOaepSha256 => "RSAES_OAEP_SHA_256",
            WrappingAlgorithm::RsaAesKeyWrapSha256 => "RSA_AES_KEY_WRAP_SHA_256",
        }
    }
}

/// `GetParametersForImport` result.
#[derive(Clone, Debug, PartialEq)]
pub struct ImportParameters {
    /// X.509 SubjectPublicKeyInfo (DER) of the RSA-4096 wrapping key.
    pub wrapping_public_key: Vec<u8>,
    pub import_token: Vec<u8>,
}

/// KMS for exchange keys. Every method that calls KMS takes the call's [`ClientNonce`]: the
/// adapter sends it in the User-Agent and makes one attempt with it (61.1, 61.10). keys-intake
/// records each key-use or key-management call, answered or lost; `GetPublicKey`, a read-only
/// metadata call, carries a nonce but gets no record (61.10).
pub trait KmsPort: Send + Sync {
    /// FORMATS 71.143: wait `ms` milliseconds before re-asking KMS about a key this attempt just imported. The box
    /// sleeps; the default (fakes, tests) returns at once.
    fn settle(&self, ms: u64) -> impl Future<Output = ()> + Send {
        let _ = ms;
        async {}
    }
    /// `CreateKey`; returns the new key's ARN exactly as AWS returned it (FORMATS 55.1: it is
    /// recorded, and hashed into `key_ref`, byte for byte).
    fn create_key(
        &self,
        req: &CreateKey,
        nonce: &ClientNonce,
    ) -> impl Future<Output = Result<KmsReply<String>, KmsError>> + Send;
    /// `GetPublicKey`; returns the SubjectPublicKeyInfo (DER) of an asymmetric key.
    fn get_public_key(
        &self,
        arn: &str,
        nonce: &ClientNonce,
    ) -> impl Future<Output = Result<KmsReply<Vec<u8>>, KmsError>> + Send;
    /// `GetParametersForImport` with `alg` and wrapping key spec `RSA_4096`.
    fn get_parameters_for_import(
        &self,
        arn: &str,
        alg: WrappingAlgorithm,
        nonce: &ClientNonce,
    ) -> impl Future<Output = Result<KmsReply<ImportParameters>, KmsError>> + Send;
    /// `ImportKeyMaterial` with `KEY_MATERIAL_DOES_NOT_EXPIRE`.
    fn import_key_material(
        &self,
        arn: &str,
        import_token: &[u8],
        encrypted_key_material: &[u8],
        nonce: &ClientNonce,
    ) -> impl Future<Output = Result<KmsReply<()>, KmsError>> + Send;
    /// `GenerateDataKey` (AES_256) + Recipient under the dedicated passphrase key from the image
    /// (FORMATS 42.1), with `context` as the EncryptionContext. The adapter opens the
    /// `CiphertextForRecipient` with the box's attestation key (box-attest-seal). No KMS `Encrypt`:
    /// the passphrase key's policy denies it.
    fn passphrase_data_key(
        &self,
        context: &[(String, String)],
        nonce: &ClientNonce,
    ) -> impl Future<Output = Result<KmsReply<PassphraseDataKey>, KmsError>> + Send;
    /// `ScheduleKeyDeletion` with the maximum 30-day window, so key-admin can cancel a mistake
    /// (FORMATS 52.4). Only for exchange keys: the exchange-key policy grants it to the box role
    /// with a window ≥ 30 (`BoxRetiresAfter30Days`); IAM only denies it for other keys or shorter
    /// windows (box-awsrules 9920b2c). A key already pending deletion answers
    /// `KMSInvalidStateException` (`Refused`, that code as `detail`): keys-intake treats it as done.
    fn schedule_key_deletion(
        &self,
        arn: &str,
        nonce: &ClientNonce,
    ) -> impl Future<Output = Result<KmsReply<()>, KmsError>> + Send;
    /// FORMATS 43, 53.3: the key's AWS settings as AWS reports them (state, origin, spec, policy
    /// == the rendered exchange-key template, no grants). box-main runs box-awsrules'
    /// `check_exchange_key` over its `AwsReadPort` (read-only calls with box-main's own nonces)
    /// and records/alarms as for every settings check. keys-intake calls it after the import (an
    /// `EXTERNAL` key is `PendingImport` before), or after `GetPublicKey`, and builds no record
    /// unless it passes. `Unavailable` for a failed read, `Refused` for a mismatch.
    fn check_exchange_key(&self, arn: &str) -> impl Future<Output = Result<(), KmsError>> + Send;
    /// FORMATS 53.3 before the import (box-awsrules `check_exchange_key_before_import`): the same
    /// checks, for a key that must still be `PendingImport`, disabled, origin `EXTERNAL`.
    /// keys-intake calls it before `GetParametersForImport`. Same error mapping as
    /// [`Self::check_exchange_key`].
    fn check_exchange_key_before_import(
        &self,
        arn: &str,
    ) -> impl Future<Output = Result<(), KmsError>> + Send;
    /// `Decrypt` + Recipient of a sealed passphrase's data key under the image's passphrase key (FORMATS 42.1), with
    /// `context` ([`crate::seal::kms_context`] of the key): the data key's plaintext, opened in the enclave, wiped on
    /// drop. Used only to sign a key check whose exchange needs the passphrase (e.g. OKX).
    fn decrypt_passphrase_data_key(
        &self,
        encrypted_data_key: &[u8],
        context: &[(String, String)],
        nonce: &ClientNonce,
    ) -> impl Future<Output = Result<KmsReply<PassphraseDataKey>, KmsError>> + Send;
    /// `GenerateMac` with `spec`'s MAC algorithm ([`KmsKeySpec::mac_algorithm`]) over `message`:
    /// the known-answer proof that an imported HMAC key holds the pasted secret. The MAC is
    /// compared in the enclave and never stored or logged.
    fn generate_mac(
        &self,
        arn: &str,
        spec: KmsKeySpec,
        message: &[u8],
        nonce: &ClientNonce,
    ) -> impl Future<Output = Result<KmsReply<Vec<u8>>, KmsError>> + Send;
}

/// A passphrase data key: the plaintext only in box memory (wiped on drop), the KMS-encrypted copy
/// for the key record.
pub struct PassphraseDataKey {
    pub plaintext: Zeroizing<Vec<u8>>,
    pub encrypted_data_key: Vec<u8>,
    /// The passphrase key's ARN (informational in the record).
    pub kms_key_arn: String,
}

impl std::fmt::Debug for PassphraseDataKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PassphraseDataKey(<redacted>)")
    }
}

/// The ledger could not take a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerUnavailable(pub String);

/// The intake's ledger records, in the owner's stream. box-main maps each method onto box-records'
/// `Recorder` method of the same name. Every record of a KMS call carries that call's
/// [`ClientNonce`], which it consumes (FORMATS 61.1), and `aws_request_id` = AWS's request id, or
/// `""` when the answer was lost (61.13). A call that never left the box gets no record.
pub trait KmsCallLog: Send + Sync {
    /// Proof that the ledger confirmed an intake claim (box-main: `box_records::IntakeClaim`).
    type Claim: Clone + Send + Sync;
    /// FORMATS 52.1: `IntakeStarted { statement_hash, identity }` before the intake's first KMS
    /// call. The claim comes back only once the ledger confirmed it; any error (including a
    /// halted or backlogged recorder) means no KMS call happens.
    fn intake_started(
        &self,
        statement_hash: &Hash32,
        identity: &IdentityId,
    ) -> impl Future<Output = Result<Self::Claim, LedgerUnavailable>> + Send;
    /// The statement hash and identity a claim names (`IntakeClaim::statement_hash`/`identity`).
    fn claimed<'c>(&self, claim: &'c Self::Claim) -> (&'c Hash32, &'c IdentityId);
    /// The intake's `CreateKey` (FORMATS 52.1, 55.1), the only way one is recorded:
    /// `Recorder::intake_create_key`. `kms_key_arn` is the new key's ARN exactly as AWS returned
    /// it, `None` when no key came back: AWS answered with an error (`aws_request_id` set), or the
    /// answer was lost (`""`).
    fn intake_create_key(
        &self,
        kms_key_arn: Option<&str>,
        aws_request_id: &str,
        nonce: ClientNonce,
        claim: &Self::Claim,
    ) -> impl Future<Output = Result<(), LedgerUnavailable>> + Send;
    /// Any other KMS call that serves an intake, under its claim (FORMATS 8, 14.2, 52.1); never
    /// `CreateKey`. Failed calls that may have reached AWS are recorded too. A call that can name
    /// its key does.
    fn intake_kms_call(
        &self,
        op: KmsOp,
        key_ref: Option<&KeyRef>,
        aws_request_id: &str,
        nonce: ClientNonce,
        claim: &Self::Claim,
    ) -> impl Future<Output = Result<(), LedgerUnavailable>> + Send;
    /// Any other KMS call (sealing a `ReplaceKey` passphrase, deleting a removed key), in the
    /// owner's stream.
    fn kms_call(
        &self,
        op: KmsOp,
        key_ref: Option<&KeyRef>,
        aws_request_id: &str,
        nonce: ClientNonce,
        owner: &IdentityId,
    ) -> impl Future<Output = Result<(), LedgerUnavailable>> + Send;
}

/// Why a pre-flight did not pass.
#[derive(Clone, Debug, PartialEq)]
pub enum PreflightError {
    /// The statement is refused (bad signature, wrong origin, stale ...).
    Refused(pb_formats::api::StatementRefusal),
    /// The owner's identity chain could not be read.
    Unavailable(String),
}

/// The passkey-statement check BEFORE any KMS work: FORMATS 5.1-5.5 and the 5.6 time window
/// against `owner`'s verified identity chain, with no replay claim. box-main implements this with
/// keys-passkeys' `verify_statement_preflight` (65.2) on the owner's verified `IdentityChain`.
/// `now` is trusted time (47, 67.15).
pub trait StatementPreflight: Send + Sync {
    fn preflight(
        &self,
        signed: &SignedStatement,
        owner: &IdentityId,
        now: TrustedNow,
    ) -> impl Future<Output = Result<(), PreflightError>> + Send;
}

/// Whether an exchange's API keys come with a passphrase (e.g. OKX).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Passphrase {
    None,
    Required,
}

/// What an exchange accepts for its keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExchangeProfile {
    /// Key specs for bring-your-own key pairs (KMS makes the key; the user registers the public half).
    pub bring_your_own: Vec<KeySpec>,
    /// Key specs for pasted exchange-made secrets (imported into KMS).
    pub pasted: Vec<KeySpec>,
    pub passphrase: Passphrase,
}

/// What a pasted-secret check names (FORMATS 52.2): no KMS key exists yet.
#[derive(Clone, Debug, PartialEq)]
pub struct PastedCheckRequest {
    pub exchange: Exchange,
    pub exchange_key_id: String,
    pub key_spec: KeySpec,
}

/// What a key check names (FORMATS 39.4): the exchange key id and the key record seq at the start.
#[derive(Clone, PartialEq)]
pub struct KeyCheckRequest {
    /// The key's owner: the adapter records its KMS calls in this identity's stream.
    pub owner: IdentityId,
    pub key_ref: KeyRef,
    pub kms_key_arn: String,
    pub exchange: Exchange,
    pub exchange_key_id: String,
    pub key_spec: KeySpec,
    pub checked_seq: u64,
    /// The key's exchange passphrase (e.g. OKX signs every request with it), opened from the key record's sealed
    /// passphrase for this check only and wiped on drop (FORMATS 42.1). `None` when the key has none.
    pub passphrase: Option<crate::seal::OpenedPassphrase>,
}

impl std::fmt::Debug for KeyCheckRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyCheckRequest")
            .field("owner", &self.owner)
            .field("key_ref", &self.key_ref)
            .field("exchange", &self.exchange)
            .field("exchange_key_id", &self.exchange_key_id)
            .field("key_spec", &self.key_spec)
            .field("checked_seq", &self.checked_seq)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "<redacted>"),
            )
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExchangeError {
    /// The exchange could not be reached (`ExchangeUnavailable`, 503: FORMATS 55.2). The detail is
    /// for the adapter's own logs: keys-intake drops it.
    Unavailable(String),
    /// The exchange refused the request (bad key id, wrong signature ...), with its code. Only a
    /// short code (at most 32 of `A-Z a-z 0-9 _ . -`) reaches the client; anything else becomes
    /// "rejected".
    Rejected(String),
}

/// The exchange adapters (box-ex-*). They sign their own requests through KMS with the key named
/// in the request, and record each of those KMS calls themselves (FORMATS 8: every KMS call gets a
/// record), in the key owner's stream. No error from any method may contain a byte of a secret or
/// passphrase: `check_pasted` holds both, and some exchanges send the passphrase as a header.
pub trait ExchangePort: Send + Sync {
    fn profile(&self, exchange: Exchange) -> ExchangeProfile;
    /// The key material for a pasted secret: for HMAC specs the key bytes exactly as the exchange's
    /// request signing uses them (some exchanges use the text, others decode it first); for
    /// asymmetric specs the private key as PKCS#8 DER (FORMATS 42.2). An error must never contain
    /// any byte of `secret` (it may reach the client): keys-intake replaces it with a fixed message.
    fn key_material(
        &self,
        exchange: Exchange,
        spec: KeySpec,
        secret: &str,
    ) -> Result<Zeroizing<Vec<u8>>, String>;
    /// FORMATS 52.2: checks a pasted secret with the exchange BEFORE any KMS key exists, signing the
    /// exchange's request in the enclave with the plaintext (`material` as from [`Self::key_material`],
    /// plus the passphrase if the exchange uses one). Only an acceptable result lets the import go ahead.
    fn check_pasted(
        &self,
        req: &PastedCheckRequest,
        material: &[u8],
        passphrase: Option<&str>,
    ) -> impl Future<Output = Result<KeyVerification, ExchangeError>> + Send;
    /// Reads the key's permissions and IP lock from the exchange, signing through KMS.
    fn check_key(
        &self,
        req: &KeyCheckRequest,
    ) -> impl Future<Output = Result<KeyVerification, ExchangeError>> + Send;
}

/// What [`IntakeGuard::begin`] found for a `ConnectKey` statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntakeBegin<C> {
    /// The statement was never claimed: claim it, then create a key.
    Fresh,
    /// The statement is claimed by `claim`, and no `CreateKey` under it was answered with a key:
    /// each one AWS answered with an error, lost its answer, or never left the box. Create one
    /// under this same claim, never a new one (FORMATS 61.12, 67.14). keys-intake refuses a claim
    /// naming another statement or identity.
    Retry { claim: C },
    /// A KMS key was already created for this exact statement (an earlier attempt, a double
    /// submit, a retry after a lost reply): reuse it, never create another. `key_ref` is the one in
    /// the box-signed `KmsCall { CreateKey }` record carrying this statement's hash; keys-intake
    /// refuses an ARN that doesn't hash to it or isn't in the box's own KMS account and region.
    /// `claim` is the statement's confirmed claim (kept with the key, or after a restart
    /// `IntakeClaim::from_verified_record`); keys-intake refuses one naming another statement or
    /// identity. The resumed intake's KMS calls are recorded under it.
    Resume {
        kms_key_arn: String,
        key_ref: KeyRef,
        claim: C,
    },
    /// Another attempt for this statement is in progress: refuse this attempt (503), retry later.
    Busy,
}

#[derive(Clone, Debug, PartialEq)]
pub enum GuardError {
    /// E.g. another unverified bring-your-own key (FORMATS 52.3), or too many failed pasted checks.
    Refused(pb_formats::api::StatementRefusal),
    /// The guard's state could not be read or written.
    Unavailable(String),
}

/// The newest stored record of a key's chain, as box-rulebook's verified store reads it.
#[derive(Clone, Debug, PartialEq)]
pub struct StoredKey {
    pub status: pb_formats::keys::KeyStatus,
    pub owner: IdentityId,
}

/// One known KMS key per `ConnectKey` statement, whatever happens around it (FORMATS 52.1, 61.12):
/// a replay, double submit or retry must never create a second key once one was answered. box-main
/// implements this: an in-memory map per boot (statement hash → claim, `CreateKey` in flight,
/// created key, retired), plus the per-identity rules below. After a restart it is seeded from the
/// box's own records, per statement: a `KmsCall { CreateKey }` with an ARN (55.1) → `Resume` on
/// that key, or retired if the key has a `ScheduleKeyDeletion` record (an attempt, which may have
/// failed: FORMATS 70.10 re-drives it); otherwise an `IntakeStarted` → `Retry` under that claim;
/// otherwise `Fresh`.
pub trait IntakeGuard: Send + Sync {
    /// The ledger claim kept with each statement (`KmsCallLog::Claim`).
    type Claim: Clone + Send + Sync;
    /// Before the exchange check and any KMS work for an authenticated `ConnectKey` statement.
    /// For bring-your-own, box-main also enforces FORMATS 52.3: at most one unverified key per
    /// identity, so a new one is `Refused(KeyPending)` while another is pending (70.3), and `Busy`
    /// until that owner's keys are loaded (54; keys-intake answers `ApiErrorCode::Busy`). Pending means any of: a stored `PendingVerification`
    /// key, a bring-your-own intake in progress, or a key created (`created`) but neither stored
    /// nor retired. So bring-your-own intakes also run one at a time per identity. For pasted
    /// intake it allows one pasted intake per identity at a time (`Busy` otherwise), so parallel
    /// statements can't outrun the budget, and refuses an identity whose failed checks
    /// ([`Self::pasted_rejected`]) used it up.
    /// `Refused` (e.g. `NonceReused`), never resumed or retried: a statement marked by
    /// [`Self::retiring`], and one whose `CreateKey` is in flight ([`Self::creating`] with no
    /// outcome learned since: its answer may have been a key the guard never heard of).
    /// `Fresh`, `Retry` and `Resume` mark the statement busy until [`Self::end`]; an error or
    /// `Busy` leaves no marker.
    fn begin(
        &self,
        statement_hash: &Hash32,
        owner: &IdentityId,
        intake: pb_formats::statement::KeyIntake,
        now: TrustedNow,
    ) -> impl Future<Output = Result<IntakeBegin<Self::Claim>, GuardError>> + Send;
    /// Right before each `CreateKey` for the statement (FORMATS 61.12, 65.5): it is claimed by
    /// `claim`, and a `CreateKey` is about to be sent under it. From now on `begin` refuses the
    /// statement until [`Self::created`] or [`Self::no_key`] says how that call ended. An error
    /// stops the intake before the `CreateKey`.
    fn creating(
        &self,
        statement_hash: &Hash32,
        claim: &Self::Claim,
    ) -> impl Future<Output = Result<(), GuardError>> + Send;
    /// The `CreateKey` was answered with this key: keep the ARN and the claim for `Resume` and
    /// `retiring`. If this fails, the statement stays refused (no second key) and keys-intake
    /// schedules the key's deletion. If the key's `CreateKey` record failed, keys-intake then marks
    /// the statement retired (`retiring`, as holder) and deletes the still-empty key: no secret goes
    /// into a key whose record may never land.
    fn created(
        &self,
        statement_hash: &Hash32,
        kms_key_arn: &str,
        claim: &Self::Claim,
    ) -> impl Future<Output = Result<(), GuardError>> + Send;
    /// The `CreateKey` made no known key: AWS answered with an error, the answer was lost, or the
    /// call never left the box. A later attempt gets `Retry` under the same claim (61.12, 67.14).
    /// If this fails, the statement stays refused: the user signs a new one.
    fn no_key(
        &self,
        statement_hash: &Hash32,
    ) -> impl Future<Output = Result<(), GuardError>> + Send;
    /// The attempt is over: lifts `Busy`. On success that is when box-main drops the
    /// `Connected` hold, after box-rulebook's write. A created ARN is kept for `Resume`.
    fn end(&self, statement_hash: &Hash32);
    /// The exchange rejected a pasted secret, or reported a key that may not be used (FORMATS
    /// 52.2). Each check is a signed request from the door's IPs, so box-main counts these per
    /// identity and refuses `begin` once its budget is used up.
    fn pasted_rejected(&self, owner: &IdentityId);
    /// FORMATS 52.4: the key made for `statement_hash` is about to be deleted. Atomically: fail
    /// (`Unavailable`) while an attempt holds the statement, unless `holder` (the caller is that
    /// attempt: `connect` deleting its own new key); otherwise mark the statement retired, so every
    /// later `begin` for it is refused and nothing resumes onto a key pending deletion. Returns the
    /// key ref recorded for the statement's `CreateKey` and the statement's claim (`Refused`,
    /// unmarked, if none), so the caller checks the ARN it was handed and records the deletion
    /// under the claim. Repeatable: a statement already retired returns the same pair, because
    /// the deletion that follows can fail (KMS or the ledger down). A `ScheduleKeyDeletion` record
    /// doesn't say whether it worked, so box-main re-drives by the key's state (FORMATS 70.10): at
    /// every start, in the background and never blocking it, and after a failed attempt, it calls
    /// `retire_abandoned` for each retired statement whose key `DescribeKey` (read-only, unrecorded)
    /// doesn't show as `PendingDeletion`; `NotFound` counts as done.
    fn retiring(
        &self,
        statement_hash: &Hash32,
        holder: bool,
    ) -> impl Future<Output = Result<(KeyRef, Self::Claim), GuardError>> + Send;
    /// The newest stored record of this key's chain (box-rulebook's verified store): its status
    /// and owner. `None` only when a strongly consistent listing finds no object at all under
    /// `keys/<key_ref>/`. A chain that exists but can't be read or verified, or a stopped one, is
    /// an error, never `None`. `retire_abandoned` deletes only a key with no chain or a `Removed`
    /// one; `retire_removed` only a `Removed` one of the owner it is given.
    fn stored_status(
        &self,
        key_ref: &KeyRef,
    ) -> impl Future<Output = Result<Option<StoredKey>, GuardError>> + Send;
}

/// The replay check could not be made (box-records: halted, not seeded yet, or the clock is in
/// doubt).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayUnavailable;

/// FORMATS 13.2, 65.5, 67.16: the statement's replay claim, taken BEFORE any sealing or KMS work
/// for a key statement on the apply path (`ReplaceKey`, `RemoveKey`, `AttachToTenant`,
/// `DetachFromTenant`). box-main implements it over box-records' `Recorder::claim_statement` /
/// `release_statement`. `ConnectKey` keeps its §52.1 `IntakeStarted` claim instead, and
/// box-rulebook claims it when it writes the key record.
pub trait ReplayClaims: Send + Sync {
    /// Proof that `(identity, statement_hash)` was newly claimed. Single use, so make it not
    /// `Clone`: box-rulebook's write consumes it (`Env::append_key`), or [`Self::release`] gives
    /// it back. One claim can never back two writes.
    type Claimed: Send + Sync;
    /// `not_before` = `issued_at − 5 min` (as for keys-passkeys' `NonceLedger`). `Ok(Some)`: newly
    /// claimed. `Ok(None)`: already claimed or accepted (`NonceReused`). `Err`: the box can't tell
    /// (503).
    fn claim(
        &self,
        identity: &IdentityId,
        statement_hash: &Hash32,
        not_before: UnixMillis,
    ) -> Result<Option<Self::Claimed>, ReplayUnavailable>;
    /// Gives a claim back because nothing was written: keys-intake after its own failure, or
    /// box-rulebook after a definite S3 refusal (never once S3 holds the object, FORMATS 21).
    fn release(&self, claimed: Self::Claimed);
}
