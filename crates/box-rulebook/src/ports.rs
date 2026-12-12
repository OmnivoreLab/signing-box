//! The box's dependencies as traits. Real implementations live in box-main (S3 and KMS over the
//! AWS SDK), keys-passkeys (statement and registration verification) and box-records (ledger
//! writes and reads, record-key verification); [`crate::envelope`] implements [`TenantCipher`];
//! `testing` has in-memory stand-ins.
//!
//! I/O ports are async, same convention as box-records: `Send + Sync` traits whose methods return
//! `impl Future<Output = …> + Send`, used generically (never `dyn`). No runtime dependency here.
//! Pure CPU checks ([`StatementVerifier`], [`BoxKeys::verify_record`]) stay synchronous.
//!
//! Time (FORMATS §47): box-rulebook never reads the enclave clock. Every `now` it takes is a
//! parameter, and box-main must pass the box's trusted now (the running maximum of AWS response
//! `Date` headers, §47). Its other time decisions compare S3 `LastModified` values with each
//! other (§17.2; §34.3 in the `BoxKeys` adapter) or release-log seqs (§27.2), never a clock.

use pb_formats::api::{HeadOwner, StatementRefusal};
use pb_formats::identity::{IdentityRecord, IdentityRecordFile};
use pb_formats::record::{BoxFileSignature, BoxRecord, KmsOp, RecordBody, StopReason};
use pb_formats::releaselog::SwitchScope;
use pb_formats::statement::SignedStatement;
use pb_formats::time::TrustedNow;
use pb_formats::{Hash32, IdentityId, TenantId, UnixMillis};
use std::future::Future;
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreError(pub String);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PutOutcome {
    /// Written; S3's `VersionId` of the new object version.
    Created { version_id: String },
    /// `If-None-Match: *` refused (HTTP 412): the name already exists.
    AlreadyExists,
}

/// One entry of `ListObjectVersions`: an object version or a delete marker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectVersion {
    pub key: String,
    pub version_id: String,
    pub delete_marker: bool,
    /// S3's `LastModified` (set by S3, not by any writer), Unix milliseconds.
    pub last_modified: UnixMillis,
}

/// The signing account's Object Lock bucket, reached directly by the box.
///
/// The bucket policy (deny delete, require `If-None-Match`) is defence in depth only: LocalStack
/// does not enforce it, and readers here never rely on it (FORMATS §13.1). Every read starts from
/// a version listing so delete markers and duplicate versions are always seen.
pub trait ObjectStore: Send + Sync {
    /// PUT with `If-None-Match: *` always; no retention header (FORMATS §51(a): the bucket default
    /// retention applies).
    fn put_if_absent(
        &self,
        key: &str,
        bytes: &[u8],
    ) -> impl Future<Output = Result<PutOutcome, StoreError>> + Send;
    /// `ListObjectVersions` with this prefix, every page, including delete markers; any order.
    fn list_versions(
        &self,
        prefix: &str,
    ) -> impl Future<Output = Result<Vec<ObjectVersion>, StoreError>> + Send;
    /// `GetObject` of exactly this version id. `None` if that version is gone.
    fn get_version(
        &self,
        key: &str,
        version_id: &str,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, StoreError>> + Send;
    /// FORMATS §51: `GetObjectRetention` of exactly this version (`None` = no retention set).
    fn retain_until(
        &self,
        key: &str,
        version_id: &str,
    ) -> impl Future<Output = Result<Option<UnixMillis>, StoreError>> + Send;
    /// FORMATS §51: `PutObjectRetention` on exactly this version, COMPLIANCE mode,
    /// retain-until = `until`. Never shortens (S3 refuses that in compliance mode; the adapter
    /// must not attempt it). The adapter raises an alarm on EVERY failure (§51(c)); box-rulebook
    /// retries at every refresh.
    fn extend_retention(
        &self,
        key: &str,
        version_id: &str,
        until: UnixMillis,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// A failed cipher operation. `receipts` lists every KMS call made before or during the failure
/// that reached AWS or MAY have reached it (FORMATS §52.5, §61.1): the caller records them all as
/// `KmsCall` (an empty `aws_request_id` = the answer was lost). A call that certainly never reached
/// AWS has no receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CipherError {
    Unavailable {
        detail: String,
        receipts: Vec<KmsReceipt>,
    },
    /// An AWS access or settings fault (AccessDenied, the key failing its template check, KeyState,
    /// a policy being updated): refuse, retry, alarm. NEVER a tenant or chain stop (§67.6): stops are
    /// for faults of the stored object only.
    Settings {
        detail: String,
        receipts: Vec<KmsReceipt>,
    },
    /// A fault of the stored object: it does not decrypt or authenticate under this context, its
    /// envelope names a key outside the allowed set, or KMS says the ciphertext is not for that key.
    Rejected {
        detail: String,
        receipts: Vec<KmsReceipt>,
    },
}

impl CipherError {
    pub fn unavailable(detail: impl Into<String>) -> Self {
        CipherError::Unavailable {
            detail: detail.into(),
            receipts: Vec::new(),
        }
    }
    pub fn rejected(detail: impl Into<String>) -> Self {
        CipherError::Rejected {
            detail: detail.into(),
            receipts: Vec::new(),
        }
    }
    pub fn settings(detail: impl Into<String>) -> Self {
        CipherError::Settings {
            detail: detail.into(),
            receipts: Vec::new(),
        }
    }
    /// Prepend the receipts of earlier calls in the same operation.
    pub fn after(mut self, earlier: Vec<KmsReceipt>) -> Self {
        let r = match &mut self {
            CipherError::Unavailable { receipts, .. }
            | CipherError::Settings { receipts, .. }
            | CipherError::Rejected { receipts, .. } => receipts,
        };
        let mut all = earlier;
        all.append(r);
        *r = all;
        self
    }
    /// (not a fault of the stored object, detail, receipts): `true` = refuse and retry, never stop.
    pub fn into_parts(self) -> (bool, String, Vec<KmsReceipt>) {
        match self {
            CipherError::Unavailable { detail, receipts } => (true, detail, receipts),
            CipherError::Settings { detail, receipts } => {
                (true, format!("AWS settings: {detail}"), receipts)
            }
            CipherError::Rejected { detail, receipts } => (false, detail, receipts),
        }
    }
}

/// One KMS call, AWS's request id and the call's client nonce; recorded as a `KmsCall` box record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KmsReceipt {
    pub op: KmsOp,
    pub aws_request_id: String,
    /// FORMATS §61.1: 32 lowercase hex chars (128 random bits) chosen by the KMS adapter for this
    /// call and also sent in its User-Agent, so a call whose answer was lost can be matched to
    /// CloudTrail. A fresh one for every call.
    pub client_nonce: String,
}

/// Rule-book encryption with the tenant's KMS key (FORMATS §3 contracts-v0.1, §15 contracts-v0.5).
/// The real implementation is [`crate::envelope::EnvelopeCipher`].
pub trait TenantCipher: Send + Sync {
    /// Encrypt version `version`. `mode_c_key` = `RuleBook::rulebook_kms_key_arn` (None = mode A:
    /// the one image-pinned rule-book key, §67.1; nothing is ever created).
    /// Returns the stored bytes (canonical `EncryptedObject`), the key ARN used, and every KMS call made.
    fn encrypt(
        &self,
        tenant: &TenantId,
        version: u64,
        mode_c_key: Option<&str>,
        plaintext: &[u8],
    ) -> impl Future<Output = Result<(Vec<u8>, String, Vec<KmsReceipt>), CipherError>> + Send;
    /// Decrypt version `version`. The envelope's key must be one of `allowed_keys` (§26.3, §27.1:
    /// the tenant's known key; for version 1 the image's mode A key and the configured mode C keys), checked BEFORE KMS is called. Returns plaintext, the key ARN the envelope names, and
    /// every KMS call made.
    fn decrypt(
        &self,
        tenant: &TenantId,
        version: u64,
        allowed_keys: &[String],
        stored: &[u8],
    ) -> impl Future<Output = Result<(Vec<u8>, String, Vec<KmsReceipt>), CipherError>> + Send;
    /// The ARN of the one mode A rule-book key, from the image (§67.1). No KMS call: the key is
    /// checked where it is used (before every encrypt and every Decrypt). The newest entry of
    /// [`Self::mode_a_arns`]: what new versions are encrypted under (§71.15).
    fn mode_a_arn(&self) -> String;
    /// §71.15: every mode A key ARN the image has ever used, grow-only (pb-cli-release refuses a
    /// release whose list is not a superset of the previous one). Any of them may decrypt a
    /// mode A version 1; an ARN outside the list is an object fault. Required, no default: a
    /// forgotten list would stop every tenant of a retired key.
    fn mode_a_arns(&self) -> Vec<String>;
}

/// Why a live statement check did not pass: a decided refusal, or the box can't tell now (its replay state is
/// not ready or the ledger is unreachable; keys-passkeys `ReplayCheckUnavailable`). The second is a 503
/// `LedgerUnavailable` for the caller to retry, never a refusal.
#[derive(Clone, Debug, PartialEq)]
pub enum LiveRefusal {
    Refused(StatementRefusal),
    Unavailable(String),
}

impl From<StatementRefusal> for LiveRefusal {
    fn from(r: StatementRefusal) -> Self {
        LiveRefusal::Refused(r)
    }
}

impl From<LiveRefusal> for crate::error::RuleBookError {
    fn from(e: LiveRefusal) -> Self {
        match e {
            LiveRefusal::Refused(r) => crate::error::RuleBookError::Statement(r),
            LiveRefusal::Unavailable(d) => crate::error::RuleBookError::LedgerUnavailable(d),
        }
    }
}

/// Box-signature verdicts on the files of one stored chain (keys-passkeys §65.3 `BoxSignatureCheck`):
/// box-rulebook fills it only from [`BoxKeys::verify_file`] verdicts at each file's S3 time, keyed by
/// the SHA-256 of the exact payload and the signature. So a verdict vouches for those bytes only: a
/// genuine signature copied onto another file, or a newer S3 version under a vouched seq, is not in it.
#[derive(Clone, Debug, Default)]
pub struct BoxVerdicts(std::collections::BTreeSet<(String, String, String)>);

impl BoxVerdicts {
    pub(crate) fn insert(&mut self, payload: &[u8], sig: &BoxFileSignature) {
        self.0.insert(Self::key(payload, sig));
    }
    fn key(payload: &[u8], sig: &BoxFileSignature) -> (String, String, String) {
        (
            Hash32::of(payload).0,
            sig.record_key_id.0.clone(),
            sig.sig.0.clone(),
        )
    }
    /// keys-passkeys' `BoxSignatureCheck::verified(payload, signature)`.
    pub fn verified(&self, payload: &[u8], sig: &BoxFileSignature) -> bool {
        self.0.contains(&Self::key(payload, sig))
    }
}

/// Passkey logic (keys-passkeys, behind an adapter in box-main). The box verifies passkeys with
/// exactly one library (SPEC "one library"); this crate never parses WebAuthn or derives identity
/// records itself. Pure CPU. The adapter is configured with the box's keys-host set.
pub trait StatementVerifier: Send + Sync {
    /// A verified identity chain (keys-passkeys: `IdentityChain`). Only [`Self::verify_identity_chain`]
    /// makes one, so a live check can never be handed a record read straight from S3.
    type Chain: Send + Sync + Clone;
    /// FORMATS §17.1 / §19.3: verify a whole identity chain read from S3 (oldest first). Every
    /// file's box signature must be in `box_signed` (keys-passkeys `IdentityChain::verify(cfg,
    /// files, &check)`, §65.3); every record must be exactly what its proof derives from the
    /// previous one, and no proof may be used twice. Err = (seq, why); stops that identity.
    fn verify_identity_chain(
        &self,
        files: &[IdentityRecordFile],
        box_signed: &BoxVerdicts,
    ) -> Result<Self::Chain, (u64, StatementRefusal)>;
    /// FORMATS §71.127: for a canary identity named in the measured box-config, its config-only chain and
    /// one record (keys-passkeys `IdentityChain::from_config`); `None` for every other identity. Such an identity
    /// is never read from or written to S3, and may only connect, re-check and remove keys.
    /// Required (no default): a wrapper that forgot it would treat a canary as an ordinary identity.
    fn config_identity(
        &self,
        identity: &IdentityId,
    ) -> Option<Result<(Self::Chain, IdentityRecord), StatementRefusal>>;
    /// An identity change accepted by keys-passkeys' WRITE path (registration with its live
    /// challenge, a live passkey statement with its replay claim, or a recovery): keys-passkeys
    /// `Transition`. Opaque and with no public constructor, so the box can only sign and store
    /// identity records that passed the live checks (§29.2).
    type IdentityWrite: Send + Sync;
    /// The file and its `StatementAccepted { head }` record carried by an accepted write.
    fn identity_write_parts<'a>(
        &self,
        write: &'a Self::IdentityWrite,
    ) -> (&'a IdentityRecordFile, &'a RecordBody);
    /// The passkey statement behind a write, if any, for releasing its replay claim when the write
    /// does not reach S3.
    fn identity_write_statement<'a>(
        &self,
        write: &'a Self::IdentityWrite,
    ) -> Option<&'a SignedStatement>;
    /// Before a write: may `write` follow the stored `prefix` (box signatures in `box_signed`)?
    /// keys-passkeys: `IdentityChain::verify(cfg, prefix, &check)` then `extend(cfg, &transition)`;
    /// for seq 1 (empty prefix) `IdentityChain::first(cfg, &transition)`.
    fn verify_identity_append(
        &self,
        prefix: &[IdentityRecordFile],
        box_signed: &BoxVerdicts,
        write: &Self::IdentityWrite,
    ) -> Result<(), StatementRefusal>;
    /// A statement submitted now (FORMATS §5 in full: ±5 minutes of `now`, replay claim by
    /// statement hash §13.2 / §20.3), against the identity's newest record in `chain`.
    fn verify_live(
        &self,
        signed: &SignedStatement,
        chain: &Self::Chain,
        now: TrustedNow,
    ) -> Result<(), LiveRefusal>;
    /// keys-intake's replay claim (§67.16: `ReplayClaims::Claimed`), taken before any sealing or KMS
    /// work for apply-path key statements and handed to [`crate::Env::append_key`]. Opaque; names
    /// (identity, statement hash).
    type ReplayClaimed: Send + Sync;
    /// [`Self::verify_live`] for a statement whose replay slot `claimed` already holds: §5 in full
    /// except taking the claim, and `claimed` must name this statement.
    fn verify_live_claimed(
        &self,
        signed: &SignedStatement,
        chain: &Self::Chain,
        now: TrustedNow,
        claimed: &Self::ReplayClaimed,
    ) -> Result<(), LiveRefusal>;
    /// Give a pre-taken claim back (keys-intake `ReplayClaims::release`). Called only when the
    /// write certainly did not reach S3 (FORMATS §21).
    fn release_claimed(&self, claimed: Self::ReplayClaimed);
    /// A statement already accepted and stored (§5.1–5.5 only), against `signer` = the identity
    /// record that was newest at the S3 time of the object carrying it (§17.2).
    fn verify_stored(
        &self,
        signed: &SignedStatement,
        signer: &IdentityRecord,
    ) -> Result<(), StatementRefusal>;
    /// A live verification claimed this statement's replay slot, but the change was not written:
    /// give the slot back (keys-passkeys `NonceLedger::release`). Default: nothing to release.
    fn release(&self, _signed: &SignedStatement) {}
}

/// The box's record key (box-records): box-signed records used as proofs (§16, §17.1), and the
/// box's signature on every chain file it writes (§29).
pub trait BoxKeys: Send + Sync {
    /// A box record used as a proof: ML-DSA-65 under a pinned record key.
    fn verify_record(&self, record: &BoxRecord) -> Result<(), String>;
    /// Sign a file: `unsigned` = [`box_file_payload`]; the signer prepends the prefix (§29.1).
    fn sign_file(&self, unsigned: &[u8]) -> Result<BoxFileSignature, String>;
    /// §29.1 / §34.3: the signature verifies under a pinned record key whose box version was
    /// activated and not switched off (per the switch history, by S3 times) at `stored_at`, the
    /// object's S3 LastModified. `Ok(false)` = not valid (a stop); `Err` = cannot be judged now
    /// (history or key store unreachable: refuse, do not stop).
    fn verify_file(
        &self,
        signing_bytes: &[u8],
        signature: &BoxFileSignature,
        stored_at: UnixMillis,
    ) -> impl Future<Output = Result<bool, String>> + Send;
}

/// What a chain file's box signature is computed over, minus the prefix (§29.1): the canonical
/// bytes of the file with `box_signature` = null. `file` must already have its signature cleared.
/// The signer (box-records) prepends `BOX_FILE_SIGNING_PREFIX`.
pub fn box_file_payload<T: serde::Serialize>(file: &T) -> Result<Vec<u8>, String> {
    pb_formats::canonical::canonical_bytes(file).map_err(|e| e.to_string())
}

/// Why a ledger write did not (yet) land (box-records' `Recorder` outcomes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteError {
    /// Signed and queued must-keep: it will land unchanged. Do not resend.
    Queued,
    /// Signed, but it will never land (stream closed, refused, bad receipt). The same signed record
    /// is not resent by box-records; box-rulebook writes a FRESH record later for stops and head
    /// records, which must land.
    Dropped(String),
    /// Nothing was signed: safe to retry.
    Failed(String),
}

impl std::fmt::Display for WriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WriteError::Queued => f.write_str("queued, not yet landed"),
            WriteError::Dropped(e) => write!(f, "dropped: {e}"),
            WriteError::Failed(e) => write!(f, "failed: {e}"),
        }
    }
}

/// The box's own signed records (box-records signs with the ML-DSA-65 record key and writes to the
/// ledger). Only `Ok` means the record landed; an action that needs its record fails otherwise.
pub trait RecordWriter: Send + Sync {
    fn write(
        &self,
        tenant: Option<&TenantId>,
        identity: Option<&IdentityId>,
        body: RecordBody,
    ) -> impl Future<Output = Result<(), WriteError>> + Send;
}

/// A stop the box recorded (§19.1, §27.2): why, and the release-log seq it was taken at (≥ 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedStop {
    pub reason: StopReason,
    pub log_seq: u64,
}

/// What this box's own signed ledger records say about one chain (FORMATS §17.3, §19.4–19.5),
/// read by box-main over pb-ledger's `/v1/box-heads/query`. box-main re-verifies every returned
/// record under a pinned record key before answering through this port.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LedgerView {
    /// Newest head the box recorded for this chain: the highest of `StatementAccepted { head }`
    /// and (rule books) `EnforcingVersion`. Used for the S3-behind check (§17.3, §29.4).
    pub head: Option<u64>,
    /// Rule books only: the newest `EnforcingVersion` (version, rule-book hash), used for the
    /// hash check (§29.4). Both come from the same record.
    pub enforced: Option<(u64, Hash32)>,
    /// Rule books only: the `rulebook_kms_key_arn` of that same newest `EnforcingVersion` (§71.14),
    /// `None` when absent (records written before v0.29). The tenant's key, bound through the
    /// ledger, checked against version 1's envelope before any KMS call. Adapter duty: the key of
    /// the newest `EnforcingVersion` that HAS one; a later key-less record never unsets it.
    pub enforced_key_arn: Option<String>,
    /// Rule books only (FORMATS §71.153): that same newest `EnforcingVersion` is signed by another record key than
    /// this box's (an older box, before an upgrade). At adoption the box then appends its own `EnforcingVersion` for
    /// the same version and hash, so the enforced record verifies under a live attestation. Adapter duty: compare
    /// the record's `record_key_id` with this box's own; `false` when unknown.
    pub enforced_by_other_key: bool,
    /// The uncleared `TenantStopped` / `ChainStopped` for it with the HIGHEST `log_seq` (not merely
    /// the newest to arrive: a retried older stop can land after a newer one).
    ///
    /// Adapter duties (box-main): filter by (chain, id) inside the owner stream; re-verify every
    /// returned record under a pinned record key.
    pub stop: Option<RecordedStop>,
}

pub trait LedgerReader: Send + Sync {
    /// `chain` = `rulebook` (id = tenant), `identity` or `key`. `owner` = the stream the records
    /// live in (§19.7): the tenant for rule books, the identity for identity chains, the owning
    /// identity for key chains. Every returned record must be re-verified by the adapter under a
    /// pinned record key (§19.5).
    fn view(
        &self,
        chain: &str,
        id: &Hash32,
        owner: &HeadOwner,
    ) -> impl Future<Output = Result<LedgerView, String>> + Send;
}

/// The release log as box-freshness reads it (§27.2).
pub trait SwitchReader: Send + Sync {
    /// The last valid release-log seq, from a FRESH read made at this call (≥ 1: entry 1 is
    /// genesis). box-main backs it with box-freshness' `refresh_now`, never a cached head
    /// (`ReleaseLogFollower::head_seq`): box-rulebook calls it after deciding a stop, and a
    /// stale value would let an on_switch that landed in between clear the new stop (§27.2).
    fn latest_seq(&self) -> impl Future<Output = Result<u64, String>> + Send;
    /// Is there an `on_switch` with exactly this scope and seq > `after_seq`?
    fn on_switch_after(
        &self,
        scope: &SwitchScope,
        after_seq: u64,
    ) -> impl Future<Output = Result<bool, String>> + Send;
}

// ---- forwarding impls so box-main can pass references or Arcs ----

macro_rules! forward {
    ($($ptr:ty),*) => {$(
        impl<T: ObjectStore> ObjectStore for $ptr {
            fn put_if_absent(&self, key: &str, bytes: &[u8]) -> impl Future<Output = Result<PutOutcome, StoreError>> + Send {
                (**self).put_if_absent(key, bytes)
            }
            fn list_versions(&self, prefix: &str) -> impl Future<Output = Result<Vec<ObjectVersion>, StoreError>> + Send {
                (**self).list_versions(prefix)
            }
            fn get_version(&self, key: &str, version_id: &str) -> impl Future<Output = Result<Option<Vec<u8>>, StoreError>> + Send {
                (**self).get_version(key, version_id)
            }
            fn retain_until(&self, key: &str, version_id: &str) -> impl Future<Output = Result<Option<UnixMillis>, StoreError>> + Send {
                (**self).retain_until(key, version_id)
            }
            fn extend_retention(&self, key: &str, version_id: &str, until: UnixMillis) -> impl Future<Output = Result<(), StoreError>> + Send {
                (**self).extend_retention(key, version_id, until)
            }
        }
        impl<T: TenantCipher> TenantCipher for $ptr {
            fn encrypt(&self, tenant: &TenantId, version: u64, mode_c_key: Option<&str>, plaintext: &[u8])
                -> impl Future<Output = Result<(Vec<u8>, String, Vec<KmsReceipt>), CipherError>> + Send {
                (**self).encrypt(tenant, version, mode_c_key, plaintext)
            }
            fn decrypt(&self, tenant: &TenantId, version: u64, allowed_keys: &[String], stored: &[u8])
                -> impl Future<Output = Result<(Vec<u8>, String, Vec<KmsReceipt>), CipherError>> + Send {
                (**self).decrypt(tenant, version, allowed_keys, stored)
            }
            fn mode_a_arn(&self) -> String {
                (**self).mode_a_arn()
            }
            fn mode_a_arns(&self) -> Vec<String> {
                (**self).mode_a_arns()
            }
        }
        impl<T: StatementVerifier> StatementVerifier for $ptr {
            type Chain = T::Chain;
            type IdentityWrite = T::IdentityWrite;
            type ReplayClaimed = T::ReplayClaimed;
            fn config_identity(&self, identity: &IdentityId) -> Option<Result<(Self::Chain, IdentityRecord), StatementRefusal>> {
                (**self).config_identity(identity)
            }
            fn identity_write_parts<'a>(&self, write: &'a Self::IdentityWrite) -> (&'a IdentityRecordFile, &'a RecordBody) {
                (**self).identity_write_parts(write)
            }
            fn identity_write_statement<'a>(&self, write: &'a Self::IdentityWrite) -> Option<&'a SignedStatement> {
                (**self).identity_write_statement(write)
            }
            fn verify_live(&self, signed: &SignedStatement, chain: &Self::Chain, now: TrustedNow) -> Result<(), LiveRefusal> {
                (**self).verify_live(signed, chain, now)
            }
            fn verify_live_claimed(&self, signed: &SignedStatement, chain: &Self::Chain, now: TrustedNow, claimed: &Self::ReplayClaimed) -> Result<(), LiveRefusal> {
                (**self).verify_live_claimed(signed, chain, now, claimed)
            }
            fn release_claimed(&self, claimed: Self::ReplayClaimed) {
                (**self).release_claimed(claimed)
            }
            fn verify_stored(&self, signed: &SignedStatement, signer: &IdentityRecord) -> Result<(), StatementRefusal> {
                (**self).verify_stored(signed, signer)
            }
            fn verify_identity_chain(&self, files: &[IdentityRecordFile], box_signed: &BoxVerdicts) -> Result<Self::Chain, (u64, StatementRefusal)> {
                (**self).verify_identity_chain(files, box_signed)
            }
            fn verify_identity_append(&self, prefix: &[IdentityRecordFile], box_signed: &BoxVerdicts, write: &Self::IdentityWrite) -> Result<(), StatementRefusal> {
                (**self).verify_identity_append(prefix, box_signed, write)
            }
            fn release(&self, signed: &SignedStatement) {
                (**self).release(signed)
            }
        }
        impl<T: BoxKeys> BoxKeys for $ptr {
            fn verify_record(&self, record: &BoxRecord) -> Result<(), String> {
                (**self).verify_record(record)
            }
            fn sign_file(&self, signing_bytes: &[u8]) -> Result<BoxFileSignature, String> {
                (**self).sign_file(signing_bytes)
            }
            fn verify_file(&self, signing_bytes: &[u8], signature: &BoxFileSignature, stored_at: UnixMillis) -> impl Future<Output = Result<bool, String>> + Send {
                (**self).verify_file(signing_bytes, signature, stored_at)
            }
        }
        impl<T: RecordWriter> RecordWriter for $ptr {
            fn write(&self, tenant: Option<&TenantId>, identity: Option<&IdentityId>, body: RecordBody) -> impl Future<Output = Result<(), WriteError>> + Send {
                (**self).write(tenant, identity, body)
            }
        }
        impl<T: LedgerReader> LedgerReader for $ptr {
            fn view(&self, chain: &str, id: &Hash32, owner: &HeadOwner) -> impl Future<Output = Result<LedgerView, String>> + Send {
                (**self).view(chain, id, owner)
            }
        }
        impl<T: SwitchReader> SwitchReader for $ptr {
            fn latest_seq(&self) -> impl Future<Output = Result<u64, String>> + Send {
                (**self).latest_seq()
            }
            fn on_switch_after(&self, scope: &SwitchScope, after_seq: u64) -> impl Future<Output = Result<bool, String>> + Send {
                (**self).on_switch_after(scope, after_seq)
            }
        }
    )*};
}
forward!(&T, Arc<T>);

/// The trusted now as S3-style milliseconds, for comparisons with stored times (retention §51).
pub(crate) fn now_ms(now: TrustedNow) -> UnixMillis {
    UnixMillis::try_from(now.ms()).unwrap_or(UnixMillis::MAX)
}
