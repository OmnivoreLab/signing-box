//! keys-intake ports.
//!
//! Owner: caphub-keys-passkeys-d3. See [`super`] for the rules.
//!
//! Duties (box-main acceptance list, STATUS.md):
//! - KmsPort (KeyAdminRestores, check_exchange_key_before_import, generate_mac); one nonce per KMS call.
//! - `ReplayClaims` over box-records `claim_statement`/`release_statement`, with a single-use, non-Clone token.
//! - Re-drive of key deletions at every start; connect/apply/retire_* run detached to completion; guard seeding.
//! - A definite KMS refusal maps to StatementRefusal::Internal plus an alarm; Busy → ApiErrorCode::Busy.
//!
//! What lives here:
//! - [`BoxReplayClaims`] and its token [`StatementClaim`] (box-rulebook's `ReplayClaimed`).
//! - [`BoxKmsCallLog`]: keys-intake's records over the box's [`Recorder`].
//! - [`BoxKms`]: keys-intake's `KmsPort` over [`IntakeKms`] (box-aws KMS calls, implemented next to box-aws's
//!   client) and [`ExchangeKeyChecks`] (box-awsrules' per-use checks, run by box-main's settings check).
//! - [`BoxIntakeGuard`]: one known KMS key per `ConnectKey` statement, seeded from the box's own records
//!   ([`BoxIntakeGuard::seed`]), with the one-pending-key-per-identity and pasted-budget rules.
//! - [`redrive`] / [`spawn_redrive`]: the re-drive of key deletions, in the background at every start.
//! - [`spawn_detached`]: how connect/apply/retire_* run, so a dropped client connection can't cut a KMS call.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};

use box_aws::http::{CallError, TransportError};
use box_records::{
    Clock, IntakeClaim, LedgerWriter, RecordError, Recorder, VerifiedRecord, VersionSnapshot,
};
use keys_intake::ports::{
    ClientNonce, CreateKey, GuardError, ImportParameters, IntakeBegin, IntakeGuard, KmsCallLog,
    KmsError, KmsErrorKind, KmsKeySpec, KmsPort, KmsReply, LedgerUnavailable, PassphraseDataKey,
    ReplayClaims, ReplayUnavailable, StoredKey, WrappingAlgorithm,
};
use keys_intake::IntakeError;
use pb_formats::api::{ApiErrorCode, StatementRefusal};
use pb_formats::keys::KeyStatus;
use pb_formats::order::RefusalReason;
use pb_formats::record::{KmsOp, RecordBody};
use pb_formats::statement::KeyIntake;
use pb_formats::time::TrustedNow;
use pb_formats::{Hash32, IdentityId, KeyRef, TenantId, UnixMillis};

use super::order_ports::OffSwitches;

const DAY_MS: u64 = 86_400_000;
/// Failed pasted checks allowed per identity per trusted UTC day (each one is a signed request from the door).
pub const PASTED_FAILURES_PER_DAY: u32 = 5;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // A panic while holding the lock leaves plain data behind; keep serving (no invariant spans a panic).
    m.lock().unwrap_or_else(|p| p.into_inner())
}

// ---------------------------------------------------------------------------------------------------------------
// ARNs
// ---------------------------------------------------------------------------------------------------------------

/// `arn:aws:kms:<region>:<account>:key/` for the box's own KMS account and region, or `None` if either is not in
/// canonical form. keys-intake's `IntakeConfig::kms_key_arn_prefix`: a resumed key must start with it.
pub fn kms_key_arn_prefix(region: &str, account_id: &str) -> Option<String> {
    let region_ok = !region.is_empty()
        && region.len() <= 32
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let account_ok = account_id.len() == 12 && account_id.bytes().all(|b| b.is_ascii_digit());
    (region_ok && account_ok).then(|| format!("arn:aws:kms:{region}:{account_id}:key/"))
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A single-Region KMS key id as AWS writes it in an ARN: a lowercase UUID. Multi-Region (`mrk-`) ids are refused
/// (box keys must be single-Region: `MultiRegion = false`).
fn is_key_id(id: &str) -> bool {
    let parts: Vec<&str> = id.split('-').collect();
    parts.len() == 5
        && parts
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(p, n)| p.len() == n && is_lower_hex(p))
}

/// A KMS key ARN in canonical form (`arn:aws:kms:<region>:<account>:key/<id>`, aws partition, no alias) in the
/// box's own account and region.
pub fn is_own_kms_key_arn(arn: &str, region: &str, account_id: &str) -> bool {
    kms_key_arn_prefix(region, account_id)
        .and_then(|p| arn.strip_prefix(&p).map(is_key_id))
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------------------------------------------
// Replay claims
// ---------------------------------------------------------------------------------------------------------------

/// The box's replay state, as keys-intake and keys-passkeys use it. Implemented by box-records' [`Recorder`].
pub trait StatementReplay: Send + Sync {
    fn claim_statement(
        &self,
        identity: &IdentityId,
        statement_hash: &Hash32,
        not_before: UnixMillis,
    ) -> Result<bool, box_records::ReplayUnavailable>;
    fn release_statement(&self, identity: &IdentityId, statement_hash: &Hash32);
}

impl<W: LedgerWriter, C: Clock> StatementReplay for Recorder<W, C> {
    fn claim_statement(
        &self,
        identity: &IdentityId,
        statement_hash: &Hash32,
        not_before: UnixMillis,
    ) -> Result<bool, box_records::ReplayUnavailable> {
        Recorder::claim_statement(self, identity, statement_hash, not_before)
    }
    fn release_statement(&self, identity: &IdentityId, statement_hash: &Hash32) {
        Recorder::release_statement(self, identity, statement_hash)
    }
}

/// Proof that `(identity, statement_hash)` was newly claimed in the box's replay state. Single use: not `Clone`,
/// made only by [`BoxReplayClaims::claim`], and consumed by box-rulebook's write (`Env::append_key`) or by
/// [`ReplayClaims::release`]. One claim can never back two writes.
#[must_use = "a replay claim goes to box-rulebook's write, or is released"]
#[derive(Debug, PartialEq, Eq)]
pub struct StatementClaim {
    identity: IdentityId,
    statement_hash: Hash32,
}

#[allow(dead_code)] // read by rulebook.rs (box-rulebook's verify_live_claimed)
impl StatementClaim {
    pub(crate) fn identity(&self) -> &IdentityId {
        &self.identity
    }
    pub(crate) fn statement_hash(&self) -> &Hash32 {
        &self.statement_hash
    }
}

/// keys-intake's `ReplayClaims` over the box's replay state (box-records `claim_statement`/`release_statement`).
pub struct BoxReplayClaims<S> {
    replay: Arc<S>,
}

impl<S> BoxReplayClaims<S> {
    pub fn new(replay: Arc<S>) -> Self {
        BoxReplayClaims { replay }
    }
}

impl BoxReplayClaims<super::BoxRecorder> {
    pub fn from_deps(deps: &super::BoxDeps) -> Self {
        BoxReplayClaims::new(deps.recorder.clone())
    }
}

impl<S: StatementReplay> ReplayClaims for BoxReplayClaims<S> {
    type Claimed = StatementClaim;
    fn claim(
        &self,
        identity: &IdentityId,
        statement_hash: &Hash32,
        not_before: UnixMillis,
    ) -> Result<Option<StatementClaim>, ReplayUnavailable> {
        match self
            .replay
            .claim_statement(identity, statement_hash, not_before)
        {
            Ok(true) => Ok(Some(StatementClaim {
                identity: identity.clone(),
                statement_hash: statement_hash.clone(),
            })),
            Ok(false) => Ok(None),
            Err(box_records::ReplayUnavailable) => Err(ReplayUnavailable),
        }
    }
    fn release(&self, claimed: StatementClaim) {
        self.replay
            .release_statement(&claimed.identity, &claimed.statement_hash);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------------------------------------------

/// The recorder calls keys-intake's records use. Implemented by box-records' [`Recorder`].
pub trait IntakeRecorder: Send + Sync {
    fn intake_started(
        &self,
        statement_hash: Hash32,
        identity: IdentityId,
    ) -> impl Future<Output = Result<IntakeClaim, RecordError>> + Send;
    fn intake_create_key(
        &self,
        kms_key_arn: Option<&str>,
        aws_request_id: &str,
        client_nonce: &str,
        claim: &IntakeClaim,
    ) -> impl Future<Output = Result<(), RecordError>> + Send;
    fn intake_kms_call(
        &self,
        op: KmsOp,
        key_ref: Option<KeyRef>,
        aws_request_id: &str,
        client_nonce: &str,
        claim: &IntakeClaim,
    ) -> impl Future<Output = Result<(), RecordError>> + Send;
    fn owner_kms_call(
        &self,
        op: KmsOp,
        key_ref: Option<KeyRef>,
        aws_request_id: &str,
        client_nonce: &str,
        owner: IdentityId,
    ) -> impl Future<Output = Result<(), RecordError>> + Send;
    /// A KMS call serving a tenant's order (the passphrase `Decrypt`), in the tenant's stream.
    fn tenant_kms_call(
        &self,
        op: KmsOp,
        key_ref: Option<KeyRef>,
        aws_request_id: &str,
        client_nonce: &str,
        order_request_id: Option<&str>,
        tenant: TenantId,
    ) -> impl Future<Output = Result<(), RecordError>> + Send;
}

impl<W, C> IntakeRecorder for Recorder<W, C>
where
    W: LedgerWriter + Send + Sync,
    C: Clock + Send + Sync,
    Self: Send + Sync,
{
    async fn intake_started(
        &self,
        statement_hash: Hash32,
        identity: IdentityId,
    ) -> Result<IntakeClaim, RecordError> {
        Recorder::intake_started(self, statement_hash, identity).await
    }
    async fn intake_create_key(
        &self,
        kms_key_arn: Option<&str>,
        aws_request_id: &str,
        client_nonce: &str,
        claim: &IntakeClaim,
    ) -> Result<(), RecordError> {
        Recorder::intake_create_key(self, kms_key_arn, aws_request_id, client_nonce, claim)
            .await
            .map(|_| ())
    }
    async fn intake_kms_call(
        &self,
        op: KmsOp,
        key_ref: Option<KeyRef>,
        aws_request_id: &str,
        client_nonce: &str,
        claim: &IntakeClaim,
    ) -> Result<(), RecordError> {
        Recorder::intake_kms_call(self, op, key_ref, aws_request_id, client_nonce, claim)
            .await
            .map(|_| ())
    }
    async fn owner_kms_call(
        &self,
        op: KmsOp,
        key_ref: Option<KeyRef>,
        aws_request_id: &str,
        client_nonce: &str,
        owner: IdentityId,
    ) -> Result<(), RecordError> {
        Recorder::kms_call(
            self,
            op,
            key_ref,
            aws_request_id,
            client_nonce,
            None,
            None,
            Some(owner),
        )
        .await
        .map(|_| ())
    }
    async fn tenant_kms_call(
        &self,
        op: KmsOp,
        key_ref: Option<KeyRef>,
        aws_request_id: &str,
        client_nonce: &str,
        order_request_id: Option<&str>,
        tenant: TenantId,
    ) -> Result<(), RecordError> {
        Recorder::kms_call(
            self,
            op,
            key_ref,
            aws_request_id,
            client_nonce,
            order_request_id,
            Some(tenant),
            None,
        )
        .await
        .map(|_| ())
    }
}

fn ledger_err(e: RecordError) -> LedgerUnavailable {
    LedgerUnavailable(e.to_string())
}

/// keys-intake's `KmsCallLog` over the box's recorder. Each record consumes its call's nonce.
pub struct BoxKmsCallLog<R> {
    recorder: Arc<R>,
}

impl<R> BoxKmsCallLog<R> {
    pub fn new(recorder: Arc<R>) -> Self {
        BoxKmsCallLog { recorder }
    }
}

impl BoxKmsCallLog<super::BoxRecorder> {
    pub fn from_deps(deps: &super::BoxDeps) -> Self {
        BoxKmsCallLog::new(deps.recorder.clone())
    }
}

impl<R: IntakeRecorder> KmsCallLog for BoxKmsCallLog<R> {
    type Claim = IntakeClaim;
    async fn intake_started(
        &self,
        statement_hash: &Hash32,
        identity: &IdentityId,
    ) -> Result<IntakeClaim, LedgerUnavailable> {
        self.recorder
            .intake_started(statement_hash.clone(), identity.clone())
            .await
            .map_err(ledger_err)
    }
    fn claimed<'c>(&self, claim: &'c IntakeClaim) -> (&'c Hash32, &'c IdentityId) {
        (claim.statement_hash(), claim.identity())
    }
    async fn intake_create_key(
        &self,
        kms_key_arn: Option<&str>,
        aws_request_id: &str,
        nonce: ClientNonce,
        claim: &IntakeClaim,
    ) -> Result<(), LedgerUnavailable> {
        self.recorder
            .intake_create_key(kms_key_arn, aws_request_id, nonce.as_str(), claim)
            .await
            .map_err(ledger_err)
    }
    async fn intake_kms_call(
        &self,
        op: KmsOp,
        key_ref: Option<&KeyRef>,
        aws_request_id: &str,
        nonce: ClientNonce,
        claim: &IntakeClaim,
    ) -> Result<(), LedgerUnavailable> {
        self.recorder
            .intake_kms_call(op, key_ref.cloned(), aws_request_id, nonce.as_str(), claim)
            .await
            .map_err(ledger_err)
    }
    async fn kms_call(
        &self,
        op: KmsOp,
        key_ref: Option<&KeyRef>,
        aws_request_id: &str,
        nonce: ClientNonce,
        owner: &IdentityId,
    ) -> Result<(), LedgerUnavailable> {
        self.recorder
            .owner_kms_call(
                op,
                key_ref.cloned(),
                aws_request_id,
                nonce.as_str(),
                owner.clone(),
            )
            .await
            .map_err(ledger_err)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// KMS
// ---------------------------------------------------------------------------------------------------------------

/// The box-aws KMS calls keys-intake needs, over [`super::BoxDeps::aws`] (implemented next to box-aws's `Kms`
/// client, kms_s3.rs). One attempt per call, with `client_nonce` in the User-Agent; no internal retries, no
/// timeouts. Each `Ok` carries AWS's request id. Algorithm and spec names are KMS's own strings.
pub trait IntakeKms: Send + Sync {
    /// `CreateKey` with `BypassPolicyLockoutSafetyCheck = true`. Returns `KeyMetadata.Arn` exactly as AWS sent it.
    #[allow(clippy::too_many_arguments)]
    fn create_key(
        &self,
        key_spec: &str,
        key_usage: &str,
        origin_external: bool,
        policy: &str,
        tags: &[(String, String)],
        client_nonce: &str,
    ) -> impl Future<Output = Result<(String, String), CallError>> + Send;
    /// `GetPublicKey`: (SubjectPublicKeyInfo DER, request id).
    fn get_public_key(
        &self,
        arn: &str,
        client_nonce: &str,
    ) -> impl Future<Output = Result<(Vec<u8>, String), CallError>> + Send;
    /// `GetParametersForImport` with wrapping key spec `RSA_4096`: (wrapping key SPKI DER, import token, request id).
    fn get_parameters_for_import(
        &self,
        arn: &str,
        wrapping_algorithm: &str,
        client_nonce: &str,
    ) -> impl Future<Output = Result<(Vec<u8>, Vec<u8>, String), CallError>> + Send;
    /// `ImportKeyMaterial` with `KEY_MATERIAL_DOES_NOT_EXPIRE`: request id.
    fn import_key_material(
        &self,
        arn: &str,
        import_token: &[u8],
        encrypted_key_material: &[u8],
        client_nonce: &str,
    ) -> impl Future<Output = Result<String, CallError>> + Send;
    /// `ScheduleKeyDeletion` with `PendingWindowInDays = 30`: request id.
    fn schedule_key_deletion(
        &self,
        arn: &str,
        client_nonce: &str,
    ) -> impl Future<Output = Result<String, CallError>> + Send;
    /// `GenerateMac` (`HMAC_SHA_256` or `HMAC_SHA_512`): (MAC, request id).
    fn generate_mac(
        &self,
        arn: &str,
        mac_algorithm: &str,
        message: &[u8],
        client_nonce: &str,
    ) -> impl Future<Output = Result<(Vec<u8>, String), CallError>> + Send;
    /// `GenerateDataKey` (AES_256) with `Recipient` under `arn` and `context`, opened with the box's attestation
    /// key (box-attest-seal): the data key (plaintext wiped on drop, CiphertextBlob, `arn`) and the request id.
    fn passphrase_data_key(
        &self,
        arn: &str,
        context: &[(String, String)],
        client_nonce: &str,
    ) -> impl Future<Output = Result<(PassphraseDataKey, String), CallError>> + Send;
    /// `Decrypt` with `Recipient` of a sealed passphrase's data key under `arn` (the image's passphrase key) and
    /// `context`, opened with the box's attestation key: the data key (plaintext wiped on drop, `encrypted_data_key`
    /// as given, `arn`) and the request id.
    /// Default: never sent (fail closed: an order with a passphrase is refused `KmsUnavailable`) until kms_s3.rs
    /// implements it.
    fn decrypt_passphrase_data_key(
        &self,
        arn: &str,
        encrypted_data_key: &[u8],
        context: &[(String, String)],
        client_nonce: &str,
    ) -> impl Future<Output = Result<(PassphraseDataKey, String), CallError>> + Send {
        let _ = (arn, encrypted_data_key, context, client_nonce);
        async {
            Err(CallError::Transport(TransportError::NotSent(
                "passphrase Decrypt not implemented".into(),
            )))
        }
    }
    /// `DescribeKey` (read-only, unrecorded): `KeyMetadata.KeyState`.
    fn describe_key_state(
        &self,
        arn: &str,
        client_nonce: &str,
    ) -> impl Future<Output = Result<String, CallError>> + Send;
}

/// box-awsrules' per-use exchange-key checks, run by box-main's settings-check service over
/// its `AwsReadPort`, which records and alarms as for every settings check. `Unavailable` for a failed read,
/// `Refused` for a mismatch.
pub trait ExchangeKeyChecks: Send + Sync {
    /// `check_exchange_key`: after the import, or after `GetPublicKey`.
    fn after_import(&self, arn: &str) -> impl Future<Output = Result<(), KmsError>> + Send;
    /// `check_exchange_key_before_import`: `PendingImport`, disabled, origin `EXTERNAL`.
    fn before_import(&self, arn: &str) -> impl Future<Output = Result<(), KmsError>> + Send;
}

/// AWS error codes that are transient (503, retry later), not a definite refusal.
fn is_transient(e: &box_aws::http::AwsError) -> bool {
    e.status >= 500
        || e.is_clock_skew()
        || matches!(
            e.code.as_str(),
            "ThrottlingException"
                | "Throttling"
                | "KMSInternalException"
                | "DependencyTimeoutException"
                | "ServiceUnavailable"
                | "ServiceUnavailableException"
                | "InternalFailure"
                // A slow import outlived its token: get new parameters and try again (retryable).
                | "ExpiredImportTokenException"
        )
}

/// The bare AWS error code (`com.amazonaws.kms#KMSInvalidStateException` → `KMSInvalidStateException`).
fn bare_code(code: &str) -> &str {
    code.rsplit('#').next().unwrap_or(code)
}

/// box-aws's error → keys-intake's. A definite AWS refusal carries the bare error code as its
/// detail (keys-intake matches `IncorrectKeyMaterialException` and `KMSInvalidStateException`); an answer with no
/// request id is `MaybeReached` (recorded with `""`).
pub fn kms_error(e: CallError) -> KmsError {
    match e {
        CallError::Sign(e) => KmsError::unavailable(format!("not signed: {e}")).not_reached(),
        CallError::Transport(TransportError::NotSent(m)) => {
            KmsError::unavailable(format!("not sent: {m}")).not_reached()
        }
        CallError::Transport(t) => KmsError::unavailable(t.to_string()),
        CallError::Aws(a) => {
            let err = if is_transient(&a) {
                KmsError::unavailable(bare_code(&a.code).to_owned())
            } else {
                KmsError::refused(bare_code(&a.code).to_owned())
            };
            match a.request_id {
                Some(id) => err.with_request_id(id),
                None => err,
            }
        }
        // A 2xx the box can't use: the box's own fault (alarm), with the id for the record.
        CallError::Malformed { request_id, what } => {
            let err = KmsError::refused(format!("malformed reply: {what}"));
            match request_id {
                Some(id) => err.with_request_id(id),
                None => err,
            }
        }
    }
}

/// `CreateKey`'s error mapping. A malformed 2xx may still have made a key the box never saw, so it is lost
/// (`MaybeReached`, recorded with `""`), never "answered without a key".
fn create_key_error(e: CallError) -> KmsError {
    match e {
        CallError::Malformed { what, .. } => KmsError::unavailable(format!("lost reply: {what}")),
        e => kms_error(e),
    }
}

/// The image's configuration for the intake's KMS calls.
#[derive(Clone, Debug)]
pub struct IntakeKmsConfig {
    /// The dedicated passphrase key, canonical ARN.
    pub passphrase_key_arn: String,
    /// The rendered exchange-key policy, sent with every `CreateKey`.
    pub exchange_key_policy: String,
}

/// Why an [`IntakeKmsConfig`] was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IntakeKmsConfigError {
    PassphraseKeyArn,
    EmptyPolicy,
    /// The exchange-key template did not render (a value with braces, a missing variable).
    Policy(String),
}

/// The exchange-key policy for `CreateKey`: box-awsrules' compiled-in template
/// (`templates::EXCHANGE_KEY`), the same one its `check_exchange_key` compares against, rendered for this account.
pub fn exchange_key_policy(
    account_id: &str,
    box_role_arn: &str,
    key_admin_role_arn: &str,
) -> Result<String, IntakeKmsConfigError> {
    use box_awsrules::policy::{render, Vars};
    let vars = Vars::default()
        .one("account", account_id)
        .one("box_role_arn", box_role_arn)
        .one("key_admin_role_arn", key_admin_role_arn);
    let v = render(box_awsrules::templates::EXCHANGE_KEY, &vars)
        .map_err(|e| IntakeKmsConfigError::Policy(format!("{e:?}")))?;
    serde_json::to_string(&v).map_err(|e| IntakeKmsConfigError::Policy(e.to_string()))
}

impl IntakeKmsConfig {
    /// From the image: `aws.passphrase_key_arn`, and the exchange-key policy rendered for `aws.account_id`,
    /// `aws.role_arn` (the box role) and `aws.key_admin_role_arn`.
    pub fn from_config(cfg: &crate::config::BoxConfig) -> Result<Self, IntakeKmsConfigError> {
        Ok(IntakeKmsConfig {
            passphrase_key_arn: cfg.aws.passphrase_key_arn.clone(),
            exchange_key_policy: exchange_key_policy(
                &cfg.aws.account_id,
                &cfg.aws.role_arn,
                &cfg.aws.key_admin_role_arn,
            )?,
        })
    }
}

/// keys-intake's `IntakeConfig` from the image: the box's own KMS ARN prefix (empty, so every resume is refused,
/// if region or account aren't canonical) and the door's egress IPs (`door_egress_ips`, the IPs an exchange key must be locked to).
pub fn intake_config(cfg: &crate::config::BoxConfig) -> keys_intake::IntakeConfig {
    keys_intake::IntakeConfig {
        door_ips: cfg.door_egress_ips.clone(),
        kms_key_arn_prefix: kms_key_arn_prefix(&cfg.aws.region, &cfg.aws.account_id)
            .unwrap_or_default(),
        canary_identities: cfg.canary_ids(),
    }
}

/// keys-intake's `KmsPort`.
pub struct BoxKms<K, X> {
    kms: K,
    checks: X,
    cfg: IntakeKmsConfig,
}

impl<K: IntakeKms, X: ExchangeKeyChecks> BoxKms<K, X> {
    /// Refuses a passphrase key that isn't a canonical KMS key ARN in the box's own account and region, and an
    /// empty policy.
    pub fn new(
        kms: K,
        checks: X,
        cfg: IntakeKmsConfig,
        region: &str,
        account_id: &str,
    ) -> Result<Self, IntakeKmsConfigError> {
        if !is_own_kms_key_arn(&cfg.passphrase_key_arn, region, account_id) {
            return Err(IntakeKmsConfigError::PassphraseKeyArn);
        }
        if cfg.exchange_key_policy.trim().is_empty() {
            return Err(IntakeKmsConfigError::EmptyPolicy);
        }
        Ok(BoxKms { kms, checks, cfg })
    }

    /// [`Self::new`] with the image's configuration ([`IntakeKmsConfig::from_config`]).
    pub fn from_config(
        kms: K,
        checks: X,
        cfg: &crate::config::BoxConfig,
    ) -> Result<Self, IntakeKmsConfigError> {
        let c = IntakeKmsConfig::from_config(cfg)?;
        BoxKms::new(kms, checks, c, &cfg.aws.region, &cfg.aws.account_id)
    }

    /// The read-only `DescribeKey` for the re-drive, with its own nonce.
    pub async fn key_state(&self, arn: &str) -> Result<String, KmsError> {
        let nonce = box_records::new_client_nonce()
            .ok_or_else(|| KmsError::unavailable("no randomness").not_reached())?;
        self.kms
            .describe_key_state(arn, &nonce)
            .await
            .map_err(kms_error)
    }
}

fn reply<T>(value: T, aws_request_id: String) -> KmsReply<T> {
    KmsReply {
        value,
        aws_request_id,
    }
}

impl<K: IntakeKms, X: ExchangeKeyChecks> KmsPort for BoxKms<K, X> {
    async fn settle(&self, ms: u64) {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }
    async fn create_key(
        &self,
        req: &CreateKey,
        nonce: &ClientNonce,
    ) -> Result<KmsReply<String>, KmsError> {
        self.kms
            .create_key(
                req.spec.aws_name(),
                req.spec.aws_usage(),
                req.external,
                &self.cfg.exchange_key_policy,
                &req.tags,
                nonce.as_str(),
            )
            .await
            .map(|(arn, id)| reply(arn, id))
            .map_err(create_key_error)
    }
    async fn get_public_key(
        &self,
        arn: &str,
        nonce: &ClientNonce,
    ) -> Result<KmsReply<Vec<u8>>, KmsError> {
        self.kms
            .get_public_key(arn, nonce.as_str())
            .await
            .map(|(spki, id)| reply(spki, id))
            .map_err(kms_error)
    }
    async fn get_parameters_for_import(
        &self,
        arn: &str,
        alg: WrappingAlgorithm,
        nonce: &ClientNonce,
    ) -> Result<KmsReply<ImportParameters>, KmsError> {
        self.kms
            .get_parameters_for_import(arn, alg.aws_name(), nonce.as_str())
            .await
            .map(|(wrapping_public_key, import_token, id)| {
                reply(
                    ImportParameters {
                        wrapping_public_key,
                        import_token,
                    },
                    id,
                )
            })
            .map_err(kms_error)
    }
    async fn import_key_material(
        &self,
        arn: &str,
        import_token: &[u8],
        encrypted_key_material: &[u8],
        nonce: &ClientNonce,
    ) -> Result<KmsReply<()>, KmsError> {
        self.kms
            .import_key_material(arn, import_token, encrypted_key_material, nonce.as_str())
            .await
            .map(|id| reply((), id))
            .map_err(kms_error)
    }
    async fn passphrase_data_key(
        &self,
        context: &[(String, String)],
        nonce: &ClientNonce,
    ) -> Result<KmsReply<PassphraseDataKey>, KmsError> {
        self.kms
            .passphrase_data_key(&self.cfg.passphrase_key_arn, context, nonce.as_str())
            .await
            .map(|(key, id)| reply(key, id))
            .map_err(kms_error)
    }
    async fn schedule_key_deletion(
        &self,
        arn: &str,
        nonce: &ClientNonce,
    ) -> Result<KmsReply<()>, KmsError> {
        self.kms
            .schedule_key_deletion(arn, nonce.as_str())
            .await
            .map(|id| reply((), id))
            .map_err(kms_error)
    }
    async fn check_exchange_key(&self, arn: &str) -> Result<(), KmsError> {
        self.checks.after_import(arn).await
    }
    async fn check_exchange_key_before_import(&self, arn: &str) -> Result<(), KmsError> {
        self.checks.before_import(arn).await
    }
    async fn decrypt_passphrase_data_key(
        &self,
        encrypted_data_key: &[u8],
        context: &[(String, String)],
        nonce: &ClientNonce,
    ) -> Result<KmsReply<PassphraseDataKey>, KmsError> {
        // Always the image's passphrase key; a sealed passphrase's own ARN is informational only, since a stored object could name another key.
        self.kms
            .decrypt_passphrase_data_key(
                &self.cfg.passphrase_key_arn,
                encrypted_data_key,
                context,
                nonce.as_str(),
            )
            .await
            .map(|(key, id)| reply(key, id))
            .map_err(kms_error)
    }
    async fn generate_mac(
        &self,
        arn: &str,
        spec: KmsKeySpec,
        message: &[u8],
        nonce: &ClientNonce,
    ) -> Result<KmsReply<Vec<u8>>, KmsError> {
        let alg = spec
            .mac_algorithm()
            .ok_or_else(|| KmsError::refused("not an HMAC key spec").not_reached())?;
        self.kms
            .generate_mac(arn, alg, message, nonce.as_str())
            .await
            .map(|(mac, id)| reply(mac, id))
            .map_err(kms_error)
    }
}
// ---------------------------------------------------------------------------------------------------------------
// Accounts for the order path
// ---------------------------------------------------------------------------------------------------------------

/// box-rulebook's verified key chain (rulebook.rs implements it): the newest stored record of `key_ref`. `Ok(None)`
/// only when no object exists under `keys/<key_ref>/`.
pub trait KeyRecords: Send + Sync {
    fn newest(
        &self,
        key_ref: &KeyRef,
    ) -> impl Future<Output = Result<Option<pb_formats::keys::KeyRecord>, StoreError>> + Send;

    /// S3's time of the newest version of `key_ref` that a signed statement caused (not a box check). `None`: not
    /// known, and then no older key is given a server.
    fn last_statement_at(
        &self,
        _key_ref: &KeyRef,
    ) -> impl Future<Output = Result<Option<UnixMillis>, StoreError>> + Send {
        async { Ok(None) }
    }
}

/// A KMS key ARN in canonical form (`arn:aws:kms:<region>:<12-digit account>:key/<lowercase UUID>`, aws partition),
/// in any account: a mode C tenant's exchange keys live in the tenant's account.
pub fn is_canonical_kms_key_arn(arn: &str) -> bool {
    let Some(rest) = arn.strip_prefix("arn:aws:kms:") else {
        return false;
    };
    let mut it = rest.splitn(3, ':');
    let (Some(region), Some(account), Some(key)) = (it.next(), it.next(), it.next()) else {
        return false;
    };
    kms_key_arn_prefix(region, account).is_some() && key.strip_prefix("key/").is_some_and(is_key_id)
}

fn key_kind(spec: pb_formats::KeySpec) -> box_ex_core::ports::KeyKind {
    use box_ex_core::ports::KeyKind;
    use pb_formats::KeySpec;
    match spec {
        KeySpec::Ed25519 => KeyKind::Ed25519,
        KeySpec::EcdsaP256 => KeyKind::EcdsaP256,
        KeySpec::Rsa2048 | KeySpec::Rsa4096 => KeyKind::Rsa,
        KeySpec::HmacSha256 | KeySpec::HmacSha512 => KeyKind::Hmac,
    }
}

/// The box-ex `Account` for an order on `(tenant, key_ref)`: from the key chain's newest verified record, with its
/// passphrase opened for this request only.
/// Whether a key's attachment to a fund counts when it is used: its owner must be an approver in some verified
/// version of that fund's rule book. `Ok(false)`: it doesn't (the rule alarms once per key); `Err`: refuse with it.
pub trait AttachRule: Send + Sync {
    fn counts(
        &self,
        tenant: &TenantId,
        key_ref: &KeyRef,
        owner: &IdentityId,
    ) -> Result<bool, RefusalReason>;
}

pub struct BoxAccounts<K, KR, R> {
    kms: Arc<K>,
    records: KR,
    recorder: Arc<R>,
    passphrase_key_arn: String,
    /// Canary identities, whose keys are never usable for orders.
    canary: Vec<IdentityId>,
    /// Production always sets it ([`Self::with_attach_rule`]).
    attach: Option<Arc<dyn AttachRule>>,
}

impl<K: IntakeKms, KR: KeyRecords, R: IntakeRecorder> BoxAccounts<K, KR, R> {
    /// `passphrase_key_arn`: the image's passphrase key (`IntakeKmsConfig::passphrase_key_arn`); a sealed
    /// passphrase's own `kms_key_arn` is informational and never used.
    pub fn new(kms: Arc<K>, records: KR, recorder: Arc<R>, passphrase_key_arn: String) -> Self {
        BoxAccounts {
            kms,
            canary: vec![],
            records,
            recorder,
            passphrase_key_arn,
            attach: None,
        }
    }

    /// The rule an attachment must meet when the key is used ([`AttachRule`]).
    pub fn with_attach_rule(mut self, rule: Arc<dyn AttachRule>) -> Self {
        self.attach = Some(rule);
        self
    }

    /// The canary identities (`BoxConfig::canary_identities`), whose keys are never usable for orders.
    pub fn with_canary(mut self, canary: Vec<IdentityId>) -> Self {
        self.canary = canary;
        self
    }

    /// The account to sign `tenant`'s order with key `key_ref` (box-rulebook's `sign()` and `order_status()`).
    /// Refusals:
    /// - no key, or a stopped key chain → `KeyNotActive`; a key not `Active` → `KeyNotActive`;
    /// - not attached to `tenant` → `KeyNotAttached`;
    /// - the chain can't be read → `S3Unavailable`;
    /// - the passphrase `Decrypt` is transient → `KmsUnavailable`; its record can't be written → `LedgerUnavailable`;
    /// - anything the box itself got wrong (a record for another key, a non-canonical ARN, a KMS refusal: an AWS
    ///   settings fault, or a passphrase that won't open) → `Internal` (alarm).
    pub async fn account_for(
        &self,
        tenant: &TenantId,
        key_ref: &KeyRef,
        order_request_id: Option<&str>,
    ) -> Result<box_ex_core::ports::Account, RefusalReason> {
        let record = match self.records.newest(key_ref).await {
            Ok(Some(r)) => r,
            Ok(None) | Err(StoreError::Stopped) => return Err(RefusalReason::KeyNotActive),
            Err(StoreError::Unavailable(_)) => return Err(RefusalReason::S3Unavailable),
        };
        if &record.key_ref != key_ref
            || keys_intake::records::key_ref_of(&record.kms_key_arn) != *key_ref
            || !is_canonical_kms_key_arn(&record.kms_key_arn)
        {
            return Err(RefusalReason::Internal);
        }
        // The tenant first: another tenant learns nothing about this key's status.
        if record.tenant.as_ref() != Some(tenant) {
            return Err(RefusalReason::KeyNotAttached);
        }
        // The attachment counts only if its owner is an approver in some version of the fund's rule book.
        if let Some(rule) = &self.attach {
            if !rule.counts(tenant, key_ref, &record.owner)? {
                return Err(RefusalReason::KeyNotAttached);
            }
        }
        // A canary key is never usable for orders, whatever its status (one that ever turns Active is the
        // very failure the canary exists to catch).
        if self.canary.contains(&record.owner) {
            return Err(RefusalReason::KeyNotActive);
        }
        if record.status != KeyStatus::Active {
            return Err(RefusalReason::KeyNotActive);
        }
        let passphrase = match &record.passphrase {
            None => None,
            Some(sealed) => Some(self.open(sealed, key_ref, tenant, order_request_id).await?),
        };
        // An Active key always has its id; anything else is the box's fault.
        let Some(api_key) = record.exchange_key_id.clone() else {
            return Err(RefusalReason::Internal);
        };
        Ok(box_ex_core::ports::Account {
            api_key,
            key: box_ex_core::ports::SigningKey::Kms {
                key_arn: record.kms_key_arn.clone(),
                kind: key_kind(record.key_spec),
            },
            passphrase,
        })
    }

    /// `Decrypt` + Recipient of the passphrase's data key, recorded in the tenant's stream before the result is used
    /// (so no KMS call goes unrecorded), then AES-GCM open in enclave memory.
    async fn open(
        &self,
        sealed: &pb_formats::envelope::SealedPassphrase,
        key_ref: &KeyRef,
        tenant: &TenantId,
        order_request_id: Option<&str>,
    ) -> Result<keys_intake::seal::OpenedPassphrase, RefusalReason> {
        let edk = sealed
            .encrypted_data_key
            .decode()
            .map_err(|_| RefusalReason::Internal)?;
        let nonce = box_records::new_client_nonce().ok_or(RefusalReason::KmsUnavailable)?;
        let context = keys_intake::seal::kms_context(key_ref);
        let answer = self
            .kms
            .decrypt_passphrase_data_key(&self.passphrase_key_arn, &edk, &context, &nonce)
            .await;
        let (data_key, err) = match answer {
            Ok((dk, id)) => (Some((dk, id)), None),
            Err(e) => (None, Some(kms_error(e))),
        };
        let recorded_id = match (&data_key, &err) {
            (Some((_, id)), _) => Some(id.clone()),
            (_, Some(e)) => match &e.reach {
                keys_intake::ports::KmsReach::Answered(id) => Some(id.clone()),
                keys_intake::ports::KmsReach::MaybeReached => Some(String::new()),
                keys_intake::ports::KmsReach::NotReached => None,
            },
            _ => None,
        };
        if let Some(id) = recorded_id {
            self.recorder
                .tenant_kms_call(
                    KmsOp::Decrypt,
                    Some(key_ref.clone()),
                    &id,
                    &nonce,
                    order_request_id,
                    tenant.clone(),
                )
                .await
                .map_err(|_| RefusalReason::LedgerUnavailable)?;
        }
        if let Some(e) = err {
            return Err(match e.kind {
                KmsErrorKind::Unavailable => RefusalReason::KmsUnavailable,
                KmsErrorKind::Refused => RefusalReason::Internal,
            });
        }
        let (dk, _) = data_key.ok_or(RefusalReason::Internal)?;
        keys_intake::seal::open_passphrase(&dk.plaintext, sealed, key_ref)
            .map_err(|_| RefusalReason::Internal)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Outcome mapping
// ---------------------------------------------------------------------------------------------------------------

/// What box-main answers for an intake error, and whether it alarms. `Internal` (a definite KMS refusal, an AWS
/// settings fault, a box bug) always alarms. `Busy` is `ApiErrorCode::Busy`.
pub fn intake_outcome(e: &IntakeError) -> (Result<StatementRefusal, ApiErrorCode>, bool) {
    let api = e.to_api();
    let alarm = matches!(api, Ok(StatementRefusal::Internal));
    (api, alarm)
}

// ---------------------------------------------------------------------------------------------------------------
// The guard
// ---------------------------------------------------------------------------------------------------------------

/// The newest stored record of a key's chain, from box-rulebook's verified store (rulebook.rs implements it).
/// `Ok(None)` only when no object exists under `keys/<key_ref>/`; a stopped or unreadable chain is `Err`.
pub trait StoredKeys: Send + Sync {
    fn stored(
        &self,
        key_ref: &KeyRef,
    ) -> impl Future<Output = Result<Option<StoredKey>, StoreError>> + Send;
}

/// Why [`StoredKeys::stored`] has no answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The chain is stopped (a `ChainStopped`/`TenantStopped` at its head). Definite: a statement on that
    /// key is refused `ChainStopped`, never retried.
    Stopped,
    /// The chain can't be read or verified now (S3, the ledger): Busy / 503, retried later.
    Unavailable(String),
}

fn store_error(e: StoreError) -> GuardError {
    match e {
        StoreError::Stopped => GuardError::Refused(StatementRefusal::ChainStopped),
        StoreError::Unavailable(d) => GuardError::Unavailable(d),
    }
}

/// The key refs whose newest stored record is `PendingVerification`, for one identity (the box-keys
/// query, verified). `Err` while it can't be read: the guard answers `Busy`.
pub trait OwnerKeyIndex: Send + Sync {
    fn pending_keys(
        &self,
        owner: &IdentityId,
    ) -> impl Future<Output = Result<Vec<KeyRef>, String>> + Send;
}

#[derive(Debug, Default)]
struct Entry {
    owner: Option<IdentityId>,
    intake: Option<KeyIntake>,
    claim: Option<IntakeClaim>,
    /// A `CreateKey` was sent and its outcome isn't known yet.
    in_flight: bool,
    /// The key the statement's `CreateKey` was answered with: (ARN, key ref).
    created: Option<(String, KeyRef)>,
    /// The created key's record reached the store (box-main told [`BoxIntakeGuard::key_stored`]).
    stored: bool,
    /// Whether `stored` is known. A key seeded from records may have been stored before the restart: begin asks
    /// box-rulebook's store ([`StoredKeys`]) before counting it as pending (one unverified key per identity).
    stored_known: bool,
    /// The key's chain is stopped: its statement is refused `ChainStopped`; not a pending key.
    stopped: bool,
    retired: bool,
    /// Refused for good: what the records show can't be resumed or retried safely.
    blocked: bool,
    /// An attempt holds the statement (until `end`).
    busy: bool,
}

/// Whom a re-driven deletion is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RetireTarget {
    /// An intake that ended without a stored key: `retire_abandoned(arn, statement)`.
    Abandoned(Hash32),
    /// A removed key: `retire_removed(arn, owner)`.
    Removed(IdentityId),
}

/// A key deletion to re-drive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deletion {
    pub kms_key_arn: String,
    pub target: RetireTarget,
}

/// Most statements, and most identities with their pending keys, the guard remembers. Past it a statement or an identity
/// it does not know yet is answered Busy: nothing is forgotten to make room.
pub const MAX_GUARDED: usize = 100_000;

impl Entry {
    /// Nothing was started under the statement: no claim, no key, nothing it must be refused for later.
    fn is_empty(&self) -> bool {
        !(self.busy
            || self.in_flight
            || self.claim.is_some()
            || self.created.is_some()
            || self.retired
            || self.blocked
            || self.stored
            || self.stopped)
    }
}

#[derive(Default)]
struct GuardState {
    seeded: bool,
    statements: HashMap<Hash32, Entry>,
    /// key ref → (ARN, statement, owner) from `CreateKey` records and this boot's `created`.
    keys: HashMap<KeyRef, (String, Hash32, IdentityId)>,
    /// Owners with a pasted intake in progress.
    pasted_busy: HashMap<IdentityId, u64>,
    /// (owner, trusted UTC day) → failed pasted checks.
    pasted_failures: HashMap<(IdentityId, u64), u32>,
    /// Per identity, stored `PendingVerification` keys (loaded on first use, then kept current).
    pending: HashMap<IdentityId, HashSet<KeyRef>>,
    /// Removed keys whose deletion was attempted (seeded from records, and this boot's [`BoxIntakeGuard::removing`]).
    removed: HashMap<KeyRef, IdentityId>,
}

/// What [`BoxIntakeGuard::seed`] found, for box-main's start log and alarms.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedReport {
    pub claims: usize,
    pub created: usize,
    pub retired: usize,
    /// Statements refused for good (a switched-off signer's claim or key, a key without a claim, two keys).
    pub blocked: usize,
    /// `ScheduleKeyDeletion` records naming a key with no known `CreateKey` ARN (alarm: it can't be re-driven).
    pub unknown_deletions: usize,
}

/// keys-intake's `IntakeGuard`: one per boot, shared (`Arc`) by every intake.
pub struct BoxIntakeGuard<S, O> {
    state: Mutex<GuardState>,
    stored: S,
    owners: O,
}

fn refused(r: StatementRefusal) -> GuardError {
    GuardError::Refused(r)
}

impl<S: StoredKeys, O: OwnerKeyIndex> BoxIntakeGuard<S, O> {
    /// An unseeded guard: `begin` is `Busy` and `retiring` `Unavailable` until [`Self::seed`] ran.
    pub fn new(stored: S, owners: O) -> Self {
        BoxIntakeGuard {
            state: Mutex::new(GuardState::default()),
            stored,
            owners,
        }
    }

    /// Seeds the guard from the box's own records (verified through `box_records::verify_page`), once per boot,
    /// before any intake runs. `snapshot` is the release-log state at seeding: permissive records
    /// (a claim to resume under, a key to resume on) from a switched-off version are not used, and their statement
    /// is refused for good; restrictive ones (a `ScheduleKeyDeletion`) always count.
    ///
    /// Per statement: a `KmsCall { CreateKey }` with an ARN → `Resume` on that key, or retired if a
    /// `ScheduleKeyDeletion` names its key ref; otherwise an `IntakeStarted` → `Retry` under that claim; otherwise
    /// `Fresh`. Owner-stream `ScheduleKeyDeletion`s (removed keys) are kept for the re-drive.
    pub fn seed<'a>(
        &self,
        records: impl IntoIterator<Item = &'a VerifiedRecord>,
        snapshot: &VersionSnapshot,
    ) -> SeedReport {
        let mut st = lock(&self.state);
        let mut deletions: Vec<(KeyRef, Option<Hash32>, Option<IdentityId>)> = Vec::new();
        for vr in records {
            let off = vr.signer_switched_off(snapshot);
            let rec = vr.record();
            match &rec.body {
                RecordBody::IntakeStarted {
                    statement_hash,
                    identity,
                } => {
                    if rec.identity.as_ref() != Some(identity) {
                        continue;
                    }
                    let e = st.statements.entry(statement_hash.clone()).or_default();
                    e.owner = Some(identity.clone());
                    match IntakeClaim::from_verified_record(vr, snapshot) {
                        Some(c) if !off => e.claim = Some(c),
                        _ => e.blocked = true,
                    }
                }
                RecordBody::KmsCall {
                    op: KmsOp::CreateKey,
                    statement_hash: Some(h),
                    kms_key_arn,
                    key_ref,
                    ..
                } => {
                    let Some(owner) = rec.identity.clone() else {
                        continue;
                    };
                    let e = st.statements.entry(h.clone()).or_default();
                    e.owner = Some(owner.clone());
                    let Some(arn) = kms_key_arn else {
                        // Answered with an error, or lost: no key to resume on (a retry may create a new key).
                        continue;
                    };
                    let kr = keys_intake::records::key_ref_of(arn);
                    if key_ref.as_ref() != Some(&kr) {
                        e.blocked = true;
                        continue;
                    }
                    match &e.created {
                        Some((a, _)) if a != arn => e.blocked = true,
                        _ => e.created = Some((arn.clone(), kr.clone())),
                    }
                    if off {
                        e.blocked = true;
                    }
                    st.keys.insert(kr, (arn.clone(), h.clone(), owner));
                }
                RecordBody::KmsCall {
                    op: KmsOp::ScheduleKeyDeletion,
                    statement_hash,
                    key_ref: Some(kr),
                    ..
                } => deletions.push((kr.clone(), statement_hash.clone(), rec.identity.clone())),
                _ => {}
            }
        }
        let mut report = SeedReport::default();
        for (kr, h, owner) in deletions {
            let known = st.keys.contains_key(&kr);
            match (h, owner) {
                // An intake's deletion: the statement is retired, whatever happened next.
                (Some(h), _) => match st.statements.get_mut(&h) {
                    Some(e) if e.created.as_ref().map(|c| &c.1) == Some(&kr) => e.retired = true,
                    _ => report.unknown_deletions += 1,
                },
                // An owner-stream deletion: a removed key (retire_removed).
                (None, Some(o)) => {
                    st.removed.insert(kr, o);
                    if !known {
                        report.unknown_deletions += 1;
                    }
                }
                (None, None) => report.unknown_deletions += 1,
            }
        }
        for e in st.statements.values_mut() {
            // A key without a usable claim can't be resumed (keys-intake needs the claim to record under).
            if e.created.is_some() && e.claim.is_none() && !e.retired {
                e.blocked = true;
            }
            report.claims += usize::from(e.claim.is_some());
            report.created += usize::from(e.created.is_some());
            report.retired += usize::from(e.retired);
            report.blocked += usize::from(e.blocked);
        }
        st.seeded = true;
        report
    }

    /// Every key ref the guard knows from the box's own intake records (read at seeding) and this boot's connects.
    pub fn known_key_refs(&self) -> Vec<KeyRef> {
        lock(&self.state).keys.keys().cloned().collect()
    }

    /// The owner of `key_ref`, from the box's own intake records (read at seeding) and this boot's connects.
    pub fn owner_of(&self, key_ref: &KeyRef) -> Option<IdentityId> {
        lock(&self.state)
            .keys
            .get(key_ref)
            .map(|(_, _, o)| o.clone())
    }

    /// box-rulebook stored a version of `key_ref` (owner `owner`) with `status`: keeps the set of pending (unverified) keys current.
    pub fn key_stored(&self, owner: &IdentityId, key_ref: &KeyRef, status: &KeyStatus) {
        let mut st = lock(&self.state);
        if let Some((_, h, _)) = st.keys.get(key_ref).cloned() {
            if let Some(e) = st.statements.get_mut(&h) {
                e.stored = true;
                e.stored_known = true;
            }
        }
        if let Some(set) = st.pending.get_mut(owner) {
            // A key awaiting its id is unverified too, so it counts as pending.
            if matches!(
                status,
                KeyStatus::PendingVerification | KeyStatus::AwaitingKeyId
            ) {
                set.insert(key_ref.clone());
            } else {
                set.remove(key_ref);
            }
        }
    }

    /// box-main is about to call `retire_removed(arn, owner)`: keep it for the re-drive should the deletion fail.
    pub fn removing(&self, kms_key_arn: &str, owner: &IdentityId) {
        let mut st = lock(&self.state);
        let kr = keys_intake::records::key_ref_of(kms_key_arn);
        st.removed.insert(kr.clone(), owner.clone());
        st.keys
            .entry(kr)
            .or_insert_with(|| (kms_key_arn.to_owned(), Hash32::of(b""), owner.clone()));
    }

    /// Every deletion to re-drive: each retired statement's key, and each removed key. The re-drive
    /// skips keys `DescribeKey` shows as `PendingDeletion` or not found.
    pub fn deletions(&self) -> Vec<Deletion> {
        let st = lock(&self.state);
        let mut out: Vec<Deletion> = st
            .statements
            .iter()
            .filter(|(_, e)| e.retired)
            .filter_map(|(h, e)| {
                e.created.as_ref().map(|(arn, _)| Deletion {
                    kms_key_arn: arn.clone(),
                    target: RetireTarget::Abandoned(h.clone()),
                })
            })
            .collect();
        for (kr, owner) in &st.removed {
            if let Some((arn, _, _)) = st.keys.get(kr) {
                out.push(Deletion {
                    kms_key_arn: arn.clone(),
                    target: RetireTarget::Removed(owner.clone()),
                });
            }
        }
        out.sort_by(|a, b| a.kms_key_arn.cmp(&b.kms_key_arn));
        out
    }

    /// After a restart, for `owner`'s seeded keys whose store state isn't known, asks box-rulebook's store
    /// (outside the lock). No chain: still pending. Any chain: stored. A stopped chain: its statement is refused
    /// `ChainStopped`. `false` (answer Busy) when a chain can't be read.
    async fn resolve_seeded_keys(&self, owner: &IdentityId) -> bool {
        let unknown: Vec<KeyRef> = lock(&self.state)
            .statements
            .values()
            .filter(|e| e.owner.as_ref() == Some(owner) && !e.retired && !e.stored_known)
            .filter_map(|e| e.created.as_ref().map(|c| c.1.clone()))
            .collect();
        for kr in unknown {
            let (found, stopped) = match self.stored.stored(&kr).await {
                Ok(found) => (found.is_some(), false),
                Err(StoreError::Stopped) => (true, true),
                Err(StoreError::Unavailable(_)) => return false,
            };
            let mut st = lock(&self.state);
            if let Some(e) = st
                .statements
                .values_mut()
                .find(|e| e.created.as_ref().map(|c| &c.1) == Some(&kr))
            {
                e.stored = e.stored || found;
                e.stopped = stopped;
                e.stored_known = true;
            }
        }
        true
    }

    /// Whether `owner` has another pending key besides `this` statement's: a stored `PendingVerification` key,
    /// a bring-your-own intake in progress, or a key created but neither stored nor retired (whatever its intake).
    fn byo_pending(st: &GuardState, owner: &IdentityId, this: &Hash32) -> bool {
        let own_key = st
            .statements
            .get(this)
            .and_then(|e| e.created.as_ref().map(|c| c.1.clone()));
        let stored_pending = st
            .pending
            .get(owner)
            .is_some_and(|set| set.iter().any(|k| Some(k) != own_key.as_ref()));
        let in_memory = st.statements.iter().any(|(h, e)| {
            h != this
                && e.owner.as_ref() == Some(owner)
                && !e.retired
                // A blocked key is refused for good and alarmed (SeedReport.blocked); it doesn't hold the owner back.
                && !e.blocked
                && ((e.busy && e.intake == Some(KeyIntake::BringYourOwn))
                    || (e.created.is_some() && !e.stored))
        });
        stored_pending || in_memory
    }
}

fn day_of(now: TrustedNow) -> u64 {
    now.ms() / DAY_MS
}

impl<S: StoredKeys, O: OwnerKeyIndex> IntakeGuard for BoxIntakeGuard<S, O> {
    type Claim = IntakeClaim;

    async fn begin(
        &self,
        statement_hash: &Hash32,
        owner: &IdentityId,
        intake: KeyIntake,
        now: TrustedNow,
    ) -> Result<IntakeBegin<IntakeClaim>, GuardError> {
        if !lock(&self.state).seeded {
            return Ok(IntakeBegin::Busy);
        }
        {
            let st = lock(&self.state);
            let statements =
                !st.statements.contains_key(statement_hash) && st.statements.len() >= MAX_GUARDED;
            let owners = !st.pending.contains_key(owner) && st.pending.len() >= MAX_GUARDED;
            if statements || (owners && intake == KeyIntake::BringYourOwn) {
                return Ok(IntakeBegin::Busy);
            }
        }
        if intake == KeyIntake::BringYourOwn && !lock(&self.state).pending.contains_key(owner) {
            // Busy until this owner's keys are loaded.
            let Ok(keys) = self.owners.pending_keys(owner).await else {
                return Ok(IntakeBegin::Busy);
            };
            lock(&self.state)
                .pending
                .entry(owner.clone())
                .or_insert_with(|| keys.into_iter().collect());
        }
        if !self.resolve_seeded_keys(owner).await {
            return Ok(IntakeBegin::Busy);
        }
        let mut st = lock(&self.state);
        let day = day_of(now);
        if let Some(e) = st.statements.get(statement_hash) {
            if e.busy {
                return Ok(IntakeBegin::Busy);
            }
            if e.stopped {
                return Err(refused(StatementRefusal::ChainStopped));
            }
            if e.retired || e.blocked || e.in_flight || e.stored {
                return Err(refused(StatementRefusal::NonceReused));
            }
            if e.owner.as_ref().is_some_and(|o| o != owner) {
                return Err(refused(StatementRefusal::Internal));
            }
        }
        // A key removed (or being removed) never resumes.
        if let Some((_, kr)) = st
            .statements
            .get(statement_hash)
            .and_then(|e| e.created.as_ref())
        {
            if st.removed.contains_key(kr) {
                return Err(refused(StatementRefusal::NonceReused));
            }
        }
        match intake {
            KeyIntake::BringYourOwn => {
                if Self::byo_pending(&st, owner, statement_hash) {
                    return Err(refused(StatementRefusal::KeyPending));
                }
            }
            KeyIntake::Pasted => {
                if st.pasted_busy.contains_key(owner) {
                    return Ok(IntakeBegin::Busy);
                }
                let used = st
                    .pasted_failures
                    .get(&(owner.clone(), day))
                    .copied()
                    .unwrap_or(0);
                if used >= PASTED_FAILURES_PER_DAY {
                    return Err(refused(StatementRefusal::KeyCheckFailed {
                        detail: "too many failed key checks today".into(),
                    }));
                }
                st.pasted_busy.insert(owner.clone(), day);
            }
        }
        let e = st.statements.entry(statement_hash.clone()).or_default();
        e.busy = true;
        e.owner = Some(owner.clone());
        e.intake = Some(intake);
        Ok(match (&e.created, &e.claim) {
            (Some((arn, kr)), Some(claim)) => IntakeBegin::Resume {
                kms_key_arn: arn.clone(),
                key_ref: kr.clone(),
                claim: claim.clone(),
            },
            (None, Some(claim)) => IntakeBegin::Retry {
                claim: claim.clone(),
            },
            _ => IntakeBegin::Fresh,
        })
    }

    async fn creating(
        &self,
        statement_hash: &Hash32,
        claim: &IntakeClaim,
    ) -> Result<(), GuardError> {
        let mut st = lock(&self.state);
        let e = st
            .statements
            .get_mut(statement_hash)
            .filter(|e| e.busy && !e.retired && !e.blocked && e.created.is_none())
            .ok_or_else(|| GuardError::Unavailable("statement not held".into()))?;
        if claim.statement_hash() != statement_hash
            || e.owner.as_ref() != Some(claim.identity())
            || e.claim.as_ref().is_some_and(|c| c != claim)
        {
            return Err(refused(StatementRefusal::Internal));
        }
        e.claim = Some(claim.clone());
        e.in_flight = true;
        Ok(())
    }

    async fn created(
        &self,
        statement_hash: &Hash32,
        kms_key_arn: &str,
        claim: &IntakeClaim,
    ) -> Result<(), GuardError> {
        let mut st = lock(&self.state);
        let kr = keys_intake::records::key_ref_of(kms_key_arn);
        let e = st
            .statements
            .get_mut(statement_hash)
            .filter(|e| e.in_flight && e.claim.as_ref() == Some(claim))
            .ok_or_else(|| GuardError::Unavailable("no CreateKey in flight".into()))?;
        e.in_flight = false;
        e.created = Some((kms_key_arn.to_owned(), kr.clone()));
        e.stored_known = true;
        let owner = claim.identity().clone();
        st.keys
            .insert(kr, (kms_key_arn.to_owned(), statement_hash.clone(), owner));
        Ok(())
    }

    async fn no_key(&self, statement_hash: &Hash32) -> Result<(), GuardError> {
        let mut st = lock(&self.state);
        let e = st
            .statements
            .get_mut(statement_hash)
            .filter(|e| e.in_flight)
            .ok_or_else(|| GuardError::Unavailable("no CreateKey in flight".into()))?;
        e.in_flight = false;
        Ok(())
    }

    fn end(&self, statement_hash: &Hash32) {
        let mut st = lock(&self.state);
        let Some(e) = st.statements.get_mut(statement_hash) else {
            return;
        };
        e.busy = false;
        let pasted_owner = (e.intake == Some(KeyIntake::Pasted))
            .then(|| e.owner.clone())
            .flatten();
        // An attempt that ended before its claim leaves nothing to resume: the statement is as new as before it.
        let nothing_started = e.is_empty();
        if nothing_started {
            st.statements.remove(statement_hash);
        }
        if let Some(o) = pasted_owner {
            st.pasted_busy.remove(&o);
        }
    }

    fn pasted_rejected(&self, owner: &IdentityId) {
        let mut st = lock(&self.state);
        // Counted against the day its intake began (the guard's last trusted time for this owner).
        let Some(day) = st.pasted_busy.get(owner).copied() else {
            return;
        };
        *st.pasted_failures.entry((owner.clone(), day)).or_insert(0) += 1;
        st.pasted_failures.retain(|(_, d), _| *d + 1 >= day);
    }

    async fn retiring(
        &self,
        statement_hash: &Hash32,
        holder: bool,
    ) -> Result<(KeyRef, IntakeClaim), GuardError> {
        let mut st = lock(&self.state);
        if !st.seeded {
            return Err(GuardError::Unavailable("guard not seeded".into()));
        }
        let e = st
            .statements
            .get_mut(statement_hash)
            .ok_or_else(|| refused(StatementRefusal::Internal))?;
        if e.busy && !holder {
            return Err(GuardError::Unavailable(
                "an attempt holds the statement".into(),
            ));
        }
        let (Some((_, kr)), Some(claim)) = (&e.created, &e.claim) else {
            return Err(refused(StatementRefusal::Internal));
        };
        let out = (kr.clone(), claim.clone());
        e.retired = true;
        Ok(out)
    }

    async fn stored_status(&self, key_ref: &KeyRef) -> Result<Option<StoredKey>, GuardError> {
        self.stored.stored(key_ref).await.map_err(store_error)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Detached runs and the re-drive
// ---------------------------------------------------------------------------------------------------------------

/// Runs an intake flow (connect + box-rulebook's write, apply + write, retire_*) on its own task, so it finishes
/// even if the client's connection drops: a cut KMS future loses its receipt. Await the handle for the answer;
/// dropping the handle does not stop the task. No timeout or `select!` belongs around it.
pub fn spawn_detached<F>(fut: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(fut)
}

/// keys-intake's deletion entry points, as the re-drive calls them.
pub trait Retire: Send + Sync {
    fn retire_abandoned(
        &self,
        kms_key_arn: &str,
        connect_statement: &Hash32,
    ) -> impl Future<Output = Result<(), IntakeError>> + Send;
    fn retire_removed(
        &self,
        kms_key_arn: &str,
        owner: &IdentityId,
    ) -> impl Future<Output = Result<(), IntakeError>> + Send;
}

impl<K, L, P, X, G, R> Retire for keys_intake::Intake<K, L, P, X, G, R>
where
    K: KmsPort,
    L: KmsCallLog<Claim = G::Claim>,
    P: keys_intake::ports::StatementPreflight,
    X: keys_intake::ports::ExchangePort,
    G: IntakeGuard,
    R: ReplayClaims,
    Self: Send + Sync,
{
    async fn retire_abandoned(
        &self,
        kms_key_arn: &str,
        connect_statement: &Hash32,
    ) -> Result<(), IntakeError> {
        keys_intake::Intake::retire_abandoned(self, kms_key_arn, connect_statement).await
    }
    async fn retire_removed(
        &self,
        kms_key_arn: &str,
        owner: &IdentityId,
    ) -> Result<(), IntakeError> {
        keys_intake::Intake::retire_removed(self, kms_key_arn, owner).await
    }
}

/// The read-only key state for the re-drive (`DescribeKey`).
pub trait KeyStates: Send + Sync {
    fn key_state(&self, arn: &str) -> impl Future<Output = Result<String, KmsError>> + Send;
}

impl<K: IntakeKms, X: ExchangeKeyChecks> KeyStates for BoxKms<K, X> {
    async fn key_state(&self, arn: &str) -> Result<String, KmsError> {
        BoxKms::key_state(self, arn).await
    }
}

/// How one re-drive pass went.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedriveReport {
    /// Already `PendingDeletion` or not found.
    pub done: usize,
    /// Deletion scheduled now.
    pub retired: usize,
    /// Still to do (state unreadable, or the deletion failed): retried at the next pass.
    pub failed: usize,
    /// Refused with `Internal` (alarm): e.g. the key's chain isn't `Removed`, or the ARN isn't the statement's.
    pub alarms: usize,
}

/// Re-drives every deletion the guard knows of, one at a time, each to completion. Skips keys
/// `DescribeKey` shows as `PendingDeletion` or not found. Never blocks the start: run it with [`spawn_redrive`].
pub async fn redrive<I, S, O, D>(
    intake: &I,
    guard: &BoxIntakeGuard<S, O>,
    states: &D,
) -> RedriveReport
where
    I: Retire,
    S: StoredKeys,
    O: OwnerKeyIndex,
    D: KeyStates,
{
    let mut report = RedriveReport::default();
    for d in guard.deletions() {
        match states.key_state(&d.kms_key_arn).await {
            Ok(s) if s == "PendingDeletion" => {
                report.done += 1;
                continue;
            }
            Err(e) if e.kind == KmsErrorKind::Refused && e.detail == "NotFoundException" => {
                report.done += 1;
                continue;
            }
            Err(_) => {
                report.failed += 1;
                continue;
            }
            Ok(_) => {}
        }
        let r = match &d.target {
            RetireTarget::Abandoned(h) => intake.retire_abandoned(&d.kms_key_arn, h).await,
            RetireTarget::Removed(o) => intake.retire_removed(&d.kms_key_arn, o).await,
        };
        match r {
            Ok(()) => report.retired += 1,
            Err(e) if intake_outcome(&e).1 => report.alarms += 1,
            Err(_) => report.failed += 1,
        }
    }
    report
}

/// Starts [`redrive`] in the background (at every start, and after a failed deletion). The handle yields the
/// report for box-main's log and alarms.
pub fn spawn_redrive<I, S, O, D>(
    intake: Arc<I>,
    guard: Arc<BoxIntakeGuard<S, O>>,
    states: Arc<D>,
) -> tokio::task::JoinHandle<RedriveReport>
where
    I: Retire + 'static,
    S: StoredKeys + 'static,
    O: OwnerKeyIndex + 'static,
    D: KeyStates + 'static,
{
    tokio::spawn(async move { redrive(&*intake, &guard, &*states).await })
}

// ---------------------------------------------------------------------------------------------------------------
// The production composition: POST /v1/statements and the re-drive
// ---------------------------------------------------------------------------------------------------------------

impl<T: StoredKeys> StoredKeys for Arc<T> {
    async fn stored(&self, key_ref: &KeyRef) -> Result<Option<StoredKey>, StoreError> {
        (**self).stored(key_ref).await
    }
}

impl<T: KeyRecords> KeyRecords for Arc<T> {
    async fn newest(
        &self,
        key_ref: &KeyRef,
    ) -> Result<Option<pb_formats::keys::KeyRecord>, StoreError> {
        (**self).newest(key_ref).await
    }
    async fn last_statement_at(&self, key_ref: &KeyRef) -> Result<Option<UnixMillis>, StoreError> {
        (**self).last_statement_at(key_ref).await
    }
}

/// box-awsrules' per-use exchange-key checks over the box's read-only AWS port, against the
/// release view at the time of the check. A failed read is `Unavailable` (503); a mismatch is `Refused`
/// (keys-intake: `Internal` + alarm).
pub struct AwsExchangeChecks<P, V> {
    pub port: Arc<P>,
    pub expectations: box_awsrules::check::Expectations,
    pub view: V,
}

fn aws_check_error(r: box_awsrules::check::Refusal) -> KmsError {
    match r {
        box_awsrules::check::Refusal::Read(e) => {
            KmsError::unavailable(format!("settings read: {e:?}")).not_reached()
        }
        other => KmsError::refused(format!("settings: {other:?}")).not_reached(),
    }
}

impl<P, V> ExchangeKeyChecks for AwsExchangeChecks<P, V>
where
    P: box_awsrules::check::AwsReadPort,
    V: Fn() -> Option<box_awsrules::check::ReleaseView> + Send + Sync,
{
    async fn after_import(&self, arn: &str) -> Result<(), KmsError> {
        let view = (self.view)()
            .ok_or_else(|| KmsError::unavailable("release log not fresh").not_reached())?;
        box_awsrules::check::check_exchange_key(&*self.port, &self.expectations, &view, arn)
            .await
            .map(|_| ())
            .map_err(aws_check_error)
    }
    async fn before_import(&self, arn: &str) -> Result<(), KmsError> {
        let view = (self.view)()
            .ok_or_else(|| KmsError::unavailable("release log not fresh").not_reached())?;
        box_awsrules::check::check_exchange_key_before_import(
            &*self.port,
            &self.expectations,
            &view,
            arn,
        )
        .await
        .map(|_| ())
        .map_err(aws_check_error)
    }
}

/// The box-keys query path.
pub const BOX_KEYS_QUERY: &str = "/v1/box-keys/query";

/// Most empty pages in a row a ledger listing follows before it fails: pages may be short or empty and
/// still carry a cursor, but a ledger must not walk the box through fresh empty cursors forever. Progress is never
/// capped.
pub const MAX_EMPTY_PAGES: usize = 32;

/// Paging for the ledger's box listings: only `next_cursor = None` ends a listing; a repeated
/// cursor, or more than [`MAX_EMPTY_PAGES`] empty pages in a row, fails it.
#[derive(Default)]
struct Pager {
    seen: HashSet<String>,
    empty_run: usize,
}

impl Pager {
    /// The cursor to ask for next, `None` at the end.
    fn next(&mut self, empty: bool, next_cursor: Option<String>) -> Result<Option<String>, String> {
        let Some(c) = next_cursor else {
            return Ok(None);
        };
        if !self.seen.insert(c.clone()) {
            return Err("the ledger repeated a cursor".into());
        }
        if empty {
            self.empty_run += 1;
            if self.empty_run > MAX_EMPTY_PAGES {
                return Err("too many empty pages in a row".into());
            }
        } else {
            self.empty_run = 0;
        }
        Ok(Some(c))
    }
}

/// An identity's stored `PendingVerification` keys, from the ledger's newest key heads (every page read
/// and verified with box-records' `verify_page`) and each key's status in box-rulebook's verified store. Any
/// failure is `Err` (the guard answers Busy).
pub struct BoxOwnerKeys<L, P, S> {
    ledger: Arc<L>,
    pins: Arc<P>,
    store: S,
    signers: Mutex<box_records::SignerCache>,
}

impl<L, P, S> BoxOwnerKeys<L, P, S> {
    pub fn new(ledger: Arc<L>, pins: Arc<P>, store: S) -> Self {
        BoxOwnerKeys {
            ledger,
            pins,
            store,
            signers: Mutex::new(box_records::SignerCache::new()),
        }
    }
}

/// Every key an identity ever connected, whatever became of it. Any failure is `Err`, never a shorter list.
pub trait KeysOfOwner: Send + Sync {
    fn keys_of(
        &self,
        owner: &IdentityId,
    ) -> impl Future<Output = Result<Vec<KeyRef>, String>> + Send;
}

impl<L, P, S> KeysOfOwner for BoxOwnerKeys<L, P, S>
where
    L: crate::startup::LedgerClient,
    P: box_records::PinVerifier + Send + Sync,
    S: Send + Sync,
{
    async fn keys_of(&self, owner: &IdentityId) -> Result<Vec<KeyRef>, String> {
        use pb_formats::api::{BoxKeysQuery, BoxKeysResponse, HeadOwner};
        let stream = HeadOwner::Identity(owner.clone());
        let mut pager = Pager::default();
        let mut cursor = None;
        let mut key_refs: Vec<KeyRef> = Vec::new();
        loop {
            let q = BoxKeysQuery {
                v: pb_formats::FORMAT_VERSION,
                owner: stream.clone(),
                cursor: cursor.take(),
            };
            let body = serde_json::to_vec(&q).map_err(|e| format!("encode: {e}"))?;
            let page = match self.ledger.post(BOX_KEYS_QUERY, &body).await? {
                (200, bytes) => {
                    pb_formats::canonical::from_slice_checked::<BoxKeysResponse>(&bytes)
                        .map_err(|e| format!("malformed box-keys page: {e}"))?
                }
                (status, _) => return Err(format!("box-keys query answered HTTP {status}")),
            };
            let verified = {
                let mut cache = lock(&self.signers);
                box_records::verify_page(
                    &mut cache,
                    &*self.pins,
                    &stream,
                    &page.signers,
                    &page.records,
                )
                .map_err(|e| format!("box-keys page: {e:?}"))?
            };
            for vr in &verified {
                if let RecordBody::StatementAccepted {
                    head: Some(h),
                    identity,
                    ..
                } = &vr.record().body
                {
                    if h.chain == "key" && identity == owner && !key_refs.contains(&h.id) {
                        key_refs.push(h.id.clone());
                    }
                }
            }
            match pager.next(page.records.is_empty(), page.next_cursor)? {
                None => break,
                Some(c) => cursor = Some(c),
            }
        }
        Ok(key_refs)
    }
}

impl<L, P, S> OwnerKeyIndex for BoxOwnerKeys<L, P, S>
where
    L: crate::startup::LedgerClient,
    P: box_records::PinVerifier + Send + Sync,
    S: StoredKeys,
{
    async fn pending_keys(&self, owner: &IdentityId) -> Result<Vec<KeyRef>, String> {
        let mut pending = Vec::new();
        for kr in self.keys_of(owner).await? {
            match self.store.stored(&kr).await {
                Ok(Some(s))
                    if matches!(
                        s.status,
                        KeyStatus::PendingVerification | KeyStatus::AwaitingKeyId
                    ) && &s.owner == owner =>
                {
                    pending.push(kr)
                }
                Ok(_) | Err(StoreError::Stopped) => {}
                Err(StoreError::Unavailable(e)) => return Err(e),
            }
        }
        Ok(pending)
    }
}

/// The box-intake query path.
pub const BOX_INTAKE_QUERY: &str = "/v1/box-intake/query";
/// How far back the guard's records reach: the statement window (±5 min), the 30-day key-deletion
/// window and one day.
pub const INTAKE_SEED_WINDOW_MS: i64 = 10 * 60 * 1000 + 31 * 86_400_000;

/// Every page of the box's own intake records (IntakeStarted, KmsCall{CreateKey | ScheduleKeyDeletion}),
/// each record verified with box-records' `verify_page` against its own identity stream, paged per [`Pager`].
/// Also returns the number of shredded streams the ledger skipped (reported, never a failure). Any failure is
/// `Err`: the guard stays unseeded (ConnectKey Busy).
pub async fn fetch_intake_records<L, P>(
    ledger: &L,
    pins: &P,
    signers: &Mutex<box_records::SignerCache>,
    since_ms: UnixMillis,
) -> Result<(Vec<VerifiedRecord>, u32), String>
where
    L: crate::startup::LedgerClient,
    P: box_records::PinVerifier,
{
    use pb_formats::api::{BoxIntakeQuery, BoxIntakeResponse, HeadOwner};
    let mut out = Vec::new();
    let mut pager = Pager::default();
    let mut skipped: u32 = 0;
    let mut cursor = None;
    loop {
        let q = BoxIntakeQuery {
            v: pb_formats::FORMAT_VERSION,
            since_ms,
            cursor: cursor.take(),
        };
        let body = serde_json::to_vec(&q).map_err(|e| format!("encode: {e}"))?;
        let page = match ledger.post(BOX_INTAKE_QUERY, &body).await? {
            (200, bytes) => pb_formats::canonical::from_slice_checked::<BoxIntakeResponse>(&bytes)
                .map_err(|e| format!("malformed box-intake page: {e}"))?,
            (status, _) => return Err(format!("box-intake query answered HTTP {status}")),
        };
        // Per identity stream: each record must be filed in one, and is verified against it.
        let mut streams: std::collections::BTreeMap<
            IdentityId,
            Vec<pb_formats::record::BoxRecord>,
        > = std::collections::BTreeMap::new();
        for r in &page.records {
            let id = r
                .identity
                .clone()
                .ok_or("a box-intake record outside any identity stream")?;
            streams.entry(id).or_default().push(r.clone());
        }
        for (id, records) in streams {
            let mut cache = lock(signers);
            let verified = box_records::verify_page(
                &mut cache,
                pins,
                &HeadOwner::Identity(id),
                &page.signers,
                &records,
            )
            .map_err(|e| format!("box-intake page: {e:?}"))?;
            out.extend(verified);
        }
        skipped = skipped.saturating_add(page.skipped_streams);
        match pager.next(page.records.is_empty(), page.next_cursor)? {
            None => return Ok((out, skipped)),
            Some(c) => cursor = Some(c),
        }
    }
}
type ProdStore = super::rulebook::VerifiedStore<super::order_ports::RuleBookService>;
type ProdKmsS3 = super::kms_s3::KmsS3<'static, crate::session::BoxSession>;
type ProdReads =
    box_aws::reads::AwsReads<'static, crate::aws_http::BoxAwsHttp, crate::session::BoxSession>;
type ProdViewFn = Box<dyn Fn() -> Option<box_awsrules::check::ReleaseView> + Send + Sync>;
type ProdKms = BoxKms<ProdKmsS3, AwsExchangeChecks<ProdReads, ProdViewFn>>;
type ProdGuard = BoxIntakeGuard<
    Arc<ProdStore>,
    BoxOwnerKeys<crate::ledger::MtlsLedger, super::order_ports::LivePins, Arc<ProdStore>>,
>;
type ProdIntake<X> = keys_intake::Intake<
    ProdKms,
    BoxKmsCallLog<super::BoxRecorder>,
    super::passkeys::BoxPreflight<super::BoxRecorder, Arc<ProdStore>>,
    X,
    ProdGuard,
    BoxReplayClaims<super::BoxRecorder>,
>;

/// POST /v1/statements and the re-drive of key deletions, over keys-intake, keys-passkeys and box-rulebook (one per boot).
pub struct IntakeApi<X> {
    intake: ProdIntake<X>,
    rulebooks: Arc<super::order_ports::RuleBookService>,
    /// The order path's release-log reads: which exchange servers are approved.
    log: Arc<super::order_ports::ReleaseLogOff<crate::aws_http::BoxAwsHttp>>,
    store: Arc<ProdStore>,
    old_keys: super::old_keys::OldKeyRule,
    passkeys: Arc<super::passkeys::Passkeys<super::BoxRecorder>>,
    pins: Arc<super::order_ports::LivePins>,
    versions: super::version_status::ReleaseLogVersions<super::order_ports::FollowerView>,
    signers: Mutex<box_records::SignerCache>,
    /// Keys whose activation is pending a key check (checked after their connect, then periodically).
    to_check: Mutex<HashMap<KeyRef, CheckState>>,
    /// Keys with a check running (one at a time per key).
    checking: Mutex<HashSet<KeyRef>>,
    /// One write at a time per key: a key check and a statement on the same key never race for the chain head.
    key_writes: Mutex<HashMap<KeyRef, Arc<tokio::sync::Mutex<()>>>>,
    /// The order gate's AWS settings switch: a NEW key is taken in only while it passes.
    settings: Arc<dyn super::order_ports::AwsSettings>,
    deps: super::BoxDeps,
}

/// Builds [`IntakeApi`]. `exchange`: box-ex's keys-intake `ExchangePort`. `anchor`: this build's attestation trust
/// anchor (for the box-keys page signers). `sealing_key_arn`: from `find_sealing_key` (box-awsrules
/// expectations). The guard starts unseeded: ConnectKey answers Busy until [`IntakeApi::seed`] ran with the box's
/// own intake records; every other statement works at once.
pub fn production<G: super::order_ports::AwsSettings, X: keys_intake::ports::ExchangePort>(
    deps: &super::BoxDeps,
    production: &super::order_ports::Production<G>,
    exchange: X,
    anchor: box_attest_seal::verify::TrustAnchor,
    sealing_key_arn: &str,
) -> Result<IntakeApi<X>, String> {
    let d: &'static super::BoxDeps = Box::leak(Box::new(deps.clone()));
    let reads_kms: &'static ProdKmsS3 =
        Box::leak(Box::new(ProdKmsS3::boxed(d).map_err(|e| e.to_string())?));
    let pcr0 = super::order_ports::own_pcr0(d).ok_or("the attester reports no PCR0")?;
    let log = d.release_log.clone();
    let checks = AwsExchangeChecks {
        port: Arc::new(reads_kms.reads()),
        expectations: crate::awsrules::expectations(&d.config, sealing_key_arn),
        view: Box::new(move || crate::awsrules::release_view(&log, &pcr0)) as ProdViewFn,
    };
    let kms = BoxKms::from_config(
        ProdKmsS3::boxed(d).map_err(|e| e.to_string())?,
        checks,
        &d.config,
    )
    .map_err(|e| format!("{e:?}"))?;
    let passkeys = production.rulebooks.env().verifier.passkeys.clone();
    let pins = Arc::new(super::order_ports::LivePins {
        source: crate::pin::AttestPinVerifierSource { anchor },
        log: d.release_log.clone(),
    });
    let guard = BoxIntakeGuard::new(
        production.store.clone(),
        BoxOwnerKeys::new(d.ledger.clone(), pins.clone(), production.store.clone()),
    );
    let intake = keys_intake::Intake {
        cfg: intake_config(&d.config),
        kms,
        log: BoxKmsCallLog::from_deps(d),
        preflight: super::passkeys::BoxPreflight::new(passkeys.clone(), production.store.clone()),
        exchange,
        guard,
        replay: BoxReplayClaims::from_deps(d),
    };
    Ok(IntakeApi {
        intake,
        rulebooks: production.rulebooks.clone(),
        log: production.ports.off.clone(),
        store: production.store.clone(),
        old_keys: super::old_keys::OldKeyRule::from_deps(d),
        passkeys,
        pins,
        versions: super::version_status::ReleaseLogVersions(super::order_ports::FollowerView(
            d.release_log.clone(),
        )),
        signers: Mutex::new(box_records::SignerCache::new()),
        to_check: Mutex::new(HashMap::new()),
        checking: Mutex::new(HashSet::new()),
        key_writes: Mutex::new(HashMap::new()),
        settings: production.ports.aws.clone(),
        deps: d.clone(),
    })
}

fn api(code: ApiErrorCode, detail: &str) -> pb_formats::api::ApiError {
    crate::ports::api_error(code, detail)
}

/// Returns `Some(refusal)` when a canary identity signs anything but ConnectKey or RemoveKey.
fn canary_refusal(canary: bool, st: &pb_formats::statement::Statement) -> Option<StatementResult> {
    use pb_formats::statement::StatementBody as B;
    if !canary {
        return None;
    }
    match st.body {
        // The W/X/N fixtures are pasted; a bring-your-own canary key could never get its id.
        B::ConnectKey {
            intake: pb_formats::statement::KeyIntake::Pasted,
            ..
        }
        | B::RemoveKey { .. } => None,
        _ => Some(statement_refused(StatementRefusal::NotAllowedForIdentity)),
    }
}

/// Where a statement goes, by its body.
#[derive(Debug, PartialEq, Eq)]
enum Route {
    Connect,
    Apply(KeyRef),
    Passkey,
    NotHere,
}

fn route(body: &pb_formats::statement::StatementBody) -> Route {
    use pb_formats::statement::StatementBody as B;
    match body {
        B::ConnectKey { .. } | B::ConnectKeyNewTenant { .. } => Route::Connect,
        B::ReplaceKey { key_ref, .. }
        | B::RemoveKey { key_ref }
        | B::AttachToTenant { key_ref, .. }
        | B::DetachFromTenant { key_ref, .. }
        | B::SetExchangeKeyId { key_ref, .. } => Route::Apply(key_ref.clone()),
        B::AddPasskey { .. } | B::RemovePasskey { .. } => Route::Passkey,
        // Read statements go only to /v1/my-events (http.rs refuses them by structure first).
        B::RuleBookVersion { .. } | B::ReadMyEvents { .. } => Route::NotHere,
    }
}

/// Since contracts-v0.52, `SubmitStatement.rulebook` is required exactly with `connect_key_new_tenant`
/// and refused with any other kind; the v1 is checked against the statement (shape and hash, pure).
fn genesis_rulebook(
    req: &pb_formats::api::SubmitStatement,
) -> Result<Option<&pb_formats::rulebook::RuleBook>, box_rulebook::RuleBookError> {
    use pb_formats::statement::StatementBody as B;
    let bad = |m: &str| {
        Err(box_rulebook::RuleBookError::Statement(
            StatementRefusal::Malformed { detail: m.into() },
        ))
    };
    match (&req.signed.statement.body, &req.rulebook) {
        (B::ConnectKeyNewTenant { .. }, Some(v1)) => {
            box_rulebook::accept::check_genesis(v1, &req.signed)?;
            Ok(Some(v1))
        }
        (B::ConnectKeyNewTenant { .. }, None) => bad("connect_key_new_tenant needs its rule book"),
        (_, Some(_)) => bad("a rule book goes only with connect_key_new_tenant"),
        (_, None) => Ok(None),
    }
}

/// A pasted secret, wiped on drop unless handed to keys-intake (which wipes it itself).
pub(crate) struct PastedGuard(Option<pb_formats::api::PastedSecret>);

impl Drop for PastedGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            keys_intake::discard_pasted(p);
        }
    }
}

/// A 5xx's cause on the box's stderr (the door ships it to its logs): which call failed and its error text (S3 keys, chain
/// errors; never a secret, a passphrase or a completion code). The client sees only the API code.
pub(crate) fn log_unavailable(what: &str, cause: &dyn std::fmt::Debug) {
    eprintln!("caphub-box: {what}: answered 5xx: {cause:?}");
}

/// A fixed cause code for a 5xx answer, from the internal cause (only these words reach the caller, never the cause
/// itself): the API error's detail says WHY the box couldn't answer, e.g. an expired AWS session.
pub(crate) fn cause_code(cause: &str) -> &'static str {
    let has = |s: &str| cause.contains(s);
    if has("ExpiredToken")
        || has("InvalidToken")
        || has("RequestExpired")
        || has("InvalidClientTokenId")
    {
        "aws_session_expired"
    } else if has("AccessDenied") || has("SignatureDoesNotMatch") || has("InvalidAccessKeyId") {
        "aws_access_denied"
    } else if has("RequestTimeTooSkewed") {
        "aws_clock_skew"
    } else if has("Rollback") {
        "rollback"
    } else if has("InvalidProof") {
        "invalid_proof"
    } else if has("RecordChainBroken") || has("PrevHashMismatch") {
        "chain_broken"
    } else if has("Detected") {
        "chain_stopped"
    } else if has("Ledger") {
        "ledger_unavailable"
    } else if has("Kms") || has("KMS") {
        "kms_unavailable"
    } else if has("Transport") || has("imeout") || has("onnect") {
        "aws_unreachable"
    } else {
        "s3_unavailable"
    }
}

/// `what` and the cause code, for a 5xx API error's detail (e.g. "identity chain: aws_session_expired").
pub(crate) fn chain_detail(what: &str, cause: &dyn std::fmt::Debug) -> String {
    format!("{what}: {}", cause_code(&format!("{cause:?}")))
}

// ---------------------------------------------------------------------------------------------------------------
// Key checks: what activates a key
// ---------------------------------------------------------------------------------------------------------------

/// What one key check needs, as box-main provides it. Implemented by [`IntakeApi`].
pub(crate) trait KeyCheckOps: Send + Sync {
    /// The key chain's newest verified record.
    fn current(
        &self,
        key_ref: &KeyRef,
    ) -> impl Future<Output = Result<Option<pb_formats::keys::KeyRecord>, String>> + Send;
    /// The server the key is checked at, if it is approved now.
    fn check_server(
        &self,
        current: &pb_formats::keys::KeyRecord,
    ) -> impl Future<Output = Result<box_ex_core::host::KeyServer, NoCheckServer>> + Send;
    /// keys-intake's `check`: the exchange's report on the key (permissions, withdrawals, IP lock), asked at `to`.
    fn ask_exchange(
        &self,
        current: &pb_formats::keys::KeyRecord,
        to: box_ex_core::host::KeyServer,
    ) -> impl Future<Output = Result<pb_formats::keys::KeyVerification, IntakeError>> + Send;
    /// The box-signed `KeyCheck` record, in the owner's stream (naming the checked seq and exchange key id).
    fn record_check(
        &self,
        current: &pb_formats::keys::KeyRecord,
        verification: pb_formats::keys::KeyVerification,
    ) -> impl Future<Output = Result<pb_formats::record::BoxRecord, String>> + Send;
    /// keys-intake's `apply_check`: the next key version, proved by that record.
    fn next_version(
        &self,
        current: &pb_formats::keys::KeyRecord,
        check: &pb_formats::record::BoxRecord,
        now: TrustedNow,
    ) -> Result<keys_intake::Prepared, IntakeError>;
    /// box-rulebook's `append_key` with the box-check proof (no replay claim).
    fn write(&self, prepared: &keys_intake::Prepared, now: TrustedNow) -> WriteFuture<'_>;
    /// Whether `key` must be refused: a canary identity's key that is not G.
    fn expect_refused(&self, key: &pb_formats::keys::KeyRecord) -> bool;
    /// The status a verification gives (keys-intake's `verification_status` with the door IPs).
    fn verdict(&self, v: &pb_formats::keys::KeyVerification) -> KeyStatus;
}

/// A box-rulebook key write in flight (boxed `Send`, as for identity writes).
pub(crate) type WriteFuture<'a> =
    std::pin::Pin<Box<dyn Future<Output = Result<(), box_rulebook::RuleBookError>> + Send + 'a>>;

/// How one key check ended.
#[derive(Clone, Debug, PartialEq)]
pub enum KeyCheckOutcome {
    /// Not a key to check (Refused or Removed): nothing asked.
    NotCheckable(KeyStatus),
    /// Checked and recorded; the status didn't change, so no new version was written.
    Unchanged(KeyStatus),
    /// Checked, recorded and written as the key's next version.
    Written {
        status: KeyStatus,
        owner: IdentityId,
    },
    /// A canary key (expected refused) was reported ACCEPTABLE by its exchange. Recorded, never written
    /// (it stays unusable); a HIGH alarm follows.
    CanaryAccepted { owner: IdentityId },
    /// Its server is not approved now, for this reason: nothing asked. Not a failure of the key.
    ServerNotApproved(&'static str),
}

/// Why a key has no server to be checked at now.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum NoCheckServer {
    /// The exchange's integration in force does not list it, the fund still waits for the one that does, or the release
    /// log can't be read. It can change without the key.
    NotApproved(&'static str),
    /// A failed check: the key has no server of its own, or that can't be told now.
    Failed(IntakeError),
}

/// One key check. The exchange's report is recorded first (a box-signed `KeyCheck` naming the
/// checked seq and exchange key id); the next version is built from that record and written only when the status
/// changes or the key had no verification yet, so periodic re-checks don't grow the chain.
pub(crate) async fn key_check_once<O: KeyCheckOps>(
    ops: &O,
    key_ref: &KeyRef,
    now: TrustedNow,
) -> Result<KeyCheckOutcome, String> {
    let current = ops.current(key_ref).await?.ok_or("no such key")?;
    let canary = ops.expect_refused(&current);
    let checkable = matches!(
        current.status,
        KeyStatus::PendingVerification | KeyStatus::Active
    ) || (matches!(current.status, KeyStatus::Refused { .. })
        && (canary || source_ip_refused(&current)));
    if !checkable {
        return Ok(KeyCheckOutcome::NotCheckable(current.status));
    }
    let failed =
        |e: IntakeError| format!("{CHECK_FAILED_PREFIX}{}: {e:?}", exchange_failure_class(&e));
    let to = match ops.check_server(&current).await {
        Ok(to) => to,
        Err(NoCheckServer::NotApproved(why)) => return Ok(KeyCheckOutcome::ServerNotApproved(why)),
        Err(NoCheckServer::Failed(e)) => return Err(failed(e)),
    };
    let verification = ops.ask_exchange(&current, to).await.map_err(failed)?;
    let verdict = ops.verdict(&verification);
    let check = ops.record_check(&current, verification).await?;
    if canary {
        // A canary key must stay refused. An acceptable report is never written (the key stays
        // unusable) and alarms; a refused one is written once (its first check), then only recorded.
        if verdict == KeyStatus::Active {
            return Ok(KeyCheckOutcome::CanaryAccepted {
                owner: current.owner,
            });
        }
        if matches!(current.status, KeyStatus::Refused { .. }) {
            return Ok(KeyCheckOutcome::Unchanged(current.status));
        }
    }
    let prepared = ops
        .next_version(&current, &check, now)
        .map_err(|e| format!("next version: {e:?}"))?;
    let status = prepared.file.record.status.clone();
    if current.verification.is_some() && status == current.status {
        return Ok(KeyCheckOutcome::Unchanged(status));
    }
    ops.write(&prepared, now)
        .await
        .map_err(|e| format!("key write: {e:?}"))?;
    Ok(KeyCheckOutcome::Written {
        status,
        owner: current.owner,
    })
}

/// A tenant's newest rule book, read and verified now.
pub(crate) trait TenantBooks: Send + Sync {
    fn newest_book(&self, tenant: &TenantId, now: TrustedNow) -> BookFuture<'_>;
}

/// A rule-book read in flight (boxed `Send`, as for key writes).
pub(crate) type BookFuture<'a> = std::pin::Pin<Box<dyn Future<Output = BookResult> + Send + 'a>>;
type BookResult = Result<pb_formats::rulebook::RuleBook, box_rulebook::RuleBookError>;

impl TenantBooks for super::order_ports::RuleBookService {
    fn newest_book(&self, tenant: &TenantId, now: TrustedNow) -> BookFuture<'_> {
        let tenant = tenant.clone();
        Box::pin(async move { self.refresh(&tenant, now).await })
    }
}

pub(crate) const NO_RULE_BOOK: &str = "no_rule_book";
pub(crate) const HOST_NOT_APPROVED: &str = "exchange_host_not_approved";
pub(crate) const WAITING_PERIOD: &str = "waiting_period";
pub(crate) const RELEASE_LOG_UNREADABLE: &str = "release log";

/// The exchange server a connect names. The statement's signature is already verified; its signer must also be an
/// approver of the tenant it names, by that tenant's newest verified rule book: nobody connects a key for another
/// tenant. A first key brings version 1, which its own statement signs by hash (`genesis`, checked against the
/// statement); once that tenant exists, its newest version names the approvers instead. The server must also be listed
/// in the exchange's integration in force for that tenant, by a release-log read made now.
/// A statement that attaches a key to a fund, or changes the exchange account of a key attached to one, must be signed
/// by an approver in that fund's newest rule book, as a connect is ([`connect_server`]). Other statements: `Ok`.
pub(crate) async fn fund_approves<B: TenantBooks>(
    books: &B,
    current: &pb_formats::keys::KeyRecord,
    st: &pb_formats::statement::Statement,
    now: TrustedNow,
) -> Result<(), box_rulebook::RuleBookError> {
    use box_rulebook::RuleBookError as E;
    use pb_formats::statement::StatementBody as B;
    let tenant = match &st.body {
        B::AttachToTenant { tenant, .. } => tenant,
        B::ReplaceKey { .. } | B::SetExchangeKeyId { .. } => match &current.tenant {
            Some(t) => t,
            None => return Ok(()),
        },
        _ => return Ok(()),
    };
    let book = match books.newest_book(tenant, now).await {
        Ok(book) => book,
        Err(E::NoRuleBook(_)) => {
            return Err(E::Statement(StatementRefusal::KeyCheckFailed {
                detail: NO_RULE_BOOK.into(),
            }))
        }
        Err(e) => return Err(e),
    };
    if !book.approvers.identities.contains(&st.identity) {
        return Err(E::Statement(StatementRefusal::NotAllowedForIdentity));
    }
    Ok(())
}

/// The same gate for a statement on an EXISTING key: only ReplaceKey takes in a new key (a pasted secret or a
/// new KMS key), so only it is refused `Internal` while the AWS settings are stopped. RemoveKey, AttachToTenant,
/// DetachFromTenant and SetExchangeKeyId (no secret, nothing imported) stay open: taking power away never waits
/// for the settings.
pub(crate) fn replace_refused_if_stopped<G>(
    settings: &G,
    body: &pb_formats::statement::StatementBody,
) -> Option<StatementRefusal>
where
    G: super::order_ports::AwsSettings + ?Sized,
{
    let takes_in = matches!(
        body,
        pb_formats::statement::StatementBody::ReplaceKey { .. }
    );
    (takes_in && settings.usable().is_err()).then_some(StatementRefusal::Internal)
}

/// A NEW exchange key is taken in (ConnectKey, ConnectKeyNewTenant) only while the
/// box's AWS settings pass, the order gate's own switch (crate::settings_watch). Stopped: refused `Internal`
/// before the tenant's rule book is read, any key is made or anything is dialled (the page: "The box can't
/// finish this right now. Nothing changed. Try again in a few minutes."). Order status and fill reads stay open.
pub(crate) async fn connect_server_if_usable<G, B, O>(
    settings: &G,
    books: &B,
    log: &O,
    st: &pb_formats::statement::Statement,
    genesis: Option<&pb_formats::rulebook::RuleBook>,
    now: TrustedNow,
) -> Result<box_ex_core::host::KeyServer, box_rulebook::RuleBookError>
where
    G: super::order_ports::AwsSettings + ?Sized,
    B: TenantBooks,
    O: OffSwitches,
{
    if settings.usable().is_err() {
        return Err(box_rulebook::RuleBookError::Statement(
            StatementRefusal::Internal,
        ));
    }
    connect_server(books, log, st, genesis, now).await
}

pub(crate) async fn connect_server<B: TenantBooks, O: OffSwitches>(
    books: &B,
    log: &O,
    st: &pb_formats::statement::Statement,
    genesis: Option<&pb_formats::rulebook::RuleBook>,
    now: TrustedNow,
) -> Result<box_ex_core::host::KeyServer, box_rulebook::RuleBookError> {
    use box_rulebook::RuleBookError as E;
    use pb_formats::statement::StatementBody as B;
    let refused = |detail: &str| {
        E::Statement(StatementRefusal::KeyCheckFailed {
            detail: detail.into(),
        })
    };
    let tenant = match &st.body {
        B::ConnectKey { tenant, .. } => tenant.as_ref(),
        B::ConnectKeyNewTenant { rulebook_hash, .. } => Some(rulebook_hash),
        _ => return Err(E::Statement(StatementRefusal::NotAllowedForIdentity)),
    };
    let tenant = tenant.ok_or_else(|| refused(NO_RULE_BOOK))?;
    let book = match (books.newest_book(tenant, now).await, genesis) {
        (Ok(book), _) => book,
        (Err(E::NoRuleBook(_)), Some(v1)) => v1.clone(),
        (Err(E::NoRuleBook(_)), None) => return Err(refused(NO_RULE_BOOK)),
        (Err(e), _) => return Err(e),
    };
    if !book.approvers.identities.contains(&st.identity) {
        return Err(E::Statement(StatementRefusal::NotAllowedForIdentity));
    }
    let named =
        box_ex_core::host::server_of_connect(&st.body).ok_or_else(|| refused(HOST_NOT_APPROVED))?;
    let approval = log
        .approval(named.exchange(), book.accept_fast_lane)
        .await
        .map_err(|_| E::S3Unavailable(RELEASE_LOG_UNREADABLE.into()))?;
    named
        .approve(&approval)
        .map_err(|e| refused(not_approved(e)))
}

/// The detail of a refusal for the server.
fn not_approved(e: box_ex_core::host::NotApproved) -> &'static str {
    match e {
        box_ex_core::host::NotApproved::NotListed => HOST_NOT_APPROVED,
        box_ex_core::host::NotApproved::Waiting => WAITING_PERIOD,
    }
}

/// The server `named` of an existing key, while the exchange's integration in force for the key's tenant lists it, by a
/// release-log read made now; `Err` says why not. Without a readable rule book: as for a tenant that does not accept the
/// fast lane.
pub(crate) async fn approved_for_recheck<B: TenantBooks, O: OffSwitches>(
    books: &B,
    log: &O,
    key: &pb_formats::keys::KeyRecord,
    named: &box_ex_core::host::NamedServer,
    now: TrustedNow,
) -> Result<box_ex_core::host::KeyServer, &'static str> {
    let accept_fast_lane = match key.tenant.as_ref().or(key.host_tenant.as_ref()) {
        Some(t) => books
            .newest_book(t, now)
            .await
            .is_ok_and(|b| b.accept_fast_lane),
        None => false,
    };
    let approval = log
        .approval(named.exchange(), accept_fast_lane)
        .await
        .map_err(|_| RELEASE_LOG_UNREADABLE)?;
    named.approve(&approval).map_err(not_approved)
}

/// The exchange server an existing key is checked at: its own, for the tenant it is attached to (before that, the one
/// it was connected for).
pub(crate) fn recheck_server(
    key: &pb_formats::keys::KeyRecord,
) -> Result<box_ex_core::host::NamedServer, IntakeError> {
    key.tenant
        .as_ref()
        .or(key.host_tenant.as_ref())
        .and_then(|t| box_ex_core::host::server_of_key(key, t))
        .ok_or_else(|| {
            IntakeError::Refused(StatementRefusal::ExchangeRejected {
                code: HOST_NOT_APPROVED.into(),
            })
        })
}

/// The server an older key is re-checked at: the one the older box version used, while the key may still trade there
/// (`old_keys.rs`). It still needs [`approved_for_recheck`]. Any other key without a server of its own is refused by name.
pub(crate) async fn old_recheck_server<B: TenantBooks, N: KeyRecords>(
    books: &B,
    records: &N,
    rule: &super::old_keys::OldKeyRule,
    key: &pb_formats::keys::KeyRecord,
    now: TrustedNow,
) -> Result<box_ex_core::host::NamedServer, IntakeError> {
    let refused = || {
        IntakeError::Refused(StatementRefusal::ExchangeRejected {
            code: HOST_NOT_APPROVED.into(),
        })
    };
    let tenant = key.tenant.as_ref().ok_or_else(refused)?;
    let old = rule
        .server(records, key, tenant)
        .await
        .map_err(|e| IntakeError::s3(format!("key chain: {e:?}")))?
        .ok_or_else(refused)?;
    let book = books
        .newest_book(tenant, now)
        .await
        .map_err(|e| IntakeError::s3(format!("rule book: {e:?}")))?;
    old.now(&book.approvers.identities).ok_or_else(refused)
}

type StatementResult = Result<pb_formats::api::StatementOutcome, pb_formats::api::ApiError>;

fn statement_refused(refusal: StatementRefusal) -> StatementResult {
    Ok(pb_formats::api::StatementOutcome::Refused { refusal })
}

/// GEN-6: a key statement's assertion (credential, origin, signature, time) is judged against the SIGNER's own chain
/// before any authorisation; only then is the key named by the statement looked up (`None` for ConnectKey). A refusal
/// at either step is the answer.
async fn judged_key_target<P, K>(
    preflight: &P,
    keys: &K,
    signed: &pb_formats::statement::SignedStatement,
    key_ref: Option<&KeyRef>,
    now: TrustedNow,
) -> Result<Option<pb_formats::keys::KeyRecord>, StatementResult>
where
    P: keys_intake::ports::StatementPreflight,
    K: KeyRecords,
{
    use keys_intake::ports::PreflightError;
    match preflight
        .preflight(signed, &signed.statement.identity, now)
        .await
    {
        Ok(()) => {}
        Err(PreflightError::Refused(r)) => return Err(statement_refused(r)),
        Err(PreflightError::Unavailable(cause)) => {
            log_unavailable("statement: preflight identity chain", &cause);
            return Err(Err(api(
                ApiErrorCode::S3Unavailable,
                &chain_detail("identity chain", &cause),
            )));
        }
    }
    let Some(key_ref) = key_ref else {
        return Ok(None);
    };
    match keys.newest(key_ref).await {
        Ok(Some(r)) => Ok(Some(r)),
        Ok(None) => Err(statement_refused(StatementRefusal::NotAllowedForIdentity)),
        Err(StoreError::Stopped) => Err(statement_refused(StatementRefusal::ChainStopped)),
        Err(StoreError::Unavailable(cause)) => {
            log_unavailable("statement: key chain", &cause);
            Err(Err(api(
                ApiErrorCode::S3Unavailable,
                &chain_detail("key chain", &cause),
            )))
        }
    }
}

/// A retried passkey statement already in the identity chain (`seq` = the version its hash caused) gets its
/// original outcome: Accepted with the head `identity/<id>/<seq>`. `None` when it isn't in the chain.
///
/// The ±5 min `issued_at` check runs first, so an old statement is refused StatementExpired, never
/// answered with its original outcome (`now_ms` = trusted now).
fn original_passkey_outcome(
    signed: &pb_formats::statement::SignedStatement,
    seq: Option<u64>,
    now_ms: i64,
) -> Option<StatementResult> {
    let skew = i128::from(now_ms) - i128::from(signed.statement.issued_at);
    if skew.abs() > i128::from(keys_passkeys::STATEMENT_SKEW_MS) {
        return Some(statement_refused(StatementRefusal::StatementExpired));
    }
    let seq = seq?;
    let identity = &signed.statement.identity;
    let statement_hash = match signed.statement.hash() {
        Ok(h) => h,
        Err(_) => return Some(Err(api(ApiErrorCode::Malformed, "statement"))),
    };
    let kind = match keys_passkeys::statement::body_kind(&signed.statement) {
        Ok(k) => k,
        Err(_) => return Some(Err(api(ApiErrorCode::Malformed, "statement body"))),
    };
    let original = RecordBody::StatementAccepted {
        statement_hash: statement_hash.clone(),
        identity: identity.clone(),
        statement_kind: kind,
        head: Some(pb_formats::record::RecordHead {
            chain: keys_passkeys::CHAIN_IDENTITY.into(),
            id: identity.clone(),
            seq,
        }),
        backfilled: false,
    };
    let record_hash = match pb_formats::canonical::canonical_hash(&original) {
        Ok(h) => h,
        Err(_) => return Some(Err(api(ApiErrorCode::Malformed, "record"))),
    };
    Some(Ok(pb_formats::api::StatementOutcome::Accepted {
        statement_hash,
        record_hash,
        key_ref: None,
        public_key: None,
    }))
}
impl<X> IntakeApi<X>
where
    X: keys_intake::ports::ExchangePort + 'static,
{
    /// The keys this box knows from its own intake records and this boot's connects.
    pub fn known_key_refs(&self) -> Vec<KeyRef> {
        self.intake.guard.known_key_refs()
    }

    /// The guard's records (`POST /v1/box-intake/query`, every page verified) and the release-log
    /// snapshot at seeding. Until this runs, ConnectKey answers Busy.
    pub fn seed<'a>(
        &self,
        records: impl IntoIterator<Item = &'a VerifiedRecord>,
        snapshot: &VersionSnapshot,
    ) -> SeedReport {
        let report = self.intake.guard.seed(records, snapshot);
        if report.blocked > 0 || report.unknown_deletions > 0 {
            self.deps
                .alarms
                .alarm("keys-intake", &format!("guard seeded with {report:?}"));
        }
        report
    }

    /// Seeds the guard from the box's own intake records, read through `POST /v1/box-intake/query`
    /// (every page verified per stream) against a release-log snapshot taken now (switched-off status is judged when used). Call at every start, retry
    /// on `Err` (ConnectKey answers Busy until it succeeds), then [`Self::spawn_redrive`].
    pub async fn load_seed(&self) -> Result<SeedReport, String> {
        use box_records::VersionStatus;
        let now = self.deps.trusted_now().ok_or("no trusted time yet")?;
        let since = i64::try_from(now.ms())
            .unwrap_or(i64::MAX)
            .saturating_sub(INTAKE_SEED_WINDOW_MS);
        let snapshot = self.versions.snapshot().ok_or("release log not fresh")?;
        let (records, skipped) =
            fetch_intake_records(&*self.deps.ledger, &*self.pins, &self.signers, since).await?;
        if skipped > 0 {
            // Shredded identities can do no new intake; their keys fall to orphan detection.
            self.deps.alarms.alarm(
                "keys-intake",
                &format!("box-intake seed skipped {skipped} shredded stream(s)"),
            );
        }
        let report = self.seed(&records, &snapshot);
        // After a restart, every key the seed names is queued for the periodic check; ones already Active,
        // Refused or Removed leave the queue on their first round.
        for k in self.intake.guard.known_key_refs() {
            self.queue_check(k);
        }
        Ok(report)
    }

    /// Re-drives every key deletion the guard knows of, in the background. At every start (after
    /// [`Self::seed`]) and after a failed retire. The handle yields the report (alarm on `alarms`/`failed`).
    pub fn spawn_redrive(self: &Arc<Self>) -> tokio::task::JoinHandle<RedriveReport> {
        let this = self.clone();
        tokio::spawn(
            async move { redrive(&this.intake, &this.intake.guard, &this.intake.kms).await },
        )
    }

    fn now(&self) -> Result<TrustedNow, pb_formats::api::ApiError> {
        self.deps
            .trusted_now()
            .ok_or_else(|| api(ApiErrorCode::Starting, "no trusted time yet"))
    }

    fn intake_error(&self, e: &IntakeError) -> StatementResult {
        let (out, alarm) = intake_outcome(e);
        if is_canary_accepted_at_connect(e) {
            // The failure the canary exists to catch, at connect (the key was not connected).
            self.deps.alarms.alarm(
                "canary",
                "HIGH: a canary key (expected refused: W/X/N) was reported ACCEPTABLE by its exchange at connect; switch this box version off through the release log",
            );
        }
        if alarm {
            self.deps
                .alarms
                .alarm("keys-intake", "a statement was refused Internal");
        }
        match out {
            Ok(refusal) => statement_refused(refusal),
            Err(code) => Err(api(code, "keys-intake")),
        }
    }

    fn rulebook_error(e: &box_rulebook::RuleBookError) -> StatementResult {
        match e.to_api() {
            Ok(refusal) => statement_refused(refusal),
            Err(api_error) => {
                log_unavailable("statement: box-rulebook write", e);
                Err(api_error)
            }
        }
    }

    fn accepted(
        signed: &pb_formats::statement::SignedStatement,
        accepted: &RecordBody,
        key_ref: Option<KeyRef>,
        public_key: Option<pb_formats::B64u>,
    ) -> StatementResult {
        let statement_hash = signed
            .statement
            .hash()
            .map_err(|_| api(ApiErrorCode::Malformed, "statement"))?;
        // The StatementAccepted body the head record carries (box-rulebook's writer doesn't hand back the signed
        // record's own hash yet).
        let record_hash = pb_formats::canonical::canonical_hash(accepted)
            .map_err(|_| api(ApiErrorCode::Malformed, "record"))?;
        Ok(pb_formats::api::StatementOutcome::Accepted {
            statement_hash,
            record_hash,
            key_ref,
            public_key,
        })
    }

    /// POST /v1/statements: key statements through keys-intake then box-rulebook's key write;
    /// passkey statements through keys-passkeys then box-rulebook's identity write. Runs detached to completion
    /// (KMS calls must never be cut), so a dropped client connection doesn't stop it.
    pub async fn submit_statement(
        self: &Arc<Self>,
        mut req: pb_formats::api::SubmitStatement,
    ) -> StatementResult {
        // First thing: the pasted secret goes into a guard that wipes it on every exit path.
        let pasted = PastedGuard(req.pasted.take());
        if req.v != pb_formats::FORMAT_VERSION {
            return Err(api(ApiErrorCode::UnsupportedVersion, "v"));
        }
        let this = self.clone();
        let alarms = self.deps.alarms.clone();
        spawn_detached(async move { this.submit_inner(req, pasted).await })
            .await
            .unwrap_or_else(|_| {
                // A panic mid-statement: what was written is unknown. Never blamed on the client.
                alarms.alarm("keys-intake", "statement task panicked");
                Err(api(ApiErrorCode::OutcomeUnknown, "statement task failed"))
            })
    }

    async fn submit_inner(
        self: Arc<Self>,
        req: pb_formats::api::SubmitStatement,
        mut pasted: PastedGuard,
    ) -> StatementResult {
        let now = self.now()?;
        let body_route = route(&req.signed.statement.body);
        // A canary identity from the box-config may only connect and remove keys (its keys are
        // re-checked by the box itself); every other statement (replace, attach, detach, first-key/tenant, passkey
        // changes) is refused before any work.
        if let Some(answer) = canary_refusal(
            self.intake.expect_refused(&req.signed.statement.identity),
            &req.signed.statement,
        ) {
            return answer;
        }
        // A pasted secret goes only with ConnectKey/ReplaceKey; anything else is refused and wiped at once.
        let takes_pasted = matches!(
            req.signed.statement.body,
            pb_formats::statement::StatementBody::ConnectKey { .. }
                | pb_formats::statement::StatementBody::ConnectKeyNewTenant { .. }
                | pb_formats::statement::StatementBody::ReplaceKey { .. }
        );
        if !takes_pasted && pasted.0.is_some() {
            // Refused; the guard wipes it as this returns.
            return statement_refused(StatementRefusal::Malformed {
                detail: "a pasted secret goes only with ConnectKey or ReplaceKey".into(),
            });
        }
        let signed = &req.signed;
        // Since contracts-v0.52, the silent v1 comes with exactly a first-key statement, and is checked
        // against it (shape and hash, pure) before any KMS work.
        let genesis = match genesis_rulebook(&req) {
            Ok(g) => g,
            Err(e) => return Self::rulebook_error(&e),
        };
        // GEN-6: for key statements the assertion (credential, origin, signature, time) is judged against the
        // signer's own chain before any authorisation (key lookup, owner, shape). Passkey statements do the same on
        // their own route, before their repeat check.
        let mut target = match &body_route {
            Route::Connect | Route::Apply(_) => {
                let key_ref = match &body_route {
                    Route::Apply(k) => Some(k),
                    _ => None,
                };
                match judged_key_target(&self.intake.preflight, &self.store, signed, key_ref, now)
                    .await
                {
                    Ok(t) => t,
                    Err(answer) => return answer,
                }
            }
            _ => None,
        };
        // A statement on an existing key waits for any write of that key in flight (a key check), then is judged
        // again and writes against the fresh head: it names no seq, so it applies to whichever version is newest. The
        // lock is taken only AFTER a first judgement passed (an authenticated signer, an existing key), so no
        // unauthenticated request can create a lock entry or queue behind another owner's key.
        // Only the key's owner takes the lock: anyone else's statement is refused by keys-intake, and runs unlocked so
        // it can never queue in front of the owner (box-rulebook's seq check still fails a stale write closed).
        let owns = |t: &Option<pb_formats::keys::KeyRecord>| {
            t.as_ref()
                .is_some_and(|r| r.owner == signed.statement.identity)
        };
        let _write = match &body_route {
            Route::Apply(k) if owns(&target) => {
                let w = self.key_write(k).await;
                target = match judged_key_target(
                    &self.intake.preflight,
                    &self.store,
                    signed,
                    Some(k),
                    now,
                )
                .await
                {
                    Ok(t) => t,
                    Err(answer) => return answer,
                };
                Some(w)
            }
            _ => None,
        };
        if req.co_signature.is_some() && body_route != Route::Passkey {
            return statement_refused(StatementRefusal::Malformed {
                detail: "a co-signature goes only with AddPasskey".into(),
            });
        }
        match body_route {
            Route::NotHere => statement_refused(StatementRefusal::Malformed {
                detail: "rule-book versions are submitted with their file".into(),
            }),
            Route::Connect => {
                // The signer's right to the tenant and the server come first: no key is made, and nothing is dialled,
                // without both.
                let to = match connect_server_if_usable(
                    &*self.settings,
                    &*self.rulebooks,
                    &*self.log,
                    &signed.statement,
                    genesis,
                    now,
                )
                .await
                {
                    Ok(to) => to,
                    Err(e) => return Self::rulebook_error(&e),
                };
                let connect = self.intake.connect(signed, pasted.0.take(), now);
                let connected = match super::exchange::with_key_check_host(to, connect).await {
                    Ok(c) => c,
                    Err(e) => return self.intake_error(&e),
                };
                let record = &connected.file.record;
                let (owner, key_ref, status) = (
                    record.owner.clone(),
                    record.key_ref.clone(),
                    record.status.clone(),
                );
                let accepted = connected.accepted.clone();
                let written = match genesis {
                    // The v1 is written first (or found in force: a retry), then the key attached to it.
                    Some(v1) => self
                        .rulebooks
                        .connect_new_tenant(v1, &connected.file, accepted.clone(), now)
                        .await
                        .map(|_| ()),
                    None => {
                        self.rulebooks
                            .env()
                            .create_key(&connected.file, accepted.clone(), now)
                            .await
                    }
                };
                // The store learns of the key before the Busy hold lifts, and the hold lifts only after the write is
                // over: a resubmission never sees a written key as unstored.
                if written.is_ok() {
                    self.intake.guard.key_stored(&owner, &key_ref, &status);
                }
                // A bring-your-own key awaiting its id returns the public key to register.
                let public_key = (status == KeyStatus::AwaitingKeyId)
                    .then(|| connected.file.record.public_key.clone())
                    .flatten();
                drop(connected);
                match written {
                    Ok(()) => {
                        // The key is activated by a box-signed key check, run now and then periodically
                        // (a bring-your-own key once its id is set).
                        if status == KeyStatus::PendingVerification {
                            self.schedule_check(key_ref.clone());
                        }
                        Self::accepted(signed, &accepted, Some(key_ref), public_key)
                    }
                    Err(e) => Self::rulebook_error(&e),
                }
            }
            Route::Apply(_) => {
                // A ReplaceKey while the AWS settings are stopped: refused first, before the fund's approval
                // and before keys-intake (no KMS call, nothing written); the pasted secret's guard wipes it as
                // this returns, as in the connect case.
                if let Some(refusal) =
                    replace_refused_if_stopped(&*self.settings, &signed.statement.body)
                {
                    return statement_refused(refusal);
                }
                // Looked up by judged_key_target, after the assertion.
                let Some(current) = target else {
                    return Err(api(ApiErrorCode::Malformed, "no key target"));
                };
                if let Err(e) =
                    fund_approves(&*self.rulebooks, &current, &signed.statement, now).await
                {
                    return Self::rulebook_error(&e);
                }
                let applied = match self
                    .intake
                    .apply(&current, signed, pasted.0.take(), now)
                    .await
                {
                    Ok(a) => a,
                    Err(e) => return self.intake_error(&e),
                };
                let keys_intake::Applied { prepared, claimed } = applied;
                let written = self
                    .rulebooks
                    .env()
                    .append_key(
                        &prepared.file,
                        prepared.accepted.clone(),
                        Some(claimed),
                        now,
                    )
                    .await;
                if let Err(e) = written {
                    return Self::rulebook_error(&e);
                }
                let record = &prepared.file.record;
                self.intake
                    .guard
                    .key_stored(&record.owner, &record.key_ref, &record.status);
                // A replaced key (or any version left pending) is activated by a key check.
                if record.status == KeyStatus::PendingVerification {
                    self.schedule_check(record.key_ref.clone());
                }
                if record.status == KeyStatus::Removed {
                    // Delete the removed key's KMS key, detached; the re-drive repeats a failure.
                    self.intake
                        .guard
                        .removing(&record.kms_key_arn, &record.owner);
                    if let Err(e) = self
                        .intake
                        .retire_removed(&record.kms_key_arn, &record.owner)
                        .await
                    {
                        // A failed deletion is re-driven now (and at every start); an Internal one alarms.
                        if intake_outcome(&e).1 {
                            self.deps.alarms.alarm(
                                "keys-intake",
                                "deleting a removed key's KMS key was refused",
                            );
                        }
                        drop(self.spawn_redrive());
                    }
                }
                // A bring-your-own replace awaits a new id; the page shows the same public key again.
                let public_key = (record.status == KeyStatus::AwaitingKeyId)
                    .then(|| record.public_key.clone())
                    .flatten();
                Self::accepted(
                    signed,
                    &prepared.accepted,
                    Some(record.key_ref.clone()),
                    public_key,
                )
            }
            Route::Passkey => {
                use super::passkeys::OwnerChains;
                let identity = &signed.statement.identity;
                let chain = match self.store.verified_chain(identity).await {
                    Ok(Some(c)) => c,
                    Ok(None) => return statement_refused(StatementRefusal::UnknownIdentity),
                    Err(cause) => {
                        log_unavailable("statement: identity chain", &cause);
                        return Err(api(
                            ApiErrorCode::S3Unavailable,
                            &chain_detail("identity chain", &cause),
                        ));
                    }
                };
                // The assertion is judged first (GEN-6): credential, origin and signature against the signer's chain.
                if let Err(r) = keys_passkeys::verify_statement_signature(
                    self.passkeys.config(),
                    signed,
                    chain.newest(),
                ) {
                    return match r.to_api() {
                        Ok(refusal) => statement_refused(refusal),
                        Err(code) => Err(api(code, r.rule())),
                    };
                }
                // A retried statement already in the chain (the same one, or a fresh assertion over it) gets its
                // original outcome, before any claim or write.
                let statement_hash = signed
                    .statement
                    .hash()
                    .map_err(|_| api(ApiErrorCode::Malformed, "statement"))?;
                if let Some(original) = original_passkey_outcome(
                    signed,
                    chain.seq_of_cause(&statement_hash),
                    i64::try_from(now.ms()).unwrap_or(i64::MAX),
                ) {
                    return original;
                }
                let transition = match keys_passkeys::submit_passkey_statement(
                    self.passkeys.config(),
                    &chain,
                    signed,
                    req.co_signature.as_ref(),
                    now,
                    self.passkeys.nonces(),
                ) {
                    Ok(t) => t,
                    Err(r) => {
                        return match r.to_api() {
                            Ok(refusal) => statement_refused(refusal),
                            Err(code) => Err(api(code, r.rule())),
                        }
                    }
                };
                match self.rulebooks.env().append_identity(&transition, now).await {
                    Ok(()) => Self::accepted(signed, transition.accepted(), None, None),
                    Err(e) => Self::rulebook_error(&e),
                }
            }
        }
    }
}

impl<X> KeyCheckOps for IntakeApi<X>
where
    X: keys_intake::ports::ExchangePort + 'static,
{
    async fn current(
        &self,
        key_ref: &KeyRef,
    ) -> Result<Option<pb_formats::keys::KeyRecord>, String> {
        self.store.newest(key_ref).await.map_err(|e| match e {
            StoreError::Stopped => KEY_CHAIN_STOPPED.to_string(),
            e => format!("key chain: {e:?}"),
        })
    }
    async fn check_server(
        &self,
        current: &pb_formats::keys::KeyRecord,
    ) -> Result<box_ex_core::host::KeyServer, NoCheckServer> {
        use NoCheckServer::{Failed, NotApproved};
        let now = self
            .deps
            .trusted_now()
            .ok_or_else(|| Failed(IntakeError::s3("no trusted time yet")))?;
        let named = match recheck_server(current) {
            Ok(named) => named,
            Err(_) => {
                // Which box version an older key's statement was stored under is read from the log too.
                self.log
                    .approval(current.exchange, false)
                    .await
                    .map_err(|_| NotApproved(RELEASE_LOG_UNREADABLE))?;
                old_recheck_server(&*self.rulebooks, &*self.store, &self.old_keys, current, now)
                    .await
                    .map_err(Failed)?
            }
        };
        approved_for_recheck(&*self.rulebooks, &*self.log, current, &named, now)
            .await
            .map_err(NotApproved)
    }
    async fn ask_exchange(
        &self,
        current: &pb_formats::keys::KeyRecord,
        to: box_ex_core::host::KeyServer,
    ) -> Result<pb_formats::keys::KeyVerification, IntakeError> {
        super::exchange::with_key_check_host(to, self.intake.check(current)).await
    }
    async fn record_check(
        &self,
        current: &pb_formats::keys::KeyRecord,
        verification: pb_formats::keys::KeyVerification,
    ) -> Result<pb_formats::record::BoxRecord, String> {
        self.deps
            .recorder
            .key_check(
                current.key_ref.clone(),
                verification,
                current
                    .exchange_key_id
                    .as_ref()
                    .ok_or("a key awaiting its id is never checked")?,
                current.seq,
                Some(current.owner.clone()),
            )
            .await
            .map(|c| c.record)
            .map_err(|e| format!("KeyCheck record: {e}"))
    }
    fn next_version(
        &self,
        current: &pb_formats::keys::KeyRecord,
        check: &pb_formats::record::BoxRecord,
        now: TrustedNow,
    ) -> Result<keys_intake::Prepared, IntakeError> {
        self.intake.apply_check(current, check, now)
    }
    fn write(&self, prepared: &keys_intake::Prepared, now: TrustedNow) -> WriteFuture<'_> {
        let (file, accepted) = (prepared.file.clone(), prepared.accepted.clone());
        Box::pin(async move {
            self.rulebooks
                .env()
                .append_key(&file, accepted, None, now)
                .await
        })
    }
    fn expect_refused(&self, key: &pb_formats::keys::KeyRecord) -> bool {
        self.intake.expect_refused_key(&key.owner, key.canary_role)
    }
    fn verdict(&self, v: &pb_formats::keys::KeyVerification) -> KeyStatus {
        keys_intake::records::verification_status(v, &self.deps.config.door_egress_ips)
    }
}

/// How often a PendingVerification key is checked again: one whose check failed because the exchange
/// was unreachable becomes Active within this long after the exchange answers. (A key reported without the door IP
/// lock is written Refused and needs a ReplaceKey.)
pub const KEY_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);
/// How often an Active key is checked again: withdrawals switched on or the IP lock
/// removed at the exchange later is caught, and the key is written Refused.
pub const ACTIVE_RECHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15 * 60);
/// The check error for a key whose chain is stopped (a `ChainStopped`/`TenantStopped` at its head).
pub(crate) const KEY_CHAIN_STOPPED: &str = "key chain stopped";
/// Longest wait between attempts for a key whose checks keep failing.
pub const MAX_CHECK_BACKOFF: std::time::Duration = std::time::Duration::from_secs(60 * 60);
/// Failed checks in a row after which a key leaves the rounds (with an alarm); a restart queues it again.
pub const MAX_CHECK_FAILURES: u32 = 24;

/// The prefix of a check error that came from asking the exchange; the class follows, then `: ` and the detail.
pub(crate) const CHECK_FAILED_PREFIX: &str = "exchange check ";

/// The class of a failed exchange check: `unavailable`, `rejected:<the exchange's numeric code>`
/// (an HTTP 401 without a code is `rejected:401`) or `internal`; never exchange text, which could echo key material.
pub(crate) fn exchange_failure_class(e: &IntakeError) -> String {
    match e {
        IntakeError::Unavailable(..) => "unavailable".into(),
        IntakeError::Refused(StatementRefusal::ExchangeRejected { code }) => {
            let code = code.strip_prefix("http_").unwrap_or(code);
            let class = format!("rejected:{code}");
            if pb_formats::record::key_check_class_ok(&class) {
                class
            } else {
                "internal".into()
            }
        }
        IntakeError::Refused(_) => "internal".into(),
    }
}

/// The failure class of a check error (see [`exchange_failure_class`]); an error not from the exchange is `internal`.
pub(crate) fn check_failure_class(cause: &str) -> &str {
    cause
        .strip_prefix(CHECK_FAILED_PREFIX)
        .and_then(|rest| rest.split_once(": "))
        .map(|(class, _)| class)
        .filter(|c| pb_formats::record::key_check_class_ok(c))
        .unwrap_or("internal")
}

/// What a check does to a key's failing streak. `before` is the streak's class so far (`None`: no
/// streak); `leaving`: this check takes the key out of the rounds. Returns the class after this check and whether a
/// `KeyCheckFailing` is written now: on the first failure of a streak, on a class change, and when leaving. A
/// concluded check (or a definite end: no such key, a stopped chain) ends the streak without a record. A key whose server
/// is not approved was not checked: the streak stays as it is.
pub(crate) fn failing_streak(
    r: &Result<KeyCheckOutcome, String>,
    before: Option<&str>,
    leaving: bool,
) -> (Option<String>, bool) {
    match r {
        Err(cause) if cause != "no such key" && cause != KEY_CHAIN_STOPPED => {
            let class = check_failure_class(cause);
            let write = leaving || before != Some(class);
            (Some(class.to_string()), write)
        }
        Ok(KeyCheckOutcome::ServerNotApproved(_)) => (before.map(str::to_string), false),
        _ => (None, false),
    }
}

/// A key's place in the check rounds.
#[derive(Clone, Debug)]
pub(crate) struct CheckState {
    due: std::time::Instant,
    failures: u32,
    /// Bumped by every request for a check, so a request that arrives while a check runs re-runs it.
    requested: u64,
    /// Once known to be a canary key, always (failing checks never make it ordinary).
    canary: bool,
    /// The class of the current failing streak, if any.
    failing: Option<String>,
}

/// keys-intake refused a canary identity's pasted key because its exchange reported it acceptable.
pub(crate) fn is_canary_accepted_at_connect(e: &IntakeError) -> bool {
    matches!(
        e,
        IntakeError::Refused(StatementRefusal::KeyCheckFailed { detail }) if detail == keys_intake::CANARY_ACCEPTED
    )
}

/// Whether the key just checked is a canary key, WHATEVER the result (a failing check must not make a
/// canary ordinary): from the outcome's owner, the owner the guard knows (`owner_hint`), or an earlier round (`sticky`).
pub(crate) fn is_canary(
    r: &Result<KeyCheckOutcome, String>,
    owner_hint: Option<&IdentityId>,
    sticky: bool,
    expect_refused: impl Fn(&IdentityId) -> bool,
) -> bool {
    let from_outcome = match r {
        Ok(KeyCheckOutcome::Written { owner, .. })
        | Ok(KeyCheckOutcome::CanaryAccepted { owner }) => expect_refused(owner),
        Ok(KeyCheckOutcome::Unchanged(KeyStatus::Refused { .. })) => true,
        _ => false,
    };
    from_outcome || sticky || owner_hint.is_some_and(&expect_refused)
}

/// The HIGH alarm for a G (good-key) canary key that is not Active after a check: refused, or a
/// check that did not conclude. `key` is the key as read after the check (None: not a canary or unreadable).
pub(crate) fn g_canary_alarm(
    r: &Result<KeyCheckOutcome, String>,
    key: Option<&pb_formats::keys::KeyRecord>,
) -> Option<String> {
    let key = key.filter(|k| k.canary_role == Some(pb_formats::keys::CanaryRole::G))?;
    let what = match (r, &key.status) {
        (Err(_), _) => "its check did not conclude",
        (Ok(_), KeyStatus::Refused { .. }) => "it is refused",
        (Ok(_), KeyStatus::Removed) => return None,
        (Ok(_), KeyStatus::Active | KeyStatus::PendingVerification | KeyStatus::AwaitingKeyId) => {
            return None
        }
    };
    Some(format!(
        "HIGH: the G canary key (expected Active) is not Active: {what}; the box's key check may no longer say yes"
    ))
}

/// What follows a check, for one key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum NextCheck {
    /// Out of the rounds: Refused or Removed, no such key, or too many failures (`alarm`).
    Drop { alarm: bool },
    Again {
        after: std::time::Duration,
        failures: u32,
    },
}

/// The rounds' rule: Pending keys every [`KEY_CHECK_INTERVAL`], Active keys every
/// [`ACTIVE_RECHECK_INTERVAL`], Refused/Removed never; a failed check backs off exponentially up to
/// [`MAX_CHECK_BACKOFF`] and leaves after [`MAX_CHECK_FAILURES`]; a key that doesn't exist leaves at once. `status` is
/// the key's status as read after the check (a concurrent write wins over the check's own outcome).
/// `canary`: the key belongs to a canary identity: refused or not, it is re-checked every
/// [`ACTIVE_RECHECK_INTERVAL`] for the life of the box. So is a key whose server is not approved now, which adds nothing to
/// its failures and takes none away.
#[cfg(test)]
pub(crate) fn next_check(
    result: &Result<KeyCheckOutcome, String>,
    status: Option<&KeyStatus>,
    failures: u32,
    canary: bool,
) -> NextCheck {
    next_check_with(result, status, failures, canary, false)
}

/// Whether `key`'s newest verification is a source-IP refusal: refused, but not sticky.
pub(crate) fn source_ip_refused(key: &pb_formats::keys::KeyRecord) -> bool {
    matches!(key.status, KeyStatus::Refused { .. })
        && key
            .verification
            .as_ref()
            .is_some_and(|v| v.source_ip_refused)
}

/// [`next_check`], where `retry_refused` (refused only because the exchange refused the call from
/// the door IP) keeps a refused key in the rounds every [`ACTIVE_RECHECK_INTERVAL`], so a corrected lock concludes
/// on its own; a door IP change costs availability, never a key.
pub(crate) fn next_check_with(
    result: &Result<KeyCheckOutcome, String>,
    status: Option<&KeyStatus>,
    failures: u32,
    canary: bool,
    retry_refused: bool,
) -> NextCheck {
    let recheck = NextCheck::Again {
        after: ACTIVE_RECHECK_INTERVAL,
        failures: 0,
    };
    let after_status = |s: &KeyStatus| match s {
        // Nothing to check until SetExchangeKeyId, which schedules the check.
        KeyStatus::AwaitingKeyId => NextCheck::Drop { alarm: false },
        KeyStatus::PendingVerification => NextCheck::Again {
            after: KEY_CHECK_INTERVAL,
            failures: 0,
        },
        KeyStatus::Active => NextCheck::Again {
            after: ACTIVE_RECHECK_INTERVAL,
            failures: 0,
        },
        KeyStatus::Refused { .. } if canary || retry_refused => recheck.clone(),
        KeyStatus::Refused { .. } | KeyStatus::Removed => NextCheck::Drop { alarm: false },
    };
    match result {
        Ok(KeyCheckOutcome::CanaryAccepted { .. }) => recheck,
        Ok(KeyCheckOutcome::ServerNotApproved(_)) => NextCheck::Again {
            after: ACTIVE_RECHECK_INTERVAL,
            failures,
        },
        Ok(KeyCheckOutcome::NotCheckable(_)) => NextCheck::Drop { alarm: false },
        Ok(KeyCheckOutcome::Unchanged(s)) | Ok(KeyCheckOutcome::Written { status: s, .. }) => {
            after_status(status.unwrap_or(s))
        }
        Err(cause) if cause == "no such key" => NextCheck::Drop { alarm: false },
        // A stopped chain is definite: nothing to check again.
        Err(cause) if cause == KEY_CHAIN_STOPPED => NextCheck::Drop { alarm: false },
        Err(_) => {
            let failures = failures.saturating_add(1);
            let backoff = KEY_CHECK_INTERVAL
                .saturating_mul(1u32 << failures.min(16))
                .min(MAX_CHECK_BACKOFF);
            if canary {
                // A canary is never dropped for failing: it keeps being checked at least every 15 minutes (the
                // caller alarms past MAX_CHECK_FAILURES).
                return NextCheck::Again {
                    after: backoff.min(ACTIVE_RECHECK_INTERVAL),
                    failures,
                };
            }
            if failures >= MAX_CHECK_FAILURES {
                return NextCheck::Drop { alarm: true };
            }
            NextCheck::Again {
                after: backoff,
                failures,
            }
        }
    }
}

impl<X> IntakeApi<X>
where
    X: keys_intake::ports::ExchangePort + 'static,
{
    /// Checks `key_ref` at its exchange now and writes the result (one check per key at a time; a
    /// request that arrives meanwhile re-runs it right after). The key's next round follows [`next_check`], decided
    /// from its status read again after the check, while the key is still marked as being checked.
    pub async fn check_key(self: &Arc<Self>, key_ref: &KeyRef) -> Result<KeyCheckOutcome, String> {
        if !lock(&self.checking).insert(key_ref.clone()) {
            if let Some(s) = lock(&self.to_check).get_mut(key_ref) {
                s.requested += 1;
            }
            return Err("a check of this key is already running".into());
        }
        let started = lock(&self.to_check).get(key_ref).map(|s| s.requested);
        let r = {
            let _write = self.key_write(key_ref).await;
            match self.deps.trusted_now() {
                Some(now) => key_check_once(&**self, key_ref, now).await,
                None => Err("no trusted time yet".into()),
            }
        };
        // A write is followed by a fresh read: a concurrent ReplaceKey/RemoveKey since then wins.
        let canary = is_canary(
            &r,
            self.intake.guard.owner_of(key_ref).as_ref(),
            lock(&self.to_check).get(key_ref).is_some_and(|s| s.canary),
            |o| self.intake.is_canary(o),
        );
        if let Ok(KeyCheckOutcome::CanaryAccepted { .. }) = &r {
            // The failure the canary exists to catch. Never written; the key stays unusable.
            self.deps.alarms.alarm(
                "canary",
                "HIGH: a canary key (expected refused: W/X/N) was reported ACCEPTABLE by its exchange; switch this box version off through the release log",
            );
        }
        let newest = if canary
            || matches!(
                r,
                Ok(KeyCheckOutcome::Written { .. })
                    | Ok(KeyCheckOutcome::Unchanged(KeyStatus::Refused { .. }))
            ) {
            self.store.newest(key_ref).await.ok().flatten()
        } else {
            None
        };
        // G is the good-key canary; refused, or a check that does not conclude, is the alarm.
        if let Some(detail) = g_canary_alarm(&r, newest.as_ref()) {
            self.deps.alarms.alarm("canary", &detail);
        }
        // A key refused because the exchange refused the call from the door IP stays in the rounds.
        let retry_refused = newest.as_ref().is_some_and(source_ip_refused);
        let status_now = match &r {
            Ok(KeyCheckOutcome::Written { .. }) => newest.map(|rec| (rec.owner, rec.status)),
            _ => None,
        };
        if let Some((owner, status)) = &status_now {
            self.intake.guard.key_stored(owner, key_ref, status);
        }
        let failing_record = {
            let mut queue = lock(&self.to_check);
            if let Some(s) = queue.get_mut(key_ref) {
                s.canary |= canary;
            }
            let failures = queue.get(key_ref).map(|s| s.failures).unwrap_or(0);
            let failing_before = queue.get(key_ref).and_then(|s| s.failing.clone());
            let rerun = queue.get(key_ref).map(|s| s.requested) != started;
            let next = next_check_with(
                &r,
                status_now.as_ref().map(|(_, s)| s),
                failures,
                canary,
                retry_refused,
            );
            let leaving = matches!(next, NextCheck::Drop { alarm: true });
            let (failing, write) = failing_streak(&r, failing_before.as_deref(), leaving);
            match next {
                NextCheck::Drop { .. } if !rerun => {
                    queue.remove(key_ref);
                }
                NextCheck::Drop { .. } => {
                    if let Some(s) = queue.get_mut(key_ref) {
                        s.due = std::time::Instant::now();
                        s.failing = failing.clone();
                    }
                }
                NextCheck::Again { after, failures } => {
                    let due = if rerun {
                        std::time::Instant::now()
                    } else {
                        std::time::Instant::now() + after
                    };
                    let s = queue.entry(key_ref.clone()).or_insert(CheckState {
                        due,
                        failures,
                        requested: 0,
                        canary: false,
                        failing: None,
                    });
                    s.due = due;
                    s.failures = failures;
                    s.canary |= canary;
                    s.failing = failing.clone();
                }
            }
            if leaving {
                self.deps.alarms.alarm(
                    "keys-intake",
                    "a key's checks failed too often in a row; it left the check rounds until a restart",
                );
            }
            if canary && r.is_err() && failures.saturating_add(1) >= MAX_CHECK_FAILURES {
                self.deps.alarms.alarm(
                    "keys-intake",
                    "a canary key's checks keep failing; it stays in the rounds, but the canary is blind until they succeed",
                );
            }
            failing
                .filter(|_| write)
                .map(|class| (class, failures.saturating_add(1)))
        };
        if let Some((class, failures)) = failing_record {
            self.record_failing(key_ref, &class, failures).await;
        }
        lock(&self.checking).remove(key_ref);
        match &r {
            Err(cause) => eprintln!("caphub-box: key check: {cause:?}"),
            Ok(KeyCheckOutcome::ServerNotApproved(why)) => {
                eprintln!("caphub-box: key check: not asked, {why}")
            }
            Ok(_) => {}
        }
        r
    }

    /// Records that `key_ref`'s check did not conclude (class only, never exchange text) and alarms
    /// with the class. A key that can't be read now (or a failed write) is alarmed only; the next transition retries.
    async fn record_failing(&self, key_ref: &KeyRef, class: &str, failures: u32) {
        self.deps.alarms.alarm(
            "keys-intake",
            &format!("a key's check did not conclude (class {class}, {failures} in a row)"),
        );
        let Ok(Some(key)) = self.store.newest(key_ref).await else {
            return;
        };
        // A key awaiting its id is never checked, so it has none to name: no record.
        let Some(exchange_key_id) = key.exchange_key_id.as_deref() else {
            return;
        };
        if let Err(e) = self
            .deps
            .recorder
            .key_check_failing(
                key.key_ref.clone(),
                key.seq,
                exchange_key_id,
                class,
                failures,
                Some(key.owner.clone()),
            )
            .await
        {
            self.deps
                .alarms
                .alarm("keys-intake", &format!("KeyCheckFailing record: {e}"));
        }
    }

    /// Holds `key_ref`'s write turn until dropped.
    async fn key_write(&self, key_ref: &KeyRef) -> tokio::sync::OwnedMutexGuard<()> {
        let m = lock(&self.key_writes)
            .entry(key_ref.clone())
            .or_default()
            .clone();
        m.lock_owned().await
    }

    /// Queues `key_ref` for checking now and runs that check at once, detached.
    pub fn schedule_check(self: &Arc<Self>, key_ref: KeyRef) {
        {
            let mut queue = lock(&self.to_check);
            let s = queue.entry(key_ref.clone()).or_insert(CheckState {
                due: std::time::Instant::now(),
                failures: 0,
                requested: 0,
                canary: false,
                failing: None,
            });
            s.requested += 1;
            s.due = std::time::Instant::now();
        }
        let this = self.clone();
        drop(spawn_detached(async move {
            let _ = this.check_key(&key_ref).await;
        }));
    }

    /// Queues `key_ref` for the next round (no check now).
    fn queue_check(&self, key_ref: KeyRef) {
        lock(&self.to_check).entry(key_ref).or_insert(CheckState {
            due: std::time::Instant::now(),
            failures: 0,
            requested: 0,
            canary: false,
            failing: None,
        });
    }

    /// Every `every`, starts the checks that are due, each on its own task (a hung exchange holds up
    /// only its own key; one check per key at a time), for the life of the box. box-main starts it once at boot.
    pub fn spawn_key_checks(
        self: &Arc<Self>,
        every: std::time::Duration,
    ) -> tokio::task::JoinHandle<()> {
        let this = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(every).await;
                let now = std::time::Instant::now();
                let due: Vec<KeyRef> = lock(&this.to_check)
                    .iter()
                    .filter(|(_, s)| s.due <= now)
                    .map(|(k, _)| k.clone())
                    .collect();
                for k in due {
                    let t = this.clone();
                    drop(spawn_detached(async move {
                        let _ = t.check_key(&k).await;
                    }));
                }
            }
        })
    }
}

/// Compile-time check: the route future is `Send + 'static` (the HTTP layer awaits it in a spawned task).
#[allow(dead_code)]
fn production_futures_are_send<X: keys_intake::ports::ExchangePort + 'static>(
    api: Arc<IntakeApi<X>>,
    req: pb_formats::api::SubmitStatement,
) {
    fn send<F: Future + Send + 'static>(_: F) {}
    let b = api.clone();
    send(async move { b.check_key(&pb_formats::Hash32::of(b"k")).await });
    send(async move { api.submit_statement(req).await });
}

#[cfg(test)]
mod tests;
