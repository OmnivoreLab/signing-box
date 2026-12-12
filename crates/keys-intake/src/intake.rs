//! The intake flows (FORMATS 52). A `ConnectKey` goes in this order, and nothing irreversible
//! happens before a step that can still refuse:
//! 1. the input checks that need no parsing (statement shape, exchange profile, sizes);
//! 2. the passkey statement pre-flight (signature, origin, time; no replay claim), so nothing
//!    below parses unauthenticated input;
//! 3. the secret's form, and a pasted private key's type;
//! 4. the [`IntakeGuard`]: one known KMS key per statement, ever (a resubmission resumes on the
//!    same key, checked against the recorded key ref, or retries `CreateKey` under the same claim
//!    when no earlier one was answered with a key: 61.12, 67.14); one unverified bring-your-own key
//!    per identity (52.3). A statement already in progress is `Busy` and costs no exchange request;
//! 5. for a pasted secret: the exchange checks it with the in-enclave plaintext (52.2), so a junk
//!    or over-privileged secret never creates a key;
//! 6. the `IntakeStarted` claim, confirmed by the ledger (52.1); then KMS. Every call carries a
//!    fresh client nonce (61.1). Every key-use or key-management call is recorded with it, tagged
//!    with the statement hash: with AWS's request id, or `""` when the answer was lost (61.13).
//!
//! The next key file goes to box-rulebook, which takes the replay claim, signs the file (29) and
//! writes S3 first, then the ledger head (21). On the apply path (`ReplaceKey`, `RemoveKey`, `AttachToTenant`,
//! `DetachFromTenant`) keys-intake takes the replay claim itself, after the pre-flight and before any
//! KMS work, and hands it to box-rulebook's write in [`Applied`] (65.5, 67.16). Every time is
//! trusted time (`TrustedNow`, 47, 67.15). box-main holds the returned [`Connected`] until that
//! write is over. A key whose intake ends without a stored record, and a removed key, are retired
//! with `ScheduleKeyDeletion` (52.4): `retire_removed` and `retire_abandoned`. A stored key that
//! is not removed never is.
//!
//! box-main runs every method that calls KMS (`connect`, `apply`, `retire_removed`,
//! `retire_abandoned`) to completion in its own task, never tied to the client's connection: a
//! drop between a KMS call and its record would leave a call with no box record, and the watcher
//! halts the box on it. A client could otherwise do that at will.

use crate::error::IntakeError;
use crate::ports::*;
use crate::records::{
    check_intake_key_id, check_no_label, checked_record, connect_record, door_ips_usable,
    key_ref_of, next_record, verification_status,
};
use crate::seal::{kms_context, seal_passphrase};
use crate::wrap::{wrap_for_import, WrapError, MAX_OAEP_MATERIAL};
use crate::{MAX_PASSPHRASE_LEN, MAX_PASTED_LEN};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::hmac;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, RsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use pb_formats::api::{ApiErrorCode, PastedSecret, StatementRefusal};
use pb_formats::envelope::SealedPassphrase;
use pb_formats::keys::{KeyRecord, KeyRecordFile, KeyStatus, KeyVerification};
use pb_formats::record::{BoxRecord, KmsOp, RecordBody};
use pb_formats::statement::{KeyIntake, SignedStatement, StatementBody};
use pb_formats::time::TrustedNow;
use pb_formats::{B64u, Hash32, IdentityId, KeyRef, KeySpec};
use zeroize::{Zeroize, Zeroizing};

/// FORMATS 71.75: the refusal reason when a canary identity's pasted key is reported ACCEPTABLE at connect (box-main
/// alarms on it).
pub const CANARY_ACCEPTED: &str = "canary key accepted by its exchange";

#[derive(Clone, Debug)]
pub struct IntakeConfig {
    /// The door's egress IPs (image configuration): a reported IP lock must be exactly these.
    pub door_ips: Vec<String>,
    /// `arn:aws:kms:<region>:<account>:key/` of the box's own KMS: a resumed key must be in it.
    /// Empty refuses every resume (fails closed).
    pub kms_key_arn_prefix: String,
    /// FORMATS 71.75 live canary: identities whose keys are EXPECTED to be refused. Their pasted keys are sealed even
    /// when the check refuses them (so they stay connected for the 15-minute re-check), and box-main never uses them for
    /// orders. Empty: none.
    pub canary_identities: Vec<IdentityId>,
}

/// A key version ready for box-rulebook (`Env::create_key` for seq 1, `Env::append_key` after).
#[derive(Clone, Debug, PartialEq)]
pub struct Prepared {
    pub file: KeyRecordFile,
    /// `StatementAccepted` naming the new head (FORMATS 17.3).
    pub accepted: RecordBody,
    /// Bring your own: the key's public half (SubjectPublicKeyInfo, DER), to show the user so they
    /// can register it at the exchange.
    pub public_key: Option<B64u>,
}

/// Holds a pasted secret and wipes it on every exit path.
struct Wiped(PastedSecret);
impl Drop for Wiped {
    fn drop(&mut self) {
        self.0.secret.zeroize();
        if let Some(p) = self.0.passphrase.as_mut() {
            p.zeroize();
        }
    }
}

/// Wipes a pasted secret the caller won't use (e.g. sent with a statement kind that takes none).
pub fn discard_pasted(pasted: PastedSecret) {
    drop(Wiped(pasted));
}

/// Lifts the guard's `Busy` marker on every exit path.
struct Ended<'a, G: IntakeGuard>(&'a G, Hash32);
impl<G: IntakeGuard> Drop for Ended<'_, G> {
    fn drop(&mut self) {
        self.0.end(&self.1);
    }
}

/// Where a KMS call is recorded.
enum Under<'a, C> {
    /// An intake call, under the statement's confirmed claim (FORMATS 52.1).
    Claim(&'a C),
    /// Any other call, in the owner's stream.
    Owner(&'a IdentityId),
}
impl<C> Clone for Under<'_, C> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<C> Copy for Under<'_, C> {}

/// What the guard let this attempt do.
enum Begun<C> {
    /// Create a key, under the statement's claim if it has one already (FORMATS 61.12).
    Create(Option<C>),
    /// Continue on the statement's key: its ARN, the recorded key ref, and the claim.
    Resume(String, KeyRef, C),
}

/// A connected key's first version, and the statement's `Busy` hold. box-main keeps it until
/// box-rulebook's write of the file (read through `Deref`) is over, stored or refused, then
/// drops it. Until then a
/// resubmission of the statement is `Busy`, so it can't build a second file for the same key while
/// the first is being written (FORMATS 52.1).
#[must_use = "dropping it lifts the statement's Busy hold; keep it until box-rulebook's write is over"]
pub struct Connected<'a, G: IntakeGuard> {
    prepared: Prepared,
    _hold: Ended<'a, G>,
}

// The hold and the file go together: with a `Drop` impl, `prepared` can't be moved out (which
// would drop the hold early); box-main reads it through `Deref` (`create_key` takes `&file`).
impl<G: IntakeGuard> Drop for Connected<'_, G> {
    fn drop(&mut self) {}
}

impl<G: IntakeGuard> std::fmt::Debug for Connected<'_, G> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connected")
            .field("prepared", &self.prepared)
            .finish_non_exhaustive()
    }
}

impl<G: IntakeGuard> std::ops::Deref for Connected<'_, G> {
    type Target = Prepared;
    fn deref(&self) -> &Prepared {
        &self.prepared
    }
}

/// FORMATS 5.6: a statement is accepted within ±5 minutes of `issued_at`, so any earlier
/// acceptance of it happened at or after `issued_at − 5 min` (the replay claim's `not_before`).
const STATEMENT_WINDOW_MS: i64 = 5 * 60 * 1000;

/// Key specs KMS can import as pasted private keys (AWS KMS docs: RSA and NIST ECC private keys,
/// `RSA_AES_KEY_WRAP_SHA_256`). Ed25519 import is not documented, so a pasted Ed25519 key is
/// refused; bring-your-own is preferred anyway (FORMATS 42.2).
fn importable_asymmetric(spec: KeySpec) -> bool {
    matches!(
        spec,
        KeySpec::EcdsaP256 | KeySpec::Rsa2048 | KeySpec::Rsa4096
    )
}

/// The pasted private key must be the declared type, checked before any KMS call.
fn check_private_key(spec: KeySpec, pkcs8: &[u8]) -> Result<(), IntakeError> {
    let ok = match spec {
        KeySpec::EcdsaP256 => {
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8).is_ok()
        }
        KeySpec::Rsa2048 => {
            RsaKeyPair::from_pkcs8(pkcs8).is_ok_and(|k| k.public_modulus_len() == 256)
        }
        KeySpec::Rsa4096 => {
            RsaKeyPair::from_pkcs8(pkcs8).is_ok_and(|k| k.public_modulus_len() == 512)
        }
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(IntakeError::malformed(
            "the pasted private key is not the stated key type",
        ))
    }
}

/// What KMS must answer after the import, computed in the enclave from the pasted material
/// before it is wiped (box-awsrules' obligation 3; defence in depth: KMS never lets HMAC or
/// asymmetric material change after the first import).
enum Proof {
    /// `GenerateMac` over [`proof_message`] (HMAC specs).
    Mac(Zeroizing<Vec<u8>>),
    /// `GetPublicKey`: the pasted private key's public half (SubjectPublicKeyInfo, DER).
    PublicKey(Vec<u8>),
}

/// The known-answer message: domain-separated (no exchange signs a request that starts with it)
/// and different for every key.
fn proof_message(key_ref: &KeyRef) -> Vec<u8> {
    format!("caphub-keys-intake-material-proof-v1\n{}", key_ref.0).into_bytes()
}

fn expected_proof(
    spec: KmsKeySpec,
    key_spec: KeySpec,
    material: &[u8],
    key_ref: &KeyRef,
) -> Result<Proof, IntakeError> {
    let mac = |alg| {
        let tag = hmac::sign(&hmac::Key::new(alg, material), &proof_message(key_ref));
        Ok(Proof::Mac(Zeroizing::new(tag.as_ref().to_vec())))
    };
    let der = match (spec, key_spec) {
        (KmsKeySpec::Hmac256, _) => return mac(hmac::HMAC_SHA256),
        (KmsKeySpec::Hmac512, _) => return mac(hmac::HMAC_SHA512),
        (_, KeySpec::EcdsaP256) => {
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, material)
                .ok()
                .and_then(|k| k.public_key().as_der().ok())
                .map(|d| d.as_ref().to_vec())
        }
        (_, KeySpec::Rsa2048 | KeySpec::Rsa4096) => RsaKeyPair::from_pkcs8(material)
            .ok()
            .and_then(|k| k.public_key().as_der().ok())
            .map(|d| d.as_ref().to_vec()),
        _ => None,
    };
    der.map(Proof::PublicKey)
        .ok_or_else(|| IntakeError::malformed("the pasted private key is not the stated key type"))
}

/// Equal, comparing every byte.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The intake flows over box-main's ports. Each public async method that calls KMS must run to
/// completion, detached from the client's connection (see the module docs).
pub struct Intake<K, L, P, X, G, R> {
    pub cfg: IntakeConfig,
    pub kms: K,
    pub log: L,
    pub preflight: P,
    pub exchange: X,
    pub guard: G,
    /// The apply path's replay claims (FORMATS 67.16).
    pub replay: R,
}

/// An apply-path key version and the statement's replay claim, taken before any KMS work
/// (FORMATS 65.5, 67.16). box-main hands both to box-rulebook's write
/// (`Env::append_key(file, accepted, claimed)`), which consumes the claim, or releases it after a
/// definite S3 refusal.
#[must_use = "the replay claim must go to box-rulebook's write, or be released"]
pub struct Applied<C> {
    pub prepared: Prepared,
    pub claimed: C,
}

impl<C> std::fmt::Debug for Applied<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Applied")
            .field("prepared", &self.prepared)
            .finish_non_exhaustive()
    }
}

/// FORMATS 71.1: a definite KMS refusal is the box's fault (an AWS access or settings fault,
/// 67.6): `Internal`, which box-main alarms on. Transient failures are a 503.
fn from_kms(e: KmsError) -> IntakeError {
    match e.kind {
        KmsErrorKind::Unavailable => IntakeError::kms(e.detail),
        KmsErrorKind::Refused => IntakeError::Refused(StatementRefusal::Internal),
    }
}

/// `ImportKeyMaterial`: the one refusal that is the user's input (71.1). KMS answers
/// `IncorrectKeyMaterialException` for material that doesn't meet the key spec (e.g. the wrong
/// size). Only that short code reaches the client. Any other refusal is the box's fault.
fn from_import_kms(e: KmsError) -> IntakeError {
    if e.kind == KmsErrorKind::Refused && e.detail == "IncorrectKeyMaterialException" {
        return IntakeError::Refused(StatementRefusal::KeyCheckFailed {
            detail: "KMS refused the key material: IncorrectKeyMaterialException".into(),
        });
    }
    from_kms(e)
}

/// A fresh client nonce for one KMS call (FORMATS 61.1).
fn nonce() -> Result<ClientNonce, IntakeError> {
    ClientNonce::fresh().ok_or_else(|| IntakeError::kms("no randomness for a client nonce"))
}

/// An AWS request id as box-records accepts it: a lowercase UUID (36 characters).
fn is_aws_request_id(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(c),
        })
}

/// The request id an answer is recorded with: AWS's, or `""` when it is not in AWS's form. Then
/// the call counts as lost (FORMATS 63.9) and the watcher matches it by its nonce.
fn answered_id(id: &str) -> &str {
    if is_aws_request_id(id) {
        id
    } else {
        ""
    }
}

/// The request id a failed call is recorded with: AWS's when it answered, `""` when the answer
/// may have been lost (61.13; an answer without a usable id counts as lost, 63.9), `None` (no
/// record) when the call never left the box.
fn request_id_of(e: &KmsError) -> Option<String> {
    match &e.reach {
        KmsReach::Answered(id) => Some(answered_id(id).to_owned()),
        KmsReach::MaybeReached => Some(String::new()),
        KmsReach::NotReached => None,
    }
}

/// FORMATS 71.143: what a call right after this attempt's own import answers while KMS still sees the key as
/// `PendingImport` (eventual consistency): `KMSInvalidStateException`. Only there is it transient (a 503 with this
/// detail, the key kept); elsewhere `InvalidState` stays a definite refusal.
pub(crate) const PENDING_IMPORT: &str = "the imported key is not usable yet (pending import)";

/// FORMATS 71.143: the waits between attempts of the post-import proof and settings check (then a resumable 503).
pub const IMPORT_SETTLE_WAITS_MS: [u64; 4] = [100, 250, 500, 1000];

fn from_kms_after_import(e: KmsError) -> IntakeError {
    if e.kind == KmsErrorKind::Refused && e.detail == "KMSInvalidStateException" {
        IntakeError::kms(PENDING_IMPORT)
    } else {
        from_kms(e)
    }
}

fn pending_import(e: &IntakeError) -> bool {
    matches!(e, IntakeError::Unavailable(_, d) if d == PENDING_IMPORT)
}

/// FORMATS 71.143: the post-import settings check found the key not Enabled (box-main reports box-awsrules'
/// `KeyDisabled`, which covers PendingImport): transient right after this attempt's own import, within the bound.
fn not_enabled_yet(e: &KmsError) -> bool {
    e.kind == KmsErrorKind::Refused && e.detail.starts_with("settings: KeyDisabled")
}

/// `ScheduleKeyDeletion` refused because the key is already pending deletion: an earlier
/// deletion reached KMS (its answer or record may have been lost), so this one is done.
fn already_pending_deletion(e: &KmsError) -> bool {
    e.kind == KmsErrorKind::Refused && e.detail == "KMSInvalidStateException"
}

/// `code` if it is a short code (at most `max` of `A-Z a-z 0-9 _ . -`), else `None`.
fn short_code(code: &str, max: usize) -> Option<&str> {
    let ok = !code.is_empty()
        && code.len() <= max
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    ok.then_some(code)
}

fn from_preflight(e: PreflightError) -> IntakeError {
    match e {
        PreflightError::Refused(r) => IntakeError::Refused(r),
        PreflightError::Unavailable(d) => IntakeError::s3(d),
    }
}

fn from_guard(e: GuardError) -> IntakeError {
    match e {
        GuardError::Refused(r) => IntakeError::Refused(r),
        GuardError::Unavailable(d) => IntakeError::ledger(d),
    }
}

/// Adapter text never reaches the client or box-main's logs: the request held the secret and the
/// passphrase (some exchanges send it as a header). Only a short code passes.
fn from_exchange(e: ExchangeError) -> IntakeError {
    match e {
        // FORMATS 55.2: an exchange outage is not reported as a KMS one.
        ExchangeError::Unavailable(_) => IntakeError::Unavailable(
            ApiErrorCode::ExchangeUnavailable,
            "the exchange could not be reached".into(),
        ),
        ExchangeError::Rejected(code) => IntakeError::Refused(StatementRefusal::ExchangeRejected {
            code: short_code(&code, 32).unwrap_or("rejected").into(),
        }),
    }
}

/// The passphrase the exchange needs (FORMATS 42.1), or `None`; refuses one it doesn't use.
fn passphrase_of(pasted: Option<&Wiped>, rule: Passphrase) -> Result<Option<&str>, IntakeError> {
    let pp = pasted.and_then(|p| p.0.passphrase.as_deref());
    match (rule, pp) {
        (Passphrase::Required, Some(pp)) if !pp.is_empty() && pp.len() <= MAX_PASSPHRASE_LEN => {
            Ok(Some(pp))
        }
        (Passphrase::Required, _) => Err(IntakeError::malformed(
            "this exchange's keys need their passphrase",
        )),
        (Passphrase::None, None) => Ok(None),
        (Passphrase::None, Some(_)) => Err(IntakeError::malformed(
            "this exchange's keys have no passphrase",
        )),
    }
}

impl<
        K: KmsPort,
        L: KmsCallLog,
        P: StatementPreflight,
        X: ExchangePort,
        G: IntakeGuard<Claim = L::Claim>,
        R: ReplayClaims,
    > Intake<K, L, P, X, G, R>
{
    /// Records one KMS call before its result is used (FORMATS 8, 14.2, 52.1, 61.1): with AWS's
    /// request id when an answer arrived, with `""` when it may have reached AWS but the answer
    /// was lost (61.13), and not at all when it never left the box. Always with the call's nonce.
    /// A failed record write stops the flow. Never for `CreateKey` ([`Self::create`]).
    async fn logged<T>(
        &self,
        op: KmsOp,
        key_ref: Option<&KeyRef>,
        under: Under<'_, L::Claim>,
        nonce: ClientNonce,
        reply: Result<KmsReply<T>, KmsError>,
        map: fn(KmsError) -> IntakeError,
    ) -> Result<T, IntakeError> {
        let (value, request_id) = match reply {
            Ok(r) => (Ok(r.value), Some(answered_id(&r.aws_request_id).to_owned())),
            Err(e) => {
                let id = request_id_of(&e);
                (Err(e), id)
            }
        };
        if let Some(id) = request_id {
            match under {
                Under::Claim(c) => self.log.intake_kms_call(op, key_ref, &id, nonce, c).await,
                Under::Owner(o) => self.log.kms_call(op, key_ref, &id, nonce, o).await,
            }
            .map_err(|e| IntakeError::ledger(e.0))?;
        }
        value.map_err(map)
    }

    /// Seals `passphrase` for `key_ref` under the passphrase key (FORMATS 42.1).
    async fn seal(
        &self,
        key_ref: &KeyRef,
        under: Under<'_, L::Claim>,
        passphrase: &str,
    ) -> Result<SealedPassphrase, IntakeError> {
        let n = nonce()?;
        let reply = self
            .kms
            .passphrase_data_key(&kms_context(key_ref), &n)
            .await;
        let dk = self
            .logged(
                KmsOp::GenerateDataKey,
                Some(key_ref),
                under,
                n,
                reply,
                from_kms,
            )
            .await?;
        seal_passphrase(&dk, key_ref, passphrase.as_bytes())
            .map_err(|_| IntakeError::kms("passphrase data key unusable"))
    }

    /// `ConnectKey`: create (bring your own) or import (pasted) the KMS key, then seq 1.
    /// `pasted` is `SubmitStatement.pasted`: the secret for pasted intake, and the passphrase for
    /// exchanges that use one (with an empty secret for bring-your-own). Keep the returned
    /// [`Connected`] until box-rulebook's write of it is over.
    pub async fn connect(
        &self,
        signed: &SignedStatement,
        pasted: Option<PastedSecret>,
        now: TrustedNow,
    ) -> Result<Connected<'_, G>, IntakeError> {
        let pasted = pasted.map(Wiped);
        let st = &signed.statement;
        // §71.121: a first-key statement takes the same KMS path; its seq 1 names the new tenant.
        let (exchange, intake, key_spec, exchange_key_id, label) = match &st.body {
            StatementBody::ConnectKey {
                canary_role: _,
                exchange,
                intake,
                key_spec,
                exchange_key_id,
                label,
            }
            | StatementBody::ConnectKeyNewTenant {
                exchange,
                intake,
                key_spec,
                exchange_key_id,
                label,
                ..
            } => (exchange, intake, key_spec, exchange_key_id, label),
            _ => return Err(IntakeError::not_allowed()),
        };
        let owner = &st.identity;

        // 1. The checks that need no parsing.
        check_no_label(label)?;
        // FORMATS 71.140: only a canary identity names a role; the role decides the verdict its key must get.
        let role = match &st.body {
            StatementBody::ConnectKey { canary_role, .. } => *canary_role,
            _ => None,
        };
        if role.is_some() && !self.is_canary(owner) {
            return Err(IntakeError::malformed(
                "only a canary identity names a canary role",
            ));
        }
        let expect_refused = self.expect_refused_key(owner, role);
        check_intake_key_id(*intake, exchange_key_id)?;
        // FORMATS 55.3: with an empty door list, or one with duplicates, no key can ever activate.
        // That is the box's fault (box-main alarms on `Internal`): stop before any exchange request,
        // so it never counts against the user's pasted-check budget.
        if !door_ips_usable(&self.cfg.door_ips) {
            return Err(IntakeError::Refused(StatementRefusal::Internal));
        }
        let profile = self.exchange.profile(*exchange);
        let allowed = match intake {
            KeyIntake::BringYourOwn => &profile.bring_your_own,
            KeyIntake::Pasted => &profile.pasted,
        };
        if !allowed.contains(key_spec) {
            return Err(IntakeError::malformed(
                "this exchange does not take this key type for this intake",
            ));
        }
        let spec = KmsKeySpec::for_key_spec(*key_spec);
        let secret = pasted.as_ref().map(|p| p.0.secret.as_str()).unwrap_or("");
        let wrapping = match intake {
            KeyIntake::BringYourOwn if spec.is_hmac() => {
                return Err(IntakeError::malformed("bring-your-own needs an asymmetric key type"))
            }
            KeyIntake::BringYourOwn if !secret.is_empty() => {
                return Err(IntakeError::malformed("bring-your-own takes no pasted secret"))
            }
            KeyIntake::BringYourOwn => None,
            KeyIntake::Pasted if secret.is_empty() => return Err(IntakeError::malformed("pasted intake needs the secret")),
            KeyIntake::Pasted if secret.len() > MAX_PASTED_LEN => return Err(IntakeError::malformed("the pasted secret is too long")),
            KeyIntake::Pasted if spec.is_hmac() => Some(WrappingAlgorithm::RsaesOaepSha256),
            KeyIntake::Pasted if importable_asymmetric(*key_spec) => Some(WrappingAlgorithm::RsaAesKeyWrapSha256),
            KeyIntake::Pasted => {
                return Err(IntakeError::malformed(
                    "KMS cannot import this key type; register a bring-your-own key at the exchange instead",
                ))
            }
        };
        let passphrase = passphrase_of(pasted.as_ref(), profile.passphrase)?;

        // 2. The statement (signature, origin, time); no replay claim. Nothing below parses
        // unauthenticated input.
        self.preflight
            .preflight(signed, owner, now)
            .await
            .map_err(from_preflight)?;

        // 3. The secret's form and type.
        let material = match wrapping {
            Some(alg) => {
                // The adapter's error text could echo the secret: never pass it on.
                let m = self
                    .exchange
                    .key_material(*exchange, *key_spec, secret)
                    .map_err(|_| {
                        IntakeError::malformed(
                            "the secret is not in the format this exchange issues",
                        )
                    })?;
                match alg {
                    WrappingAlgorithm::RsaesOaepSha256
                        if m.is_empty() || m.len() > MAX_OAEP_MATERIAL =>
                    {
                        return Err(IntakeError::malformed(
                            "the secret does not fit this key type",
                        ))
                    }
                    WrappingAlgorithm::RsaesOaepSha256 => {}
                    WrappingAlgorithm::RsaAesKeyWrapSha256 => check_private_key(*key_spec, &m)?,
                }
                Some(m)
            }
            None => None,
        };

        // 4. One KMS key per statement, ever; one unverified bring-your-own key per identity.
        let statement_hash = st.hash().map_err(|_| IntakeError::malformed("statement"))?;
        let begun = match self
            .guard
            .begin(&statement_hash, owner, *intake, now)
            .await
            .map_err(from_guard)?
        {
            // Another attempt holds the statement, or the owner's keys are still loading (54): retry
            // (70.3 `Busy`).
            IntakeBegin::Busy => {
                return Err(IntakeError::Unavailable(
                    ApiErrorCode::Busy,
                    "busy with this statement or its owner's keys; retry".into(),
                ))
            }
            IntakeBegin::Fresh => Begun::Create(None),
            IntakeBegin::Retry { claim } => Begun::Create(Some(claim)),
            IntakeBegin::Resume {
                kms_key_arn,
                key_ref,
                claim,
            } => Begun::Resume(kms_key_arn, key_ref, claim),
        };
        let hold = Ended(&self.guard, statement_hash.clone());
        // A guard bug or a tampered seed is not retryable, and box-main alarms on `Internal`.
        let suspect = || IntakeError::Refused(StatementRefusal::Internal);
        let names_this = |claim: &L::Claim| {
            let (claimed, claimant) = self.log.claimed(claim);
            *claimed == statement_hash && claimant == owner
        };
        match &begun {
            Begun::Resume(arn, recorded, claim) => {
                if key_ref_of(arn) != *recorded || !self.own_kms_key(arn) || !names_this(claim) {
                    return Err(suspect());
                }
            }
            Begun::Create(Some(claim)) if !names_this(claim) => return Err(suspect()),
            Begun::Create(_) => {}
        }

        // 5. A pasted secret is checked with the exchange before any key exists (52.2). On a
        // resume too: the secret sent now is the one that would be imported.
        if let Some(m) = &material {
            // Pasted: its id was required above.
            let Some(exchange_key_id) = exchange_key_id.clone() else {
                return Err(IntakeError::malformed(
                    "pasted intake needs the exchange_key_id",
                ));
            };
            let req = PastedCheckRequest {
                exchange: *exchange,
                exchange_key_id,
                key_spec: *key_spec,
            };
            let checked = match self.exchange.check_pasted(&req, m, passphrase).await {
                Ok(v) => match verification_status(&v, &self.cfg.door_ips) {
                    KeyStatus::Refused { reason } => Err(IntakeError::key_check(reason)),
                    _ => Ok(()),
                },
                Err(e) => Err(from_exchange(e)),
            };
            // FORMATS 71.75: a canary identity's refused key is still sealed (it is meant to be refused, and stays
            // connected so the re-checks prove it keeps being refused). Its first key check records the refusal.
            let canary_refused = matches!(&checked, Err(IntakeError::Refused(_))) && expect_refused;
            // A canary key must be refused (W/X/N only): one the exchange reports acceptable is never connected, and
            // box-main raises the canary alarm on this refusal.
            if checked.is_ok() && expect_refused {
                return Err(IntakeError::key_check(CANARY_ACCEPTED));
            }
            match checked {
                Err(_) if canary_refused => {}
                Err(e) => {
                    if matches!(e, IntakeError::Refused(_)) {
                        self.guard.pasted_rejected(owner);
                    }
                    return Err(e);
                }
                Ok(()) => {}
            }
        }

        // 6. The claim (a retry keeps the statement's claim, 61.12), then KMS.
        let (arn, claim, created_now) = match begun {
            Begun::Resume(arn, _, claim) => (arn, claim, false),
            Begun::Create(claim) => {
                let claim = match claim {
                    Some(c) => c,
                    None => self
                        .log
                        .intake_started(&statement_hash, owner)
                        .await
                        .map_err(|e| IntakeError::ledger(e.0))?,
                };
                let create = CreateKey {
                    spec,
                    external: wrapping.is_some(),
                    tags: vec![("pb:purpose".into(), "exchange-key".into())],
                };
                let arn = self.create(&statement_hash, &create, &claim).await?;
                (arn, claim, true)
            }
        };
        let under = Under::Claim(&claim);
        let key_ref = key_ref_of(&arn);
        // FORMATS 53.3 before the import: nothing secret goes near a key that fails it. A key this
        // attempt's own CreateKey returned must still be PendingImport. A resumed key may already
        // hold its material (an earlier import whose reply was lost), so it may instead pass the
        // full check as Enabled; either way every other setting is checked before the import.
        if wrapping.is_some() {
            let unreadable = || IntakeError::kms("the key's AWS settings could not be read");
            match self.kms.check_exchange_key_before_import(&arn).await {
                Ok(()) => {}
                Err(e) if e.kind == KmsErrorKind::Unavailable => return Err(unreadable()),
                Err(_) if !created_now => match self.kms.check_exchange_key(&arn).await {
                    Ok(()) => {}
                    Err(e) if e.kind == KmsErrorKind::Unavailable => return Err(unreadable()),
                    Err(_) => {
                        return Err(self
                            .abandon(created_now, &statement_hash, &arn, under)
                            .await)
                    }
                },
                Err(_) => {
                    return Err(self
                        .abandon(created_now, &statement_hash, &arn, under)
                        .await)
                }
            }
        }
        // The passphrase is sealed before any secret enters the key.
        let sealed = match passphrase {
            Some(pp) => {
                let sealed = self.seal(&key_ref, under, pp).await;
                Some(
                    self.or_abandon(sealed, created_now, &statement_hash, &arn, under)
                        .await?,
                )
            }
            None => None,
        };
        let public_key = match (wrapping, material) {
            (Some(alg), Some(material)) => {
                let n = nonce()?;
                let reply = self.kms.get_parameters_for_import(&arn, alg, &n).await;
                let params = self
                    .logged(
                        KmsOp::GetParametersForImport,
                        Some(&key_ref),
                        under,
                        n,
                        reply,
                        from_kms,
                    )
                    .await;
                let params = self
                    .or_abandon(params, created_now, &statement_hash, &arn, under)
                    .await?;
                let wrapped = wrap_for_import(alg, &params.wrapping_public_key, &material)
                    .map_err(|e| match e {
                        WrapError::BadMaterial => {
                            IntakeError::malformed("the secret does not fit this key type")
                        }
                        WrapError::BadWrappingKey | WrapError::Crypto => {
                            IntakeError::kms("unexpected wrapping key")
                        }
                    })?;
                let expected = expected_proof(spec, *key_spec, &material, &key_ref)?;
                drop(material); // Zeroizing: wiped here.
                let n = nonce()?;
                let reply = self
                    .kms
                    .import_key_material(&arn, &params.import_token, &wrapped, &n)
                    .await;
                let imported = self
                    .logged(
                        KmsOp::ImportKeyMaterial,
                        Some(&key_ref),
                        under,
                        n,
                        reply,
                        from_import_kms,
                    )
                    .await;
                match imported {
                    // KMS refused this material for good, and this attempt made the key: it will
                    // never hold it (52.4). A resumed key may be stored already: never deleted here.
                    // The refusal is what is reported (the user's KeyCheckFailed, or Internal for an
                    // alarm), even if the deletion fails: that is re-driven (70.10).
                    Err(IntakeError::Refused(r)) if created_now => {
                        self.retire_now(&statement_hash, &arn, under).await;
                        return Err(IntakeError::Refused(r));
                    }
                    other => other?,
                }
                // The key holds exactly the pasted secret, or it is never recorded.
                // FORMATS 70.11: a definite AWS refusal of the proof call is no proof (Internal, and
                // this attempt's key is deleted); a transient failure is a 503, and the key is
                // proved again on resume. Never the user's KeyCheckFailed.
                // FORMATS 71.143: KMS may still see the key as PendingImport right after this import: that
                // answer is re-asked (a fresh nonce each time, 61.1) after a short wait, then a resumable 503
                // with the key kept; never Internal, never a deletion.
                let mut waits = IMPORT_SETTLE_WAITS_MS.iter();
                let answer = loop {
                    let answer = match &expected {
                        Proof::Mac(_) => {
                            let n = nonce()?;
                            let reply = self
                                .kms
                                .generate_mac(&arn, spec, &proof_message(&key_ref), &n)
                                .await;
                            self.logged(
                                KmsOp::GenerateMac,
                                Some(&key_ref),
                                under,
                                n,
                                reply,
                                from_kms_after_import,
                            )
                            .await
                        }
                        Proof::PublicKey(_) => {
                            let n = nonce()?;
                            self.kms
                                .get_public_key(&arn, &n)
                                .await
                                .map(|r| r.value)
                                .map_err(from_kms_after_import)
                        }
                    };
                    match (&answer, waits.next()) {
                        (Err(e), Some(ms)) if pending_import(e) => {
                            self.kms.settle(*ms).await;
                        }
                        _ => break answer,
                    }
                };
                let proved = match (answer, &expected) {
                    (Ok(mac), Proof::Mac(tag)) => same(&mac, tag),
                    (Ok(spki), Proof::PublicKey(der)) => same(&spki, der),
                    (Err(IntakeError::Refused(_)), _) => false,
                    (Err(e), _) => return Err(e),
                };
                if !proved {
                    return Err(self
                        .abandon(created_now, &statement_hash, &arn, under)
                        .await);
                }
                None
            }
            _ => {
                let spki = self.public_key(&arn).await;
                let spki = self
                    .or_abandon(spki, created_now, &statement_hash, &arn, under)
                    .await?;
                Some(B64u::encode(&spki))
            }
        };
        drop(pasted);
        // FORMATS 53.3: the key's AWS settings match the exchange-key template (after the import:
        // an EXTERNAL key is PendingImport before it).
        // FORMATS 71.143: right after this attempt's own import the key may still read as not Enabled; that is
        // re-read after a short wait, then a resumable 503 (key kept), never Internal.
        let mut waits = IMPORT_SETTLE_WAITS_MS.iter();
        let settings = loop {
            let r = self.kms.check_exchange_key(&arn).await;
            match (&r, waits.next()) {
                (Err(e), Some(ms)) if *intake == KeyIntake::Pasted && not_enabled_yet(e) => {
                    self.kms.settle(*ms).await;
                }
                (Err(e), None) if *intake == KeyIntake::Pasted && not_enabled_yet(e) => {
                    return Err(IntakeError::kms(PENDING_IMPORT));
                }
                _ => break r,
            }
        };
        match settings {
            Ok(()) => {}
            Err(e) if e.kind == KmsErrorKind::Unavailable => {
                return Err(IntakeError::kms("the key's AWS settings could not be read"))
            }
            Err(_) => {
                return Err(self
                    .abandon(created_now, &statement_hash, &arn, under)
                    .await)
            }
        }
        let (file, accepted) = connect_record(signed, &arn, sealed, public_key.clone(), now)?;
        Ok(Connected {
            prepared: Prepared {
                file,
                accepted,
                public_key,
            },
            _hold: hold,
        })
    }

    /// FORMATS 71.1: a definite KMS refusal once the key exists is the box's fault. `Internal`,
    /// and a key this attempt created is retired and deleted ([`Self::abandon`]).
    async fn or_abandon<T>(
        &self,
        r: Result<T, IntakeError>,
        created_now: bool,
        statement_hash: &Hash32,
        arn: &str,
        under: Under<'_, L::Claim>,
    ) -> Result<T, IntakeError> {
        match r {
            Err(IntakeError::Refused(StatementRefusal::Internal)) => {
                Err(self.abandon(created_now, statement_hash, arn, under).await)
            }
            other => other,
        }
    }

    /// A key that failed a settings check or the material proof: not the user's doing and not
    /// retryable (box-main alarms on `Internal`). A key this attempt made, which may hold the
    /// secret, is retired and deleted at once; a failed deletion is re-driven by box-main
    /// (FORMATS 70.10). A resumed one is left for `retire_abandoned`.
    async fn abandon(
        &self,
        created_now: bool,
        statement_hash: &Hash32,
        arn: &str,
        under: Under<'_, L::Claim>,
    ) -> IntakeError {
        if created_now {
            self.retire_now(statement_hash, arn, under).await;
        }
        IntakeError::Refused(StatementRefusal::Internal)
    }

    /// A key this attempt made will never be used: mark its statement retired, then schedule the
    /// deletion, even if the mark fails (a key pending deletion fails the pre-import check, so
    /// nothing is ever imported into it). Both best effort: box-main re-drives a failed
    /// deletion (70.10), and the caller reports its own refusal.
    async fn retire_now(&self, statement_hash: &Hash32, arn: &str, under: Under<'_, L::Claim>) {
        let _ = self.guard.retiring(statement_hash, true).await;
        let _ = self.schedule_deletion(arn, under).await;
    }

    /// The statement's `CreateKey`, under its confirmed claim (FORMATS 52.1, 55.1, 61.12, 65.5).
    /// The guard hears of it before it is sent, so until it learns the outcome no other attempt
    /// can create a key for the statement. An answered key is authoritative: it is recorded with
    /// its ARN exactly as AWS returned it, and the guard keeps it, so a resubmission resumes on it.
    /// If the guard can't keep it, the statement stays refused (no second key ever). If its record
    /// fails, the statement is retired. Either way the key, which holds nothing yet, is deleted, and
    /// a failed deletion is the error reported. No key (an error answer, a lost answer, an answer
    /// without AWS's request id, a call that never left): recorded unless it never left, and the
    /// next attempt may retry under the same claim (61.12, 63.9, 67.14).
    async fn create(
        &self,
        statement_hash: &Hash32,
        req: &CreateKey,
        claim: &L::Claim,
    ) -> Result<String, IntakeError> {
        self.guard
            .creating(statement_hash, claim)
            .await
            .map_err(from_guard)?;
        let n = nonce()?;
        match self.kms.create_key(req, &n).await {
            // FORMATS 63.9: an answer without AWS's request id counts as lost. The ARN can't be
            // recorded without it (box-records refuses that), so the key is never used: it is
            // recorded like a lost CreateKey (61.12, 71.2), and deleted at once.
            Ok(r) if !is_aws_request_id(&r.aws_request_id) => {
                let recorded = self.log.intake_create_key(None, "", n, claim).await;
                let _ = self.guard.no_key(statement_hash).await;
                // 71.2: the ARN is in hand, so the key is deleted at once, as its own recorded call
                // (best effort; the watcher still ties the CreateKey event to its nonce). The
                // answer is otherwise treated as lost, so the ARN is trusted only as far as it can
                // be checked: a key outside the box's account, or one with a stored chain, is never
                // deleted on its word, and that anomaly is Internal (an alarm).
                if !self.own_kms_key(&r.value) {
                    let _ = recorded;
                    return Err(IntakeError::Refused(StatementRefusal::Internal));
                }
                match self.guard.stored_status(&key_ref_of(&r.value)).await {
                    Ok(None) => {
                        let _ = self.schedule_deletion(&r.value, Under::Claim(claim)).await;
                    }
                    Ok(Some(_)) => {
                        let _ = recorded;
                        return Err(IntakeError::Refused(StatementRefusal::Internal));
                    }
                    // Can't tell now: left to the orphan cleanup by nonce (61.12).
                    Err(_) => {}
                }
                recorded.map_err(|e| IntakeError::ledger(e.0))?;
                Err(IntakeError::kms(
                    "KMS answered CreateKey without a request id",
                ))
            }
            Ok(r) => {
                let arn = r.value;
                let recorded = self
                    .log
                    .intake_create_key(Some(&arn), &r.aws_request_id, n, claim)
                    .await;
                if let Err(e) = self.guard.created(statement_hash, &arn, claim).await {
                    self.schedule_deletion(&arn, Under::Claim(claim)).await?;
                    return Err(from_guard(e));
                }
                if let Err(e) = recorded {
                    // The record may never land (a refused shape, a restart before the queue
                    // drains), and then no record would name this key. It holds nothing yet:
                    // retire it, so nothing resumes onto it, and delete it (52.4). A failed
                    // deletion is re-driven (70.10).
                    // Deleted even if the mark fails: a key pending deletion fails the pre-import
                    // check, so nothing is ever imported into it.
                    let retired = self.guard.retiring(statement_hash, true).await;
                    self.schedule_deletion(&arn, Under::Claim(claim)).await?;
                    retired.map_err(from_guard)?;
                    return Err(IntakeError::ledger(e.0));
                }
                Ok(arn)
            }
            Err(e) => {
                let recorded = match request_id_of(&e) {
                    Some(id) => self.log.intake_create_key(None, &id, n, claim).await,
                    None => Ok(()),
                };
                // If the guard can't hear it, the statement stays refused: fail closed.
                let _ = self.guard.no_key(statement_hash).await;
                recorded.map_err(|e| IntakeError::ledger(e.0))?;
                Err(from_kms(e))
            }
        }
    }

    /// `GetPublicKey`: a read-only metadata call, so it carries a nonce but gets no record
    /// (FORMATS 61.10).
    async fn public_key(&self, arn: &str) -> Result<Vec<u8>, IntakeError> {
        let n = nonce()?;
        self.kms
            .get_public_key(arn, &n)
            .await
            .map(|r| r.value)
            .map_err(from_kms)
    }

    /// The ARN is a key in the box's own KMS account and region.
    fn own_kms_key(&self, arn: &str) -> bool {
        let prefix = &self.cfg.kms_key_arn_prefix;
        !prefix.is_empty()
            && arn.strip_prefix(prefix.as_str()).is_some_and(|id| {
                !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    }

    /// `ScheduleKeyDeletion` (30 days), recorded. A key already pending deletion counts as done:
    /// an earlier deletion reached KMS even if its answer or record was lost.
    async fn schedule_deletion(
        &self,
        kms_key_arn: &str,
        under: Under<'_, L::Claim>,
    ) -> Result<(), IntakeError> {
        let key_ref = key_ref_of(kms_key_arn);
        let n = nonce()?;
        let reply = match self.kms.schedule_key_deletion(kms_key_arn, &n).await {
            Err(e) if already_pending_deletion(&e) => match request_id_of(&e) {
                Some(id) => Ok(KmsReply {
                    value: (),
                    aws_request_id: id,
                }),
                None => Err(e),
            },
            other => other,
        };
        self.logged(
            KmsOp::ScheduleKeyDeletion,
            Some(&key_ref),
            under,
            n,
            reply,
            from_kms,
        )
        .await
    }

    /// FORMATS 52.4, 65.5, after an owner-signed `RemoveKey` was stored: `ScheduleKeyDeletion`
    /// (30 days), recorded in the stream of `owner`. Refused (`NotAllowedForIdentity`, no KMS call)
    /// unless the key chain's newest stored record is `Removed`; `Internal` (box-main mixed keys
    /// up, alarm) if that record's owner isn't `owner`. Repeatable: box-main calls it after each
    /// stored `RemoveKey`, and re-drives it (FORMATS 70.10) at every start, in the background, and
    /// after a failed attempt, for each `Removed` head whose key `DescribeKey` (read-only,
    /// unrecorded) doesn't show as `PendingDeletion`. `NotFound` counts as done, and so does
    /// `KMSInvalidStateException` here.
    pub async fn retire_removed(
        &self,
        kms_key_arn: &str,
        owner: &IdentityId,
    ) -> Result<(), IntakeError> {
        let key_ref = key_ref_of(kms_key_arn);
        match self
            .guard
            .stored_status(&key_ref)
            .await
            .map_err(from_guard)?
        {
            Some(StoredKey {
                status: KeyStatus::Removed,
                owner: stored,
            }) if stored == *owner => {}
            Some(StoredKey {
                status: KeyStatus::Removed,
                ..
            }) => return Err(IntakeError::Refused(StatementRefusal::Internal)),
            _ => return Err(IntakeError::not_allowed()),
        }
        self.schedule_deletion(kms_key_arn, Under::Owner(owner))
            .await
    }

    /// FORMATS 52.4, for an intake that ended without a stored key record (the statement window
    /// passed): `ScheduleKeyDeletion` (30 days) for the key `connect_statement` made. First the
    /// guard marks the statement retired, atomically and only while no attempt holds it, so no
    /// write of its file can be in flight and nothing resumes onto the key later. Then refused
    /// (`NotAllowedForIdentity`, no KMS call) unless the key has no chain or a `Removed` one, so a
    /// replayed or double-submitted statement can never get a stored key deleted. Recorded under
    /// the statement's claim. box-main calls it once the statement window passed with no stored
    /// record, and re-drives it like `retire_removed` (70.10).
    pub async fn retire_abandoned(
        &self,
        kms_key_arn: &str,
        connect_statement: &Hash32,
    ) -> Result<(), IntakeError> {
        let (recorded, claim) = self
            .guard
            .retiring(connect_statement, false)
            .await
            .map_err(from_guard)?;
        let key_ref = key_ref_of(kms_key_arn);
        let (claimed, claimant) = self.log.claimed(&claim);
        if key_ref != recorded || claimed != connect_statement {
            // The ARN is not the key this statement made: box-main mixed them up (alarm).
            return Err(IntakeError::Refused(StatementRefusal::Internal));
        }
        match self
            .guard
            .stored_status(&key_ref)
            .await
            .map_err(from_guard)?
        {
            None => {}
            Some(StoredKey {
                status: KeyStatus::Removed,
                owner,
            }) if owner == *claimant => {}
            Some(StoredKey {
                status: KeyStatus::Removed,
                ..
            }) => return Err(IntakeError::Refused(StatementRefusal::Internal)),
            Some(_) => return Err(IntakeError::not_allowed()),
        }
        self.schedule_deletion(kms_key_arn, Under::Claim(&claim))
            .await
    }

    /// `ReplaceKey`, `RemoveKey`, `AttachToTenant`, `DetachFromTenant` on the key's verified newest
    /// record `current` (from box-rulebook's key chain). The KMS key stays. `ReplaceKey` seals the
    /// new key's passphrase if the exchange uses one (`pasted` with an empty secret). After a
    /// `RemoveKey` is stored, box-main calls [`Self::retire_removed`].
    ///
    /// Order (FORMATS 65.5, 67.16): owner and shape, the statement pre-flight, then the replay
    /// claim, and only then any KMS work. A replay or double submit costs no KMS call. The claim
    /// comes back in [`Applied`] for box-rulebook's write; if this fails after claiming, nothing
    /// was written, so the claim is released.
    pub async fn apply(
        &self,
        current: &KeyRecord,
        signed: &SignedStatement,
        pasted: Option<PastedSecret>,
        now: TrustedNow,
    ) -> Result<Applied<R::Claimed>, IntakeError> {
        let pasted = pasted.map(Wiped);
        if pasted.as_ref().is_some_and(|p| !p.0.secret.is_empty()) {
            return Err(IntakeError::malformed(
                "a new secret needs RemoveKey then ConnectKey",
            ));
        }
        let replace = matches!(signed.statement.body, StatementBody::ReplaceKey { .. });
        let passphrase = if replace {
            passphrase_of(
                pasted.as_ref(),
                self.exchange.profile(current.exchange).passphrase,
            )?
        } else if pasted.is_some() {
            return Err(IntakeError::malformed(
                "only ConnectKey and ReplaceKey take a passphrase",
            ));
        } else {
            None
        };
        // Owner and shape first, so a stranger's statement costs no pre-flight and no KMS call.
        let (file, accepted) = next_record(current, signed, None, now)?;
        self.preflight
            .preflight(signed, &current.owner, now)
            .await
            .map_err(from_preflight)?;
        let st = &signed.statement;
        let statement_hash = st.hash().map_err(|_| IntakeError::malformed("statement"))?;
        let not_before = st.issued_at.saturating_sub(STATEMENT_WINDOW_MS);
        let claimed = match self.replay.claim(&st.identity, &statement_hash, not_before) {
            Ok(Some(c)) => c,
            Ok(None) => return Err(IntakeError::Refused(StatementRefusal::NonceReused)),
            Err(ReplayUnavailable) => {
                return Err(IntakeError::ledger("the replay check could not be made"))
            }
        };
        let Some(pp) = passphrase else {
            return Ok(Applied {
                prepared: Prepared {
                    file,
                    accepted,
                    public_key: None,
                },
                claimed,
            });
        };
        let built = match self
            .seal(&current.key_ref, Under::Owner(&current.owner), pp)
            .await
        {
            Ok(sealed) => next_record(current, signed, Some(sealed), now),
            Err(e) => Err(e),
        };
        drop(pasted);
        match built {
            Ok((file, accepted)) => Ok(Applied {
                prepared: Prepared {
                    file,
                    accepted,
                    public_key: None,
                },
                claimed,
            }),
            Err(e) => {
                self.replay.release(claimed);
                Err(e)
            }
        }
    }

    /// The exchange-side check of `current` (trade only, withdrawals off, IP lock). box-main
    /// records the result with `Recorder::key_check(key_ref, verification, exchange_key_id,
    /// checked_seq = current.seq, owner)` and passes the signed record to [`Self::apply_check`].
    /// The adapter records its own KMS calls ([`ExchangePort`]).
    /// FORMATS 71.75: whether `owner` is a canary identity (its keys are expected to be refused).
    /// FORMATS 71.75: whether `owner` is a canary identity.
    pub fn is_canary(&self, owner: &IdentityId) -> bool {
        self.cfg.canary_identities.contains(owner)
    }

    /// FORMATS 71.75 + 71.140: whether a key of `owner` in `role` must be refused: a canary key that is not G.
    pub fn expect_refused_key(
        &self,
        owner: &IdentityId,
        role: Option<pb_formats::keys::CanaryRole>,
    ) -> bool {
        self.is_canary(owner) && pb_formats::keys::CanaryRole::expects_refused(role)
    }

    pub fn expect_refused(&self, owner: &IdentityId) -> bool {
        self.cfg.canary_identities.contains(owner)
    }

    pub async fn check(&self, current: &KeyRecord) -> Result<KeyVerification, IntakeError> {
        // FORMATS 71.75: a canary's refused key keeps being checked (to prove it stays refused).
        let canary_refused = self.expect_refused_key(&current.owner, current.canary_role)
            && matches!(current.status, KeyStatus::Refused { .. });
        if !canary_refused
            && !matches!(
                current.status,
                KeyStatus::PendingVerification | KeyStatus::Active
            )
        {
            return Err(IntakeError::not_allowed());
        }
        // FORMATS 71.57: exchanges that sign every request with the passphrase (OKX) get it opened for this check only;
        // never logged or recorded, dropped after the call. One that can't be opened, or a key of such an exchange
        // with none sealed, is the box's fault (Internal + alarm), never ExchangeUnavailable.
        let required = self.exchange.profile(current.exchange).passphrase == Passphrase::Required;
        let passphrase = match &current.passphrase {
            None if required => return Err(IntakeError::Refused(StatementRefusal::Internal)),
            None => None,
            Some(sealed) => Some(self.open_passphrase(current, sealed).await?),
        };
        // §71.125: a key without its id (AwaitingKeyId) is never checked.
        let Some(exchange_key_id) = current.exchange_key_id.clone() else {
            return Err(IntakeError::not_allowed());
        };
        let req = KeyCheckRequest {
            owner: current.owner.clone(),
            key_ref: current.key_ref.clone(),
            kms_key_arn: current.kms_key_arn.clone(),
            exchange: current.exchange,
            exchange_key_id,
            key_spec: current.key_spec,
            checked_seq: current.seq,
            passphrase,
        };
        self.exchange.check_key(&req).await.map_err(from_exchange)
    }

    /// FORMATS 42.1: `Decrypt` + Recipient of the sealed passphrase's data key, recorded in the owner's stream before
    /// its result is used, then AES-GCM open in enclave memory. A KMS refusal or a passphrase that won't open is the
    /// box's fault (`Internal`, 71.1).
    async fn open_passphrase(
        &self,
        current: &KeyRecord,
        sealed: &pb_formats::envelope::SealedPassphrase,
    ) -> Result<crate::seal::OpenedPassphrase, IntakeError> {
        let edk = sealed
            .encrypted_data_key
            .decode()
            .map_err(|_| IntakeError::Refused(StatementRefusal::Internal))?;
        let context = crate::seal::kms_context(&current.key_ref);
        let n = nonce()?;
        let reply = self
            .kms
            .decrypt_passphrase_data_key(&edk, &context, &n)
            .await;
        let data_key = self
            .logged(
                KmsOp::Decrypt,
                Some(&current.key_ref),
                Under::Owner(&current.owner),
                n,
                reply,
                from_kms,
            )
            .await?;
        crate::seal::open_passphrase(&data_key.plaintext, sealed, &current.key_ref)
            .map_err(|_| IntakeError::Refused(StatementRefusal::Internal))
    }

    /// The next key version from the box-signed `KeyCheck` record (FORMATS 39.4, 52.7).
    pub fn apply_check(
        &self,
        current: &KeyRecord,
        check: &BoxRecord,
        now: TrustedNow,
    ) -> Result<Prepared, IntakeError> {
        let (file, accepted) = checked_record(current, check, &self.cfg.door_ips, now)?;
        Ok(Prepared {
            file,
            accepted,
            public_key: None,
        })
    }
}
