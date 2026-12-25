//! Unit tests for the keys-intake adapters. Each states the rule it covers.

use super::*;
use box_aws::http::AwsError;
use box_records::testing::{
    block_on, test_signer, AttestedPins, FixedClock, MemoryLedger, Versions,
};
use box_records::{verify_page, RecordKey, SignerCache};
use pb_formats::api::HeadOwner;
use pb_formats::record::BoxRecord;

type R = Recorder<Arc<MemoryLedger>, FixedClock>;

const PCR0: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const T0: i64 = 1_796_600_000_123;
const REGION: &str = "eu-central-1";
const ACCOUNT: &str = "111122223333";
const ARN: &str = "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";
const ARN2: &str = "arn:aws:kms:eu-central-1:111122223333:key/22222222-12ab-34cd-56ef-1234567890ab";
const REQ: &str = "11111111-2222-3333-4444-555555555555";
const NONCE: &str = "0123456789abcdef0123456789abcdef";

fn key() -> RecordKey {
    RecordKey::from_seed(&[7u8; 32]).unwrap()
}

fn recorder() -> (Arc<R>, Arc<MemoryLedger>) {
    let ledger = Arc::new(MemoryLedger::new());
    let r = Recorder::with_clock(key(), PCR0.into(), ledger.clone(), FixedClock::at(T0)).unwrap();
    (Arc::new(r), ledger)
}

fn now_at(ms: i64) -> TrustedNow {
    FixedClock::at(ms).now()
}

fn now() -> TrustedNow {
    now_at(T0)
}

fn h(s: &str) -> Hash32 {
    Hash32::of(s.as_bytes())
}

fn owner() -> IdentityId {
    h("owner")
}

// ---------------------------------------------------------------------------------------------------------------
// Replay claims
// ---------------------------------------------------------------------------------------------------------------

/// A claim is taken once; a second one is `NonceReused` (None); a released claim can be taken again;
/// an unready replay state is `ReplayUnavailable` (503), never a pass.
#[test]
fn replay_claim_is_single_use() {
    let (r, _) = recorder();
    let replay = BoxReplayClaims::new(r.clone());
    assert_eq!(
        replay.claim(&owner(), &h("s"), T0 - 1),
        Err(ReplayUnavailable)
    );
    r.mark_replay_ready_first_boot();
    let c = replay
        .claim(&owner(), &h("s"), T0 - 1)
        .unwrap()
        .expect("fresh");
    assert_eq!(c.identity(), &owner());
    assert_eq!(c.statement_hash(), &h("s"));
    assert!(replay.claim(&owner(), &h("s"), T0 - 1).unwrap().is_none());
    replay.release(c);
    assert!(replay.claim(&owner(), &h("s"), T0 - 1).unwrap().is_some());
}

// ---------------------------------------------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------------------------------------------

/// The call log writes the intake's records in the owner's stream, each with its nonce.
#[test]
fn call_log_records_in_the_owner_stream() {
    let (r, ledger) = recorder();
    // keys-intake mints the ClientNonce (no public constructor), so this drives the recorder port the log wraps.
    let log = BoxKmsCallLog::new(r.clone());
    let claim = block_on(log.intake_started(&h("s"), &owner())).unwrap();
    assert_eq!(log.claimed(&claim), (&h("s"), &owner()));
    block_on(IntakeRecorder::intake_create_key(
        &*r,
        Some(ARN),
        REQ,
        NONCE,
        &claim,
    ))
    .unwrap();
    block_on(r.owner_kms_call(
        KmsOp::ScheduleKeyDeletion,
        Some(h("k")),
        REQ,
        NONCE,
        owner(),
    ))
    .unwrap();
    let recs: Vec<BoxRecord> = ledger.records().into_iter().map(|(r, _)| r).collect();
    assert_eq!(recs.len(), 3);
    assert!(recs.iter().all(|r| r.identity == Some(owner())));
    match &recs[1].body {
        RecordBody::KmsCall {
            op: KmsOp::CreateKey,
            kms_key_arn: Some(a),
            statement_hash: Some(s),
            client_nonce,
            ..
        } => {
            assert_eq!(
                (a.as_str(), s, client_nonce.as_str()),
                (ARN, &h("s"), NONCE)
            );
        }
        b => panic!("{b:?}"),
    }
}

/// A recorder that can't confirm is `LedgerUnavailable`: no claim, so no KMS call.
#[test]
fn no_claim_without_the_ledger() {
    let (r, ledger) = recorder();
    ledger.set_failing(true);
    let log = BoxKmsCallLog::new(r);
    assert!(block_on(log.intake_started(&h("s"), &owner())).is_err());
}

// ---------------------------------------------------------------------------------------------------------------
// KMS error mapping and ARNs
// ---------------------------------------------------------------------------------------------------------------

fn aws(status: u16, code: &str, id: Option<&str>) -> CallError {
    CallError::Aws(AwsError {
        status,
        request_id: id.map(str::to_owned),
        code: code.into(),
        message: "m".into(),
    })
}

/// Reach and kind of every box-aws error.
#[test]
fn kms_error_mapping() {
    use keys_intake::ports::KmsReach;
    let e = kms_error(CallError::Transport(TransportError::NotSent("x".into())));
    assert_eq!(
        (e.kind, e.reach),
        (KmsErrorKind::Unavailable, KmsReach::NotReached)
    );
    let e = kms_error(CallError::Transport(TransportError::MaybeSent("x".into())));
    assert_eq!(
        (e.kind, e.reach),
        (KmsErrorKind::Unavailable, KmsReach::MaybeReached)
    );
    let e = kms_error(aws(
        400,
        "com.amazonaws.kms#IncorrectKeyMaterialException",
        Some(REQ),
    ));
    assert_eq!(e.kind, KmsErrorKind::Refused);
    assert_eq!(e.detail, "IncorrectKeyMaterialException");
    assert_eq!(e.reach, KmsReach::Answered(REQ.into()));
    let e = kms_error(aws(400, "ThrottlingException", Some(REQ)));
    assert_eq!(e.kind, KmsErrorKind::Unavailable);
    let e = kms_error(aws(503, "AnythingElse", Some(REQ)));
    assert_eq!(e.kind, KmsErrorKind::Unavailable);
    let e = kms_error(aws(400, "ExpiredImportTokenException", Some(REQ)));
    assert_eq!(e.kind, KmsErrorKind::Unavailable);
    // An answer without a request id: maybe reached (recorded with "").
    let e = kms_error(aws(400, "AccessDeniedException", None));
    assert_eq!(
        (e.kind, e.reach),
        (KmsErrorKind::Refused, KmsReach::MaybeReached)
    );
    // A malformed 2xx elsewhere is the box's fault (Internal + alarm) with its id kept.
    let e = kms_error(CallError::Malformed {
        request_id: Some(REQ.into()),
        what: "x".into(),
    });
    assert_eq!(
        (e.kind, e.reach),
        (KmsErrorKind::Refused, KmsReach::Answered(REQ.into()))
    );
}

/// A malformed CreateKey answer may have made a key: lost, never "answered without a key".
#[test]
fn malformed_create_key_is_lost() {
    use keys_intake::ports::KmsReach;
    let e = create_key_error(CallError::Malformed {
        request_id: Some(REQ.into()),
        what: "no Arn".into(),
    });
    assert_eq!(
        (e.kind, e.reach),
        (KmsErrorKind::Unavailable, KmsReach::MaybeReached)
    );
}

/// KMS key ARNs only in canonical form, aws partition, the box's own account and region; no aliases.
#[test]
fn kms_key_arns_are_canonical() {
    assert!(is_own_kms_key_arn(ARN, REGION, ACCOUNT));
    assert!(!is_own_kms_key_arn(
        "arn:aws:kms:eu-central-1:111122223333:key/mrk-0123456789abcdef0123456789abcdef",
        REGION,
        ACCOUNT
    ));
    for bad in [
        "arn:aws:kms:eu-central-1:111122223333:alias/exchange",
        "arn:aws-cn:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
        "arn:aws:kms:eu-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
        "arn:aws:kms:eu-central-1:777788889999:key/1234abcd-12ab-34cd-56ef-1234567890ab",
        "arn:aws:kms:eu-central-1:111122223333:key/1234ABCD-12ab-34cd-56ef-1234567890ab",
        "arn:aws:kms:eu-central-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab/x",
        "1234abcd-12ab-34cd-56ef-1234567890ab",
    ] {
        assert!(!is_own_kms_key_arn(bad, REGION, ACCOUNT), "{bad}");
    }
    assert_eq!(kms_key_arn_prefix("EU", ACCOUNT), None);
    assert_eq!(kms_key_arn_prefix(REGION, "1234"), None);
}

/// The CreateKey policy is box-awsrules' compiled-in template, rendered.
#[test]
fn exchange_key_policy_renders() {
    let role = "arn:aws:iam::111122223333:role/box";
    let admin = "arn:aws:iam::111122223333:role/key-admin";
    let p = exchange_key_policy(ACCOUNT, role, admin).unwrap();
    assert!(p.contains(role) && p.contains(admin));
    assert!(!p.contains("{box_role_arn}") && !p.contains("{account}"));
    assert!(matches!(
        exchange_key_policy(ACCOUNT, "arn:{x}", admin),
        Err(IntakeKmsConfigError::Policy(_))
    ));
}

struct NoKms;
impl IntakeKms for NoKms {
    async fn create_key(
        &self,
        _: &str,
        _: &str,
        _: bool,
        _: &str,
        _: &[(String, String)],
        _: &str,
    ) -> Result<(String, String), CallError> {
        Err(aws(400, "AccessDeniedException", Some(REQ)))
    }
    async fn get_public_key(&self, _: &str, _: &str) -> Result<(Vec<u8>, String), CallError> {
        Err(aws(400, "AccessDeniedException", Some(REQ)))
    }
    async fn get_parameters_for_import(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<(Vec<u8>, Vec<u8>, String), CallError> {
        Err(aws(400, "AccessDeniedException", Some(REQ)))
    }
    async fn import_key_material(
        &self,
        _: &str,
        _: &[u8],
        _: &[u8],
        _: &str,
    ) -> Result<String, CallError> {
        Err(aws(400, "AccessDeniedException", Some(REQ)))
    }
    async fn schedule_key_deletion(&self, _: &str, _: &str) -> Result<String, CallError> {
        Ok(REQ.into())
    }
    async fn generate_mac(
        &self,
        _: &str,
        alg: &str,
        _: &[u8],
        _: &str,
    ) -> Result<(Vec<u8>, String), CallError> {
        Ok((alg.as_bytes().to_vec(), REQ.into()))
    }
    async fn passphrase_data_key(
        &self,
        _: &str,
        _: &[(String, String)],
        _: &str,
    ) -> Result<(PassphraseDataKey, String), CallError> {
        Err(CallError::Transport(TransportError::NotSent("x".into())))
    }
    async fn decrypt_passphrase_data_key(
        &self,
        _: &str,
        _: &[u8],
        _: &[(String, String)],
        _: &str,
    ) -> Result<(PassphraseDataKey, String), CallError> {
        Err(aws(400, "AccessDeniedException", Some(REQ)))
    }
    async fn describe_key_state(&self, arn: &str, _: &str) -> Result<String, CallError> {
        match arn {
            ARN => Ok("Enabled".into()),
            _ => Err(aws(400, "NotFoundException", Some(REQ))),
        }
    }
}

struct Checks;
impl ExchangeKeyChecks for Checks {
    async fn after_import(&self, _: &str) -> Result<(), KmsError> {
        Ok(())
    }
    async fn before_import(&self, _: &str) -> Result<(), KmsError> {
        Err(KmsError::refused("mismatch"))
    }
}

fn kms_cfg(arn: &str) -> IntakeKmsConfig {
    IntakeKmsConfig {
        passphrase_key_arn: arn.into(),
        exchange_key_policy: "{}".into(),
    }
}

/// The passphrase key must be a canonical key ARN of the box's account; the policy must not be empty.
#[test]
fn box_kms_config_is_checked() {
    assert!(BoxKms::new(NoKms, Checks, kms_cfg(ARN), REGION, ACCOUNT).is_ok());
    assert_eq!(
        BoxKms::new(NoKms, Checks, kms_cfg("alias/pass"), REGION, ACCOUNT).err(),
        Some(IntakeKmsConfigError::PassphraseKeyArn)
    );
    let mut c = kms_cfg(ARN);
    c.exchange_key_policy = " ".into();
    assert_eq!(
        BoxKms::new(NoKms, Checks, c, REGION, ACCOUNT).err(),
        Some(IntakeKmsConfigError::EmptyPolicy)
    );
}

/// KmsPort over IntakeKms: the exchange-key checks are box-awsrules' and the re-drive reads the key state. (The
/// KMS calls take keys-intake's ClientNonce, which only keys-intake mints; keys-intake's tests drive them.)
#[test]
fn kms_port_maps_calls() {
    let k = BoxKms::new(NoKms, Checks, kms_cfg(ARN), REGION, ACCOUNT).unwrap();
    assert!(block_on(k.check_exchange_key_before_import(ARN)).is_err());
    assert!(block_on(k.check_exchange_key(ARN)).is_ok());
    assert_eq!(block_on(k.key_state(ARN)).unwrap(), "Enabled");
}

/// Internal alarms; Busy is ApiErrorCode::Busy without an alarm.
#[test]
fn outcomes_alarm_on_internal() {
    let (api, alarm) = intake_outcome(&IntakeError::Refused(StatementRefusal::Internal));
    assert_eq!((api, alarm), (Ok(StatementRefusal::Internal), true));
    let (api, alarm) = intake_outcome(&IntakeError::Unavailable(ApiErrorCode::Busy, "x".into()));
    assert_eq!((api, alarm), (Err(ApiErrorCode::Busy), false));
}

// ---------------------------------------------------------------------------------------------------------------
// Guard
// ---------------------------------------------------------------------------------------------------------------

#[derive(Default)]
struct Store(Mutex<HashMap<KeyRef, StoredKey>>);
impl StoredKeys for Arc<Store> {
    async fn stored(&self, key_ref: &KeyRef) -> Result<Option<StoredKey>, StoreError> {
        Ok(lock(&self.0).get(key_ref).cloned())
    }
}

#[derive(Default)]
struct Index {
    pending: Mutex<Vec<KeyRef>>,
    down: std::sync::atomic::AtomicBool,
}
impl OwnerKeyIndex for Arc<Index> {
    async fn pending_keys(&self, _: &IdentityId) -> Result<Vec<KeyRef>, String> {
        if self.down.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("ledger down".into());
        }
        Ok(lock(&self.pending).clone())
    }
}

type G = BoxIntakeGuard<Arc<Store>, Arc<Index>>;

fn guard() -> (G, Arc<Store>, Arc<Index>) {
    let (s, i) = (Arc::new(Store::default()), Arc::new(Index::default()));
    (BoxIntakeGuard::new(s.clone(), i.clone()), s, i)
}

fn seeded() -> G {
    let (g, _, _) = guard();
    g.seed(std::iter::empty(), &Versions::all_on().snap());
    g
}

fn claim(r: &R, s: &Hash32) -> IntakeClaim {
    block_on(r.intake_started(s.clone(), owner())).unwrap()
}

fn begin(g: &G, s: &Hash32, intake: KeyIntake) -> Result<IntakeBegin<IntakeClaim>, GuardError> {
    block_on(g.begin(s, &owner(), intake, now()))
}

/// Not seeded yet: Busy (and retiring Unavailable), never Fresh.
#[test]
fn unseeded_guard_is_busy() {
    let (g, _, _) = guard();
    assert_eq!(begin(&g, &h("s"), KeyIntake::Pasted), Ok(IntakeBegin::Busy));
    assert!(matches!(
        block_on(g.retiring(&h("s"), false)),
        Err(GuardError::Unavailable(_))
    ));
}

/// Fresh → creating → created → Resume on the same key; a held statement is Busy; a
/// CreateKey in flight refuses; no_key → Retry under the same claim.
#[test]
fn one_key_per_statement() {
    let (r, _) = recorder();
    let g = seeded();
    let s = h("s");
    assert_eq!(begin(&g, &s, KeyIntake::Pasted), Ok(IntakeBegin::Fresh));
    assert_eq!(begin(&g, &s, KeyIntake::Pasted), Ok(IntakeBegin::Busy));
    let c = claim(&r, &s);
    block_on(g.creating(&s, &c)).unwrap();
    g.end(&s);
    // In flight: the answer may have been a key the guard never heard of.
    assert_eq!(
        begin(&g, &s, KeyIntake::Pasted),
        Err(GuardError::Refused(StatementRefusal::NonceReused))
    );
    block_on(g.no_key(&s)).unwrap();
    assert_eq!(
        begin(&g, &s, KeyIntake::Pasted),
        Ok(IntakeBegin::Retry { claim: c.clone() })
    );
    block_on(g.creating(&s, &c)).unwrap();
    block_on(g.created(&s, ARN, &c)).unwrap();
    g.end(&s);
    assert_eq!(
        begin(&g, &s, KeyIntake::Pasted),
        Ok(IntakeBegin::Resume {
            kms_key_arn: ARN.into(),
            key_ref: keys_intake::records::key_ref_of(ARN),
            claim: c.clone()
        })
    );
    // A second key for the same statement is never accepted.
    assert!(block_on(g.creating(&s, &c)).is_err());
}

/// `creating` refuses a claim for another statement or identity.
#[test]
fn creating_checks_the_claim() {
    let (r, _) = recorder();
    let g = seeded();
    let s = h("s");
    assert_eq!(begin(&g, &s, KeyIntake::Pasted), Ok(IntakeBegin::Fresh));
    let other = claim(&r, &h("other"));
    assert_eq!(
        block_on(g.creating(&s, &other)),
        Err(GuardError::Refused(StatementRefusal::Internal))
    );
    // Not held: no CreateKey.
    let t = h("t");
    assert!(matches!(
        block_on(g.creating(&t, &claim(&r, &t))),
        Err(GuardError::Unavailable(_))
    ));
}

/// Retiring fails while another attempt holds the statement, unless the caller is that attempt;
/// once retired, the statement is refused for good and retiring is repeatable.
#[test]
fn retired_statement_is_refused_and_retiring_is_repeatable() {
    let (r, _) = recorder();
    let g = seeded();
    let s = h("s");
    begin(&g, &s, KeyIntake::Pasted).unwrap();
    let c = claim(&r, &s);
    block_on(g.creating(&s, &c)).unwrap();
    block_on(g.created(&s, ARN, &c)).unwrap();
    assert!(matches!(
        block_on(g.retiring(&s, false)),
        Err(GuardError::Unavailable(_))
    ));
    let kr = keys_intake::records::key_ref_of(ARN);
    assert_eq!(block_on(g.retiring(&s, true)), Ok((kr.clone(), c.clone())));
    g.end(&s);
    assert_eq!(block_on(g.retiring(&s, false)), Ok((kr, c)));
    assert_eq!(
        begin(&g, &s, KeyIntake::Pasted),
        Err(GuardError::Refused(StatementRefusal::NonceReused))
    );
    assert_eq!(
        g.deletions(),
        vec![Deletion {
            kms_key_arn: ARN.into(),
            target: RetireTarget::Abandoned(s)
        }]
    );
    // No key: refused, unmarked.
    assert_eq!(
        block_on(g.retiring(&h("none"), false)),
        Err(GuardError::Refused(StatementRefusal::Internal))
    );
}

/// One unverified bring-your-own key per identity; Busy until the owner's keys are loaded.
#[test]
fn one_pending_byo_key() {
    let (r, _) = recorder();
    let (g, _, idx) = guard();
    g.seed(std::iter::empty(), &Versions::all_on().snap());
    idx.down.store(true, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        begin(&g, &h("a"), KeyIntake::BringYourOwn),
        Ok(IntakeBegin::Busy)
    );
    idx.down.store(false, std::sync::atomic::Ordering::SeqCst);
    // a in progress → b refused.
    assert_eq!(
        begin(&g, &h("a"), KeyIntake::BringYourOwn),
        Ok(IntakeBegin::Fresh)
    );
    assert_eq!(
        begin(&g, &h("b"), KeyIntake::BringYourOwn),
        Err(GuardError::Refused(StatementRefusal::KeyPending))
    );
    // a created but not stored → still pending.
    let c = claim(&r, &h("a"));
    block_on(g.creating(&h("a"), &c)).unwrap();
    block_on(g.created(&h("a"), ARN, &c)).unwrap();
    g.end(&h("a"));
    assert_eq!(
        begin(&g, &h("b"), KeyIntake::BringYourOwn),
        Err(GuardError::Refused(StatementRefusal::KeyPending))
    );
    // Stored as PendingVerification → pending (stored set).
    let kr = keys_intake::records::key_ref_of(ARN);
    g.key_stored(&owner(), &kr, &KeyStatus::PendingVerification);
    assert_eq!(
        begin(&g, &h("b"), KeyIntake::BringYourOwn),
        Err(GuardError::Refused(StatementRefusal::KeyPending))
    );
    // A stored key's statement never resumes (its replay can't re-run the intake).
    assert_eq!(
        begin(&g, &h("a"), KeyIntake::BringYourOwn),
        Err(GuardError::Refused(StatementRefusal::NonceReused))
    );
    // Verified → b may go.
    g.key_stored(&owner(), &kr, &KeyStatus::Active);
    assert_eq!(
        begin(&g, &h("b"), KeyIntake::BringYourOwn),
        Ok(IntakeBegin::Fresh)
    );
}

/// A stored PendingVerification key loaded from the index blocks a new bring-your-own key.
#[test]
fn loaded_pending_key_blocks() {
    let (g, _, idx) = guard();
    g.seed(std::iter::empty(), &Versions::all_on().snap());
    lock(&idx.pending).push(h("stored-key"));
    assert_eq!(
        begin(&g, &h("b"), KeyIntake::BringYourOwn),
        Err(GuardError::Refused(StatementRefusal::KeyPending))
    );
    // Pasted intakes don't count against it.
    assert_eq!(
        begin(&g, &h("p"), KeyIntake::Pasted),
        Ok(IntakeBegin::Fresh)
    );
}

/// One pasted intake per identity at a time; 5 failed checks per trusted UTC day, then refused until
/// the next day.
#[test]
fn pasted_budget() {
    let g = seeded();
    assert_eq!(
        begin(&g, &h("p0"), KeyIntake::Pasted),
        Ok(IntakeBegin::Fresh)
    );
    assert_eq!(
        begin(&g, &h("p1"), KeyIntake::Pasted),
        Ok(IntakeBegin::Busy)
    );
    g.pasted_rejected(&owner());
    g.end(&h("p0"));
    for i in 1..PASTED_FAILURES_PER_DAY {
        let s = h(&format!("p{i}"));
        assert_eq!(begin(&g, &s, KeyIntake::Pasted), Ok(IntakeBegin::Fresh));
        g.pasted_rejected(&owner());
        g.end(&s);
    }
    assert!(matches!(
        begin(&g, &h("late"), KeyIntake::Pasted),
        Err(GuardError::Refused(StatementRefusal::KeyCheckFailed { .. }))
    ));
    let tomorrow = block_on(g.begin(
        &h("late"),
        &owner(),
        KeyIntake::Pasted,
        now_at(T0 + 86_400_000),
    ));
    assert_eq!(tomorrow, Ok(IntakeBegin::Fresh));
}

// ---------------------------------------------------------------------------------------------------------------
// Seeding from records
// ---------------------------------------------------------------------------------------------------------------

fn verified(ledger: &MemoryLedger) -> Vec<VerifiedRecord> {
    let recs: Vec<BoxRecord> = ledger.records().into_iter().map(|(r, _)| r).collect();
    verify_page(
        &mut SignerCache::new(),
        &AttestedPins::of(&[(&key(), PCR0)]),
        &HeadOwner::Identity(owner()),
        &[test_signer(&key(), PCR0)],
        &recs,
    )
    .unwrap()
}

/// After a restart a statement with a key resumes on it, one with only a claim
/// retries under it, one whose key had a ScheduleKeyDeletion is retired (and re-driven), and an owner-stream
/// deletion is kept for the re-drive.
#[test]
fn seed_from_records() {
    let (r, ledger) = recorder();
    let (resume, retry, retired) = (h("resume"), h("retry"), h("retired"));
    let c1 = claim(&r, &resume);
    block_on(r.intake_create_key(Some(ARN), REQ, NONCE, &c1)).unwrap();
    let c2 = claim(&r, &retry);
    block_on(r.intake_create_key(None, "", NONCE, &c2)).unwrap();
    let c3 = claim(&r, &retired);
    block_on(r.intake_create_key(Some(ARN2), REQ, NONCE, &c3)).unwrap();
    let kr2 = keys_intake::records::key_ref_of(ARN2);
    block_on(r.intake_kms_call(KmsOp::ScheduleKeyDeletion, Some(kr2), "", NONCE, &c3)).unwrap();

    let g = {
        let (g, _, _) = guard();
        let rep = g.seed(&verified(&ledger), &Versions::all_on().snap());
        assert_eq!(
            rep,
            SeedReport {
                claims: 3,
                created: 2,
                retired: 1,
                blocked: 0,
                unknown_deletions: 0
            }
        );
        g
    };
    assert!(
        matches!(begin(&g, &resume, KeyIntake::Pasted), Ok(IntakeBegin::Resume { ref kms_key_arn, ref claim, .. }) if kms_key_arn == ARN && claim == &c1)
    );
    g.end(&resume);
    assert_eq!(
        begin(&g, &retry, KeyIntake::Pasted),
        Ok(IntakeBegin::Retry { claim: c2 })
    );
    g.end(&retry);
    assert_eq!(
        begin(&g, &retired, KeyIntake::Pasted),
        Err(GuardError::Refused(StatementRefusal::NonceReused))
    );
    assert_eq!(
        g.deletions(),
        vec![Deletion {
            kms_key_arn: ARN2.into(),
            target: RetireTarget::Abandoned(retired)
        }]
    );
}

/// A switched-off version's claim and key are not resumed: the statement is refused for good.
#[test]
fn switched_off_records_never_resume() {
    let (r, ledger) = recorder();
    let s = h("s");
    let c = claim(&r, &s);
    block_on(r.intake_create_key(Some(ARN), REQ, NONCE, &c)).unwrap();
    let (g, _, _) = guard();
    let off = Versions {
        off: vec![PCR0.into()],
        fresh: true,
    };
    let rep = g.seed(&verified(&ledger), &off.snap());
    assert_eq!(rep.blocked, 1);
    assert_eq!(
        begin(&g, &s, KeyIntake::Pasted),
        Err(GuardError::Refused(StatementRefusal::NonceReused))
    );
}

/// An owner-stream ScheduleKeyDeletion (RemoveKey) is re-driven through retire_removed; one naming a key with no
/// known ARN is reported (alarm).
#[test]
fn seed_removed_keys() {
    let (r, ledger) = recorder();
    let c = claim(&r, &h("s"));
    block_on(r.intake_create_key(Some(ARN), REQ, NONCE, &c)).unwrap();
    let kr = keys_intake::records::key_ref_of(ARN);
    block_on(r.kms_call(
        KmsOp::ScheduleKeyDeletion,
        Some(kr),
        REQ,
        NONCE,
        None,
        None,
        Some(owner()),
    ))
    .unwrap();
    block_on(r.kms_call(
        KmsOp::ScheduleKeyDeletion,
        Some(h("unknown")),
        REQ,
        NONCE,
        None,
        None,
        Some(owner()),
    ))
    .unwrap();
    let (g, _, _) = guard();
    let rep = g.seed(&verified(&ledger), &Versions::all_on().snap());
    assert_eq!(rep.unknown_deletions, 1);
    assert_eq!(
        g.deletions(),
        vec![Deletion {
            kms_key_arn: ARN.into(),
            target: RetireTarget::Removed(owner())
        }]
    );
}

// ---------------------------------------------------------------------------------------------------------------
// Re-drive
// ---------------------------------------------------------------------------------------------------------------

#[derive(Default)]
struct Retirer(Mutex<Vec<(String, RetireTarget)>>);
impl Retire for Retirer {
    async fn retire_abandoned(&self, arn: &str, s: &Hash32) -> Result<(), IntakeError> {
        lock(&self.0).push((arn.into(), RetireTarget::Abandoned(s.clone())));
        Ok(())
    }
    async fn retire_removed(&self, arn: &str, o: &IdentityId) -> Result<(), IntakeError> {
        lock(&self.0).push((arn.into(), RetireTarget::Removed(o.clone())));
        Err(IntakeError::Refused(StatementRefusal::Internal))
    }
}

/// The re-drive skips keys already PendingDeletion or not found, retires the rest, and reports
/// alarms and failures.
#[test]
fn deletion_redrive_reports_alarms_and_failures() {
    let (r, _) = recorder();
    let g = seeded();
    for (s, arn) in [(h("a"), ARN), (h("b"), ARN2)] {
        begin(&g, &s, KeyIntake::Pasted).unwrap();
        let c = claim(&r, &s);
        block_on(g.creating(&s, &c)).unwrap();
        block_on(g.created(&s, arn, &c)).unwrap();
        block_on(g.retiring(&s, true)).unwrap();
        g.end(&s);
    }
    let other = "arn:aws:kms:eu-central-1:111122223333:key/33333333-12ab-34cd-56ef-1234567890ab";
    g.removing(other, &owner());
    let kms = BoxKms::new(NoKms, Checks, kms_cfg(ARN), REGION, ACCOUNT).unwrap();
    let retirer = Retirer::default();
    let rep = block_on(redrive(&retirer, &g, &kms));
    // ARN: Enabled → retired. ARN2 and `other`: NotFound → done.
    assert_eq!(
        rep,
        RedriveReport {
            done: 2,
            retired: 1,
            failed: 0,
            alarms: 0
        }
    );
    assert_eq!(
        *lock(&retirer.0),
        vec![(ARN.to_owned(), RetireTarget::Abandoned(h("a")))]
    );
}

/// spawn_detached runs to completion even when the caller drops the handle.
#[tokio::test]
async fn detached_runs_to_completion() {
    let (tx, rx) = tokio::sync::oneshot::channel();
    drop(spawn_detached(async move {
        tokio::task::yield_now().await;
        let _ = tx.send(7);
    }));
    assert_eq!(rx.await, Ok(7));
}

/// The image config fixture yields a valid KmsPort config: canonical passphrase key, rendered policy, own ARN prefix.
#[test]
fn config_from_the_image() {
    let cfg = crate::config::BoxConfig::from_json(include_bytes!(
        "../../../tests/fixtures/box-config.dev.json"
    ))
    .expect("dev fixture");
    let c = IntakeKmsConfig::from_config(&cfg).unwrap();
    assert!(c.exchange_key_policy.contains(&cfg.aws.key_admin_role_arn));
    assert!(BoxKms::from_config(NoKms, Checks, &cfg).is_ok());
    let ic = intake_config(&cfg);
    assert_eq!(ic.door_ips, cfg.door_egress_ips);
    assert_eq!(
        ic.kms_key_arn_prefix,
        format!("arn:aws:kms:{}:{}:key/", cfg.aws.region, cfg.aws.account_id)
    );
}

/// After a restart, a seeded key that was created but never stored still counts as pending, so a new
/// bring-your-own key is refused; once the store shows its chain, it doesn't, and its statement no longer resumes.
/// A store read error is Busy.
#[test]
fn seeded_unstored_key_is_pending() {
    let (r, ledger) = recorder();
    let a = h("a");
    let c = claim(&r, &a);
    block_on(r.intake_create_key(Some(ARN), REQ, NONCE, &c)).unwrap();
    let (g, _, _) = guard();
    g.seed(&verified(&ledger), &Versions::all_on().snap());
    assert_eq!(
        begin(&g, &h("b"), KeyIntake::BringYourOwn),
        Err(GuardError::Refused(StatementRefusal::KeyPending))
    );

    let (g, store2, _) = guard();
    g.seed(&verified(&ledger), &Versions::all_on().snap());
    let kr = keys_intake::records::key_ref_of(ARN);
    lock(&store2.0).insert(
        kr,
        StoredKey {
            status: KeyStatus::Active,
            owner: owner(),
        },
    );
    assert_eq!(
        begin(&g, &h("b"), KeyIntake::BringYourOwn),
        Ok(IntakeBegin::Fresh)
    );
    assert_eq!(
        begin(&g, &a, KeyIntake::BringYourOwn),
        Err(GuardError::Refused(StatementRefusal::NonceReused))
    );
}

struct DownStore;
impl StoredKeys for DownStore {
    async fn stored(&self, _: &KeyRef) -> Result<Option<StoredKey>, StoreError> {
        Err(StoreError::Unavailable("S3 down".into()))
    }
}

#[test]
fn unreadable_store_is_busy() {
    let (r, ledger) = recorder();
    let c = claim(&r, &h("a"));
    block_on(r.intake_create_key(Some(ARN), REQ, NONCE, &c)).unwrap();
    let g = BoxIntakeGuard::new(DownStore, Arc::new(Index::default()));
    g.seed(&verified(&ledger), &Versions::all_on().snap());
    let r = block_on(g.begin(&h("b"), &owner(), KeyIntake::BringYourOwn, now()));
    assert_eq!(r, Ok(IntakeBegin::Busy));
}

/// A key being removed never resumes its intake statement.
#[test]
fn removed_key_never_resumes() {
    let (r, _) = recorder();
    let g = seeded();
    let s = h("s");
    begin(&g, &s, KeyIntake::Pasted).unwrap();
    let c = claim(&r, &s);
    block_on(g.creating(&s, &c)).unwrap();
    block_on(g.created(&s, ARN, &c)).unwrap();
    g.end(&s);
    g.removing(ARN, &owner());
    assert_eq!(
        begin(&g, &s, KeyIntake::Pasted),
        Err(GuardError::Refused(StatementRefusal::NonceReused))
    );
}

struct StoppedStore;
impl StoredKeys for StoppedStore {
    async fn stored(&self, _: &KeyRef) -> Result<Option<StoredKey>, StoreError> {
        Err(StoreError::Stopped)
    }
}

/// A stopped key chain is a definite refusal (ChainStopped) for its own statement, not Busy forever,
/// and doesn't hold the owner's other intakes back.
#[test]
fn stopped_chain_is_chain_stopped() {
    let (r, ledger) = recorder();
    let a = h("a");
    let c = claim(&r, &a);
    block_on(r.intake_create_key(Some(ARN), REQ, NONCE, &c)).unwrap();
    let g = BoxIntakeGuard::new(StoppedStore, Arc::new(Index::default()));
    g.seed(&verified(&ledger), &Versions::all_on().snap());
    let got = block_on(g.begin(&a, &owner(), KeyIntake::BringYourOwn, now()));
    assert_eq!(
        got,
        Err(GuardError::Refused(StatementRefusal::ChainStopped))
    );
    let got = block_on(g.begin(&h("b"), &owner(), KeyIntake::BringYourOwn, now()));
    assert_eq!(got, Ok(IntakeBegin::Fresh));
    let kr = keys_intake::records::key_ref_of(ARN);
    assert_eq!(
        block_on(g.stored_status(&kr)),
        Err(GuardError::Refused(StatementRefusal::ChainStopped))
    );
}

// ---------------------------------------------------------------------------------------------------------------
// account_for
// ---------------------------------------------------------------------------------------------------------------

fn data_key() -> PassphraseDataKey {
    PassphraseDataKey {
        plaintext: vec![5u8; 32].into(),
        encrypted_data_key: b"edk".to_vec(),
        kms_key_arn: ARN2.into(),
    }
}

/// Decrypt answers per `mode`: 0 the right data key, 1 a refusal, 2 throttled, 3 a lost answer, 4 never sent.
struct DecryptKms(u8);
impl IntakeKms for DecryptKms {
    async fn create_key(
        &self,
        _: &str,
        _: &str,
        _: bool,
        _: &str,
        _: &[(String, String)],
        _: &str,
    ) -> Result<(String, String), CallError> {
        unreachable!()
    }
    async fn get_public_key(&self, _: &str, _: &str) -> Result<(Vec<u8>, String), CallError> {
        unreachable!()
    }
    async fn get_parameters_for_import(
        &self,
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<(Vec<u8>, Vec<u8>, String), CallError> {
        unreachable!()
    }
    async fn import_key_material(
        &self,
        _: &str,
        _: &[u8],
        _: &[u8],
        _: &str,
    ) -> Result<String, CallError> {
        unreachable!()
    }
    async fn schedule_key_deletion(&self, _: &str, _: &str) -> Result<String, CallError> {
        unreachable!()
    }
    async fn generate_mac(
        &self,
        _: &str,
        _: &str,
        _: &[u8],
        _: &str,
    ) -> Result<(Vec<u8>, String), CallError> {
        unreachable!()
    }
    async fn passphrase_data_key(
        &self,
        _: &str,
        _: &[(String, String)],
        _: &str,
    ) -> Result<(PassphraseDataKey, String), CallError> {
        unreachable!()
    }
    async fn decrypt_passphrase_data_key(
        &self,
        arn: &str,
        edk: &[u8],
        ctx: &[(String, String)],
        _: &str,
    ) -> Result<(PassphraseDataKey, String), CallError> {
        // Always the image's passphrase key and the key's own context.
        assert_eq!((arn, edk), (ARN2, &b"edk"[..]));
        assert_eq!(
            ctx,
            keys_intake::seal::kms_context(&keys_intake::records::key_ref_of(ARN)).as_slice()
        );
        match self.0 {
            0 => Ok((data_key(), REQ.into())),
            1 => Err(aws(400, "AccessDeniedException", Some(REQ))),
            2 => Err(aws(400, "ThrottlingException", Some(REQ))),
            3 => Err(CallError::Transport(TransportError::MaybeSent(
                "cut".into(),
            ))),
            _ => Err(CallError::Transport(TransportError::NotSent(
                "no session".into(),
            ))),
        }
    }
    async fn describe_key_state(&self, _: &str, _: &str) -> Result<String, CallError> {
        unreachable!()
    }
}

struct Records(Result<Option<pb_formats::keys::KeyRecord>, StoreError>);
impl KeyRecords for Records {
    async fn newest(&self, _: &KeyRef) -> Result<Option<pb_formats::keys::KeyRecord>, StoreError> {
        self.0.clone()
    }
}

fn tenant() -> TenantId {
    h("tenant")
}

fn key_record(passphrase: bool) -> pb_formats::keys::KeyRecord {
    let kr = keys_intake::records::key_ref_of(ARN);
    pb_formats::keys::KeyRecord {
        host_tenant: None,
        exchange_host: None,
        canary_role: None,
        v: 1,
        key_ref: kr.clone(),
        kms_key_arn: ARN.into(),
        seq: 2,
        prev_hash: Some(h("prev")),
        owner: owner(),
        exchange: pb_formats::Exchange::Okx,
        exchange_key_id: Some("okx-key-1".into()),
        key_spec: pb_formats::KeySpec::HmacSha256,
        intake: KeyIntake::Pasted,
        tenant: Some(tenant()),
        status: KeyStatus::Active,
        verification: None,
        cause: h("cause"),
        at: T0,
        passphrase: passphrase.then(|| {
            keys_intake::seal::seal_passphrase(&data_key(), &kr, b"okx passphrase").unwrap()
        }),
        public_key: None,
    }
}

fn accounts(
    mode: u8,
    rec: Result<Option<pb_formats::keys::KeyRecord>, StoreError>,
) -> (BoxAccounts<DecryptKms, Records, R>, Arc<MemoryLedger>) {
    let (r, ledger) = recorder();
    (
        BoxAccounts::new(Arc::new(DecryptKms(mode)), Records(rec), r, ARN2.into()),
        ledger,
    )
}

fn account(
    a: &BoxAccounts<DecryptKms, Records, R>,
) -> Result<box_ex_core::ports::Account, RefusalReason> {
    block_on(a.account_for(
        &tenant(),
        &keys_intake::records::key_ref_of(ARN),
        Some("pb-1"),
    ))
}

/// An active, attached key with a sealed passphrase gives the Account; the Decrypt is recorded in the
/// tenant's stream with the order's request id and its nonce.
#[test]
fn account_for_opens_the_passphrase() {
    let (a, ledger) = accounts(0, Ok(Some(key_record(true))));
    let acct = account(&a).unwrap();
    assert_eq!(acct.api_key, "okx-key-1");
    assert_eq!(
        acct.passphrase.as_deref().map(String::as_str),
        Some("okx passphrase")
    );
    match acct.key {
        box_ex_core::ports::SigningKey::Kms { key_arn, kind } => {
            assert_eq!(
                (key_arn.as_str(), kind),
                (ARN, box_ex_core::ports::KeyKind::Hmac)
            );
        }
        _ => panic!("not a KMS key"),
    }
    let recs = ledger.records();
    assert_eq!(recs.len(), 1);
    let r = &recs[0].0;
    assert_eq!(
        (r.tenant.as_ref(), r.identity.as_ref()),
        (Some(&tenant()), None)
    );
    match &r.body {
        RecordBody::KmsCall {
            op: KmsOp::Decrypt,
            aws_request_id,
            order_request_id,
            key_ref,
            ..
        } => {
            assert_eq!(aws_request_id, REQ);
            assert_eq!(order_request_id.as_deref(), Some("pb-1"));
            assert_eq!(
                key_ref.as_ref(),
                Some(&keys_intake::records::key_ref_of(ARN))
            );
        }
        b => panic!("{b:?}"),
    }
    // No passphrase: no KMS call, no record.
    let (a, ledger) = accounts(1, Ok(Some(key_record(false))));
    assert!(account(&a).unwrap().passphrase.is_none());
    assert!(ledger.records().is_empty());
}

/// Refusals: not found / stopped / not active → KeyNotActive; another tenant → KeyNotAttached; unreadable →
/// S3Unavailable; a record for another key → Internal.
#[test]
fn account_for_refusals() {
    let r = |rec| account(&accounts(0, rec).0).err();
    assert_eq!(r(Ok(None)), Some(RefusalReason::KeyNotActive));
    assert_eq!(
        r(Err(StoreError::Stopped)),
        Some(RefusalReason::KeyNotActive)
    );
    assert_eq!(
        r(Err(StoreError::Unavailable("s3".into()))),
        Some(RefusalReason::S3Unavailable)
    );
    let mut k = key_record(false);
    k.status = KeyStatus::PendingVerification;
    assert_eq!(r(Ok(Some(k))), Some(RefusalReason::KeyNotActive));
    let mut k = key_record(false);
    k.tenant = Some(h("other"));
    assert_eq!(r(Ok(Some(k))), Some(RefusalReason::KeyNotAttached));
    let mut k = key_record(false);
    k.tenant = None;
    assert_eq!(r(Ok(Some(k))), Some(RefusalReason::KeyNotAttached));
    let mut k = key_record(false);
    k.kms_key_arn = ARN2.into();
    assert_eq!(r(Ok(Some(k))), Some(RefusalReason::Internal));
}

/// A KMS refusal is Internal (AWS settings fault, alarm), throttling KmsUnavailable, both
/// recorded with the request id; a lost answer is recorded with "" and is KmsUnavailable; a failed record write is
/// LedgerUnavailable and the passphrase is never returned.
#[test]
fn account_for_kms_faults() {
    for (mode, want, id) in [
        (1, RefusalReason::Internal, REQ),
        (2, RefusalReason::KmsUnavailable, REQ),
        (3, RefusalReason::KmsUnavailable, ""),
    ] {
        let (a, ledger) = accounts(mode, Ok(Some(key_record(true))));
        assert_eq!(account(&a).err(), Some(want.clone()), "mode {mode}");
        match &ledger.records()[0].0.body {
            RecordBody::KmsCall { aws_request_id, .. } => assert_eq!(aws_request_id, id),
            b => panic!("{b:?}"),
        }
    }
    let (a, ledger) = accounts(0, Ok(Some(key_record(true))));
    ledger.set_failing(true);
    assert_eq!(account(&a).err(), Some(RefusalReason::LedgerUnavailable));
}

#[test]
fn canonical_kms_key_arns_in_any_account() {
    assert!(is_canonical_kms_key_arn(ARN));
    assert!(is_canonical_kms_key_arn(
        "arn:aws:kms:us-east-1:999999999999:key/1234abcd-12ab-34cd-56ef-1234567890ab"
    ));
    for bad in [
        "arn:aws:kms:eu-central-1:111122223333:alias/x",
        "arn:aws:kms:eu-central-1:11112222333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
        "arn:aws-us-gov:kms:us-gov-west-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
        "arn:aws:kms:eu-central-1:111122223333:key/mrk-0123456789abcdef0123456789abcdef",
    ] {
        assert!(!is_canonical_kms_key_arn(bad), "{bad}");
    }
}

/// A Decrypt that never left the box gets no record and is KmsUnavailable; another tenant's key is
/// KeyNotAttached whatever its status.
#[test]
fn account_for_unsent_decrypt_is_unrecorded() {
    let (a, ledger) = accounts(4, Ok(Some(key_record(true))));
    assert_eq!(account(&a).err(), Some(RefusalReason::KmsUnavailable));
    assert!(ledger.records().is_empty());
    let mut k = key_record(false);
    k.status = KeyStatus::PendingVerification;
    k.tenant = Some(h("other"));
    assert_eq!(
        account(&accounts(0, Ok(Some(k))).0).err(),
        Some(RefusalReason::KeyNotAttached)
    );
}

// ---------------------------------------------------------------------------------------------------------------
// IntakeApi pieces: routing, settings-check errors, the owner-key index
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn statements_route_by_body() {
    use pb_formats::statement::StatementBody as B;
    let k = h("k");
    assert_eq!(
        route(&B::RemoveKey { key_ref: k.clone() }),
        Route::Apply(k.clone())
    );
    assert_eq!(
        route(&B::AttachToTenant {
            key_ref: k.clone(),
            tenant: h("t")
        }),
        Route::Apply(k)
    );
    assert_eq!(
        route(&B::RuleBookVersion {
            tenant: None,
            version: 1,
            rulebook_hash: h("rb")
        }),
        Route::NotHere
    );
}

/// A canary identity may only connect and remove keys; everything else is refused up front.
#[test]
fn canary_signs_only_connect_and_remove() {
    use pb_formats::statement::{Statement, StatementBody as B};
    let k = h("k");
    let st = |body| Statement {
        v: pb_formats::FORMAT_VERSION,
        identity: owner(),
        keys_host: "keys.example".into(),
        issued_at: 0,
        nonce: pb_formats::B64u::encode(&[1; 16]),
        body,
    };
    let refused = Some(statement_refused(StatementRefusal::NotAllowedForIdentity));
    let remove = st(B::RemoveKey { key_ref: k.clone() });
    assert_eq!(canary_refusal(true, &remove), None);
    let connect = |intake| {
        st(B::ConnectKey {
            tenant: None,
            exchange_host: None,
            canary_role: None,
            exchange: pb_formats::common::Exchange::Bybit,
            intake,
            key_spec: pb_formats::common::KeySpec::HmacSha256,
            exchange_key_id: Some("id".into()),
            label: None,
        })
    };
    use pb_formats::statement::KeyIntake;
    assert_eq!(canary_refusal(true, &connect(KeyIntake::Pasted)), None);
    assert_eq!(
        canary_refusal(true, &connect(KeyIntake::BringYourOwn)),
        refused
    );
    for body in [
        B::AttachToTenant {
            key_ref: k.clone(),
            tenant: h("t"),
        },
        B::DetachFromTenant {
            key_ref: k.clone(),
            tenant: h("t"),
        },
        B::RuleBookVersion {
            tenant: None,
            version: 1,
            rulebook_hash: h("rb"),
        },
    ] {
        assert_eq!(canary_refusal(true, &st(body.clone())), refused, "{body:?}");
        assert_eq!(canary_refusal(false, &st(body)), None);
    }
}

/// A failed settings read is transient (503); a mismatch is a refusal (Internal + alarm).
#[test]
fn settings_check_errors() {
    let e = aws_check_error(box_awsrules::check::Refusal::PolicyMismatch {
        kind: "exchange-key",
        arn: ARN.into(),
        deployed_sha256: "a".into(),
        expected_sha256: "b".into(),
    });
    assert_eq!(e.kind, KmsErrorKind::Refused);
}

type Reply = Result<(u16, Vec<u8>), String>;

struct Script(Mutex<std::collections::VecDeque<Reply>>);
impl crate::startup::LedgerClient for Script {
    async fn get(&self, _: &str) -> Reply {
        panic!("the index only posts")
    }
    async fn post(&self, path: &str, _: &[u8]) -> Reply {
        assert_eq!(path, BOX_KEYS_QUERY);
        lock(&self.0).pop_front().expect("no more pages")
    }
}

/// One verified page with `owner`'s key heads for `keys`.
fn key_heads_page(keys: &[KeyRef], next: Option<&str>) -> Reply {
    let (r, ledger) = recorder();
    for k in keys {
        block_on(r.commit(
            None,
            Some(owner()),
            RecordBody::StatementAccepted {
                statement_hash: h("st"),
                identity: owner(),
                statement_kind: "connect_key".into(),
                head: Some(pb_formats::record::RecordHead {
                    chain: "key".into(),
                    id: k.clone(),
                    seq: 1,
                }),
                backfilled: false,
            },
        ))
        .unwrap();
    }
    let page = pb_formats::api::BoxKeysResponse {
        v: pb_formats::FORMAT_VERSION,
        signers: vec![test_signer(&key(), PCR0)],
        records: ledger.records().into_iter().map(|(r, _)| r).collect(),
        next_cursor: next.map(str::to_owned),
    };
    Ok((200, serde_json::to_vec(&page).unwrap()))
}

fn index(replies: Vec<Reply>, store: Arc<Store>) -> BoxOwnerKeys<Script, AttestedPins, Arc<Store>> {
    BoxOwnerKeys::new(
        Arc::new(Script(Mutex::new(replies.into()))),
        Arc::new(AttestedPins::of(&[(&key(), PCR0)])),
        store,
    )
}

fn stored_as(store: &Store, k: &KeyRef, status: KeyStatus) {
    lock(&store.0).insert(
        k.clone(),
        StoredKey {
            status,
            owner: owner(),
        },
    );
}

/// Every page is read and verified; only stored PendingVerification keys of this owner count.
#[test]
fn owner_index_reads_every_page() {
    let store = Arc::new(Store::default());
    let (a, b, c) = (h("a"), h("b"), h("c"));
    stored_as(&store, &a, KeyStatus::PendingVerification);
    stored_as(&store, &b, KeyStatus::Active);
    stored_as(&store, &c, KeyStatus::PendingVerification);
    let idx = index(
        vec![
            key_heads_page(&[a.clone(), b], Some("p2")),
            key_heads_page(std::slice::from_ref(&c), None),
        ],
        store,
    );
    assert_eq!(block_on(idx.pending_keys(&owner())), Ok(vec![a, c]));
}

/// Fail closed (Busy): an HTTP error, an unverifiable page, a repeated cursor, an unreadable store.
#[test]
fn owner_index_fails_closed() {
    let store = Arc::new(Store::default());
    let a = h("a");
    stored_as(&store, &a, KeyStatus::PendingVerification);
    assert!(
        block_on(index(vec![Ok((503, vec![]))], store.clone()).pending_keys(&owner())).is_err()
    );
    // A signer the pins don't know.
    let mut bad = key_heads_page(std::slice::from_ref(&a), None).unwrap().1;
    let mut page: pb_formats::api::BoxKeysResponse = serde_json::from_slice(&bad).unwrap();
    page.signers = vec![test_signer(
        &RecordKey::from_seed(&[9u8; 32]).unwrap(),
        PCR0,
    )];
    bad = serde_json::to_vec(&page).unwrap();
    assert!(block_on(index(vec![Ok((200, bad))], store.clone()).pending_keys(&owner())).is_err());
    let rep = vec![
        key_heads_page(std::slice::from_ref(&a), Some("x")),
        key_heads_page(std::slice::from_ref(&a), Some("x")),
    ];
    assert!(block_on(index(rep, store).pending_keys(&owner())).is_err());
    assert!(block_on(
        BoxOwnerKeys::new(
            Arc::new(Script(Mutex::new(vec![key_heads_page(&[a], None)].into()))),
            Arc::new(AttestedPins::of(&[(&key(), PCR0)])),
            DownStore,
        )
        .pending_keys(&owner())
    )
    .is_err());
}

// ---------------------------------------------------------------------------------------------------------------
// Seed loader
// ---------------------------------------------------------------------------------------------------------------

struct IntakeScript(Mutex<std::collections::VecDeque<Reply>>);
impl crate::startup::LedgerClient for IntakeScript {
    async fn get(&self, _: &str) -> Reply {
        panic!("the loader only posts")
    }
    async fn post(&self, path: &str, body: &[u8]) -> Reply {
        assert_eq!(path, BOX_INTAKE_QUERY);
        let q: pb_formats::api::BoxIntakeQuery = serde_json::from_slice(body).unwrap();
        assert_eq!(q.since_ms, 1234);
        lock(&self.0).pop_front().expect("no more pages")
    }
}

fn intake_page(records: Vec<BoxRecord>, next: Option<&str>) -> Reply {
    intake_page_skipping(records, next, 0)
}

fn intake_page_skipping(records: Vec<BoxRecord>, next: Option<&str>, skipped: u32) -> Reply {
    let page = pb_formats::api::BoxIntakeResponse {
        v: pb_formats::FORMAT_VERSION,
        signers: vec![test_signer(&key(), PCR0)],
        records,
        skipped_streams: skipped,
        next_cursor: next.map(str::to_owned),
    };
    Ok((200, serde_json::to_vec(&page).unwrap()))
}

fn load(replies: Vec<Reply>) -> Result<(Vec<VerifiedRecord>, u32), String> {
    block_on(fetch_intake_records(
        &IntakeScript(Mutex::new(replies.into())),
        &AttestedPins::of(&[(&key(), PCR0)]),
        &Mutex::new(SignerCache::new()),
        1234,
    ))
}

/// Records from several identity streams, over pages, each verified against its own stream, seed the
/// guard (Resume after a restart).
#[test]
fn seed_loader_reads_every_page_per_stream() {
    let (r, ledger) = recorder();
    let s = h("s");
    let c = claim(&r, &s);
    block_on(r.intake_create_key(Some(ARN), REQ, NONCE, &c)).unwrap();
    let other = h("someone else");
    block_on(r.intake_started(h("t"), other.clone())).unwrap();
    let all: Vec<BoxRecord> = ledger.records().into_iter().map(|(r, _)| r).collect();
    let got = load(vec![
        intake_page(all[..1].to_vec(), Some("p2")),
        intake_page(all[1..].to_vec(), None),
    ])
    .unwrap()
    .0;
    assert_eq!(got.len(), 3);
    let (g, _, _) = guard();
    g.seed(&got, &Versions::all_on().snap());
    assert!(matches!(
        block_on(g.begin(&s, &owner(), KeyIntake::Pasted, now())),
        Ok(IntakeBegin::Resume { .. })
    ));
}

/// Fail closed: HTTP error, a record filed in no identity stream, a record moved to another stream, an unknown
/// signer, no progress.
#[test]
fn seed_loader_fails_closed() {
    let (r, ledger) = recorder();
    let _ = claim(&r, &h("s"));
    let rec: BoxRecord = ledger.records()[0].0.clone();
    assert!(load(vec![Ok((503, vec![]))]).is_err());
    let mut orphan = rec.clone();
    orphan.identity = None;
    assert!(load(vec![intake_page(vec![orphan], None)]).is_err());
    let mut moved = rec.clone();
    moved.identity = Some(h("elsewhere"));
    assert!(load(vec![intake_page(vec![moved], None)]).is_err());
    let mut page: pb_formats::api::BoxIntakeResponse =
        serde_json::from_slice(&intake_page(vec![rec.clone()], None).unwrap().1).unwrap();
    page.signers = vec![test_signer(
        &RecordKey::from_seed(&[9u8; 32]).unwrap(),
        PCR0,
    )];
    assert!(load(vec![Ok((200, serde_json::to_vec(&page).unwrap()))]).is_err());
    assert!(load(vec![
        intake_page(vec![rec.clone()], Some("x")),
        intake_page(vec![rec], Some("x"))
    ])
    .is_err());
}

/// Short and empty pages with a cursor are followed; skipped shredded streams are counted, never a
/// failure; a ledger can't walk the box through fresh empty cursors forever.
#[test]
fn paging_and_skipped_streams() {
    let (r, ledger) = recorder();
    let _ = claim(&r, &h("s"));
    let rec: BoxRecord = ledger.records()[0].0.clone();
    let (got, skipped) = load(vec![
        intake_page_skipping(vec![], Some("p1"), 2),
        intake_page_skipping(vec![rec], None, 1),
    ])
    .unwrap();
    assert_eq!((got.len(), skipped), (1, 3));
    let endless: Vec<Reply> = (0..=MAX_EMPTY_PAGES)
        .map(|i| intake_page(vec![], Some(&format!("c{i}"))))
        .collect();
    assert!(load(endless).is_err());
}

/// For the owner index too: an empty page with a cursor is followed.
#[test]
fn owner_index_follows_empty_pages() {
    let store = Arc::new(Store::default());
    let a = h("a");
    stored_as(&store, &a, KeyStatus::PendingVerification);
    let idx = index(
        vec![
            key_heads_page(&[], Some("p1")),
            key_heads_page(std::slice::from_ref(&a), None),
        ],
        store,
    );
    assert_eq!(block_on(idx.pending_keys(&owner())), Ok(vec![a]));
}

// ---------------------------------------------------------------------------------------------------------------
// /v1/statements ordering (GEN-6) and repeats
// ---------------------------------------------------------------------------------------------------------------

use std::sync::atomic::{AtomicUsize, Ordering};

fn signed_with(body: serde_json::Value) -> pb_formats::statement::SignedStatement {
    serde_json::from_value(serde_json::json!({
        "statement": {"v": 1, "identity": owner(), "keys_host": "keys.example.org",
            "issued_at": T0, "nonce": "AAAAAAAAAAAAAAAAAAAAAA", "body": body},
        "assertion": {"credential_id": "AA", "authenticator_data": "AA", "client_data_json": "AA",
            "signature": "AA", "user_handle": null}
    }))
    .expect("statement fixture")
}

/// A preflight that refuses with `refusal` (None: passes), counting its calls.
struct FakePreflight(Option<StatementRefusal>, AtomicUsize);
impl keys_intake::ports::StatementPreflight for FakePreflight {
    async fn preflight(
        &self,
        _: &pb_formats::statement::SignedStatement,
        owner: &IdentityId,
        _: TrustedNow,
    ) -> Result<(), keys_intake::ports::PreflightError> {
        // Always against the signer's own identity.
        assert_eq!(owner, &self::owner());
        self.1.fetch_add(1, Ordering::SeqCst);
        match &self.0 {
            Some(r) => Err(keys_intake::ports::PreflightError::Refused(r.clone())),
            None => Ok(()),
        }
    }
}

/// Counts key lookups; knows no key.
#[derive(Default)]
struct CountingKeys(AtomicUsize);
impl KeyRecords for CountingKeys {
    async fn newest(&self, _: &KeyRef) -> Result<Option<pb_formats::keys::KeyRecord>, StoreError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(None)
    }
}

/// GEN-6: for every key statement the assertion is judged first: a docs-origin assertion is origin_mismatch and a
/// foreign credential unknown_credential, never a key/owner refusal, and no key is looked up. Only a statement whose
/// assertion passes reaches the key lookup (and then NotAllowedForIdentity for an unknown key).
#[test]
fn formats_gen_6_key_statements_judge_the_assertion_first() {
    let k = h("k");
    let bodies = [
        (
            serde_json::json!({"kind": "connect_key", "exchange": "okx", "intake": "pasted",
                "key_spec": "hmac_sha256", "exchange_key_id": "id-1", "label": null}),
            None,
        ),
        (
            serde_json::json!({"kind": "replace_key", "key_ref": k, "intake": "pasted",
                "key_spec": "hmac_sha256", "exchange_key_id": "id-2"}),
            Some(k.clone()),
        ),
        (
            serde_json::json!({"kind": "remove_key", "key_ref": k}),
            Some(k.clone()),
        ),
    ];
    for (body, key_ref) in bodies {
        let signed = signed_with(body);
        for refusal in [
            StatementRefusal::OriginMismatch,
            StatementRefusal::UnknownCredential,
        ] {
            let pre = FakePreflight(Some(refusal.clone()), AtomicUsize::new(0));
            let keys = CountingKeys::default();
            let got = block_on(judged_key_target(
                &pre,
                &keys,
                &signed,
                key_ref.as_ref(),
                now(),
            ));
            match got {
                Err(Ok(pb_formats::api::StatementOutcome::Refused { refusal: r })) => {
                    assert_eq!(r, refusal)
                }
                other => panic!("{other:?}"),
            }
            assert_eq!(
                keys.0.load(Ordering::SeqCst),
                0,
                "no key lookup before the assertion"
            );
        }
        // Control: a passing assertion reaches the lookup (an unknown key is then NotAllowedForIdentity).
        let pre = FakePreflight(None, AtomicUsize::new(0));
        let keys = CountingKeys::default();
        let got = block_on(judged_key_target(
            &pre,
            &keys,
            &signed,
            key_ref.as_ref(),
            now(),
        ));
        match (&key_ref, got) {
            (None, Ok(None)) => assert_eq!(keys.0.load(Ordering::SeqCst), 0),
            (Some(_), Err(Ok(pb_formats::api::StatementOutcome::Refused { refusal }))) => {
                assert_eq!(refusal, StatementRefusal::NotAllowedForIdentity);
                assert_eq!(keys.0.load(Ordering::SeqCst), 1);
            }
            (_, other) => panic!("{other:?}"),
        }
        assert_eq!(pre.1.load(Ordering::SeqCst), 1);
    }
}

/// A passkey statement already in the chain (same statement, or a fresh assertion over it: the outcome
/// depends only on the statement) gets its original Accepted, head identity/<id>/<seq of its cause>. In
/// submit_statement this answer returns before submit_passkey_statement (the replay claim) and append_identity (the
/// write), right after the signature check.
#[test]
fn a_resubmitted_passkey_statement_gets_its_original_outcome() {
    let signed = signed_with(
        serde_json::json!({"kind": "add_passkey", "credential_id": "AQ",
        "cose_public_key": "AQ"}),
    );
    assert!(
        original_passkey_outcome(&signed, None, signed.statement.issued_at).is_none(),
        "not in the chain: no shortcut"
    );
    let statement_hash = signed.statement.hash().unwrap();
    let expected_body = RecordBody::StatementAccepted {
        statement_hash: statement_hash.clone(),
        identity: owner(),
        statement_kind: "add_passkey".into(),
        head: Some(pb_formats::record::RecordHead {
            chain: keys_passkeys::CHAIN_IDENTITY.into(),
            id: owner(),
            seq: 3,
        }),
        backfilled: false,
    };
    let want = pb_formats::api::StatementOutcome::Accepted {
        statement_hash,
        record_hash: pb_formats::canonical::canonical_hash(&expected_body).unwrap(),
        key_ref: None,
        public_key: None,
    };
    assert_eq!(
        original_passkey_outcome(&signed, Some(3), signed.statement.issued_at).unwrap(),
        Ok(want.clone())
    );
    // A fresh assertion over the same statement: same outcome.
    let mut again = signed.clone();
    again.assertion.signature = pb_formats::B64u::encode(b"another signature");
    assert_eq!(
        original_passkey_outcome(&again, Some(3), signed.statement.issued_at).unwrap(),
        Ok(want.clone())
    );
}

// The ±5 min issued_at check runs before the repeat answer. A resubmission at exactly 5 min
// still gets its original outcome; past that, StatementExpired (also when it isn't in the chain), never Accepted.
#[test]
fn an_old_resubmission_is_expired_never_its_original_outcome() {
    let signed = signed_with(
        serde_json::json!({"kind": "add_passkey", "credential_id": "AQ",
        "cose_public_key": "AQ"}),
    );
    let at = signed.statement.issued_at;
    let skew = keys_passkeys::STATEMENT_SKEW_MS;
    let expired = Some(Ok(pb_formats::api::StatementOutcome::Refused {
        refusal: StatementRefusal::StatementExpired,
    }));
    assert!(matches!(
        original_passkey_outcome(&signed, Some(3), at + skew),
        Some(Ok(pb_formats::api::StatementOutcome::Accepted { .. }))
    ));
    for now in [at + skew + 1, at - skew - 1, at + 30 * 24 * 3_600_000] {
        assert_eq!(
            original_passkey_outcome(&signed, Some(3), now),
            expired,
            "now {now}"
        );
        assert_eq!(
            original_passkey_outcome(&signed, None, now),
            expired,
            "not in the chain, now {now}"
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Key checks
// ---------------------------------------------------------------------------------------------------------------

const DOOR: &str = "203.0.113.10";

/// The key check's ports around keys-intake's real `checked_record` and a real box-signed KeyCheck record.
struct FakeChecks {
    current: Mutex<Option<pb_formats::keys::KeyRecord>>,
    answer: pb_formats::keys::KeyVerification,
    recorder: Arc<R>,
    ledger: Arc<MemoryLedger>,
    writes: AtomicUsize,
    asked: AtomicUsize,
    canary: Vec<IdentityId>,
    /// Why its server is not approved, if it is not.
    not_approved: Mutex<Option<&'static str>>,
    /// The exchange is unreachable.
    down: bool,
}

impl KeyCheckOps for FakeChecks {
    async fn current(&self, _: &KeyRef) -> Result<Option<pb_formats::keys::KeyRecord>, String> {
        Ok(lock(&self.current).clone())
    }
    async fn check_server(
        &self,
        k: &pb_formats::keys::KeyRecord,
    ) -> Result<box_ex_core::host::KeyServer, NoCheckServer> {
        match *lock(&self.not_approved) {
            Some(why) => Err(NoCheckServer::NotApproved(why)),
            None => Ok(crate::adapters::exchange::approved(k.exchange, GOOD)),
        }
    }
    async fn ask_exchange(
        &self,
        _: &pb_formats::keys::KeyRecord,
        to: box_ex_core::host::KeyServer,
    ) -> Result<pb_formats::keys::KeyVerification, IntakeError> {
        assert_eq!(to.host(), GOOD);
        self.asked.fetch_add(1, Ordering::SeqCst);
        if self.down {
            return Err(IntakeError::s3("down"));
        }
        Ok(self.answer.clone())
    }
    async fn record_check(
        &self,
        c: &pb_formats::keys::KeyRecord,
        v: pb_formats::keys::KeyVerification,
    ) -> Result<BoxRecord, String> {
        self.recorder
            .key_check(
                c.key_ref.clone(),
                v,
                c.exchange_key_id.as_ref().ok_or("no id")?,
                c.seq,
                Some(c.owner.clone()),
            )
            .await
            .map(|x| x.record)
            .map_err(|e| e.to_string())
    }
    fn next_version(
        &self,
        c: &pb_formats::keys::KeyRecord,
        check: &BoxRecord,
        now: TrustedNow,
    ) -> Result<keys_intake::Prepared, IntakeError> {
        let (file, accepted) =
            keys_intake::records::checked_record(c, check, &[DOOR.to_string()], now)?;
        Ok(keys_intake::Prepared {
            file,
            accepted,
            public_key: None,
        })
    }
    fn write(&self, p: &keys_intake::Prepared, _: TrustedNow) -> WriteFuture<'_> {
        self.writes.fetch_add(1, Ordering::SeqCst);
        *lock(&self.current) = Some(p.file.record.clone());
        Box::pin(async { Ok(()) })
    }
    fn expect_refused(&self, key: &pb_formats::keys::KeyRecord) -> bool {
        self.canary.contains(&key.owner)
            && pb_formats::keys::CanaryRole::expects_refused(key.canary_role)
    }
    fn verdict(&self, v: &pb_formats::keys::KeyVerification) -> KeyStatus {
        keys_intake::records::verification_status(v, &[DOOR.to_string()])
    }
}

fn pending_key() -> pb_formats::keys::KeyRecord {
    pb_formats::keys::KeyRecord {
        host_tenant: None,
        exchange_host: None,
        canary_role: None,
        v: 1,
        key_ref: keys_intake::records::key_ref_of(ARN),
        kms_key_arn: ARN.into(),
        seq: 2,
        prev_hash: Some(h("prev")),
        owner: owner(),
        exchange: pb_formats::Exchange::Bybit,
        exchange_key_id: Some("mock-key-1".into()),
        key_spec: pb_formats::KeySpec::HmacSha256,
        intake: KeyIntake::Pasted,
        tenant: Some(h("tenant")),
        status: KeyStatus::PendingVerification,
        verification: None,
        cause: h("cause"),
        at: T0 - 10,
        passphrase: None,
        public_key: None,
    }
}

fn verification(trade_only: bool, withdrawals_disabled: bool) -> pb_formats::keys::KeyVerification {
    pb_formats::keys::KeyVerification {
        source_ip_refused: false,
        trade_only,
        withdrawals_disabled,
        ip_restricted: Some(true),
        ip_locked_to: vec![DOOR.into()],
        checked_at: T0,
    }
}

fn checks(answer: pb_formats::keys::KeyVerification) -> FakeChecks {
    let (recorder, ledger) = recorder();
    FakeChecks {
        current: Mutex::new(Some(pending_key())),
        answer,
        recorder,
        ledger,
        writes: AtomicUsize::new(0),
        asked: AtomicUsize::new(0),
        canary: vec![],
        not_approved: Mutex::default(),
        down: false,
    }
}

/// A pending key whose exchange reports trade-only, withdrawals off and the door IP lock becomes
/// Active through a box-signed KeyCheck naming the checked seq; a re-check with the same answer writes nothing more.
#[test]
fn a_good_check_activates_the_key() {
    let f = checks(verification(true, true));
    let k = keys_intake::records::key_ref_of(ARN);
    let got = block_on(key_check_once(&f, &k, now())).unwrap();
    assert_eq!(
        got,
        KeyCheckOutcome::Written {
            status: KeyStatus::Active,
            owner: owner()
        }
    );
    let stored = lock(&f.current).clone().unwrap();
    assert_eq!((stored.seq, stored.status), (3, KeyStatus::Active));
    match &f.recorder_ledger_last() {
        RecordBody::KeyCheck {
            checked_seq,
            exchange_key_id,
            ..
        } => {
            assert_eq!((*checked_seq, exchange_key_id.as_str()), (2, "mock-key-1"))
        }
        b => panic!("{b:?}"),
    }
    // Periodic re-check, same answer: recorded, not written again.
    assert_eq!(
        block_on(key_check_once(&f, &k, now())).unwrap(),
        KeyCheckOutcome::Unchanged(KeyStatus::Active)
    );
    assert_eq!(f.writes.load(Ordering::SeqCst), 1);
}

/// A key whose exchange reports withdrawals enabled is written Refused (with the reason); Refused and Removed keys are
/// never asked again.
#[test]
fn a_bad_check_refuses_the_key_and_stops_checking() {
    let f = checks(verification(true, false));
    let k = keys_intake::records::key_ref_of(ARN);
    match block_on(key_check_once(&f, &k, now())).unwrap() {
        KeyCheckOutcome::Written {
            status: KeyStatus::Refused { reason },
            ..
        } => {
            assert!(reason.contains("withdrawals"), "{reason}")
        }
        other => panic!("{other:?}"),
    }
    let asked = f.asked.load(Ordering::SeqCst);
    assert!(matches!(
        block_on(key_check_once(&f, &k, now())).unwrap(),
        KeyCheckOutcome::NotCheckable(KeyStatus::Refused { .. })
    ));
    assert_eq!(
        f.asked.load(Ordering::SeqCst),
        asked,
        "a refused key isn't asked again"
    );
}

impl FakeChecks {
    /// The body of the last record the fake's recorder wrote (its KeyCheck).
    fn recorder_ledger_last(&self) -> RecordBody {
        self.ledger
            .records()
            .last()
            .expect("a KeyCheck was recorded")
            .0
            .body
            .clone()
    }
}

/// The rounds' rule. Pending keys every minute, Active keys re-checked every
/// 15 minutes (withdrawals switched on later are caught), Refused/Removed and missing keys leave, failures back off
/// exponentially to an hour and leave (with an alarm) after MAX_CHECK_FAILURES; a concurrent write's status wins.
#[test]
fn check_rounds() {
    use std::time::Duration;
    let written = |s: KeyStatus| {
        Ok(KeyCheckOutcome::Written {
            status: s,
            owner: owner(),
        })
    };
    assert_eq!(
        next_check(&written(KeyStatus::Active), None, 0, false),
        NextCheck::Again {
            after: ACTIVE_RECHECK_INTERVAL,
            failures: 0
        }
    );
    assert_eq!(
        next_check(
            &Ok(KeyCheckOutcome::Unchanged(KeyStatus::Active)),
            None,
            3,
            false
        ),
        NextCheck::Again {
            after: ACTIVE_RECHECK_INTERVAL,
            failures: 0
        }
    );
    assert_eq!(
        next_check(&written(KeyStatus::PendingVerification), None, 0, false),
        NextCheck::Again {
            after: KEY_CHECK_INTERVAL,
            failures: 0
        }
    );
    let refused = KeyStatus::Refused {
        reason: "withdrawals are enabled".into(),
    };
    assert_eq!(
        next_check(&written(refused.clone()), None, 0, false),
        NextCheck::Drop { alarm: false }
    );
    assert_eq!(
        next_check(
            &Ok(KeyCheckOutcome::NotCheckable(KeyStatus::Removed)),
            None,
            0,
            false
        ),
        NextCheck::Drop { alarm: false }
    );
    // A ReplaceKey that landed after the check's write (status re-read: Pending) keeps the key in the minute rounds.
    assert_eq!(
        next_check(
            &written(KeyStatus::Active),
            Some(&KeyStatus::PendingVerification),
            0,
            false
        ),
        NextCheck::Again {
            after: KEY_CHECK_INTERVAL,
            failures: 0
        }
    );
    // Failures back off and give up.
    let e = Err("exchange check: Unavailable".to_string());
    assert_eq!(
        next_check(&e, None, 0, false),
        NextCheck::Again {
            after: KEY_CHECK_INTERVAL * 2,
            failures: 1
        }
    );
    assert_eq!(
        next_check(&e, None, 10, false),
        NextCheck::Again {
            after: MAX_CHECK_BACKOFF,
            failures: 11
        }
    );
    assert_eq!(
        next_check(&e, None, MAX_CHECK_FAILURES - 1, false),
        NextCheck::Drop { alarm: true }
    );
    assert_eq!(
        next_check(&Err("no such key".into()), None, 0, false),
        NextCheck::Drop { alarm: false }
    );
    assert_eq!(
        next_check(&Err(KEY_CHAIN_STOPPED.into()), None, 0, false),
        NextCheck::Drop { alarm: false }
    );
    assert!(
        ACTIVE_RECHECK_INTERVAL > KEY_CHECK_INTERVAL
            && MAX_CHECK_BACKOFF >= Duration::from_secs(3600)
    );
}

/// One round of the checks on the fake's key: the check, then what the rounds do with it.
fn round(f: &FakeChecks, failures: u32) -> (Result<KeyCheckOutcome, String>, NextCheck) {
    let key = keys_intake::records::key_ref_of(ARN);
    let r = block_on(key_check_once(f, &key, now()));
    let next = next_check(&r, None, failures, false);
    (r, next)
}

/// A key whose server is not approved stays in the rounds at the slow rhythm, however long, with nothing asked of the
/// exchange; once approved, it is checked. Failures from before are neither added to nor forgotten.
#[test]
fn a_key_waiting_for_its_servers_approval_never_leaves_the_rounds() {
    for why in [WAITING_PERIOD, HOST_NOT_APPROVED, RELEASE_LOG_UNREADABLE] {
        for before in [0, MAX_CHECK_FAILURES - 1] {
            let f = checks(verification(true, true));
            *lock(&f.not_approved) = Some(why);
            let mut failures = before;
            for _ in 0..30 {
                let (r, next) = round(&f, failures);
                assert_eq!(r, Ok(KeyCheckOutcome::ServerNotApproved(why)));
                assert_eq!(failing_streak(&r, None, false), (None, false));
                let streak = Some("unavailable".to_string());
                assert_eq!(
                    failing_streak(&r, streak.as_deref(), false),
                    (streak, false)
                );
                let NextCheck::Again { after, failures: n } = next else {
                    panic!("{why}: {next:?}")
                };
                assert_eq!((after, n), (ACTIVE_RECHECK_INTERVAL, before), "{why}");
                failures = n;
            }
            assert_eq!(f.asked.load(Ordering::SeqCst), 0, "{why}");
            assert!(f.ledger.records().is_empty(), "{why}");
            *lock(&f.not_approved) = None;
            let (r, next) = round(&f, failures);
            assert!(
                matches!(
                    r,
                    Ok(KeyCheckOutcome::Written {
                        status: KeyStatus::Active,
                        ..
                    })
                ),
                "{why}: {r:?}"
            );
            assert_eq!(f.asked.load(Ordering::SeqCst), 1, "{why}");
            let active = NextCheck::Again {
                after: ACTIVE_RECHECK_INTERVAL,
                failures: 0,
            };
            assert_eq!(next, active, "{why}");
        }
    }
}

/// An exchange that fails 24 checks in a row still takes the key out of the rounds, with an alarm.
#[test]
fn a_key_whose_checks_really_fail_leaves_after_24() {
    let mut f = checks(verification(true, true));
    f.down = true;
    let mut failures = 0;
    for n in 1..MAX_CHECK_FAILURES {
        let (r, next) = round(&f, failures);
        assert!(r.is_err(), "{r:?}");
        let NextCheck::Again { failures: got, .. } = next else {
            panic!("left after {n}")
        };
        assert_eq!(got, n);
        failures = got;
    }
    assert_eq!(round(&f, failures).1, NextCheck::Drop { alarm: true });
    assert_eq!(f.asked.load(Ordering::SeqCst), 24);
}

// ---------------------------------------------------------------------------------------------------------------
// The live canary
// ---------------------------------------------------------------------------------------------------------------

fn canary_checks(answer: pb_formats::keys::KeyVerification, status: KeyStatus) -> FakeChecks {
    let mut f = checks(answer);
    f.canary = vec![owner()];
    let mut k = pending_key();
    k.status = status;
    *lock(&f.current) = Some(k);
    f
}

fn refused() -> KeyStatus {
    KeyStatus::Refused {
        reason: "withdrawals are enabled".into(),
    }
}

/// A canary key's refused report is written once (its first check), then only recorded; the key keeps being checked.
#[test]
fn a_canary_key_is_refused_then_rechecked() {
    let f = canary_checks(verification(true, false), KeyStatus::PendingVerification);
    let k = keys_intake::records::key_ref_of(ARN);
    assert!(matches!(
        block_on(key_check_once(&f, &k, now())).unwrap(),
        KeyCheckOutcome::Written {
            status: KeyStatus::Refused { .. },
            ..
        }
    ));
    for _ in 0..3 {
        assert!(matches!(
            block_on(key_check_once(&f, &k, now())).unwrap(),
            KeyCheckOutcome::Unchanged(KeyStatus::Refused { .. })
        ));
    }
    assert_eq!(f.writes.load(Ordering::SeqCst), 1);
    assert_eq!(f.asked.load(Ordering::SeqCst), 4, "still asked every round");
}

/// A canary key reported ACCEPTABLE is never written (never Active), whether it was refused or still pending; the
/// KeyCheck is still recorded, in the canary identity's stream.
#[test]
fn an_accepted_canary_key_is_never_written() {
    for status in [refused(), KeyStatus::PendingVerification] {
        let f = canary_checks(verification(true, true), status.clone());
        let k = keys_intake::records::key_ref_of(ARN);
        let before = f.ledger.records().len();
        assert_eq!(
            block_on(key_check_once(&f, &k, now())).unwrap(),
            KeyCheckOutcome::CanaryAccepted { owner: owner() }
        );
        assert_eq!(f.writes.load(Ordering::SeqCst), 0, "{status:?}");
        assert_eq!(lock(&f.current).as_ref().unwrap().status, status);
        assert_eq!(
            f.ledger.records().len(),
            before + 1,
            "the KeyCheck is recorded"
        );
        assert!(matches!(
            f.recorder_ledger_last(),
            RecordBody::KeyCheck { .. }
        ));
    }
}

/// An ordinary identity never gets canary handling: its refused key is not checked again.
#[test]
fn a_non_canary_refused_key_is_never_rechecked() {
    let f = checks(verification(true, true));
    *lock(&f.current) = Some(pb_formats::keys::KeyRecord {
        canary_role: None,
        status: refused(),
        ..pending_key()
    });
    let k = keys_intake::records::key_ref_of(ARN);
    assert!(matches!(
        block_on(key_check_once(&f, &k, now())).unwrap(),
        KeyCheckOutcome::NotCheckable(KeyStatus::Refused { .. })
    ));
    assert_eq!(f.asked.load(Ordering::SeqCst), 0);
    assert_eq!(
        next_check(
            &Ok(KeyCheckOutcome::Written {
                status: refused(),
                owner: owner()
            }),
            None,
            0,
            false
        ),
        NextCheck::Drop { alarm: false }
    );
}

/// The rounds keep a canary forever: refused, accepted, or failing (never dropped, capped at 15 minutes); only a
/// definite end (no such key, a stopped chain) drops it.
#[test]
fn canary_rounds() {
    let every15 = NextCheck::Again {
        after: ACTIVE_RECHECK_INTERVAL,
        failures: 0,
    };
    assert_eq!(
        next_check(&Ok(KeyCheckOutcome::Unchanged(refused())), None, 0, true),
        every15
    );
    assert_eq!(
        next_check(
            &Ok(KeyCheckOutcome::Written {
                status: refused(),
                owner: owner()
            }),
            None,
            0,
            true
        ),
        every15
    );
    assert_eq!(
        next_check(
            &Ok(KeyCheckOutcome::CanaryAccepted { owner: owner() }),
            None,
            0,
            true
        ),
        every15
    );
    let e = Err("exchange check: Unavailable".to_string());
    match next_check(&e, None, MAX_CHECK_FAILURES + 5, true) {
        NextCheck::Again { after, .. } => assert!(after <= ACTIVE_RECHECK_INTERVAL),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        next_check(&Err("no such key".into()), None, 0, true),
        NextCheck::Drop { alarm: false }
    );
    assert_eq!(
        next_check(&Err(KEY_CHAIN_STOPPED.into()), None, 0, true),
        NextCheck::Drop { alarm: false }
    );
}

/// A canary key never signs an order, whatever its status (even Active).
#[test]
fn a_canary_key_cannot_place_an_order() {
    let k = key_record(false);
    assert!(
        account(&accounts(0, Ok(Some(k.clone()))).0).is_ok(),
        "ordinary: usable"
    );
    let (a, _) = accounts(0, Ok(Some(k.clone())));
    let a = a.with_canary(vec![k.owner.clone()]);
    assert_eq!(account(&a).err(), Some(RefusalReason::KeyNotActive));
}

/// A failing check never makes a canary ordinary: known from the guard's owner or an earlier round, it stays a
/// canary; through 40 failing rounds it is never dropped, never waits more than 15 minutes, and is past the
/// blind-alarm threshold.
#[test]
fn a_failing_canary_stays_in_the_rounds() {
    let e: Result<KeyCheckOutcome, String> = Err("exchange check: Unavailable".into());
    let is = |o: &IdentityId| *o == owner();
    assert!(
        is_canary(&e, Some(&owner()), false, is),
        "from the guard's owner"
    );
    assert!(is_canary(&e, None, true, is), "from an earlier round");
    assert!(!is_canary(&e, Some(&h("someone else")), false, is));
    assert!(!is_canary(&e, None, false, is));
    let mut failures = 0;
    for _ in 0..40 {
        match next_check(&e, None, failures, true) {
            NextCheck::Again { after, failures: f } => {
                assert!(after <= ACTIVE_RECHECK_INTERVAL);
                failures = f;
            }
            other => panic!("a canary was dropped: {other:?}"),
        }
    }
    assert!(failures >= MAX_CHECK_FAILURES);
}

/// keys-intake's "acceptable at connect" refusal for a canary is what box-main alarms on.
#[test]
fn canary_accepted_at_connect_is_recognised() {
    assert!(is_canary_accepted_at_connect(&IntakeError::key_check(
        keys_intake::CANARY_ACCEPTED
    )));
    assert!(!is_canary_accepted_at_connect(&IntakeError::key_check(
        "withdrawals are enabled"
    )));
}

/// A 5xx answer names why (a fixed code), never the internal cause: an expired AWS session, a rollback, ...
#[test]
fn a_5xx_detail_names_a_fixed_cause_code() {
    let cases = [
        (
            r#"Store(Aws(AwsError { status: 400, code: "ExpiredToken", message: "The provided token has expired." }))"#,
            "aws_session_expired",
        ),
        (
            r#"Aws(AwsError { status: 403, code: "AccessDenied" })"#,
            "aws_access_denied",
        ),
        ("Rollback { s3_seq: 3, ledger_seq: 4 }", "rollback"),
        ("InvalidProof", "invalid_proof"),
        ("RecordChainBroken { seq: 2 }", "chain_broken"),
        ("Detected(Identity, Stop)", "chain_stopped"),
        ("LedgerUnavailable(\"down\")", "ledger_unavailable"),
        ("Transport(Timeout)", "aws_unreachable"),
        ("something else, secret abc123", "s3_unavailable"),
    ];
    for (cause, code) in cases {
        assert_eq!(cause_code(cause), code, "{cause}");
    }
    let d = chain_detail("identity chain", &"ExpiredToken secret-ish");
    assert_eq!(d, "identity chain: aws_session_expired");
    assert!(!d.contains("secret"));
}

/// Since contracts-v0.52 the v1 goes exactly with a first-key statement, checked against it before any
/// KMS work; a first-key statement routes like ConnectKey. Uses the contract vectors.
#[test]
fn the_rulebook_field_goes_exactly_with_a_first_key_statement() {
    use box_rulebook::RuleBookError as E;
    let obj = |s: &str| serde_json::from_str::<serde_json::Value>(s).unwrap()["object"].clone();
    let v1: pb_formats::rulebook::RuleBook = serde_json::from_value(obj(include_str!(
        "../../../../pb-formats/vectors/rulebook.v1_no_limits.json"
    )))
    .unwrap();
    let statement: pb_formats::statement::Statement = serde_json::from_value(obj(include_str!(
        "../../../../pb-formats/vectors/statement.connect_key_new_tenant.json"
    )))
    .unwrap();
    let signed = pb_formats::statement::SignedStatement {
        statement,
        assertion: signed_with(serde_json::json!({"kind": "remove_key", "key_ref": h("k")}))
            .assertion,
    };
    let req = |signed: &pb_formats::statement::SignedStatement,
               rulebook: Option<pb_formats::rulebook::RuleBook>| {
        pb_formats::api::SubmitStatement {
            v: 1,
            signed: signed.clone(),
            pasted: None,
            co_signature: None,
            rulebook,
        }
    };
    let malformed =
        |r: Result<(), E>| matches!(r, Err(E::Statement(StatementRefusal::Malformed { .. })));
    assert_eq!(route(&signed.statement.body), Route::Connect);
    let with_v1 = req(&signed, Some(v1.clone()));
    assert_eq!(genesis_rulebook(&with_v1).unwrap(), Some(&v1));
    assert!(
        malformed(genesis_rulebook(&req(&signed, None)).map(|_| ())),
        "missing v1"
    );
    let other = signed_with(serde_json::json!({"kind": "remove_key", "key_ref": h("k")}));
    assert!(
        malformed(genesis_rulebook(&req(&other, Some(v1.clone()))).map(|_| ())),
        "v1 with another kind"
    );
    assert!(matches!(genesis_rulebook(&req(&other, None)), Ok(None)));
    // A v1 that isn't the one the statement names (hash mismatch) is refused here, before KMS.
    let mut changed = v1.clone();
    changed.tenant_name = "Another Fund".into();
    assert!(genesis_rulebook(&req(&signed, Some(changed))).is_err());
}

/// G is the good-key canary: an acceptable G is written Active with no alarm; a refused or failing G
/// alarms HIGH; W/X/N (and a connect without a role) keep the rule that they are always refused, with a HIGH alarm if one is ever accepted.
#[test]
fn g_canary_must_be_active() {
    use pb_formats::keys::CanaryRole;
    let g_key = |status: KeyStatus| pb_formats::keys::KeyRecord {
        status,
        canary_role: Some(CanaryRole::G),
        ..pending_key()
    };
    // An acceptable G is written Active (not CanaryAccepted).
    let f = canary_checks(verification(true, true), KeyStatus::PendingVerification);
    *lock(&f.current) = Some(g_key(KeyStatus::PendingVerification));
    let k = keys_intake::records::key_ref_of(ARN);
    let r = block_on(key_check_once(&f, &k, now()));
    assert_eq!(
        r,
        Ok(KeyCheckOutcome::Written {
            status: KeyStatus::Active,
            owner: owner()
        })
    );
    let stored = lock(&f.current).clone().unwrap();
    assert_eq!(
        stored.canary_role,
        Some(CanaryRole::G),
        "the role is carried"
    );
    assert_eq!(g_canary_alarm(&r, Some(&stored)), None);
    // A refused G, or one whose check fails, alarms HIGH.
    let refused_g = g_key(refused());
    let a = g_canary_alarm(
        &Ok(KeyCheckOutcome::Written {
            status: refused(),
            owner: owner(),
        }),
        Some(&refused_g),
    )
    .unwrap();
    assert!(a.starts_with("HIGH") && a.contains("refused"), "{a}");
    let a = g_canary_alarm(
        &Err("exchange check: Unavailable".into()),
        Some(&g_key(KeyStatus::Active)),
    )
    .unwrap();
    assert!(a.contains("did not conclude"), "{a}");
    // W/X/N and no role: no G alarm; an acceptable one is still CanaryAccepted.
    for role in [
        None,
        Some(CanaryRole::W),
        Some(CanaryRole::X),
        Some(CanaryRole::N),
    ] {
        let key = pb_formats::keys::KeyRecord {
            status: refused(),
            canary_role: role,
            ..pending_key()
        };
        assert_eq!(
            g_canary_alarm(&Err("x".into()), Some(&key)),
            None,
            "{role:?}"
        );
        let f = canary_checks(verification(true, true), KeyStatus::PendingVerification);
        *lock(&f.current) = Some(pb_formats::keys::KeyRecord {
            status: KeyStatus::PendingVerification,
            ..key
        });
        assert_eq!(
            block_on(key_check_once(&f, &k, now())).unwrap(),
            KeyCheckOutcome::CanaryAccepted { owner: owner() },
            "{role:?}"
        );
    }
}

/// A bring-your-own key awaiting its id is unverified, so a second bring-your-own connect is
/// refused KeyPending until the first is verified; SetExchangeKeyId routes to its key; nothing is checked while a key
/// awaits its id (step 2 schedules the check).
#[test]
fn a_key_awaiting_its_id_blocks_a_second_byo_and_is_not_checked() {
    use pb_formats::statement::StatementBody as B;
    let g = seeded();
    assert_eq!(
        begin(&g, &h("a"), KeyIntake::BringYourOwn),
        Ok(IntakeBegin::Fresh)
    );
    g.end(&h("a"));
    let kr = keys_intake::records::key_ref_of(ARN);
    g.key_stored(&owner(), &kr, &KeyStatus::AwaitingKeyId);
    assert_eq!(
        begin(&g, &h("b"), KeyIntake::BringYourOwn),
        Err(GuardError::Refused(StatementRefusal::KeyPending))
    );
    g.key_stored(&owner(), &kr, &KeyStatus::PendingVerification);
    assert_eq!(
        begin(&g, &h("b"), KeyIntake::BringYourOwn),
        Err(GuardError::Refused(StatementRefusal::KeyPending))
    );
    g.key_stored(&owner(), &kr, &KeyStatus::Active);
    assert_eq!(
        begin(&g, &h("b"), KeyIntake::BringYourOwn),
        Ok(IntakeBegin::Fresh)
    );
    assert_eq!(
        route(&B::SetExchangeKeyId {
            key_ref: kr.clone(),
            exchange_key_id: "x".into()
        }),
        Route::Apply(kr)
    );
    assert_eq!(
        next_check(
            &Ok(KeyCheckOutcome::Written {
                status: KeyStatus::AwaitingKeyId,
                owner: owner(),
            }),
            None,
            0,
            false
        ),
        NextCheck::Drop { alarm: false }
    );
}

/// A failed check's class is "unavailable", "rejected:<numeric code>" or "internal", never exchange
/// text; a KeyCheckFailing is due on the first failure of a streak, on a class change and when leaving the rounds
/// only, and the next concluded check ends the streak.
#[test]
fn failing_checks_are_recorded_per_transition() {
    let rej =
        |code: &str| IntakeError::Refused(StatementRefusal::ExchangeRejected { code: code.into() });
    assert_eq!(exchange_failure_class(&rej("10010")), "rejected:10010");
    assert_eq!(exchange_failure_class(&rej("-2015")), "rejected:-2015");
    assert_eq!(exchange_failure_class(&rej("http_401")), "rejected:401");
    assert_eq!(exchange_failure_class(&rej("a b\nkey=SECRET")), "internal");
    assert_eq!(exchange_failure_class(&rej("malformed")), "internal");
    let down = IntakeError::Unavailable(ApiErrorCode::ExchangeUnavailable, "x".into());
    assert_eq!(exchange_failure_class(&down), "unavailable");
    assert_eq!(
        exchange_failure_class(&IntakeError::Refused(StatementRefusal::Internal)),
        "internal"
    );

    let err = |e: &IntakeError| {
        Err::<KeyCheckOutcome, String>(format!(
            "{CHECK_FAILED_PREFIX}{}: {e:?}",
            exchange_failure_class(e)
        ))
    };
    let r10010 = err(&rej("10010"));
    assert_eq!(
        check_failure_class(r10010.as_ref().unwrap_err()),
        "rejected:10010"
    );
    assert_eq!(check_failure_class("key write: Busy"), "internal");
    assert_eq!(
        check_failure_class("exchange check bogus text: x"),
        "internal"
    );

    // Rounds: fail, fail (same class), fail (other class), fail (leaving), ok.
    let (s, w) = failing_streak(&r10010, None, false);
    assert_eq!(
        (s.as_deref(), w),
        (Some("rejected:10010"), true),
        "first failure"
    );
    let (s, w) = failing_streak(&r10010, s.as_deref(), false);
    assert_eq!(
        (s.as_deref(), w),
        (Some("rejected:10010"), false),
        "same class: no record"
    );
    let (s, w) = failing_streak(&err(&down), s.as_deref(), false);
    assert_eq!(
        (s.as_deref(), w),
        (Some("unavailable"), true),
        "class change"
    );
    let (s, w) = failing_streak(&err(&down), s.as_deref(), true);
    assert_eq!(
        (s.as_deref(), w),
        (Some("unavailable"), true),
        "leaving the rounds"
    );
    let ok = Ok(KeyCheckOutcome::Unchanged(KeyStatus::PendingVerification));
    assert_eq!(
        failing_streak(&ok, s.as_deref(), false),
        (None, false),
        "a KeyCheck ends it"
    );
    assert_eq!(
        failing_streak(&Err("no such key".into()), Some("unavailable"), false),
        (None, false)
    );
}

/// A source-IP refusal is a recorded refusal ("not locked to the box's IPs only"), for an ordinary
/// key and for canary X alike; it is not sticky: the key stays checkable and in the rounds, and a corrected lock
/// makes it Active.
#[test]
fn source_ip_refusal_is_recorded_and_not_sticky() {
    let ip_refused = pb_formats::keys::KeyVerification::source_ip_refused(T0);
    let reason = KeyStatus::Refused {
        reason: "the key is not locked to the box's IPs only".into(),
    };
    for canary in [false, true] {
        let f = if canary {
            canary_checks(ip_refused.clone(), KeyStatus::PendingVerification)
        } else {
            checks(ip_refused.clone())
        };
        let k = keys_intake::records::key_ref_of(ARN);
        let before = f.ledger.records().len();
        assert_eq!(
            block_on(key_check_once(&f, &k, now())).unwrap(),
            KeyCheckOutcome::Written {
                status: reason.clone(),
                owner: owner()
            },
            "canary {canary}"
        );
        assert_eq!(
            f.ledger.records().len(),
            before + 1,
            "the KeyCheck is recorded"
        );
        assert!(matches!(
            f.recorder_ledger_last(),
            RecordBody::KeyCheck { verification, .. } if verification.source_ip_refused
        ));
        let stored = lock(&f.current).clone().unwrap();
        assert!(source_ip_refused(&stored), "canary {canary}");
        // Still checked: a second refusal is recorded, not written again.
        assert_eq!(
            block_on(key_check_once(&f, &k, now())).unwrap(),
            KeyCheckOutcome::Unchanged(reason.clone())
        );
    }
    // In the rounds (not dropped), unlike any other refusal.
    let unchanged = Ok(KeyCheckOutcome::Unchanged(reason.clone()));
    assert_eq!(
        next_check_with(&unchanged, None, 0, false, true),
        NextCheck::Again {
            after: ACTIVE_RECHECK_INTERVAL,
            failures: 0
        }
    );
    assert_eq!(
        next_check_with(&unchanged, None, 0, false, false),
        NextCheck::Drop { alarm: false }
    );
    // A corrected lock: the next good answer makes an ordinary key Active.
    let f = checks(verification(true, true));
    *lock(&f.current) = Some(pb_formats::keys::KeyRecord {
        status: reason.clone(),
        verification: Some(ip_refused),
        ..pending_key()
    });
    let k = keys_intake::records::key_ref_of(ARN);
    assert!(matches!(
        block_on(key_check_once(&f, &k, now())).unwrap(),
        KeyCheckOutcome::Written {
            status: KeyStatus::Active,
            ..
        }
    ));
}

/// Rule books by tenant; logs each read.
struct FakeBooks(
    HashMap<TenantId, pb_formats::rulebook::RuleBook>,
    Option<box_rulebook::RuleBookError>,
);
impl TenantBooks for FakeBooks {
    fn newest_book(&self, tenant: &TenantId, _: TrustedNow) -> BookFuture<'_> {
        let r = match (&self.1, self.0.get(tenant)) {
            (Some(e), _) => Err(e.clone()),
            (None, Some(b)) => Ok(b.clone()),
            (None, None) => Err(box_rulebook::RuleBookError::NoRuleBook(tenant.clone())),
        };
        Box::pin(async move { r })
    }
}

fn fund_book(approver: &IdentityId) -> pb_formats::rulebook::RuleBook {
    let v: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../pb-formats/vectors/rulebook.v1_no_limits.json"
    ))
    .unwrap();
    let mut rb: pb_formats::rulebook::RuleBook =
        serde_json::from_value(v["object"].clone()).unwrap();
    rb.approvers.identities = vec![approver.clone()];
    rb
}

const GOOD: &str = "api.bybit.example";

/// The release log's answer about an exchange's servers; logs the `accept_fast_lane` it was asked with.
struct FakeLog(
    Result<box_ex_core::host::Approval, RefusalReason>,
    Mutex<Vec<bool>>,
);
impl OffSwitches for FakeLog {
    async fn check(
        &self,
        _: &pb_formats::order::OrderRequest,
        _: &IdentityId,
        _: bool,
    ) -> Result<box_ex_core::host::Approval, RefusalReason> {
        unreachable!("off switches are the order path's")
    }
    fn approval(
        &self,
        _: pb_formats::Exchange,
        accept_fast_lane: bool,
    ) -> crate::adapters::order_ports::ApprovalFuture<'_> {
        lock(&self.1).push(accept_fast_lane);
        let r = self.0.clone();
        Box::pin(async move { r })
    }
}

/// The development log before its first integration: the key's own server counts.
fn any_server() -> FakeLog {
    FakeLog(
        Ok(box_ex_core::host::Approval::ConfigRoots),
        Mutex::default(),
    )
}

/// An integration of Bybit that lists `host` only.
fn lists(host: &str) -> box_ex_core::host::Entry {
    let integration = serde_json::from_value(serde_json::json!({
        "exchange": "bybit",
        "hosts": [{ "api": host, "private_stream": null, "tls_roots": ["MAA"] }],
        "settle_window_ms": 20000,
        "recv_window_ms": null,
        "not_definite": [],
        "refuse_permissions": []
    }))
    .unwrap();
    box_ex_core::host::Entry::load(&integration, |_| Ok(())).unwrap()
}

/// A connect and a re-check use a server only while the integration in force for the tenant lists it, asked with the
/// tenant's own fast-lane rule. An unreadable log is an answer to retry, never an approval or a decided refusal.
#[tokio::test]
async fn a_connect_and_a_recheck_need_a_listed_server() {
    use box_ex_core::host::Approval;
    use box_rulebook::RuleBookError as E;
    use pb_formats::statement::{KeyIntake, StatementBody as B};
    let (me, fund) = (h("me"), h("fund"));
    let st = connect_statement(
        &me,
        B::ConnectKey {
            exchange: pb_formats::Exchange::Bybit,
            intake: KeyIntake::Pasted,
            key_spec: pb_formats::KeySpec::HmacSha256,
            exchange_key_id: Some("id".into()),
            label: None,
            canary_role: None,
            tenant: Some(fund.clone()),
            exchange_host: Some(GOOD.into()),
        },
    );
    let mut key = pending_key();
    (key.tenant, key.host_tenant) = (Some(fund.clone()), Some(fund.clone()));
    key.exchange_host = Some(GOOD.into());
    let named = recheck_server(&key).unwrap();
    let other = "api.eu.bybit.example";
    let entry = |in_force: Option<&str>, newest| {
        Ok(Approval::Entry {
            in_force: in_force.map(lists),
            newest: lists(newest),
        })
    };
    for accept in [false, true] {
        let mut rb = fund_book(&me);
        rb.accept_fast_lane = accept;
        let books = FakeBooks([(fund.clone(), rb)].into(), None);
        for (why, says, refused) in [
            ("listed", entry(Some(GOOD), GOOD), None),
            (
                "not listed",
                entry(Some(other), other),
                Some("exchange_host_not_approved"),
            ),
            (
                "no entry",
                Ok(Approval::Nothing),
                Some("exchange_host_not_approved"),
            ),
            (
                "held back",
                entry(Some(other), GOOD),
                Some("waiting_period"),
            ),
            (
                "the first, held back",
                entry(None, GOOD),
                Some("waiting_period"),
            ),
        ] {
            let log = FakeLog(says, Mutex::default());
            let connected = connect_server(&books, &log, &st, None, now()).await;
            let checked = approved_for_recheck(&books, &log, &key, &named, now()).await;
            assert_eq!(*lock(&log.1), [accept, accept], "{why}");
            let Some(want) = refused else {
                assert_eq!(connected.unwrap().host(), GOOD, "{why}");
                assert_eq!(checked.unwrap().host(), GOOD, "{why}");
                continue;
            };
            match connected {
                Err(E::Statement(StatementRefusal::KeyCheckFailed { detail })) => {
                    assert_eq!(detail, want, "{why}")
                }
                r => panic!("{why}: {r:?}"),
            }
            assert_eq!(checked.err(), Some(want), "{why}");
        }
        let down = FakeLog(Err(RefusalReason::S3Unavailable), Mutex::default());
        let r = connect_server(&books, &down, &st, None, now()).await;
        assert!(matches!(r, Err(E::S3Unavailable(_))), "{r:?}");
        let r = approved_for_recheck(&books, &down, &key, &named, now()).await;
        assert_eq!(r.err(), Some("release log"));
    }
    // No readable rule book: the stricter rule.
    let broken = FakeBooks(HashMap::new(), Some(E::InvalidRuleBook("signature".into())));
    let log = FakeLog(entry(Some(GOOD), GOOD), Mutex::default());
    let r = approved_for_recheck(&broken, &log, &key, &named, now()).await;
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(*lock(&log.1), [false]);
}

fn connect_statement(
    signer: &IdentityId,
    body: pb_formats::statement::StatementBody,
) -> pb_formats::statement::Statement {
    pb_formats::statement::Statement {
        v: pb_formats::FORMAT_VERSION,
        identity: signer.clone(),
        keys_host: "keys.example.com".into(),
        issued_at: 1,
        nonce: pb_formats::B64u::encode(&[1; 16]),
        body,
    }
}

/// A connect uses only the server its own statement names, and only an approver of the tenant it names may sign it.
#[tokio::test]
async fn a_connect_needs_its_server_and_an_approver_of_the_tenant() {
    use box_rulebook::RuleBookError as E;
    use pb_formats::statement::{KeyIntake, StatementBody as B};
    let (me, other) = (h("me"), h("other"));
    let (mine, theirs) = (h("my fund"), h("their fund"));
    let books = FakeBooks(
        [
            (mine.clone(), fund_book(&me)),
            (theirs.clone(), fund_book(&other)),
        ]
        .into(),
        None,
    );
    let st = |tenant: Option<&TenantId>, host: Option<&str>| {
        connect_statement(
            &me,
            B::ConnectKey {
                exchange: pb_formats::Exchange::Bybit,
                intake: KeyIntake::Pasted,
                key_spec: pb_formats::KeySpec::HmacSha256,
                exchange_key_id: Some("id".into()),
                label: None,
                canary_role: None,
                tenant: tenant.cloned(),
                exchange_host: host.map(Into::into),
            },
        )
    };
    let good = st(Some(&mine), Some(GOOD));
    let ok = connect_server(&books, &any_server(), &good, None, now_at(1)).await;
    let ok = ok.unwrap();
    assert_eq!(
        (ok.exchange(), ok.host()),
        (pb_formats::Exchange::Bybit, GOOD)
    );
    let check = |d: &str| StatementRefusal::KeyCheckFailed { detail: d.into() };
    let no_server = check("exchange_host_not_approved");
    let gone = h("no such fund");
    for (why, s, want) in [
        ("no fund", st(None, Some(GOOD)), check("no_rule_book")),
        (
            "unknown fund",
            st(Some(&gone), Some(GOOD)),
            check("no_rule_book"),
        ),
        ("no server", st(Some(&mine), None), no_server.clone()),
        (
            "a port",
            st(Some(&mine), Some("api.bybit.example:443")),
            no_server.clone(),
        ),
        (
            "a scheme",
            st(Some(&mine), Some("https://api.bybit.example")),
            no_server.clone(),
        ),
        ("an address", st(Some(&mine), Some("127.0.0.1")), no_server),
        (
            "someone else's fund",
            st(Some(&theirs), Some(GOOD)),
            StatementRefusal::NotAllowedForIdentity,
        ),
    ] {
        match connect_server(&books, &any_server(), &s, None, now_at(1)).await {
            Err(E::Statement(got)) => assert_eq!(got, want, "{why}"),
            r => panic!("{why}: {r:?}"),
        }
    }
    // A rule book that does not verify is that error, never approval.
    let broken = FakeBooks(HashMap::new(), Some(E::InvalidRuleBook("signature".into())));
    let r = connect_server(&broken, &any_server(), &good, None, now_at(1)).await;
    assert!(matches!(r, Err(E::InvalidRuleBook(_))), "{r:?}");
}

/// Taking in a NEW key passes the order gate's AWS settings switch. Stopped (a failed
/// round): refused `Internal` before the release log is asked about the server (nothing dialled, no key made).
/// Passing: the same answer as without the gate.
#[tokio::test]
async fn a_new_key_is_refused_while_the_aws_settings_are_stopped() {
    use crate::settings_watch::CheckedSettings;
    use box_rulebook::RuleBookError as E;
    use pb_formats::statement::{KeyIntake, StatementBody as B};
    let (me, fund) = (h("me"), h("fund"));
    let books = FakeBooks([(fund.clone(), fund_book(&me))].into(), None);
    let st = connect_statement(
        &me,
        B::ConnectKey {
            exchange: pb_formats::Exchange::Bybit,
            intake: KeyIntake::Pasted,
            key_spec: pb_formats::KeySpec::HmacSha256,
            exchange_key_id: Some("id".into()),
            label: None,
            canary_role: None,
            tenant: Some(fund.clone()),
            exchange_host: Some(GOOD.into()),
        },
    );
    let settings = CheckedSettings::default();
    settings.record(Some((box_awsrules::check::Report::default(), 1)));
    let log = any_server();
    let ok = connect_server_if_usable(&settings, &books, &log, &st, None, now_at(1)).await;
    assert_eq!(ok.unwrap().host(), GOOD);
    assert_eq!(lock(&log.1).len(), 1, "the server was asked about");
    // A failed round: stopped.
    settings.record(None);
    let log = any_server();
    let r = connect_server_if_usable(&settings, &books, &log, &st, None, now_at(1)).await;
    match r {
        Err(E::Statement(StatementRefusal::Internal)) => {}
        r => panic!("{r:?}"),
    }
    assert!(lock(&log.1).is_empty(), "nothing asked or dialled");
    // The page's answer: a decided refusal it already knows (REFUSAL_TEXT.internal).
    assert_eq!(
        E::Statement(StatementRefusal::Internal).to_api(),
        Ok(StatementRefusal::Internal)
    );
    // Through a trait object, as IntakeApi holds it.
    let dynamic: Arc<dyn crate::adapters::order_ports::AwsSettings> = Arc::new(settings);
    let r = connect_server_if_usable(&*dynamic, &books, &any_server(), &st, None, now_at(1)).await;
    assert!(
        matches!(r, Err(E::Statement(StatementRefusal::Internal))),
        "{r:?}"
    );
}

/// ReplaceKey takes in a new key, so it passes the same gate as a connect: refused `Internal` while the AWS
/// settings are stopped (submit_inner checks it first in the Apply arm, before fund_approves and keys-intake's
/// apply, so no KMS call and no write). RemoveKey, attach, detach and SetExchangeKeyId stay open while stopped.
#[test]
fn a_replace_is_refused_while_stopped_and_a_remove_still_works() {
    use crate::settings_watch::CheckedSettings;
    use pb_formats::statement::{KeyIntake, StatementBody as B};
    let k = h("key");
    let replace = B::ReplaceKey {
        key_ref: k.clone(),
        intake: KeyIntake::Pasted,
        key_spec: pb_formats::KeySpec::HmacSha256,
        exchange_key_id: Some("id".into()),
    };
    let open = [
        B::RemoveKey { key_ref: k.clone() },
        B::AttachToTenant {
            key_ref: k.clone(),
            tenant: h("fund"),
        },
        B::DetachFromTenant {
            key_ref: k.clone(),
            tenant: h("fund"),
        },
        B::SetExchangeKeyId {
            key_ref: k.clone(),
            exchange_key_id: "id".into(),
        },
    ];
    let settings = CheckedSettings::default();
    settings.record(Some((box_awsrules::check::Report::default(), 1)));
    assert_eq!(
        replace_refused_if_stopped(&settings, &replace),
        None,
        "passing"
    );
    settings.record(None);
    assert_eq!(
        replace_refused_if_stopped(&settings, &replace),
        Some(StatementRefusal::Internal),
        "stopped"
    );
    for b in &open {
        assert_eq!(replace_refused_if_stopped(&settings, b), None, "{b:?}");
    }
    // Both Apply-arm statements route the same way: the gate is what tells them apart.
    assert!(matches!(route(&replace), Route::Apply(_)));
    assert!(matches!(route(&open[0]), Route::Apply(_)));
}

/// A first key: the version 1 its statement signs names the approver; once that tenant exists, its newest version does.
#[tokio::test]
async fn a_first_key_names_its_server_and_the_newest_rule_book_its_approvers() {
    use box_rulebook::RuleBookError as E;
    use pb_formats::statement::{KeyIntake, StatementBody as B};
    let me = h("me");
    let v1 = fund_book(&me);
    let tenant = v1.hash().unwrap();
    let st = |host: Option<&str>| {
        connect_statement(
            &me,
            B::ConnectKeyNewTenant {
                exchange: pb_formats::Exchange::Bybit,
                intake: KeyIntake::Pasted,
                key_spec: pb_formats::KeySpec::HmacSha256,
                exchange_key_id: Some("id".into()),
                label: None,
                rulebook_hash: tenant.clone(),
                exchange_host: host.map(Into::into),
            },
        )
    };
    let new = FakeBooks(HashMap::new(), None);
    let r = connect_server(&new, &any_server(), &st(Some(GOOD)), Some(&v1), now_at(1)).await;
    assert_eq!(r.unwrap().host(), GOOD);
    for bad in [None, Some("127.0.0.1")] {
        let r = connect_server(&new, &any_server(), &st(bad), Some(&v1), now_at(1)).await;
        assert!(
            matches!(&r, Err(E::Statement(StatementRefusal::KeyCheckFailed { detail }))
                if detail == "exchange_host_not_approved"),
            "{r:?}"
        );
    }
    // The tenant has since replaced its approver.
    let newer = FakeBooks(
        [(tenant.clone(), fund_book(&h("someone new")))].into(),
        None,
    );
    let r = connect_server(&newer, &any_server(), &st(Some(GOOD)), Some(&v1), now_at(1)).await;
    assert!(
        matches!(
            r,
            Err(E::Statement(StatementRefusal::NotAllowedForIdentity))
        ),
        "{r:?}"
    );
    // The tenant's stored rule book does not verify: that error, never the version 1 sent along.
    let broken = FakeBooks(HashMap::new(), Some(E::InvalidRuleBook("signature".into())));
    let r = connect_server(
        &broken,
        &any_server(),
        &st(Some(GOOD)),
        Some(&v1),
        now_at(1),
    )
    .await;
    assert!(matches!(r, Err(E::InvalidRuleBook(_))), "{r:?}");
}

/// A re-check goes to the key's own server, only while the key serves the tenant it was connected for.
#[test]
fn a_key_is_rechecked_only_at_its_own_server() {
    let key = |tenant: Option<&str>, via: Option<&str>, host: Option<&str>| {
        let mut k = pending_key();
        (k.tenant, k.host_tenant) = (tenant.map(h), via.map(h));
        k.exchange_host = host.map(Into::into);
        k
    };
    for (k, ok) in [
        (key(None, Some("fund"), Some(GOOD)), true),
        (key(Some("fund"), Some("fund"), Some(GOOD)), true),
        (key(Some("other"), Some("fund"), Some(GOOD)), false),
        (key(Some("fund"), None, Some(GOOD)), false),
        (key(Some("fund"), Some("fund"), None), false),
        (key(None, None, Some(GOOD)), false),
    ] {
        match recheck_server(&k) {
            Ok(s) => assert!(ok && s.host() == GOOD, "{k:?}"),
            Err(IntakeError::Refused(StatementRefusal::ExchangeRejected { code })) => {
                assert!(!ok && code == "exchange_host_not_approved", "{k:?}")
            }
            Err(e) => panic!("{e:?}"),
        }
    }
}

/// A key record written before records named a server, byte for byte: it still reads the same, its key is never
/// checked anywhere, and its owner can remove it.
#[test]
fn an_old_key_record_without_a_server_is_refused_and_can_be_removed() {
    use pb_formats::canonical::{canonical_bytes, from_slice_checked};
    use pb_formats::statement::{SignedStatement, Statement, StatementBody as B};
    let bytes = include_bytes!("../../../tests/fixtures/key-record.without-host.json");
    let old: pb_formats::keys::KeyRecord = from_slice_checked(bytes).unwrap();
    assert_eq!(
        canonical_bytes(&old).unwrap(),
        bytes,
        "its hash is unchanged"
    );
    assert_eq!(old.status, KeyStatus::Active);
    match recheck_server(&old) {
        Err(IntakeError::Refused(StatementRefusal::ExchangeRejected { code })) => {
            assert_eq!(code, "exchange_host_not_approved")
        }
        r => panic!("{r:?}"),
    }
    let mut signed: SignedStatement = serde_json::from_value(serde_json::json!({
        "statement": Statement {
            v: pb_formats::FORMAT_VERSION,
            identity: old.owner.clone(),
            keys_host: "keys.example.com".into(),
            issued_at: old.at,
            nonce: pb_formats::B64u::encode(&[1; 16]),
            body: B::RemoveKey { key_ref: old.key_ref.clone() },
        },
        "assertion": {
            "credential_id": "AA", "authenticator_data": "AA", "client_data_json": "AA", "signature": "AA"
        }
    }))
    .unwrap();
    let now = now_at(old.at + 1);
    let (file, _) = keys_intake::records::next_record(&old, &signed, None, now).unwrap();
    assert_eq!(file.record.status, KeyStatus::Removed);
    assert_eq!(
        (file.record.seq, file.record.exchange_host),
        (old.seq + 1, None)
    );
    signed.statement.identity = h("someone else");
    assert!(keys_intake::records::next_record(&old, &signed, None, now).is_err());
}

/// An older key is re-checked at the pinned server only while its owner is an approver in the newest rule book and the
/// integration entry lists that server. A rule book or chain that can't be read is unavailable, never a server.
#[tokio::test]
async fn an_old_key_is_rechecked_at_the_pinned_server_only_under_every_condition() {
    use super::super::old_keys::{OldBoxes, OldKeyRule};
    use box_ex_core::host::{Approval, KeyServer, OldKeys, OldServer};
    struct Log;
    impl OldBoxes for Log {
        fn in_force(&self, _: &str, at: UnixMillis) -> Option<bool> {
            Some(at < 100)
        }
    }
    struct Signed(Result<UnixMillis, StoreError>);
    impl KeyRecords for Signed {
        async fn newest(
            &self,
            _: &KeyRef,
        ) -> Result<Option<pb_formats::keys::KeyRecord>, StoreError> {
            unreachable!()
        }
        async fn last_statement_at(&self, _: &KeyRef) -> Result<Option<UnixMillis>, StoreError> {
            self.0.clone().map(Some)
        }
    }
    let rule = {
        let pinned = OldKeys {
            boxes: vec![PCR0.into()],
            servers: vec![OldServer {
                exchange: pb_formats::Exchange::Bybit,
                host: GOOD.into(),
            }],
        };
        OldKeyRule::new(Some(pinned), Arc::new(Log))
    };
    // As a re-check asks: the pinned server, then whether the entry in force lists it.
    async fn recheck(
        books: &FakeBooks,
        records: &Signed,
        rule: &OldKeyRule,
        says: Approval,
        key: &pb_formats::keys::KeyRecord,
    ) -> Result<KeyServer, IntakeError> {
        let named = old_recheck_server(books, records, rule, key, now()).await?;
        let log = FakeLog(Ok(says), Mutex::default());
        let to = approved_for_recheck(books, &log, key, &named, now()).await;
        to.map_err(|why| {
            IntakeError::Refused(StatementRefusal::ExchangeRejected { code: why.into() })
        })
    }
    let entry = |host: &str| Approval::Entry {
        in_force: Some(lists(host)),
        newest: lists(host),
    };
    let bytes = include_bytes!("../../../tests/fixtures/key-record.without-host.json");
    let old: pb_formats::keys::KeyRecord = serde_json::from_slice(bytes).unwrap();
    let fund = old.tenant.clone().unwrap();
    let books =
        |approver: &IdentityId| FakeBooks([(fund.clone(), fund_book(approver))].into(), None);
    let mine = books(&old.owner);
    let got = recheck(&mine, &Signed(Ok(99)), &rule, entry(GOOD), &old).await;
    assert_eq!(got.unwrap().host(), GOOD);

    let unattached = pb_formats::keys::KeyRecord {
        tenant: None,
        ..old.clone()
    };
    let (other, me) = (entry("api.eu.bybit.example"), &old.owner);
    let good = || entry(GOOD);
    for (why, books, at, says, key) in [
        ("no entry", books(me), 99, Approval::Nothing, &old),
        (
            "the development log without an entry",
            books(me),
            99,
            Approval::ConfigRoots,
            &old,
        ),
        ("not listed", books(me), 99, other, &old),
        (
            "not an approver",
            books(&h("someone new")),
            99,
            good(),
            &old,
        ),
        ("signed later", books(me), 100, good(), &old),
        ("not attached", books(me), 99, good(), &unattached),
    ] {
        match recheck(&books, &Signed(Ok(at)), &rule, says, key).await {
            Err(IntakeError::Refused(StatementRefusal::ExchangeRejected { code })) => {
                assert_eq!(code, "exchange_host_not_approved", "{why}")
            }
            r => panic!("{why}: {r:?}"),
        }
    }
    let no_book = FakeBooks(HashMap::new(), None);
    let down = Signed(Err(StoreError::Unavailable("down".into())));
    for r in [
        recheck(&no_book, &Signed(Ok(99)), &rule, good(), &old).await,
        recheck(&mine, &down, &rule, good(), &old).await,
    ] {
        assert!(matches!(r, Err(IntakeError::Unavailable(..))), "{r:?}");
    }
}

// A key's attachment to a fund follows the fund's approvers.

fn key_statement(
    identity: &IdentityId,
    body: pb_formats::statement::StatementBody,
) -> pb_formats::statement::Statement {
    pb_formats::statement::Statement {
        v: pb_formats::FORMAT_VERSION,
        identity: identity.clone(),
        keys_host: "keys.example".into(),
        issued_at: 0,
        nonce: pb_formats::B64u::encode(&[1; 16]),
        body,
    }
}

fn not_the_owner() -> IdentityId {
    h("another approver")
}

fn books_naming(approver: &IdentityId) -> FakeBooks {
    FakeBooks(HashMap::from([(tenant(), fund_book(approver))]), None)
}

#[test]
fn an_attach_needs_an_approver_of_the_target_fund() {
    use box_rulebook::RuleBookError as E;
    use pb_formats::statement::StatementBody as B;
    let mut unattached = key_record(false);
    unattached.tenant = None;
    let attach = key_statement(
        &owner(),
        B::AttachToTenant {
            key_ref: unattached.key_ref.clone(),
            tenant: tenant(),
        },
    );
    // The key's owner is not an approver of the fund (e.g. it connected the key to a fund of its own and detached
    // it): refused before keys-intake is asked, so the key stays unattached.
    let r = block_on(fund_approves(
        &books_naming(&not_the_owner()),
        &unattached,
        &attach,
        now(),
    ));
    assert!(
        matches!(
            r,
            Err(E::Statement(StatementRefusal::NotAllowedForIdentity))
        ),
        "{r:?}"
    );
    // An approver of the fund: accepted.
    assert!(block_on(fund_approves(
        &books_naming(&owner()),
        &unattached,
        &attach,
        now()
    ))
    .is_ok());
    // A fund without a rule book: refused as a connect is.
    let none = FakeBooks(HashMap::new(), None);
    let r = block_on(fund_approves(&none, &unattached, &attach, now()));
    assert!(
        matches!(&r, Err(E::Statement(StatementRefusal::KeyCheckFailed { detail })) if detail == NO_RULE_BOOK),
        "{r:?}"
    );
    // The rule book can't be read: that refusal, never a silent yes.
    let down = FakeBooks(HashMap::new(), Some(E::S3Unavailable("down".into())));
    let r = block_on(fund_approves(&down, &unattached, &attach, now()));
    assert!(matches!(r, Err(E::S3Unavailable(_))), "{r:?}");
}

#[test]
fn a_former_approver_can_neither_attach_nor_repoint_an_attached_key() {
    use box_rulebook::RuleBookError as E;
    use pb_formats::statement::StatementBody as B;
    // The fund's newest rule book no longer names the key's owner.
    let books = books_naming(&not_the_owner());
    let attached = key_record(false);
    let k = attached.key_ref.clone();
    let mut unattached = attached.clone();
    unattached.tenant = None;
    let refused = |r: Result<(), E>| {
        matches!(
            r,
            Err(E::Statement(StatementRefusal::NotAllowedForIdentity))
        )
    };
    let attach = key_statement(
        &owner(),
        B::AttachToTenant {
            key_ref: k.clone(),
            tenant: tenant(),
        },
    );
    assert!(refused(block_on(fund_approves(
        &books,
        &unattached,
        &attach,
        now()
    ))));
    let replace = key_statement(
        &owner(),
        B::ReplaceKey {
            key_ref: k.clone(),
            intake: KeyIntake::Pasted,
            key_spec: pb_formats::KeySpec::HmacSha256,
            exchange_key_id: Some("okx-key-2".into()),
        },
    );
    assert!(refused(block_on(fund_approves(
        &books,
        &attached,
        &replace,
        now()
    ))));
    let set_id = key_statement(
        &owner(),
        B::SetExchangeKeyId {
            key_ref: k.clone(),
            exchange_key_id: "okx-key-2".into(),
        },
    );
    assert!(refused(block_on(fund_approves(
        &books,
        &attached,
        &set_id,
        now()
    ))));
    // An unattached key's account belongs to its owner alone.
    assert!(block_on(fund_approves(&books, &unattached, &replace, now())).is_ok());
    // Taking one's own key away stays the owner's right.
    let remove = key_statement(&owner(), B::RemoveKey { key_ref: k.clone() });
    assert!(block_on(fund_approves(&books, &attached, &remove, now())).is_ok());
    let detach = key_statement(
        &owner(),
        B::DetachFromTenant {
            key_ref: k,
            tenant: tenant(),
        },
    );
    assert!(block_on(fund_approves(&books, &attached, &detach, now())).is_ok());
}

struct Rule(Result<bool, RefusalReason>);
impl AttachRule for Rule {
    fn counts(&self, _: &TenantId, _: &KeyRef, _: &IdentityId) -> Result<bool, RefusalReason> {
        self.0.clone()
    }
}

#[test]
fn an_attachment_counts_at_use_only_by_the_attach_rule() {
    let with = |rule: Result<bool, RefusalReason>| {
        let (a, _) = accounts(0, Ok(Some(key_record(false))));
        account(&a.with_attach_rule(Arc::new(Rule(rule))))
    };
    // An attachment whose owner was never an approver of the fund: the key isn't used for it.
    assert_eq!(with(Ok(false)).err(), Some(RefusalReason::KeyNotAttached));
    // An approver's (or former approver's) attached key: used as before.
    assert!(with(Ok(true)).is_ok());
    // The fund's rule books can't be told: refused with that reason.
    assert_eq!(
        with(Err(RefusalReason::RuleBookUnavailable)).err(),
        Some(RefusalReason::RuleBookUnavailable)
    );
}
